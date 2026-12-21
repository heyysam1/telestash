//! In-app update backend: check GitHub Releases for a newer
//! Tele Stash, download the Windows installer, verify it, and
//! launch it silently so the user never reinstalls by hand.
//!
//! Trust model, in order:
//! 1. The only release source is the fixed GitHub API URL for
//!    `heyysam1/telestash` (no caller-supplied URL anywhere).
//! 2. Asset download URLs must match
//!    `https://github.com/heyysam1/telestash/releases/download/…`
//!    exactly; redirects are followed manually and each hop is
//!    re-validated (GitHub's own release CDN hosts only).
//! 3. The installer is SHA-256 verified whenever the release
//!    carries a digest (GitHub's per-asset `digest` field) or a
//!    checksum asset. The result says whether verification
//!    happened, so the UI can warn when it did not.
//! 4. Downgrades and same-version "updates" are refused.
//!
//! HTTPS transport is the system `curl` (ships with Windows 10
//! 1803+ and macOS; common on Linux). That keeps a TLS stack
//! and an HTTP client out of the binary, which matters for the
//! idle-RAM target, and certificate verification stays on
//! (never `-k`). All functions here block; call them from a
//! worker thread, not the UI thread.

use std::cmp::Ordering;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::Duration;

use sha2::{Digest, Sha256};

/// Version of this build, from the crate version.
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The one and only update source.
pub const LATEST_RELEASE_API_URL: &str =
    "https://api.github.com/repos/heyysam1/telestash/releases/latest";

/// Installer asset name produced by `installer/windows/telestash.iss`
/// (`OutputBaseFilename=TeleStashSetup`). Versioned variants such
/// as `TeleStashSetup-0.2.0.exe` are also accepted.
pub const INSTALLER_ASSET_NAME: &str = "TeleStashSetup.exe";

/// Hard cap on the installer download. The real installer is far
/// smaller; anything past this is not our installer.
pub const MAX_INSTALLER_BYTES: u64 = 512 * 1024 * 1024;

const MAX_API_BYTES: u64 = 2 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: u64 = 64 * 1024;
const MAX_REDIRECTS: usize = 5;
const API_TIMEOUT_SECS: u64 = 30;
const DOWNLOAD_TIMEOUT_SECS: u64 = 15 * 60;

/// Inno Setup silent-upgrade flags. `/VERYSILENT` shows no
/// wizard, `/SUPPRESSMSGBOXES` answers message boxes with their
/// default, `/NORESTART` never reboots the PC, `/SP-` skips the
/// initial "This will install…" prompt. The installer script
/// aborts a silent install while Tele Stash is still running
/// (`PrepareToInstall` in telestash.iss), so the app must quit
/// for real (not hide to the tray) right after launching, or
/// use the update helper below which waits for this process.
pub const INSTALLER_SILENT_ARGS: [&str; 4] =
    ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-"];

/// First argument the update helper copy is launched with.
/// `main` must check for it before the singleton/UI and call
/// [`run_update_helper_from_args`].
pub const UPDATE_HELPER_ARG: &str = "--td-apply-update";

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("Invalid version: {0}")]
    InvalidVersion(String),
    #[error(
        "Update {candidate} is not newer than the installed {current}; refusing to install it"
    )]
    NotNewer { current: String, candidate: String },
    #[error("The latest release has no TeleStashSetup installer to download")]
    NoInstallerAsset,
    #[error("The latest release is still a draft")]
    DraftRelease,
    #[error("Refused a download URL that is not a Tele Stash GitHub release URL: {0}")]
    UrlNotAllowed(String),
    #[error("Could not reach GitHub to check for updates: {0}")]
    Http(String),
    #[error("GitHub answered HTTP {0} while checking for updates")]
    HttpStatus(u16),
    #[error("No published Tele Stash release was found on GitHub")]
    ReleaseNotFound,
    #[error("GitHub rate-limited the update check; try again later")]
    RateLimited,
    #[error("The update information from GitHub could not be read: {0}")]
    BadReleaseData(String),
    #[error("The downloaded installer does not match its published checksum (expected {expected}, got {actual}); it was deleted")]
    ChecksumMismatch { expected: String, actual: String },
    #[error(
        "The release checksum file does not list the installer; refusing to install unverified"
    )]
    ChecksumNotListed,
    #[error("The downloaded installer is {actual} bytes but the release says {expected}; it was deleted")]
    SizeMismatch { expected: u64, actual: u64 },
    #[error("curl was not found, so updates cannot be downloaded on this system")]
    CurlNotFound,
    #[error("In-app update install is only supported on Windows")]
    UnsupportedPlatform,
    #[error("The installer could not be started: {0}")]
    LaunchFailed(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, UpdateError>;

// ---- Version ----

/// A semantic version: `major.minor.patch[-prerelease][+build]`.
/// Build metadata is kept out of ordering, per semver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

impl Version {
    /// Parse `1.2.3`, `v1.2.3`, `1.2`, `1.2.3-beta.1+build`.
    /// Missing minor/patch default to 0.
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        let text = text
            .strip_prefix('v')
            .or_else(|| text.strip_prefix('V'))
            .unwrap_or(text);
        if text.is_empty() {
            return Err(UpdateError::InvalidVersion("empty version".into()));
        }
        let (text, _build) = match text.split_once('+') {
            Some((head, build)) => {
                if build.is_empty()
                    || !build
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                {
                    return Err(UpdateError::InvalidVersion(text.to_string()));
                }
                (head, Some(build))
            }
            None => (text, None),
        };
        let (core, prerelease) = match text.split_once('-') {
            Some((core, pre)) => {
                if pre.is_empty()
                    || !pre
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                    || pre.split('.').any(|id| id.is_empty())
                {
                    return Err(UpdateError::InvalidVersion(text.to_string()));
                }
                (core, Some(pre.to_string()))
            }
            None => (text, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.is_empty() || parts.len() > 3 {
            return Err(UpdateError::InvalidVersion(text.to_string()));
        }
        let mut nums = [0u64; 3];
        for (slot, part) in nums.iter_mut().zip(parts.iter()) {
            if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
                return Err(UpdateError::InvalidVersion(text.to_string()));
            }
            *slot = part
                .parse()
                .map_err(|_| UpdateError::InvalidVersion(text.to_string()))?;
        }
        Ok(Self {
            major: nums[0],
            minor: nums[1],
            patch: nums[2],
            prerelease,
        })
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(pre) = &self.prerelease {
            write!(f, "-{pre}")?;
        }
        Ok(())
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let core =
            (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch));
        if core != Ordering::Equal {
            return core;
        }
        // Semver: a release outranks its own prereleases.
        match (&self.prerelease, &other.prerelease) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(a), Some(b)) => cmp_prerelease(a, b),
        }
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn cmp_prerelease(a: &str, b: &str) -> Ordering {
    let a_ids: Vec<&str> = a.split('.').collect();
    let b_ids: Vec<&str> = b.split('.').collect();
    for (x, y) in a_ids.iter().zip(b_ids.iter()) {
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(xn), Ok(yn)) => xn.cmp(&yn),
            // Numeric identifiers rank below alphanumeric ones.
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a_ids.len().cmp(&b_ids.len())
}

/// This build's version. Falls back to 0.0.0 (so any real
/// release counts as newer) if the crate version is malformed.
pub fn current_version() -> Version {
    Version::parse(CURRENT_VERSION).unwrap_or(Version {
        major: 0,
        minor: 0,
        patch: 0,
        prerelease: None,
    })
}

/// Compare two version strings. `Ok(Greater)` means `a` is
/// newer than `b`.
pub fn compare_versions(a: &str, b: &str) -> Result<Ordering> {
    Ok(Version::parse(a)?.cmp(&Version::parse(b)?))
}

/// True only when `candidate` is strictly newer than `current`.
/// Equal or older is never an update (no downgrades).
pub fn is_newer(candidate: &Version, current: &Version) -> bool {
    candidate > current
}

// ---- Release data ----

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAsset {
    pub name: String,
    pub download_url: String,
    pub size: Option<u64>,
    /// Lowercase hex SHA-256 from GitHub's asset `digest`
    /// field (`sha256:…`), when GitHub provides one.
    pub sha256: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ReleaseInfo {
    pub version: Version,
    pub tag: String,
    pub name: Option<String>,
    /// Release notes (the GitHub release body), for display.
    pub notes: Option<String>,
    pub html_url: String,
    pub published_at: Option<String>,
    pub prerelease: bool,
    pub installer: ReleaseAsset,
    /// A `*.sha256` / `SHA256SUMS`-style asset, when present.
    pub checksum_asset: Option<ReleaseAsset>,
}

#[derive(Clone, Debug)]
pub enum UpdateCheck {
    UpToDate {
        current: Version,
        latest: Version,
    },
    Available {
        current: Version,
        release: Box<ReleaseInfo>,
    },
}

/// Decide what a fetched release means for `current`. Pure, so
/// the downgrade refusal is unit-testable without a network.
pub fn evaluate_update(current: &Version, release: ReleaseInfo) -> UpdateCheck {
    if is_newer(&release.version, current) {
        UpdateCheck::Available {
            current: current.clone(),
            release: Box::new(release),
        }
    } else {
        UpdateCheck::UpToDate {
            current: current.clone(),
            latest: release.version.clone(),
        }
    }
}

/// Parse one GitHub release object (the `/releases/latest`
/// response shape). Validates the installer/checksum URLs
/// against the allowlist before returning anything usable.
pub fn parse_release_json(json: &str) -> Result<ReleaseInfo> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|e| UpdateError::BadReleaseData(e.to_string()))?;
    parse_release_value(&value)
}

fn parse_release_value(value: &serde_json::Value) -> Result<ReleaseInfo> {
    let bad = |msg: &str| UpdateError::BadReleaseData(msg.to_string());
    if value.get("draft").and_then(|v| v.as_bool()) == Some(true) {
        return Err(UpdateError::DraftRelease);
    }
    let tag = value
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| bad("release has no tag_name"))?
        .to_string();
    let version = Version::parse(&tag).map_err(|_| bad("release tag is not a version number"))?;
    let html_url = value
        .get("html_url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| bad("release has no html_url"))?
        .to_string();
    if !is_allowed_release_page_url(&html_url) {
        return Err(UpdateError::UrlNotAllowed(html_url));
    }
    let assets_json = value
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| bad("release has no assets list"))?;

    let mut installer: Option<(u8, ReleaseAsset)> = None;
    let mut checksum: Option<(u8, ReleaseAsset)> = None;
    for asset_json in assets_json {
        // Skip assets GitHub has not finished uploading.
        if let Some(state) = asset_json.get("state").and_then(|v| v.as_str()) {
            if state != "uploaded" {
                continue;
            }
        }
        let Some(name) = asset_json.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(url) = asset_json
            .get("browser_download_url")
            .and_then(|v| v.as_str())
        else {
            continue;
        };
        let asset = ReleaseAsset {
            name: name.to_string(),
            download_url: url.to_string(),
            size: asset_json.get("size").and_then(|v| v.as_u64()),
            sha256: parse_asset_digest(asset_json)?,
        };
        if let Some(score) = installer_name_score(name) {
            if installer.as_ref().is_none_or(|(best, _)| score > *best) {
                installer = Some((score, asset));
            }
        } else if let Some(score) = checksum_name_score(name) {
            if checksum.as_ref().is_none_or(|(best, _)| score > *best) {
                checksum = Some((score, asset));
            }
        }
    }
    let installer = installer
        .map(|(_, a)| a)
        .ok_or(UpdateError::NoInstallerAsset)?;
    if !is_allowed_download_url(&installer.download_url) {
        return Err(UpdateError::UrlNotAllowed(installer.download_url));
    }
    // Prefer the checksum file named after the actual installer.
    let checksum_asset = match checksum.map(|(_, a)| a) {
        Some(asset) => {
            if !is_allowed_download_url(&asset.download_url) {
                return Err(UpdateError::UrlNotAllowed(asset.download_url));
            }
            Some(asset)
        }
        None => None,
    };
    Ok(ReleaseInfo {
        version,
        tag,
        name: value
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string),
        notes: value
            .get("body")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string),
        html_url,
        published_at: value
            .get("published_at")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        prerelease: value
            .get("prerelease")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        installer,
        checksum_asset,
    })
}

fn parse_asset_digest(asset_json: &serde_json::Value) -> Result<Option<String>> {
    let Some(digest) = asset_json.get("digest").and_then(|v| v.as_str()) else {
        return Ok(None);
    };
    // A digest we cannot parse must not silently downgrade the
    // install to unverified.
    let hex = digest.strip_prefix("sha256:").ok_or_else(|| {
        UpdateError::BadReleaseData(format!("unsupported asset digest: {digest}"))
    })?;
    if !is_sha256_hex(hex) {
        return Err(UpdateError::BadReleaseData(format!(
            "malformed asset digest: {digest}"
        )));
    }
    Ok(Some(hex.to_ascii_lowercase()))
}

fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.chars().all(|c| c.is_ascii_hexdigit())
}

/// How strongly an asset name looks like our Inno installer.
/// Exact name wins, then versioned variants. A random
/// `setup.exe` from some other product never qualifies.
fn installer_name_score(name: &str) -> Option<u8> {
    let lower = name.to_ascii_lowercase();
    if !lower.ends_with(".exe") || !lower.contains("telestash") {
        return None;
    }
    if name == INSTALLER_ASSET_NAME {
        Some(3)
    } else if lower.starts_with("telestashsetup") {
        Some(2)
    } else if lower.contains("setup") {
        Some(1)
    } else {
        None
    }
}

fn checksum_name_score(name: &str) -> Option<u8> {
    let lower = name.to_ascii_lowercase();
    if lower == "telestashsetup.exe.sha256" {
        Some(3)
    } else if matches!(
        lower.as_str(),
        "sha256sums" | "sha256sums.txt" | "checksums.txt" | "checksums.sha256"
    ) {
        Some(2)
    } else if lower.ends_with(".sha256") {
        Some(1)
    } else {
        None
    }
}

/// Find the expected SHA-256 for `installer_name` in a checksum
/// file. Accepts `sha256sum` lines (`<hex>  <name>`, optional
/// `*` binary marker, optional `./` prefix) and a bare hash.
pub fn parse_checksum_file(text: &str, installer_name: &str) -> Option<String> {
    let mut bare: Option<String> = None;
    let mut entries = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(first) = fields.next() else { continue };
        if !is_sha256_hex(first) {
            continue;
        }
        entries += 1;
        match fields.next() {
            None => bare = Some(first.to_ascii_lowercase()),
            Some(name) => {
                let name = name.trim_start_matches('*').trim_start_matches("./");
                // Checksum files sometimes carry a path; only
                // the file name part is compared.
                let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
                if base.eq_ignore_ascii_case(installer_name) {
                    return Some(first.to_ascii_lowercase());
                }
            }
        }
    }
    // A lone bare hash can only be for the one file it ships
    // beside; with several entries it would be ambiguous.
    if entries == 1 {
        bare
    } else {
        None
    }
}

// ---- URL allowlist ----

struct UrlParts<'a> {
    host: &'a str,
    path: &'a str,
    query: Option<&'a str>,
}

fn split_url(url: &str) -> Option<UrlParts<'_>> {
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    if rest.contains('#') {
        return None;
    }
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    // No userinfo, no non-standard port.
    if authority.contains('@') {
        return None;
    }
    let host = match authority.split_once(':') {
        Some((host, "443")) => host,
        Some(_) => return None,
        None => authority,
    };
    if host.is_empty() || host != host.to_ascii_lowercase() {
        return None;
    }
    let (path, query) = match path_and_query.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path_and_query, None),
    };
    Some(UrlParts { host, path, query })
}

fn clean_path_segment(segment: &str) -> bool {
    if segment.is_empty() || segment == "." || segment == ".." {
        return false;
    }
    // Encoded separators/dots must not smuggle a different path
    // past the segment checks.
    let lower = segment.to_ascii_lowercase();
    !lower.contains("%2f") && !lower.contains("%5c") && !lower.contains("%2e")
}

/// True only for
/// `https://github.com/heyysam1/telestash/releases/download/<tag>/<asset>`
/// with no query string. This is the gate every asset URL from
/// the API must pass before anything is downloaded.
pub fn is_allowed_download_url(url: &str) -> bool {
    let Some(parts) = split_url(url) else {
        return false;
    };
    if parts.host != "github.com" || parts.query.is_some() {
        return false;
    }
    let segments: Vec<&str> = parts.path.split('/').collect();
    // ["", "heyysam1", "telestash", "releases", "download", tag, asset]
    segments.len() == 7
        && segments[1] == "heyysam1"
        && segments[2] == "telestash"
        && segments[3] == "releases"
        && segments[4] == "download"
        && clean_path_segment(segments[5])
        && clean_path_segment(segments[6])
}

/// Redirect hops: the download URL itself, or GitHub's release
/// asset CDN (signed query strings allowed there, and only
/// there). Anything else stops the download.
pub fn is_allowed_redirect_url(url: &str) -> bool {
    if is_allowed_download_url(url) {
        return true;
    }
    let Some(parts) = split_url(url) else {
        return false;
    };
    matches!(
        parts.host,
        "objects.githubusercontent.com" | "release-assets.githubusercontent.com"
    ) && parts.path.len() > 1
}

fn is_allowed_release_page_url(url: &str) -> bool {
    let Some(parts) = split_url(url) else {
        return false;
    };
    parts.host == "github.com"
        && parts.query.is_none()
        && parts.path.starts_with("/heyysam1/telestash/releases/")
        && parts.path.split('/').all(|s| s != ".." && s != ".")
}

// ---- Check ----

/// Ask GitHub for the latest published release and compare it
/// with this build. Blocking; call from a worker thread.
pub fn check_for_update() -> Result<UpdateCheck> {
    check_for_update_with_current(&current_version())
}

/// Same as [`check_for_update`] against an explicit current
/// version (tests, or a UI that knows better).
pub fn check_for_update_with_current(current: &Version) -> Result<UpdateCheck> {
    let json = fetch_text(LATEST_RELEASE_API_URL, MAX_API_BYTES, true)?;
    let release = parse_release_json(&json)?;
    Ok(evaluate_update(current, release))
}

// ---- Download + verify ----

#[derive(Clone, Debug)]
pub struct DownloadedUpdate {
    pub path: PathBuf,
    pub version: Version,
    /// SHA-256 of the file on disk, lowercase hex.
    pub sha256: String,
    /// True when `sha256` matched a digest published with the
    /// release. False means the release carried no digest or
    /// checksum asset; the UI should say so before installing.
    pub verified: bool,
}

/// Folder updates are downloaded into by default:
/// `<temp>/TeleStash/updates`, created on demand.
pub fn default_download_dir() -> Result<PathBuf> {
    let dir = std::env::temp_dir().join("TeleStash").join("updates");
    std::fs::create_dir_all(&dir)?;
    restrict_dir_permissions(&dir);
    Ok(dir)
}

#[cfg(unix)]
fn restrict_dir_permissions(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_dir_permissions(_dir: &Path) {}

/// Download the release installer into `dest_dir`, verify size
/// and SHA-256 (when the release publishes one), and return
/// the finished file. `progress` is called with
/// `(bytes_so_far, total_if_known)` roughly every 150 ms.
/// Blocking; call from a worker thread.
pub fn download_installer(
    release: &ReleaseInfo,
    dest_dir: &Path,
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<DownloadedUpdate> {
    download_installer_for(release, &current_version(), dest_dir, progress)
}

/// Same as [`download_installer`] against an explicit current
/// version. Refuses anything not strictly newer.
pub fn download_installer_for(
    release: &ReleaseInfo,
    current: &Version,
    dest_dir: &Path,
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<DownloadedUpdate> {
    if !is_newer(&release.version, current) {
        return Err(UpdateError::NotNewer {
            current: current.to_string(),
            candidate: release.version.to_string(),
        });
    }
    // Re-validate everything: ReleaseInfo fields are public, so
    // a hand-built value must not bypass the allowlist.
    if installer_name_score(&release.installer.name).is_none()
        || !is_allowed_download_url(&release.installer.download_url)
    {
        return Err(UpdateError::UrlNotAllowed(
            release.installer.download_url.clone(),
        ));
    }
    if let Some(expected) = &release.installer.sha256 {
        if !is_sha256_hex(expected) {
            return Err(UpdateError::BadReleaseData(
                "installer digest is malformed".into(),
            ));
        }
    }
    if let Some(size) = release.installer.size {
        if size == 0 || size > MAX_INSTALLER_BYTES {
            return Err(UpdateError::BadReleaseData(format!(
                "installer size {size} is not plausible"
            )));
        }
    }

    std::fs::create_dir_all(dest_dir)?;
    restrict_dir_permissions(dest_dir);
    let final_path = dest_dir.join(format!("TeleStashSetup-{}.exe", release.version));
    let part_path = dest_dir.join(format!("TeleStashSetup-{}.exe.part", release.version));
    let _ = std::fs::remove_file(&part_path);

    let downloaded = (|| -> Result<DownloadedUpdate> {
        let cap = release
            .installer
            .size
            .unwrap_or(MAX_INSTALLER_BYTES)
            .min(MAX_INSTALLER_BYTES);
        let bytes = http_download(
            &release.installer.download_url,
            &part_path,
            cap,
            false,
            DOWNLOAD_TIMEOUT_SECS,
            release.installer.size,
            progress,
        )?;
        if let Some(expected_size) = release.installer.size {
            if bytes != expected_size {
                return Err(UpdateError::SizeMismatch {
                    expected: expected_size,
                    actual: bytes,
                });
            }
        }
        if bytes == 0 {
            return Err(UpdateError::Http("downloaded installer is empty".into()));
        }
        let actual_sha256 = sha256_file(&part_path)?;
        let expected_sha256 = expected_installer_sha256(release)?;
        if let Some(expected) = &expected_sha256 {
            if !actual_sha256.eq_ignore_ascii_case(expected) {
                return Err(UpdateError::ChecksumMismatch {
                    expected: expected.clone(),
                    actual: actual_sha256,
                });
            }
        }
        // Windows rename cannot replace an existing file.
        let _ = std::fs::remove_file(&final_path);
        std::fs::rename(&part_path, &final_path)?;
        progress(bytes, release.installer.size);
        Ok(DownloadedUpdate {
            path: final_path.clone(),
            version: release.version.clone(),
            sha256: actual_sha256,
            verified: expected_sha256.is_some(),
        })
    })();
    if downloaded.is_err() {
        let _ = std::fs::remove_file(&part_path);
    }
    downloaded
}

fn expected_installer_sha256(release: &ReleaseInfo) -> Result<Option<String>> {
    if let Some(digest) = &release.installer.sha256 {
        return Ok(Some(digest.to_ascii_lowercase()));
    }
    let Some(checksum) = &release.checksum_asset else {
        return Ok(None);
    };
    if !is_allowed_download_url(&checksum.download_url) {
        return Err(UpdateError::UrlNotAllowed(checksum.download_url.clone()));
    }
    let text = fetch_text(&checksum.download_url, MAX_CHECKSUM_BYTES, false)?;
    match parse_checksum_file(&text, &release.installer.name) {
        Some(hex) => Ok(Some(hex)),
        // A checksum file that does not cover the installer is
        // a red flag, not a reason to install unverified.
        None => Err(UpdateError::ChecksumNotListed),
    }
}

/// SHA-256 of a file, lowercase hex, streamed.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

/// Re-hash `path` and compare with `expected_hex`. Returns the
/// actual hash on success.
pub fn verify_sha256(path: &Path, expected_hex: &str) -> Result<String> {
    let actual = sha256_file(path)?;
    if actual.eq_ignore_ascii_case(expected_hex) {
        Ok(actual)
    } else {
        Err(UpdateError::ChecksumMismatch {
            expected: expected_hex.to_ascii_lowercase(),
            actual,
        })
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---- Launch ----

/// Launch a downloaded installer silently (Inno upgrade mode).
/// Windows only. The caller must quit the app immediately
/// after this returns: the installer aborts while Tele Stash
/// is running, and silent mode does not relaunch the app.
/// Prefer [`spawn_update_helper`], which waits for this
/// process to exit and relaunches the app afterwards.
pub fn launch_installer(path: &Path) -> Result<()> {
    validate_installer_path(path)?;
    spawn_installer(path).map(|_| ())
}

/// Re-verify the downloaded file against its recorded hash
/// (guards the download-to-launch gap), then launch it
/// silently. Same quit-immediately rule as
/// [`launch_installer`].
pub fn launch_downloaded(downloaded: &DownloadedUpdate) -> Result<()> {
    verify_sha256(&downloaded.path, &downloaded.sha256)?;
    launch_installer(&downloaded.path)
}

/// Download, verify, and launch in one call. The caller must
/// quit immediately after `Ok` (see [`launch_installer`]).
pub fn download_and_launch(
    release: &ReleaseInfo,
    dest_dir: &Path,
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<DownloadedUpdate> {
    let downloaded = download_installer(release, dest_dir, progress)?;
    launch_downloaded(&downloaded)?;
    Ok(downloaded)
}

fn validate_installer_path(path: &Path) -> Result<()> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if installer_name_score(name).is_none() || !path.is_file() {
        return Err(UpdateError::LaunchFailed(format!(
            "{} is not a Tele Stash installer file",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn spawn_installer(path: &Path) -> Result<std::process::Child> {
    Command::new(path)
        .args(INSTALLER_SILENT_ARGS)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| UpdateError::LaunchFailed(e.to_string()))
}

#[cfg(not(windows))]
fn spawn_installer(_path: &Path) -> Result<std::process::Child> {
    Err(UpdateError::UnsupportedPlatform)
}

// ---- Update helper (wait for exit, install, relaunch) ----

/// Preferred install path: copy this executable next to the
/// installer as a helper, launch the copy detached, and let
/// it wait for this process to exit, run the installer
/// silently, then relaunch the app. The caller quits right
/// after `Ok`. Requires `main` to route
/// [`UPDATE_HELPER_ARG`] to [`run_update_helper_from_args`]
/// before the singleton check, or the copy would start a
/// second UI instead of applying the update.
pub fn spawn_update_helper(downloaded: &DownloadedUpdate) -> Result<()> {
    verify_sha256(&downloaded.path, &downloaded.sha256)?;
    validate_installer_path(&downloaded.path)?;
    let app_exe = std::env::current_exe()?;
    let dir = downloaded
        .path
        .parent()
        .ok_or_else(|| UpdateError::LaunchFailed("installer has no folder".into()))?;
    let helper_path = dir.join(format!("TeleStashUpdater-{}.exe", downloaded.version));
    // A previous helper copy may still exist; it is not
    // running any more by the time a new update is applied.
    let _ = std::fs::remove_file(&helper_path);
    std::fs::copy(&app_exe, &helper_path)?;
    let mut command = Command::new(&helper_path);
    command
        .arg(UPDATE_HELPER_ARG)
        .arg("--installer")
        .arg(&downloaded.path)
        .arg("--wait-pid")
        .arg(std::process::id().to_string())
        .arg("--relaunch")
        .arg(&app_exe)
        .arg("--expected-sha256")
        .arg(&downloaded.sha256)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP: the
        // helper must survive this process quitting.
        command.creation_flags(0x0000_0008 | 0x0000_0200);
    }
    command
        .spawn()
        .map(|_| ())
        .map_err(|e| UpdateError::LaunchFailed(e.to_string()))
}

/// Entry point for the helper copy. `main` calls this with the
/// process arguments (without argv[0]) before anything else:
/// `None` means "not a helper invocation, start normally".
/// On `Some`, the helper has run (or failed) and `main` must
/// exit without starting the UI.
pub fn run_update_helper_from_args(args: &[String]) -> Option<Result<()>> {
    if args.first().map(String::as_str) != Some(UPDATE_HELPER_ARG) {
        return None;
    }
    Some(run_update_helper(&args[1..]))
}

fn run_update_helper(args: &[String]) -> Result<()> {
    let mut installer: Option<PathBuf> = None;
    let mut wait_pid: Option<u32> = None;
    let mut relaunch: Option<PathBuf> = None;
    let mut expected_sha256: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let value = iter.next().cloned();
        match (arg.as_str(), value) {
            ("--installer", Some(v)) => installer = Some(PathBuf::from(v)),
            ("--wait-pid", Some(v)) => wait_pid = v.parse().ok(),
            ("--relaunch", Some(v)) => relaunch = Some(PathBuf::from(v)),
            ("--expected-sha256", Some(v)) => expected_sha256 = Some(v),
            _ => {
                return Err(UpdateError::LaunchFailed(format!(
                    "unknown update helper argument: {arg}"
                )))
            }
        }
    }
    let installer = installer
        .ok_or_else(|| UpdateError::LaunchFailed("update helper has no installer".into()))?;
    validate_installer_path(&installer)?;
    // Checksum is mandatory: the helper must never run an
    // unverified installer just because its name matches.
    let expected = expected_sha256
        .as_deref()
        .ok_or_else(|| UpdateError::LaunchFailed("update helper has no checksum".into()))?;
    verify_sha256(&installer, expected)?;
    if let Some(app_exe) = &relaunch {
        let name = app_exe
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if name != "telestash.exe" && name != "td-app.exe" && name != "td-app" {
            return Err(UpdateError::LaunchFailed(
                "update helper relaunch target is not Tele Stash".into(),
            ));
        }
    }
    if let Some(pid) = wait_pid {
        wait_for_process_exit(pid, Duration::from_secs(120));
    }
    let install_result = (|| -> Result<()> {
        let mut child = spawn_installer(&installer)?;
        let status = child.wait()?;
        if status.success() {
            Ok(())
        } else {
            Err(UpdateError::LaunchFailed(format!(
                "installer exited with {status}"
            )))
        }
    })();
    // Relaunch even when the install failed, so the user is
    // never left with no app and no explanation on screen.
    if let Some(app_exe) = &relaunch {
        let mut relaunch_cmd = Command::new(app_exe);
        if install_result.is_err() {
            relaunch_cmd.arg("--update-failed");
        }
        let _ = relaunch_cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    install_result
}

#[cfg(windows)]
fn wait_for_process_exit(pid: u32, timeout: Duration) {
    // Raw kernel32 calls, same pattern as the DPAPI code in
    // telegram.rs, so no extra windows-sys features are needed.
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
        fn WaitForSingleObject(handle: *mut std::ffi::c_void, millis: u32) -> u32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }
    const SYNCHRONIZE: u32 = 0x0010_0000;
    unsafe {
        let handle = OpenProcess(SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return; // Already gone (or not ours to wait on).
        }
        let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1);
        WaitForSingleObject(handle, millis);
        CloseHandle(handle);
    }
}

#[cfg(not(windows))]
fn wait_for_process_exit(_pid: u32, _timeout: Duration) {
    // The installer only exists on Windows; elsewhere the
    // helper fails at spawn_installer anyway.
    std::thread::sleep(Duration::from_millis(200));
}

// ---- HTTPS via system curl ----

fn find_curl() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        // Absolute System32 path only: a curl.exe planted in
        // the working directory or PATH must never be run.
        if let Ok(root) = std::env::var("SystemRoot") {
            let candidate = PathBuf::from(root).join("System32").join("curl.exe");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        Err(UpdateError::CurlNotFound)
    }
    #[cfg(not(windows))]
    {
        for candidate in [
            "/usr/bin/curl",
            "/usr/local/bin/curl",
            "/opt/homebrew/bin/curl",
        ] {
            let path = PathBuf::from(candidate);
            if path.is_file() {
                return Ok(path);
            }
        }
        Err(UpdateError::CurlNotFound)
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_file_path(tag: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    std::env::temp_dir().join(format!("telestash-update-{}-{n}-{tag}", std::process::id()))
}

fn fetch_text(url: &str, max_bytes: u64, github_api: bool) -> Result<String> {
    let path = temp_file_path("body");
    let result = (|| -> Result<String> {
        http_download(
            url,
            &path,
            max_bytes,
            github_api,
            API_TIMEOUT_SECS,
            None,
            &mut |_, _| {},
        )?;
        let bytes = std::fs::read(&path)?;
        String::from_utf8(bytes)
            .map_err(|_| UpdateError::BadReleaseData("response is not UTF-8".into()))
    })();
    let _ = std::fs::remove_file(&path);
    result
}

/// GET `url` into `dest`, following at most [`MAX_REDIRECTS`]
/// manually validated redirects. Returns the byte count.
/// The first URL must be the fixed API URL or an allowlisted
/// download URL; later hops must pass the redirect allowlist.
fn http_download(
    url: &str,
    dest: &Path,
    max_bytes: u64,
    github_api: bool,
    timeout_secs: u64,
    expected_size: Option<u64>,
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<u64> {
    if url != LATEST_RELEASE_API_URL && !is_allowed_download_url(url) {
        return Err(UpdateError::UrlNotAllowed(url.to_string()));
    }
    let curl = find_curl()?;
    let header_path = temp_file_path("headers");
    let stderr_path = temp_file_path("stderr");
    let result = (|| -> Result<u64> {
        let mut current_url = url.to_string();
        for hop in 0..=MAX_REDIRECTS {
            if hop > 0 && !is_allowed_redirect_url(&current_url) {
                return Err(UpdateError::UrlNotAllowed(current_url));
            }
            let status = curl_once(
                &curl,
                &current_url,
                dest,
                &header_path,
                &stderr_path,
                max_bytes,
                github_api,
                timeout_secs,
                expected_size,
                progress,
            )?;
            match status {
                200 => {
                    let bytes = std::fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
                    if bytes > max_bytes {
                        return Err(UpdateError::Http(format!(
                            "download exceeded the {max_bytes} byte limit"
                        )));
                    }
                    return Ok(bytes);
                }
                301 | 302 | 303 | 307 | 308 => {
                    let headers = std::fs::read_to_string(&header_path).unwrap_or_default();
                    let location = header_value(&headers, "location").ok_or_else(|| {
                        UpdateError::Http("GitHub redirect had no destination".into())
                    })?;
                    current_url = location;
                }
                404 => return Err(UpdateError::ReleaseNotFound),
                403 | 429 => return Err(UpdateError::RateLimited),
                other => return Err(UpdateError::HttpStatus(other)),
            }
        }
        Err(UpdateError::Http("too many redirects from GitHub".into()))
    })();
    let _ = std::fs::remove_file(&header_path);
    let _ = std::fs::remove_file(&stderr_path);
    result
}

#[allow(clippy::too_many_arguments)]
fn curl_once(
    curl: &Path,
    url: &str,
    dest: &Path,
    header_path: &Path,
    stderr_path: &Path,
    max_bytes: u64,
    github_api: bool,
    timeout_secs: u64,
    expected_size: Option<u64>,
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<u16> {
    let stderr_file = std::fs::File::create(stderr_path)?;
    let mut command = Command::new(curl);
    command
        .arg("-sS")
        .args(["--proto", "=https"])
        .args(["--proto-redir", "=https"])
        .arg("--tlsv1.2")
        .args(["--connect-timeout", "15"])
        .arg("--max-time")
        .arg(timeout_secs.to_string())
        .arg("--max-filesize")
        .arg(max_bytes.to_string())
        .args(["--max-redirs", "0"])
        .arg("-D")
        .arg(header_path)
        .arg("-o")
        .arg(dest)
        .arg("-H")
        .arg(format!("User-Agent: TeleStash/{}", CURRENT_VERSION));
    if github_api {
        command
            .arg("-H")
            .arg("Accept: application/vnd.github+json")
            .arg("-H")
            .arg("X-GitHub-Api-Version: 2022-11-28");
    }
    command
        .arg("--")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW: no console flash during update.
        command.creation_flags(0x0800_0000);
    }
    let mut child = command.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            UpdateError::CurlNotFound
        } else {
            UpdateError::Http(e.to_string())
        }
    })?;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                let done = std::fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
                progress(done, expected_size);
                std::thread::sleep(Duration::from_millis(150));
            }
        }
    };
    let headers = std::fs::read_to_string(header_path).unwrap_or_default();
    if let Some(code) = header_status_code(&headers) {
        // An HTTP error status is handled by the caller.
        // But a 200 with a failed curl means the body was
        // cut short mid-transfer: never call that success.
        if code == 200 && !status.success() {
            return Err(UpdateError::Http(format!(
                "download was interrupted (curl exited with {status})"
            )));
        }
        return Ok(code);
    }
    let stderr = std::fs::read_to_string(stderr_path).unwrap_or_default();
    let detail = stderr.trim();
    Err(UpdateError::Http(if detail.is_empty() {
        format!("curl exited with {status}")
    } else {
        detail.chars().take(300).collect()
    }))
}

/// Status code from the last header block curl dumped.
fn header_status_code(headers: &str) -> Option<u16> {
    let mut code = None;
    for line in headers.lines() {
        if let Some(rest) = line.strip_prefix("HTTP/") {
            let mut fields = rest.split_whitespace();
            let _version = fields.next()?;
            code = fields.next().and_then(|c| c.parse().ok());
        }
    }
    code
}

fn header_value(headers: &str, name: &str) -> Option<String> {
    // Only the last response block counts (proxies and
    // connection upgrades can add earlier ones).
    let mut value = None;
    for line in headers.lines() {
        if line.starts_with("HTTP/") {
            value = None;
            continue;
        }
        if let Some((key, val)) = line.split_once(':') {
            if key.trim().eq_ignore_ascii_case(name) {
                value = Some(val.trim().to_string());
            }
        }
    }
    value.filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn version_parse_and_display() {
        assert_eq!(v("1.2.3").to_string(), "1.2.3");
        assert_eq!(v("v0.2.0").to_string(), "0.2.0");
        assert_eq!(v("1.2").to_string(), "1.2.0");
        assert_eq!(v("2").to_string(), "2.0.0");
        assert_eq!(v("1.0.0-beta.1+build.5").to_string(), "1.0.0-beta.1");
        for bad in [
            "", "v", "a.b.c", "1..2", "1.2.3.4", "1.2-", "-1.2.3", "1.2.x",
        ] {
            assert!(Version::parse(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn version_ordering_and_no_downgrade() {
        assert!(v("0.2.0") > v("0.1.9"));
        assert!(v("1.0.0") > v("0.99.99"));
        assert_eq!(v("1.2.3"), v("v1.2.3"));
        assert!(is_newer(&v("0.2.0"), &v("0.1.0")));
        assert!(!is_newer(&v("0.1.0"), &v("0.1.0")));
        assert!(!is_newer(&v("0.0.9"), &v("0.1.0")));
        assert_eq!(compare_versions("2.0.0", "10.0.0").unwrap(), Ordering::Less);
    }

    #[test]
    fn prerelease_ordering_follows_semver() {
        // The semver.org example chain.
        let chain = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ];
        for pair in chain.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
    }

    const RELEASE_JSON: &str = r#"{
        "tag_name": "v0.2.0",
        "name": "Tele Stash 0.2.0",
        "body": "In-app updates.",
        "html_url": "https://github.com/heyysam1/telestash/releases/tag/v0.2.0",
        "published_at": "2026-12-21T10:00:00Z",
        "draft": false,
        "prerelease": false,
        "assets": [
            {
                "name": "TeleStashSetup.exe.sha256",
                "browser_download_url": "https://github.com/heyysam1/telestash/releases/download/v0.2.0/TeleStashSetup.exe.sha256",
                "size": 84,
                "state": "uploaded"
            },
            {
                "name": "td-app.exe",
                "browser_download_url": "https://github.com/heyysam1/telestash/releases/download/v0.2.0/td-app.exe",
                "size": 9000000,
                "state": "uploaded"
            },
            {
                "name": "TeleStashSetup.exe",
                "browser_download_url": "https://github.com/heyysam1/telestash/releases/download/v0.2.0/TeleStashSetup.exe",
                "size": 42000000,
                "state": "uploaded",
                "digest": "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            }
        ]
    }"#;

    #[test]
    fn release_json_parsing_picks_installer_and_digest() {
        let release = parse_release_json(RELEASE_JSON).unwrap();
        assert_eq!(release.version, v("0.2.0"));
        assert_eq!(release.installer.name, "TeleStashSetup.exe");
        assert_eq!(release.installer.size, Some(42_000_000));
        assert_eq!(
            release.installer.sha256.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            release.checksum_asset.map(|a| a.name).as_deref(),
            Some("TeleStashSetup.exe.sha256")
        );
        assert_eq!(release.notes.as_deref(), Some("In-app updates."));
    }

    #[test]
    fn release_json_rejects_draft_missing_installer_and_evil_url() {
        let draft = RELEASE_JSON.replace("\"draft\": false", "\"draft\": true");
        assert!(matches!(
            parse_release_json(&draft),
            Err(UpdateError::DraftRelease)
        ));

        let no_installer = RELEASE_JSON.replace("TeleStashSetup.exe", "TeleStash.zip");
        assert!(matches!(
            parse_release_json(&no_installer),
            Err(UpdateError::NoInstallerAsset)
        ));

        let evil = RELEASE_JSON.replace(
            "https://github.com/heyysam1/telestash/releases/download/v0.2.0/TeleStashSetup.exe\"",
            "https://evil.example.com/TeleStashSetup.exe\"",
        );
        assert!(matches!(
            parse_release_json(&evil),
            Err(UpdateError::UrlNotAllowed(_))
        ));

        let bad_digest = RELEASE_JSON.replace(
            "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "md5:abc",
        );
        assert!(parse_release_json(&bad_digest).is_err());
    }

    #[test]
    fn evaluate_update_refuses_downgrade_and_same_version() {
        let release = parse_release_json(RELEASE_JSON).unwrap();
        assert!(matches!(
            evaluate_update(&v("0.1.0"), release.clone()),
            UpdateCheck::Available { .. }
        ));
        assert!(matches!(
            evaluate_update(&v("0.2.0"), release.clone()),
            UpdateCheck::UpToDate { .. }
        ));
        assert!(matches!(
            evaluate_update(&v("0.3.0"), release),
            UpdateCheck::UpToDate { .. }
        ));
    }

    #[test]
    fn download_url_allowlist() {
        let good =
            "https://github.com/heyysam1/telestash/releases/download/v0.2.0/TeleStashSetup.exe";
        assert!(is_allowed_download_url(good));
        assert!(is_allowed_download_url(
            "https://github.com:443/heyysam1/telestash/releases/download/v0.2.0/TeleStashSetup.exe"
        ));
        for bad in [
            "http://github.com/heyysam1/telestash/releases/download/v0.2.0/TeleStashSetup.exe",
            "https://github.com.evil.com/heyysam1/telestash/releases/download/v0.2.0/TeleStashSetup.exe",
            "https://evilgithub.com/heyysam1/telestash/releases/download/v0.2.0/TeleStashSetup.exe",
            "https://github.com/other/telestash/releases/download/v0.2.0/TeleStashSetup.exe",
            "https://github.com/heyysam1/other/releases/download/v0.2.0/TeleStashSetup.exe",
            "https://github.com/heyysam1/telestash/releases/download/../TeleStashSetup.exe",
            "https://github.com/heyysam1/telestash/releases/download/v0.2.0/TeleStashSetup.exe?x=1",
            "https://github.com/heyysam1/telestash/releases/download/v0.2.0/TeleStashSetup.exe#x",
            "https://user@github.com/heyysam1/telestash/releases/download/v0.2.0/TeleStashSetup.exe",
            "https://github.com:8443/heyysam1/telestash/releases/download/v0.2.0/TeleStashSetup.exe",
            "https://github.com/heyysam1/telestash/releases/download/v0.2.0/sub/TeleStashSetup.exe",
            "https://github.com/heyysam1/telestash/releases/download/v0.2.0/%2e%2e%2fsecret",
            "https://objects.githubusercontent.com/some/signed/path?sig=abc",
        ] {
            assert!(!is_allowed_download_url(bad), "should reject {bad}");
        }
    }

    #[test]
    fn redirect_url_allowlist() {
        assert!(is_allowed_redirect_url(
            "https://objects.githubusercontent.com/github-production-release-asset/1/2?sig=abc"
        ));
        assert!(is_allowed_redirect_url(
            "https://release-assets.githubusercontent.com/github-production-release-asset/1/2?sig=abc"
        ));
        assert!(is_allowed_redirect_url(
            "https://github.com/heyysam1/telestash/releases/download/v0.2.0/TeleStashSetup.exe"
        ));
        for bad in [
            "https://evil.example.com/file.exe",
            "http://objects.githubusercontent.com/file",
            "https://objects.githubusercontent.com.evil.com/file",
            "https://github.com/other/repo/releases/download/v1/x.exe",
        ] {
            assert!(!is_allowed_redirect_url(bad), "should reject {bad}");
        }
    }

    #[test]
    fn checksum_file_parsing() {
        let hash = "b".repeat(64);
        let text = format!("{hash}  TeleStashSetup.exe\n");
        assert_eq!(
            parse_checksum_file(&text, "TeleStashSetup.exe").as_deref(),
            Some(hash.as_str())
        );
        let sums = format!(
            "{}  other.zip\n{hash} *./TeleStashSetup.exe\n",
            "c".repeat(64)
        );
        assert_eq!(
            parse_checksum_file(&sums, "TeleStashSetup.exe").as_deref(),
            Some(hash.as_str())
        );
        assert_eq!(
            parse_checksum_file(&hash, "TeleStashSetup.exe").as_deref(),
            Some(hash.as_str())
        );
        assert_eq!(parse_checksum_file(&sums, "Missing.exe"), None);
        assert_eq!(
            parse_checksum_file("not a checksum", "TeleStashSetup.exe"),
            None
        );
    }

    #[test]
    fn sha256_file_matches_known_vector() {
        let dir = std::env::temp_dir().join(format!("td-update-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("abc.bin");
        std::fs::write(&path, b"abc").unwrap();
        // FIPS 180-4 example digest for "abc".
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(sha256_file(&path).unwrap(), expected);
        assert!(verify_sha256(&path, expected).is_ok());
        assert!(matches!(
            verify_sha256(&path, &"0".repeat(64)),
            Err(UpdateError::ChecksumMismatch { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn download_refuses_not_newer_before_network() {
        let release = parse_release_json(RELEASE_JSON).unwrap();
        let err = download_installer_for(
            &release,
            &v("0.2.0"),
            Path::new("/nonexistent-td-update-dir"),
            &mut |_, _| {},
        )
        .unwrap_err();
        assert!(matches!(err, UpdateError::NotNewer { .. }));
    }

    #[test]
    fn header_parsing_uses_last_block() {
        let headers = "HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/\r\n\r\n\
                       HTTP/2 302\r\nlocation: https://objects.githubusercontent.com/x?sig=1\r\n\r\n";
        assert_eq!(header_status_code(headers), Some(302));
        assert_eq!(
            header_value(headers, "location").as_deref(),
            Some("https://objects.githubusercontent.com/x?sig=1")
        );
        assert_eq!(header_status_code(""), None);
    }

    #[test]
    fn helper_args_gate() {
        assert!(run_update_helper_from_args(&[]).is_none());
        assert!(run_update_helper_from_args(&["--autostart".to_string()]).is_none());
        let result = run_update_helper_from_args(&[UPDATE_HELPER_ARG.to_string()]);
        assert!(matches!(result, Some(Err(_))));
    }
}
