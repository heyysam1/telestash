use std::io::Cursor;
use std::num::NonZeroU32;
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use grammers_client::client::{LoginToken, PasswordToken};
use grammers_client::message::InputMessage;
use grammers_client::peer::{Channel, Peer, Role};
use grammers_client::sender::{
    ConnectionParams, InvocationError, RetryContext, RetryPolicy, RpcError, SenderPool,
};
use grammers_client::session::storages::SqliteSession;
use grammers_client::session::types::{ChannelKind, PeerRef};
use grammers_client::{tl, Client, SignInError};
use td_core::telegram::MessageRef;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

pub const MAX_CAPTION_CHARS: usize = 1024;
pub const MAX_PART_BYTES: u64 = 2 * 1024 * 1024 * 1024 - 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum TelegramError {
    #[error("Invalid config: {0}")]
    Config(String),
    #[error("Telegram error: {0}")]
    Invocation(#[from] InvocationError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Login failed: {0}")]
    SignIn(String),
    /// The account's 2FA state no longer matches the password
    /// step (for example the password was turned off or changed
    /// on another device mid-login), so there is no usable
    /// password token to retry with. Distinct from a transient
    /// failure: retrying the password step cannot fix it, the
    /// login has to restart from the phone number.
    #[error(
        "Your two-step verification settings changed while signing in; \
         start sign-in again with your phone number"
    )]
    PasswordStateChanged,
    #[error("Log in first")]
    NotAuthorized,
    #[error("Channel not found")]
    ChannelNotFound,
    #[error("caption is {0} characters, limit {MAX_CAPTION_CHARS}")]
    CaptionTooLong(usize),
    #[error("part is {0} bytes, limit {MAX_PART_BYTES} bytes; split it first")]
    PartTooLarge(u64),
    #[error("Message not found; it may have been deleted")]
    MessageNotFound,
    #[error("The message has no document")]
    NoDocument,
    #[error("The download stalled; no response for {0} seconds. Please try again")]
    DownloadTimeout(u64),
}

const DOWNLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(180);

async fn with_download_timeout<T>(
    limit: Duration,
    fut: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    match tokio::time::timeout(limit, fut).await {
        Ok(result) => result,
        Err(_) => Err(TelegramError::DownloadTimeout(limit.as_secs())),
    }
}

pub type Result<T> = std::result::Result<T, TelegramError>;

#[derive(Clone, Debug)]
pub struct RateLimits {
    pub upload_bytes_per_sec: Option<u64>,
    pub download_bytes_per_sec: Option<u64>,
    pub min_message_interval: Duration,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self {
            upload_bytes_per_sec: Some(2 * 1024 * 1024),
            download_bytes_per_sec: Some(8 * 1024 * 1024),
            min_message_interval: Duration::from_millis(500),
        }
    }
}

#[derive(Clone)]
pub struct TelegramConfig {
    pub api_id: i32,
    pub api_hash: String,
    pub session_path: PathBuf,
    pub limits: RateLimits,
    pub proxy_url: Option<String>,
}

impl std::fmt::Debug for TelegramConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramConfig")
            .field("api_id", &self.api_id)
            .field("api_hash", &"<redacted>")
            .field("session_path", &self.session_path)
            .field("limits", &self.limits)
            .field("proxy_url", &self.proxy_url.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl TelegramConfig {
    pub fn validate(&self) -> Result<()> {
        if self.api_id <= 0 {
            return Err(TelegramError::Config("api_id is missing".into()));
        }
        if self.api_hash.trim().is_empty() {
            return Err(TelegramError::Config("api_hash is missing".into()));
        }
        if self.session_path.as_os_str().is_empty() {
            return Err(TelegramError::Config("session path is missing".into()));
        }
        if let Some(proxy) = &self.proxy_url {
            let scheme = proxy.split("://").next().unwrap_or("");
            if !matches!(scheme, "socks5" | "http") {
                return Err(TelegramError::Config(format!(
                    "Unsupported proxy scheme: {scheme} (socks5 or http is required)"
                )));
            }
            let parts = parse_proxy_url(proxy)?;
            if matches!(scheme, "http" | "socks5")
                && parts.username.is_some()
                && !is_loopback_host(&parts.host)
                && std::env::var("TD_ALLOW_INSECURE_PROXY_AUTH").as_deref() != Ok("1")
            {
                return Err(TelegramError::Config(
                    "A proxy with credentials is only allowed on loopback (credentials would go in plaintext); set TD_ALLOW_INSECURE_PROXY_AUTH=1 if the network is trusted".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn from_env(session_path: PathBuf) -> Result<Self> {
        let api_id = std::env::var("TD_API_ID")
            .ok()
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| TelegramError::Config("TD_API_ID is missing".into()))?;
        let api_hash = std::env::var("TD_API_HASH")
            .map_err(|_| TelegramError::Config("TD_API_HASH is missing".into()))?;
        let config = Self {
            api_id,
            api_hash,
            session_path,
            limits: RateLimits::default(),
            proxy_url: Self::proxy_from_env(),
        };
        config.validate()?;
        Ok(config)
    }
    pub fn proxy_from_env() -> Option<String> {
        for key in [
            "TD_PROXY_URL",
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
        ] {
            if let Ok(value) = std::env::var(key) {
                let value = value.trim().to_string();
                if !value.is_empty() {
                    return Some(value);
                }
            }
        }
        None
    }
}

pub struct FloodWaitPolicy {
    pub max_tries: NonZeroU32,
}

impl Default for FloodWaitPolicy {
    fn default() -> Self {
        Self {
            max_tries: NonZeroU32::new(5).unwrap(),
        }
    }
}

impl RetryPolicy for FloodWaitPolicy {
    fn should_retry(&self, ctx: &RetryContext) -> ControlFlow<(), Duration> {
        if ctx.fail_count > self.max_tries {
            return ControlFlow::Break(());
        }
        match &ctx.error {
            InvocationError::Rpc(RpcError {
                code: 420,
                value: Some(seconds),
                ..
            }) => {
                let seconds = *seconds;
                if !(1..=6 * 3600).contains(&seconds) {
                    return ControlFlow::Break(());
                }
                ControlFlow::Continue(Duration::from_secs(seconds as u64))
            }
            InvocationError::Io(_) => ControlFlow::Break(()),
            _ => ControlFlow::Break(()),
        }
    }
}

struct RateLimiter {
    next_download: tokio::time::Instant,
    next_message: tokio::time::Instant,
}

impl RateLimiter {
    fn new() -> Self {
        let now = tokio::time::Instant::now();
        Self {
            next_download: now,
            next_message: now,
        }
    }
}

fn transfer_duration(bytes: u64, bytes_per_sec: Option<u64>) -> Duration {
    match bytes_per_sec {
        Some(rate) if rate > 0 => Duration::from_secs_f64(bytes as f64 / rate as f64),
        _ => Duration::ZERO,
    }
}

/// Wrap a freshly fetched `account.getPassword` result as a
/// retry token, but only if it still describes a usable 2FA
/// password. grammers' `check_password` unwraps `current_algo`,
/// `srp_b` and `srp_id` and panics on an unknown KDF, so a
/// result fetched after the password was turned off or changed
/// elsewhere (has_password false, the optional fields absent)
/// must never reach it. That state is not transient: the login
/// has to restart, which the caller signals from
/// `PasswordStateChanged`.
fn validate_password_token(password: tl::types::account::Password) -> Result<PasswordToken> {
    let algo_usable = matches!(
        &password.current_algo,
        Some(tl::enums::PasswordKdfAlgo::Sha256Sha256Pbkdf2Hmacsha512iter100000Sha256ModPow(
            algo
        )) if !algo.salt1.is_empty() && !algo.salt2.is_empty() && !algo.p.is_empty()
    );
    let usable = password.has_password
        && algo_usable
        && password.srp_b.as_deref().is_some_and(|b| !b.is_empty())
        && password.srp_id.is_some();
    if usable {
        Ok(PasswordToken::new(password))
    } else {
        Err(TelegramError::PasswordStateChanged)
    }
}

pub enum LoginState {
    Authorized {
        user_id: i64,
        name: String,
    },
    NeedsCode {
        token: LoginToken,
    },
    NeedsPassword {
        token: PasswordToken,
        hint: Option<String>,
    },
}

#[derive(Clone, Debug)]
pub struct ChannelInfo {
    pub bare_id: i64,
    pub title: String,
    pub username: Option<String>,
    pub peer: PeerRef,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminRole {
    Creator,
    Admin,
}

#[derive(Clone, Debug)]
pub struct AdminInfo {
    pub user_id: i64,
    pub name: String,
    pub username: Option<String>,
    pub role: AdminRole,
    pub can_post: bool,
    pub can_delete: bool,
    pub can_add_admins: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminPreset {
    PostOnly,
    Full,
}

pub struct TelegramAdapter {
    client: Option<Client>,
    pool_task: JoinHandle<()>,
    proxy_task: Option<JoinHandle<()>>,
    config: TelegramConfig,
    limiter: Mutex<RateLimiter>,
}

fn valid_message_id(id: i64) -> Result<i32> {
    i32::try_from(id)
        .ok()
        .filter(|v| *v > 0)
        .ok_or(TelegramError::MessageNotFound)
}

struct ThrottledReader<R> {
    inner: R,
    bytes_per_sec: Option<u64>,
    started: Option<tokio::time::Instant>,
    read_total: u64,
    sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<R> ThrottledReader<R> {
    fn new(inner: R, bytes_per_sec: Option<u64>) -> Self {
        Self {
            inner,
            bytes_per_sec,
            started: None,
            read_total: 0,
            sleep: None,
        }
    }
}

impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for ThrottledReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::future::Future;
        if crate::install::metered_now() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "metered connection: upload paused",
            )));
        }
        if let Some(sleep) = &mut self.sleep {
            match sleep.as_mut().poll(cx) {
                std::task::Poll::Ready(()) => self.sleep = None,
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &poll {
            let n = (buf.filled().len() - before) as u64;
            if n > 0 {
                let started = *self.started.get_or_insert_with(tokio::time::Instant::now);
                self.read_total += n;
                if let Some(rate) = self.bytes_per_sec.filter(|r| *r > 0) {
                    let allowed = Duration::from_secs_f64(self.read_total as f64 / rate as f64);
                    let deadline = started + allowed;
                    let now = tokio::time::Instant::now();
                    if deadline > now {
                        self.sleep = Some(Box::pin(tokio::time::sleep(deadline - now)));
                    }
                }
            }
        }
        poll
    }
}

#[cfg(any(windows, test))]
fn encode_session_bundle(main: &[u8], wal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + main.len() + wal.len());
    out.extend_from_slice(b"TDSESS1\0");
    out.extend_from_slice(&(main.len() as u64).to_be_bytes());
    out.extend_from_slice(main);
    out.extend_from_slice(&(wal.len() as u64).to_be_bytes());
    out.extend_from_slice(wal);
    out
}

#[cfg(any(windows, test))]
fn decode_session_bundle(data: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let rest = data.strip_prefix(b"TDSESS1\0".as_slice())?;
    let (len, rest) = rest.split_at_checked(8)?;
    let main_len = u64::from_be_bytes(len.try_into().ok()?) as usize;
    let (main, rest) = rest.split_at_checked(main_len)?;
    let (len, rest) = rest.split_at_checked(8)?;
    let wal_len = u64::from_be_bytes(len.try_into().ok()?) as usize;
    let (wal, rest) = rest.split_at_checked(wal_len)?;
    if !rest.is_empty() {
        return None;
    }
    Some((main.to_vec(), wal.to_vec()))
}

#[cfg(any(windows, test))]
fn read_session_wal(wal_path: &std::path::Path) -> Result<Vec<u8>> {
    match std::fs::read(wal_path) {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(windows)]
fn session_wrapped_path(session_path: &std::path::Path) -> PathBuf {
    let mut path = session_path.as_os_str().to_os_string();
    path.push(".dpapi");
    PathBuf::from(path)
}

fn session_sidecar_path(session_path: &std::path::Path, suffix: &str) -> PathBuf {
    let mut path = session_path.as_os_str().to_os_string();
    path.push(suffix);
    PathBuf::from(path)
}

#[cfg(windows)]
mod dpapi {
    use std::ffi::c_void;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            data_in: *const DataBlob,
            description: *const u16,
            optional_entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt_struct: *mut c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            data_in: *const DataBlob,
            description: *mut *mut u16,
            optional_entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt_struct: *mut c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    fn run(protect: bool, input: &[u8]) -> Option<Vec<u8>> {
        let blob_in = DataBlob {
            cb_data: u32::try_from(input.len()).ok()?,
            pb_data: input.as_ptr() as *mut u8,
        };
        let mut blob_out = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = unsafe {
            if protect {
                CryptProtectData(
                    &blob_in,
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut blob_out,
                )
            } else {
                CryptUnprotectData(
                    &blob_in,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut blob_out,
                )
            }
        };
        if ok == 0 || blob_out.pb_data.is_null() {
            return None;
        }
        let out = unsafe {
            std::slice::from_raw_parts(blob_out.pb_data, blob_out.cb_data as usize).to_vec()
        };
        unsafe {
            LocalFree(blob_out.pb_data as *mut c_void);
        }
        Some(out)
    }

    pub fn protect(input: &[u8]) -> Option<Vec<u8>> {
        run(true, input)
    }

    pub fn unprotect(input: &[u8]) -> Option<Vec<u8>> {
        run(false, input)
    }
}

#[cfg(windows)]
fn write_session_part(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = session_sidecar_path(path, ".tmp");
    let _ = std::fs::remove_file(&tmp);
    let written = (|| -> Result<()> {
        let mut f = crate::engine::create_private_file_windows(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, path)?;
    if let Ok(f) = std::fs::File::open(path) {
        let _ = f.sync_all();
    }
    Ok(())
}

#[cfg(windows)]
fn unwrap_session_file(session_path: &std::path::Path) -> Result<()> {
    let wrapped = session_wrapped_path(session_path);
    if !wrapped.exists() {
        return Ok(());
    }
    let protected = std::fs::read(&wrapped)?;
    let bundle = dpapi::unprotect(&protected)
        .ok_or_else(|| TelegramError::Config("Could not open the session with DPAPI".into()))?;
    let (main, wal) = decode_session_bundle(&bundle)
        .ok_or_else(|| TelegramError::Config("The wrapped session is corrupt".into()))?;
    write_session_part(session_path, &main)?;
    let wal_path = session_sidecar_path(session_path, "-wal");
    if wal.is_empty() {
        let _ = std::fs::remove_file(&wal_path);
    } else {
        write_session_part(&wal_path, &wal)?;
    }
    let _ = std::fs::remove_file(session_sidecar_path(session_path, "-shm"));
    std::fs::remove_file(&wrapped)?;
    Ok(())
}

#[cfg(windows)]
fn wrap_session_file(session_path: &std::path::Path) -> Result<()> {
    if !session_path.exists() {
        return Ok(());
    }
    let wal_path = session_sidecar_path(session_path, "-wal");
    let mut pair = None;
    for _ in 0..8 {
        let wal_before = read_session_wal(&wal_path)?;
        let main = std::fs::read(session_path)?;
        let wal_after = read_session_wal(&wal_path)?;
        if wal_before == wal_after {
            pair = Some((main, wal_after));
            break;
        }
    }
    let (main, wal) = pair.ok_or_else(|| {
        TelegramError::Config("The session is still being written and could not be wrapped".into())
    })?;
    let bundle = encode_session_bundle(&main, &wal);
    let protected = dpapi::protect(&bundle)
        .ok_or_else(|| TelegramError::Config("Could not wrap the session with DPAPI".into()))?;
    let wrapped = session_wrapped_path(session_path);
    let tmp = session_sidecar_path(session_path, ".dpapi.tmp");
    let _ = std::fs::remove_file(&tmp);
    let written = (|| -> Result<()> {
        use std::io::Write;
        let mut f = crate::engine::create_private_file_windows(&tmp)?;
        f.write_all(&protected)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, &wrapped)?;
    if let Ok(f) = std::fs::File::open(&wrapped) {
        let _ = f.sync_all();
    }
    std::fs::remove_file(session_path)?;
    for suffix in ["-wal", "-shm"] {
        let sidecar = session_sidecar_path(session_path, suffix);
        if sidecar.exists() {
            std::fs::remove_file(&sidecar)?;
        }
    }
    Ok(())
}

#[cfg(windows)]
fn restrict_acl_windows(path: &std::path::Path, inheritable: bool) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };
    let sid = crate::engine::current_user_sid_string().ok_or_else(|| {
        TelegramError::Config("Could not restrict permissions on the session folder".into())
    })?;
    let sddl_text = if inheritable {
        format!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;{sid})\0")
    } else {
        format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})\0")
    };
    let sddl: Vec<u16> = sddl_text.encode_utf16().collect();
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let mut descriptor: *mut std::ffi::c_void = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(TelegramError::Config(
                "Could not restrict permissions on the session folder".into(),
            ));
        }
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
        let ok = GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted);
        let status = if ok != 0 && present != 0 && !dacl.is_null() {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        } else {
            u32::MAX
        };
        LocalFree(descriptor as _);
        if status != 0 {
            return Err(TelegramError::Config(format!(
                "Could not restrict permissions on the session folder (error {status})"
            )));
        }
    }
    Ok(())
}

fn is_own_state_folder(parent: &std::path::Path) -> bool {
    if let Ok(home) = std::env::var("TD_HOME") {
        let home = std::path::PathBuf::from(home.trim());
        if home.is_absolute() && parent == home {
            return true;
        }
    }
    let roots: Vec<std::path::PathBuf> = ["HOME", "USERPROFILE", "LOCALAPPDATA"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .filter(|value| !value.trim().is_empty())
        .map(std::path::PathBuf::from)
        .collect();
    is_own_state_folder_in(parent, &roots)
}

fn is_own_state_folder_in(parent: &std::path::Path, roots: &[std::path::PathBuf]) -> bool {
    matches!(
        parent.file_name().and_then(|n| n.to_str()),
        Some(".telegram-drive") | Some("TeleStash")
    ) && parent
        .parent()
        .is_some_and(|grandparent| roots.iter().any(|root| root == grandparent))
}

#[cfg(unix)]
fn restrict_session_permissions(session_path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let fail = |e: std::io::Error| {
        TelegramError::Config(format!(
            "Could not restrict permissions on the session: {e}"
        ))
    };
    if let Some(parent) = session_path.parent() {
        if is_own_state_folder(parent) {
            let dir = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
                .open(parent)
                .map_err(fail)?;
            dir.set_permissions(std::fs::Permissions::from_mode(0o700))
                .map_err(fail)?;
        }
    }
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(session_path)
    {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(fail(e)),
    }
    for suffix in ["", "-wal", "-shm"] {
        let path = if suffix.is_empty() {
            session_path.to_path_buf()
        } else {
            session_sidecar_path(session_path, suffix)
        };
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
        {
            Ok(file) => file
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(fail)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !suffix.is_empty() => {}
            Err(e) => return Err(fail(e)),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn restrict_session_acl(session_path: &std::path::Path) -> Result<()> {
    if let Some(parent) = session_path.parent() {
        if is_own_state_folder(parent) && parent.is_dir() {
            restrict_acl_windows(parent, true)?;
        }
    }
    for suffix in ["", "-wal", "-shm", ".dpapi"] {
        let path = if suffix.is_empty() {
            session_path.to_path_buf()
        } else {
            session_sidecar_path(session_path, suffix)
        };
        if path.exists() {
            restrict_acl_windows(&path, false)?;
        }
    }
    Ok(())
}

impl TelegramAdapter {
    pub async fn connect(config: TelegramConfig) -> Result<Self> {
        config.validate()?;
        if let Some(parent) = config.session_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    TelegramError::Config(format!("Could not create the session folder: {e}"))
                })?;
            }
        }
        #[cfg(windows)]
        unwrap_session_file(&config.session_path)?;
        #[cfg(windows)]
        restrict_session_acl(&config.session_path)?;
        #[cfg(unix)]
        restrict_session_permissions(&config.session_path)?;
        let session = Arc::new(
            SqliteSession::open(&config.session_path)
                .await
                .map_err(|e| TelegramError::Config(format!("Could not open the session: {e}")))?,
        );
        #[cfg(windows)]
        restrict_session_acl(&config.session_path)?;
        #[cfg(unix)]
        restrict_session_permissions(&config.session_path)?;
        let (proxy_url, proxy_task) = match &config.proxy_url {
            None => (None, None),
            Some(url) if url.starts_with("socks5://") => (Some(url.clone()), None),
            Some(url) => {
                let upstream = parse_proxy_url(url)?;
                let (local_url, task) = spawn_connect_bridge(upstream).await?;
                (Some(local_url), Some(task))
            }
        };
        let params = ConnectionParams {
            device_model: "Tele Stash".into(),
            app_version: env!("CARGO_PKG_VERSION").into(),
            retry_policy: Box::new(FloodWaitPolicy::default()),
            proxy_url,
            ..Default::default()
        };
        let pool = SenderPool::with_configuration(session, config.api_id, params);
        let client = Client::new(pool.handle);
        let pool_task = tokio::spawn(pool.runner.run());
        drop(pool.updates);
        Ok(Self {
            client: Some(client),
            pool_task,
            proxy_task,
            config,
            limiter: Mutex::new(RateLimiter::new()),
        })
    }

    fn client(&self) -> &Client {
        self.client
            .as_ref()
            .expect("The adapter must not be reused after shutdown")
    }

    pub async fn disconnect(mut self) {
        self.client().disconnect();
        drop(self.client.take());
        self.pool_task.abort();
        if let Some(task) = self.proxy_task {
            task.abort();
        }
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        self.client().disconnect();
        self.pool_task.abort();
        let pool_stopped =
            tokio::time::timeout(std::time::Duration::from_secs(10), &mut self.pool_task)
                .await
                .is_ok();
        if let Some(task) = &mut self.proxy_task {
            task.abort();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
        }
        if !pool_stopped {
            return Err(TelegramError::Config(
                "The session has not closed yet; it was left unwrapped".into(),
            ));
        }
        drop(self.client.take());
        #[cfg(windows)]
        wrap_session_file(&self.config.session_path)?;
        Ok(())
    }

    pub async fn is_authorized(&self) -> Result<bool> {
        Ok(self.client().is_authorized().await?)
    }

    pub async fn request_code(&self, phone: &str) -> Result<LoginState> {
        let token = self
            .client()
            .request_login_code(phone, &self.config.api_hash)
            .await?;
        Ok(LoginState::NeedsCode { token })
    }

    pub async fn submit_code(&self, token: &LoginToken, code: &str) -> Result<LoginState> {
        match self.client().sign_in(token, code).await {
            Ok(user) => Ok(Self::authorized(user)),
            Err(SignInError::PasswordRequired(token)) => {
                let hint = token.hint().map(str::to_string);
                Ok(LoginState::NeedsPassword { token, hint })
            }
            // grammers folds PHONE_CODE_INVALID, _EXPIRED and
            // _EMPTY into InvalidCode, so the message must
            // cover expiry too: "Wrong code" alone sends the
            // user retyping an expired code forever instead
            // of resending a fresh one.
            Err(SignInError::InvalidCode) => Err(TelegramError::SignIn(
                "Wrong or expired code; check it, or resend a new code".into(),
            )),
            Err(SignInError::SignUpRequired) => Err(TelegramError::SignIn(
                "There is no Telegram account for this number; create an account first".into(),
            )),
            Err(e) => Err(TelegramError::SignIn(e.to_string())),
        }
    }

    /// Fresh 2FA parameters for a retry. `PasswordToken` is not
    /// `Clone` and `check_password` consumes it, so a transient
    /// failure (anything other than a wrong password, which
    /// returns a fresh token) drops the only token. This is the
    /// same `account.getPassword` call grammers itself makes to
    /// build a token after `SESSION_PASSWORD_NEEDED`, so it also
    /// works while the session is still at the password step.
    pub async fn fetch_password_token(&self) -> Result<PasswordToken> {
        let password: tl::types::account::Password = self
            .client()
            .invoke(&tl::functions::account::GetPassword {})
            .await?
            .into();
        validate_password_token(password)
    }

    pub async fn submit_password(
        &self,
        token: PasswordToken,
        password: &str,
    ) -> Result<LoginState> {
        match self
            .client()
            .check_password(token, password.as_bytes())
            .await
        {
            Ok(user) => Ok(Self::authorized(user)),
            Err(SignInError::InvalidPassword(token)) => {
                let hint = token.hint().map(str::to_string);
                Ok(LoginState::NeedsPassword { token, hint })
            }
            Err(e) => Err(TelegramError::SignIn(e.to_string())),
        }
    }

    fn authorized(user: grammers_client::peer::User) -> LoginState {
        LoginState::Authorized {
            user_id: user.id().bare_id_unchecked(),
            name: user.full_name(),
        }
    }

    pub async fn sign_out(&self) -> Result<()> {
        self.client().sign_out().await?;
        Ok(())
    }

    // ---- Channel ----

    pub async fn create_private_channel(&self, title: &str) -> Result<ChannelInfo> {
        let title = title.trim();
        if title.is_empty() || title.chars().count() > 128 {
            return Err(TelegramError::Config(
                "The channel name must be between 1 and 128 characters".into(),
            ));
        }
        let updates = self
            .client()
            .invoke(&tl::functions::channels::CreateChannel {
                broadcast: true,
                megagroup: false,
                for_import: false,
                forum: false,
                title: title.to_string(),
                about: String::new(),
                geo_point: None,
                address: None,
                ttl_period: None,
            })
            .await?;
        let chats = match updates {
            tl::enums::Updates::Updates(u) => u.chats,
            tl::enums::Updates::Combined(u) => u.chats,
            _ => Vec::new(),
        };
        for chat in chats {
            if let tl::enums::Chat::Channel(_) = &chat {
                let channel = Channel::from_raw(self.client(), chat);
                if channel.kind() == Some(ChannelKind::Broadcast) && channel.title() == title {
                    let info = self.channel_info(channel).await?;
                    if info.username.is_some() {
                        return Err(TelegramError::Config(
                            "The channel became public; it was supposed to stay private".into(),
                        ));
                    }
                    return Ok(info);
                }
            }
        }
        Err(TelegramError::ChannelNotFound)
    }

    pub async fn set_channel_photo(&self, channel: &ChannelInfo, photo_png: &[u8]) -> Result<()> {
        let mut stream = Cursor::new(photo_png);
        let uploaded = self
            .client()
            .upload_stream(&mut stream, photo_png.len(), "logo.png".to_string())
            .await?;
        self.client()
            .invoke(&tl::functions::channels::EditPhoto {
                channel: channel.peer.into(),
                photo: tl::types::InputChatUploadedPhoto {
                    file: Some(uploaded.raw),
                    video: None,
                    video_start_ts: None,
                    video_emoji_markup: None,
                }
                .into(),
            })
            .await?;
        Ok(())
    }

    pub async fn delete_channel(&self, channel: &ChannelInfo) -> Result<()> {
        self.client()
            .invoke(&tl::functions::channels::DeleteChannel {
                channel: channel.peer.into(),
            })
            .await?;
        Ok(())
    }

    pub async fn list_channels(&self) -> Result<Vec<ChannelInfo>> {
        let mut dialogs = self.client().iter_dialogs();
        let mut out = Vec::new();
        while let Some(dialog) = dialogs.next().await? {
            if let Peer::Channel(channel) = dialog.peer() {
                if channel.kind() == Some(ChannelKind::Broadcast) {
                    out.push(ChannelInfo {
                        bare_id: channel.id().bare_id_unchecked(),
                        title: channel.title().to_string(),
                        username: channel.username().map(str::to_string),
                        peer: dialog.peer_ref(),
                    });
                }
            }
        }
        Ok(out)
    }

    pub async fn find_channel(&self, bare_id: i64) -> Result<ChannelInfo> {
        self.list_channels()
            .await?
            .into_iter()
            .find(|c| c.bare_id == bare_id)
            .ok_or(TelegramError::ChannelNotFound)
    }

    async fn channel_info(&self, channel: Channel) -> Result<ChannelInfo> {
        let peer = channel
            .to_ref()
            .await
            .map_err(|e| TelegramError::Config(e.to_string()))?
            .ok_or(TelegramError::ChannelNotFound)?;
        Ok(ChannelInfo {
            bare_id: channel.id().bare_id_unchecked(),
            title: channel.title().to_string(),
            username: channel.username().map(str::to_string),
            peer,
        })
    }

    // ---- Admin ----

    pub async fn list_admins(&self, channel: &ChannelInfo) -> Result<Vec<AdminInfo>> {
        let mut iter = self
            .client()
            .iter_participants(channel.peer)
            .filter(tl::enums::ChannelParticipantsFilter::ChannelParticipantsAdmins);
        let mut out = Vec::new();
        while let Some(participant) = iter.next().await? {
            let (role, permissions) = match &participant.role {
                Role::Creator(c) => (AdminRole::Creator, c.permissions()),
                Role::Admin(a) => (AdminRole::Admin, a.permissions()),
                _ => continue,
            };
            out.push(AdminInfo {
                user_id: participant.user.id().bare_id_unchecked(),
                name: participant.user.full_name(),
                username: participant.user.username().map(str::to_string),
                role,
                can_post: permissions.post_messages(),
                can_delete: permissions.delete_messages(),
                can_add_admins: permissions.add_admins(),
            });
        }
        Ok(out)
    }

    pub async fn set_admin_by_username(
        &self,
        channel: &ChannelInfo,
        username: &str,
        preset: AdminPreset,
    ) -> Result<()> {
        let peer = self
            .client()
            .resolve_username(username)
            .await?
            .ok_or_else(|| TelegramError::Config("That username was not found".into()))?;
        let user_ref = peer
            .to_ref()
            .await
            .map_err(|e| TelegramError::Config(e.to_string()))?
            .ok_or_else(|| TelegramError::Config("No reference for that username".into()))?;
        self.set_admin(channel, user_ref, preset).await
    }

    pub async fn set_admin(
        &self,
        channel: &ChannelInfo,
        user: PeerRef,
        preset: AdminPreset,
    ) -> Result<()> {
        let builder = self.client().set_admin_rights(channel.peer, user);
        match preset {
            AdminPreset::PostOnly => {
                builder
                    .post_messages(true)
                    .edit_messages(false)
                    .delete_messages(false)
                    .add_admins(false)
                    .ban_users(false)
                    .invite_users(false)
                    .pin_messages(false)
                    .change_info(false)
                    .await?;
            }
            AdminPreset::Full => {
                builder
                    .post_messages(true)
                    .edit_messages(true)
                    .delete_messages(true)
                    .add_admins(true)
                    .ban_users(true)
                    .invite_users(true)
                    .pin_messages(true)
                    .change_info(true)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn upload_part(
        &self,
        channel: &ChannelInfo,
        opaque_name: &str,
        part_bytes: &[u8],
        encrypted_caption: &str,
    ) -> Result<MessageRef> {
        if encrypted_caption.chars().count() > MAX_CAPTION_CHARS {
            return Err(TelegramError::CaptionTooLong(
                encrypted_caption.chars().count(),
            ));
        }
        if part_bytes.len() as u64 > MAX_PART_BYTES {
            return Err(TelegramError::PartTooLarge(part_bytes.len() as u64));
        }
        let mut stream = ThrottledReader::new(
            Cursor::new(part_bytes),
            self.config.limits.upload_bytes_per_sec,
        );
        let uploaded = self
            .client()
            .upload_stream(&mut stream, part_bytes.len(), opaque_name.to_string())
            .await?;
        self.wait_message().await;
        let message = self
            .client()
            .send_message(
                channel.peer,
                InputMessage::new()
                    .text(encrypted_caption)
                    .document(uploaded)
                    .silent(true),
            )
            .await?;
        Ok(MessageRef {
            channel_id: channel.bare_id,
            message_id: message.id() as i64,
            date_unix: message.date().as_second(),
        })
    }

    pub async fn upload_part_file(
        &self,
        channel: &ChannelInfo,
        opaque_name: &str,
        path: &std::path::Path,
        encrypted_caption: &str,
    ) -> Result<MessageRef> {
        if encrypted_caption.chars().count() > MAX_CAPTION_CHARS {
            return Err(TelegramError::CaptionTooLong(
                encrypted_caption.chars().count(),
            ));
        }
        let size = tokio::fs::metadata(path).await?.len();
        if size > MAX_PART_BYTES {
            return Err(TelegramError::PartTooLarge(size));
        }
        let file = tokio::fs::File::open(path).await?;
        let mut stream = ThrottledReader::new(file, self.config.limits.upload_bytes_per_sec);
        let uploaded = self
            .client()
            .upload_stream(&mut stream, size as usize, opaque_name.to_string())
            .await?;
        self.wait_message().await;
        let message = self
            .client()
            .send_message(
                channel.peer,
                InputMessage::new()
                    .text(encrypted_caption)
                    .document(uploaded)
                    .silent(true),
            )
            .await?;
        Ok(MessageRef {
            channel_id: channel.bare_id,
            message_id: message.id() as i64,
            date_unix: message.date().as_second(),
        })
    }

    pub async fn send_record(&self, channel: &ChannelInfo, record: &str) -> Result<MessageRef> {
        if record.chars().count() > 4096 {
            return Err(TelegramError::CaptionTooLong(record.chars().count()));
        }
        self.wait_message().await;
        let message = self
            .client()
            .send_message(channel.peer, InputMessage::new().text(record).silent(true))
            .await?;
        Ok(MessageRef {
            channel_id: channel.bare_id,
            message_id: message.id() as i64,
            date_unix: message.date().as_second(),
        })
    }

    pub async fn download_part<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        channel: &ChannelInfo,
        message_id: i64,
        writer: &mut W,
    ) -> Result<u64> {
        let messages = with_download_timeout(DOWNLOAD_IDLE_TIMEOUT, async {
            self.client()
                .get_messages_by_id(channel.peer, &[valid_message_id(message_id)?])
                .await
                .map_err(TelegramError::from)
        })
        .await?;
        let message = messages
            .into_iter()
            .next()
            .flatten()
            .ok_or(TelegramError::MessageNotFound)?;
        let media = message.media().ok_or(TelegramError::NoDocument)?;
        let mut download = self.client().iter_download(&media);
        let mut total = 0u64;
        while let Some(chunk) = with_download_timeout(DOWNLOAD_IDLE_TIMEOUT, async {
            download.next().await.map_err(TelegramError::from)
        })
        .await?
        {
            total += chunk.len() as u64;
            if total > MAX_PART_BYTES {
                return Err(TelegramError::PartTooLarge(total));
            }
            self.wait_download(chunk.len() as u64).await;
            writer.write_all(&chunk).await?;
        }
        writer.flush().await?;
        Ok(total)
    }

    pub async fn scan_captions(
        &self,
        channel: &ChannelInfo,
        limit: Option<usize>,
    ) -> Result<(Vec<(MessageRef, String)>, bool)> {
        const MAX_EXAMINED: usize = 250_000;
        const MAX_CAPTIONS: usize = 100_000;
        const MAX_CAPTION_BYTES: usize = 64 * 1024 * 1024;
        let cap = limit.map(|l| l.min(MAX_EXAMINED)).unwrap_or(MAX_EXAMINED);
        let mut iter = self.client().iter_messages(channel.peer).limit(cap + 1);
        let mut out = Vec::new();
        let mut bytes = 0usize;
        let mut examined = 0usize;
        let mut truncated = false;
        while let Some(message) = iter.next().await? {
            examined += 1;
            if examined > cap {
                truncated = limit.is_none() || cap < limit.unwrap_or(0);
                break;
            }
            let text = message.text();
            if text.len() <= 8192 && (text.starts_with("TD1.") || text.starts_with("TDREC1:")) {
                if out.len() >= MAX_CAPTIONS || bytes + text.len() > MAX_CAPTION_BYTES {
                    truncated = true;
                    break;
                }
                bytes += text.len();
                out.push((
                    MessageRef {
                        channel_id: channel.bare_id,
                        message_id: message.id() as i64,
                        date_unix: message.date().as_second(),
                    },
                    text.to_string(),
                ));
            }
        }
        out.reverse();
        Ok((out, truncated))
    }

    pub async fn delete_messages(
        &self,
        channel: &ChannelInfo,
        message_ids: &[i64],
    ) -> Result<usize> {
        let ids: Vec<i32> = message_ids
            .iter()
            .map(|id| valid_message_id(*id))
            .collect::<Result<Vec<_>>>()?;
        let mut deleted = 0usize;
        for chunk in ids.chunks(100) {
            deleted += self.client().delete_messages(channel.peer, chunk).await?;
        }
        Ok(deleted)
    }

    async fn wait_download(&self, bytes: u64) {
        let wait = {
            let mut limiter = self.limiter.lock().await;
            let now = tokio::time::Instant::now();
            let start = limiter.next_download.max(now);
            limiter.next_download =
                start + transfer_duration(bytes, self.config.limits.download_bytes_per_sec);
            start.duration_since(now)
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }

    async fn wait_message(&self) {
        let wait = {
            let mut limiter = self.limiter.lock().await;
            let now = tokio::time::Instant::now();
            let start = limiter.next_message.max(now);
            limiter.next_message = start + self.config.limits.min_message_interval;
            start.duration_since(now)
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

// ---- Engine transport wrapper ----
//

use std::collections::HashMap;

use crate::engine::{
    AdminPreset as EngineAdminPreset, AdminRef, ChannelRef, ChannelTransport, EngineError,
    LoginStep, ScannedMessage, RECORD_CAPTION_PREFIX,
};

/// Which token a 2FA attempt should use.
enum PasswordAttempt<T> {
    Token(T),
    /// The previous token was consumed by a failed attempt;
    /// fetch fresh parameters before trying again.
    Refetch,
}

/// 2FA step state. A wrong password returns a fresh token and
/// success clears the state, but a transient error consumes
/// the token without returning one; `refetch` keeps the user
/// at the password step so the next attempt first fetches
/// fresh parameters instead of failing with "Not at the 2FA
/// step" and forcing a whole new login. Generic over the
/// token so the transitions are unit-testable without a
/// network or a real `PasswordToken`.
struct PasswordTokenState<T> {
    token: Option<T>,
    refetch: bool,
}

impl<T> Default for PasswordTokenState<T> {
    fn default() -> Self {
        Self {
            token: None,
            refetch: false,
        }
    }
}

impl<T> PasswordTokenState<T> {
    fn set(&mut self, token: T) {
        self.token = Some(token);
        self.refetch = false;
    }

    fn take_for_attempt(&mut self) -> Option<PasswordAttempt<T>> {
        if let Some(token) = self.token.take() {
            Some(PasswordAttempt::Token(token))
        } else if self.refetch {
            // Stays set until a fresh token is stored or the
            // step is cleared, so a failed refetch also leaves
            // the user able to retry.
            Some(PasswordAttempt::Refetch)
        } else {
            None
        }
    }

    fn note_transient_error(&mut self) {
        self.token = None;
        self.refetch = true;
    }

    fn clear(&mut self) {
        self.token = None;
        self.refetch = false;
    }
}

pub struct GrammersTransport {
    runtime: tokio::runtime::Runtime,
    adapter: TelegramAdapter,
    channels: HashMap<i64, ChannelInfo>,
    login_token: Option<LoginToken>,
    password: PasswordTokenState<PasswordToken>,
}

impl GrammersTransport {
    pub fn connect(config: TelegramConfig) -> std::result::Result<Self, EngineError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| EngineError::Transport(e.to_string()))?;
        let adapter = runtime
            .block_on(TelegramAdapter::connect(config))
            .map_err(|e| EngineError::Transport(e.to_string()))?;
        Ok(Self {
            runtime,
            adapter,
            channels: HashMap::new(),
            login_token: None,
            password: PasswordTokenState::default(),
        })
    }

    fn channel(&self, channel_id: i64) -> std::result::Result<ChannelInfo, EngineError> {
        self.channels
            .get(&channel_id)
            .cloned()
            .ok_or_else(|| EngineError::Transport("Select a channel first".into()))
    }

    fn remember(&mut self, info: ChannelInfo) -> ChannelRef {
        let reference = ChannelRef {
            id: info.bare_id,
            title: info.title.clone(),
        };
        self.channels.insert(info.bare_id, info);
        reference
    }

    pub fn set_rate_limits(
        &mut self,
        upload_bytes_per_sec: Option<u64>,
        download_bytes_per_sec: Option<u64>,
    ) {
        self.adapter.config.limits.upload_bytes_per_sec = upload_bytes_per_sec.filter(|v| *v > 0);
        self.adapter.config.limits.download_bytes_per_sec =
            download_bytes_per_sec.filter(|v| *v > 0);
    }

    fn download_capped(&mut self, channel_id: i64, message_id: i64, cap: u64) -> Option<Vec<u8>> {
        struct Capped {
            buf: Vec<u8>,
            cap: u64,
        }
        impl std::io::Write for Capped {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                if self.buf.len() as u64 + data.len() as u64 > self.cap {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "record too large",
                    ));
                }
                self.buf.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut capped = Capped {
            buf: Vec::new(),
            cap,
        };
        match self.download_part_to_writer(channel_id, message_id, &mut capped) {
            Ok(_) => Some(capped.buf),
            Err(_) => None,
        }
    }

    fn apply_state(&mut self, state: LoginState) -> LoginStep {
        match state {
            LoginState::Authorized { name, .. } => {
                self.login_token = None;
                self.password.clear();
                LoginStep::Authorized { name }
            }
            LoginState::NeedsCode { token } => {
                // A fresh code request restarts login, so any
                // earlier 2FA step no longer applies.
                self.password.clear();
                self.login_token = Some(token);
                LoginStep::NeedsCode
            }
            LoginState::NeedsPassword { token, hint } => {
                self.password.set(token);
                LoginStep::NeedsPassword { hint }
            }
        }
    }
}

fn map_err<T>(result: Result<T>) -> std::result::Result<T, EngineError> {
    result.map_err(|e| EngineError::Transport(e.to_string()))
}

impl ChannelTransport for GrammersTransport {
    fn is_authorized(&mut self) -> std::result::Result<bool, EngineError> {
        map_err(self.runtime.block_on(self.adapter.is_authorized()))
    }

    fn request_code(&mut self, phone: &str) -> std::result::Result<LoginStep, EngineError> {
        let state = map_err(self.runtime.block_on(self.adapter.request_code(phone)))?;
        Ok(self.apply_state(state))
    }

    fn submit_code(&mut self, code: &str) -> std::result::Result<LoginStep, EngineError> {
        let token = self
            .login_token
            .take()
            .ok_or_else(|| EngineError::Transport("Enter a phone number first".into()))?;
        match self
            .runtime
            .block_on(self.adapter.submit_code(&token, code))
        {
            Ok(state) => Ok(self.apply_state(state)),
            Err(e) => {
                self.login_token = Some(token);
                Err(EngineError::Transport(e.to_string()))
            }
        }
    }

    fn submit_password(&mut self, password: &str) -> std::result::Result<LoginStep, EngineError> {
        // Mirror submit_code restoring its token on error: the
        // password token cannot be restored (check_password
        // consumes it and it is not Clone), so a transient
        // error instead marks the step for a fresh-token
        // refetch on the next attempt. A wrong password still
        // returns a fresh token via NeedsPassword, and success
        // clears the state in apply_state.
        let token = match self.password.take_for_attempt() {
            Some(PasswordAttempt::Token(token)) => token,
            Some(PasswordAttempt::Refetch) => {
                match self.runtime.block_on(self.adapter.fetch_password_token()) {
                    Ok(token) => token,
                    // The 2FA state changed under us, so no
                    // retry at this step can succeed: drop the
                    // whole login attempt and send the user back
                    // to the phone step instead of looping on
                    // refetch.
                    Err(TelegramError::PasswordStateChanged) => {
                        self.password.clear();
                        self.login_token = None;
                        return Ok(LoginStep::NeedsLogin);
                    }
                    Err(e) => {
                        self.password.note_transient_error();
                        return Err(EngineError::Transport(e.to_string()));
                    }
                }
            }
            None => return Err(EngineError::Transport("Not at the 2FA step".into())),
        };
        match self
            .runtime
            .block_on(self.adapter.submit_password(token, password))
        {
            Ok(state) => Ok(self.apply_state(state)),
            Err(e) => {
                self.password.note_transient_error();
                Err(EngineError::Transport(e.to_string()))
            }
        }
    }

    fn sign_out(&mut self) -> std::result::Result<(), EngineError> {
        let result = map_err(self.runtime.block_on(self.adapter.sign_out()));
        self.channels.clear();
        self.login_token = None;
        self.password.clear();
        result
    }

    fn shutdown(&mut self) -> std::result::Result<(), EngineError> {
        map_err(self.runtime.block_on(self.adapter.shutdown()))
    }

    fn create_private_channel(
        &mut self,
        title: &str,
    ) -> std::result::Result<ChannelRef, EngineError> {
        let info = map_err(
            self.runtime
                .block_on(self.adapter.create_private_channel(title)),
        )?;
        Ok(self.remember(info))
    }

    fn list_channels(&mut self) -> std::result::Result<Vec<ChannelRef>, EngineError> {
        let infos = map_err(self.runtime.block_on(self.adapter.list_channels()))?;
        Ok(infos
            .into_iter()
            .filter(|info| info.username.is_none())
            .map(|info| self.remember(info))
            .collect())
    }

    fn set_channel_photo(
        &mut self,
        channel_id: i64,
        photo_png: &[u8],
    ) -> std::result::Result<(), EngineError> {
        let info = self.channel(channel_id)?;
        map_err(
            self.runtime
                .block_on(self.adapter.set_channel_photo(&info, photo_png)),
        )
    }

    fn delete_channel(&mut self, channel_id: i64) -> std::result::Result<(), EngineError> {
        let info = self.channel(channel_id)?;
        map_err(self.runtime.block_on(self.adapter.delete_channel(&info)))
    }

    fn upload_part(
        &mut self,
        channel_id: i64,
        opaque_name: &str,
        bytes: &[u8],
        caption: &str,
    ) -> std::result::Result<i64, EngineError> {
        let channel = self.channel(channel_id)?;
        let message = map_err(self.runtime.block_on(self.adapter.upload_part(
            &channel,
            opaque_name,
            bytes,
            caption,
        )))?;
        Ok(message.message_id)
    }

    fn upload_part_file(
        &mut self,
        channel_id: i64,
        opaque_name: &str,
        path: &std::path::Path,
        caption: &str,
    ) -> std::result::Result<i64, EngineError> {
        let channel = self.channel(channel_id)?;
        let message = map_err(self.runtime.block_on(self.adapter.upload_part_file(
            &channel,
            opaque_name,
            path,
            caption,
        )))?;
        Ok(message.message_id)
    }

    fn download_part(
        &mut self,
        channel_id: i64,
        message_id: i64,
    ) -> std::result::Result<Vec<u8>, EngineError> {
        let channel = self.channel(channel_id)?;
        let mut out: Vec<u8> = Vec::new();
        map_err(
            self.runtime
                .block_on(self.adapter.download_part(&channel, message_id, &mut out)),
        )?;
        Ok(out)
    }

    fn download_part_to_writer(
        &mut self,
        channel_id: i64,
        message_id: i64,
        writer: &mut dyn std::io::Write,
    ) -> std::result::Result<u64, EngineError> {
        let channel = self.channel(channel_id)?;
        struct Bridge<'a>(&'a mut dyn std::io::Write);
        impl tokio::io::AsyncWrite for Bridge<'_> {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Ready(self.0.write(buf))
            }
            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(self.0.flush())
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }
        let mut bridge = Bridge(writer);
        map_err(
            self.runtime.block_on(
                self.adapter
                    .download_part(&channel, message_id, &mut bridge),
            ),
        )
    }

    fn post_record(
        &mut self,
        channel_id: i64,
        kind: &str,
        bytes: &[u8],
    ) -> std::result::Result<i64, EngineError> {
        let channel = self.channel(channel_id)?;
        let caption = format!("{RECORD_CAPTION_PREFIX}{kind}");
        let message = map_err(self.runtime.block_on(self.adapter.upload_part(
            &channel,
            "record.bin",
            bytes,
            &caption,
        )))?;
        Ok(message.message_id)
    }

    fn list_admins(&mut self, channel_id: i64) -> std::result::Result<Vec<AdminRef>, EngineError> {
        let channel = self.channel(channel_id)?;
        let admins = map_err(self.runtime.block_on(self.adapter.list_admins(&channel)))?;
        Ok(admins
            .into_iter()
            .map(|a| AdminRef {
                user_id: a.user_id,
                name: a.name,
                username: a.username,
                creator: a.role == AdminRole::Creator,
                can_post: a.can_post,
                can_delete: a.can_delete,
                can_add_admins: a.can_add_admins,
            })
            .collect())
    }

    fn add_admin(
        &mut self,
        channel_id: i64,
        username: &str,
        preset: EngineAdminPreset,
    ) -> std::result::Result<(), EngineError> {
        let channel = self.channel(channel_id)?;
        let preset = match preset {
            EngineAdminPreset::PostOnly => AdminPreset::PostOnly,
            EngineAdminPreset::Full => AdminPreset::Full,
        };
        map_err(
            self.runtime.block_on(
                self.adapter
                    .set_admin_by_username(&channel, username, preset),
            ),
        )
    }

    fn scan_channel(
        &mut self,
        channel_id: i64,
    ) -> std::result::Result<Vec<ScannedMessage>, EngineError> {
        let channel = self.channel(channel_id)?;
        let (captions, scan_truncated) = map_err(
            self.runtime
                .block_on(self.adapter.scan_captions(&channel, None)),
        )?;
        let mut descriptor_ids: Vec<i64> = Vec::new();
        let mut snapshot_ids: Vec<i64> = Vec::new();
        for (message, caption) in &captions {
            if caption == &format!("{RECORD_CAPTION_PREFIX}descriptor") {
                descriptor_ids.push(message.message_id);
            } else if caption == &format!("{RECORD_CAPTION_PREFIX}snapshot") {
                snapshot_ids.push(message.message_id);
            }
        }
        descriptor_ids.sort_unstable();
        snapshot_ids.sort_unstable_by(|a, b| b.cmp(a));
        let descriptor_truncated = descriptor_ids.len() > 256;
        let snapshot_truncated = snapshot_ids.len() > 32;
        let keep_descriptors: std::collections::HashSet<i64> = descriptor_ids
            .iter()
            .take(128)
            .chain(descriptor_ids.iter().rev().take(128))
            .copied()
            .collect();
        let keep_snapshots: std::collections::HashSet<i64> =
            snapshot_ids.into_iter().take(32).collect();
        let mut snapshot_budget: u64 = 2 * td_core::index::MAX_SNAPSHOT_SCAN_BYTES as u64;
        let mut journal_budget: u64 = 64 * 1024 * 1024;
        let mut documents: std::collections::HashMap<i64, Option<Vec<u8>>> =
            std::collections::HashMap::new();
        for (message, caption) in captions.iter().rev() {
            let (cap, budget) = if caption == &format!("{RECORD_CAPTION_PREFIX}descriptor") {
                if !keep_descriptors.contains(&message.message_id) {
                    continue;
                }
                (Some(32 * 1024u64), None)
            } else if caption == &format!("{RECORD_CAPTION_PREFIX}snapshot") {
                if !keep_snapshots.contains(&message.message_id) {
                    continue;
                }
                (
                    Some(td_core::index::MAX_SNAPSHOT_SCAN_BYTES as u64),
                    Some(&mut snapshot_budget),
                )
            } else if caption == &format!("{RECORD_CAPTION_PREFIX}journal") {
                (Some(16 * 1024 * 1024), Some(&mut journal_budget))
            } else {
                (None, None)
            };
            let document = match cap {
                Some(cap) => {
                    let allowed = match &budget {
                        Some(remaining) => cap.min(**remaining),
                        None => cap,
                    };
                    if allowed == 0 {
                        None
                    } else {
                        let downloaded =
                            self.download_capped(channel_id, message.message_id, allowed);
                        if let Some(remaining) = budget {
                            let spent = downloaded
                                .as_ref()
                                .map(|d| d.len() as u64)
                                .unwrap_or(allowed);
                            *remaining = remaining.saturating_sub(spent);
                        }
                        downloaded
                    }
                }
                None => None,
            };
            documents.insert(message.message_id, document);
        }
        let mut out = Vec::new();
        for (message, caption) in captions {
            if caption == format!("{RECORD_CAPTION_PREFIX}descriptor")
                && !keep_descriptors.contains(&message.message_id)
            {
                continue;
            }
            if caption == format!("{RECORD_CAPTION_PREFIX}snapshot")
                && !keep_snapshots.contains(&message.message_id)
            {
                continue;
            }
            out.push(ScannedMessage {
                message_id: message.message_id,
                date_unix: message.date_unix,
                caption,
                document: documents.remove(&message.message_id).flatten(),
            });
        }
        if scan_truncated {
            out.push(ScannedMessage {
                message_id: 0,
                date_unix: 0,
                caption: format!("{RECORD_CAPTION_PREFIX}truncated-scan"),
                document: None,
            });
        }
        if descriptor_truncated {
            out.push(ScannedMessage {
                message_id: 0,
                date_unix: 0,
                caption: format!("{RECORD_CAPTION_PREFIX}truncated-descriptor"),
                document: None,
            });
        }
        if snapshot_truncated {
            out.push(ScannedMessage {
                message_id: 0,
                date_unix: 0,
                caption: format!("{RECORD_CAPTION_PREFIX}truncated-snapshot"),
                document: None,
            });
        }
        Ok(out)
    }

    fn self_user_id(&mut self) -> std::result::Result<Option<i64>, EngineError> {
        let me = self
            .runtime
            .block_on(self.adapter.client().get_me())
            .map_err(|e| EngineError::Transport(e.to_string()))?;
        Ok(Some(me.id().bare_id_unchecked()))
    }

    fn delete_messages(
        &mut self,
        channel_id: i64,
        message_ids: &[i64],
    ) -> std::result::Result<usize, EngineError> {
        let channel = self.channel(channel_id)?;
        map_err(
            self.runtime
                .block_on(self.adapter.delete_messages(&channel, message_ids)),
        )
    }
}

struct ProxyParts {
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes.get(i + 1..i + 3)?;
            let value = u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
            out.push(value);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn all_loopback(addrs: impl Iterator<Item = std::net::IpAddr>) -> bool {
    let mut seen = false;
    for ip in addrs {
        seen = true;
        if !ip.is_loopback() {
            return false;
        }
    }
    seen
}

fn is_loopback_host(host: &str) -> bool {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    let lower = host.to_ascii_lowercase();
    if lower != "localhost" && !lower.ends_with(".localhost") {
        return false;
    }
    use std::net::ToSocketAddrs;
    match (host, 0).to_socket_addrs() {
        Ok(addrs) => all_loopback(addrs.map(|addr| addr.ip())),
        Err(_) => false,
    }
}

fn valid_connect_host(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let mut all_numeric = true;
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || label.to_ascii_lowercase().starts_with("0x")
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        if !label.bytes().all(|b| b.is_ascii_digit()) {
            all_numeric = false;
        }
    }
    !all_numeric
}

fn parse_proxy_url(url: &str) -> Result<ProxyParts> {
    let bad = || TelegramError::Config("Could not parse the proxy URL".into());
    let (scheme, rest) = url.split_once("://").ok_or_else(bad)?;
    let rest = rest.split('/').next().unwrap_or("");
    let (authority, host_port) = match rest.rsplit_once('@') {
        Some((auth, hp)) => (Some(auth), hp),
        None => (None, rest),
    };
    let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']').ok_or_else(bad)?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(bad());
        }
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .ok_or_else(bad)?;
        (host.to_string(), port)
    } else {
        let (host, port) = host_port.rsplit_once(':').ok_or_else(bad)?;
        if host.contains(':') {
            return Err(bad());
        }
        (host.to_string(), port.parse().map_err(|_| bad())?)
    };
    if host.is_empty() || port == 0 || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad());
    }
    let (username, password) = match authority {
        Some(auth) => match auth.split_once(':') {
            Some((user, pass)) => (
                Some(percent_decode(user).ok_or_else(bad)?),
                Some(percent_decode(pass).ok_or_else(bad)?),
            ),
            None => (Some(percent_decode(auth).ok_or_else(bad)?), None),
        },
        None => (None, None),
    };
    let _ = scheme;
    Ok(ProxyParts {
        host,
        port,
        username,
        password,
    })
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

async fn spawn_connect_bridge(upstream: ProxyParts) -> Result<(String, JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let local_port = listener.local_addr()?.port();
    let mut secret = [0u8; 16];
    getrandom::fill(&mut secret)
        .map_err(|e| TelegramError::Config(format!("Could not get a random source: {e}")))?;
    let password: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let upstream = Arc::new(upstream);
    let expected = Arc::new(password.clone());
    let task = tokio::spawn(async move {
        let handshake_permits = Arc::new(tokio::sync::Semaphore::new(64));
        let tunnel_permits = Arc::new(tokio::sync::Semaphore::new(32));
        loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Ok(permit) = handshake_permits.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let upstream = upstream.clone();
            let expected = expected.clone();
            let tunnel_permits = tunnel_permits.clone();
            tokio::spawn(async move {
                let _ = bridge_one(stream, &upstream, &expected, permit, tunnel_permits).await;
            });
        }
    });
    Ok((
        format!("socks5://td:{password}@127.0.0.1:{local_port}"),
        task,
    ))
}

async fn bridge_one(
    mut client: tokio::net::TcpStream,
    upstream: &ProxyParts,
    expected_password: &str,
    handshake_permit: tokio::sync::OwnedSemaphorePermit,
    tunnel_permits: Arc<tokio::sync::Semaphore>,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;

    let handshake = tokio::time::timeout(Duration::from_secs(15), async {
        bridge_setup(&mut client, upstream, expected_password).await
    })
    .await;
    let tunnel = match handshake {
        Ok(Ok(tunnel)) => tunnel,
        _ => return Ok(()),
    };
    drop(handshake_permit);
    let Ok(_tunnel_permit) = tunnel_permits.try_acquire_owned() else {
        return Ok(());
    };
    let (mut client_read, mut client_write) = client.into_split();
    let (mut tunnel_read, mut tunnel_write) = tunnel.into_split();
    let up = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut client_read, &mut tunnel_write).await;
        let _ = tunnel_write.shutdown().await;
    });
    let down = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut tunnel_read, &mut client_write).await;
        let _ = client_write.shutdown().await;
    });
    let _ = tokio::join!(up, down);
    Ok(())
}

async fn read_connect_response<R>(reader: &mut R) -> std::io::Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if reader.read(&mut byte).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        response.push(byte[0]);
        if response.ends_with(b"\r\n\r\n") || response.ends_with(b"\n\n") {
            return Ok(response);
        }
        if response.len() >= 8192 {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
    }
}

async fn bridge_setup(
    client: &mut tokio::net::TcpStream,
    upstream: &ProxyParts,
    expected_password: &str,
) -> std::io::Result<tokio::net::TcpStream> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // SOCKS5 greeting: version, method count, methods.
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&2) {
        client.write_all(&[5, 0xff]).await?;
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    client.write_all(&[5, 2]).await?;
    let mut auth_head = [0u8; 2];
    client.read_exact(&mut auth_head).await?;
    if auth_head[0] != 1 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut username = vec![0u8; auth_head[1] as usize];
    client.read_exact(&mut username).await?;
    let mut pass_len = [0u8; 1];
    client.read_exact(&mut pass_len).await?;
    let mut password = vec![0u8; pass_len[0] as usize];
    client.read_exact(&mut password).await?;
    let expected = expected_password.as_bytes();
    let mut diff = (username.len() != 2) as u8 | (password.len() != expected.len()) as u8;
    diff |= username.first().copied().unwrap_or(0) ^ b't';
    diff |= username.get(1).copied().unwrap_or(0) ^ b'd';
    for (i, byte) in expected.iter().enumerate() {
        diff |= password.get(i).copied().unwrap_or(0) ^ byte;
    }
    if diff != 0 {
        client.write_all(&[1, 1]).await?;
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    client.write_all(&[1, 0]).await?;

    // Request: version, command(connect=1), reserved, addr type.
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 5 || req[1] != 1 {
        client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let host = match req[3] {
        1 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            client.read_exact(&mut name).await?;
            String::from_utf8(name).unwrap_or_default()
        }
        4 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            format!("[{}]", std::net::Ipv6Addr::from(ip))
        }
        _ => {
            client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Err(std::io::ErrorKind::InvalidData.into());
        }
    };
    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);
    if port != 443 || !valid_connect_host(&host) {
        client.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }

    let mut tunnel =
        tokio::net::TcpStream::connect((upstream.host.as_str(), upstream.port)).await?;
    let mut request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    if let Some(user) = &upstream.username {
        let pass = upstream.password.as_deref().unwrap_or("");
        let cred = base64_encode(format!("{user}:{pass}").as_bytes());
        request.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
    }
    request.push_str("\r\n");
    tunnel.write_all(request.as_bytes()).await?;

    let response = read_connect_response(&mut tunnel).await?;
    let first_line = response.split(|b| *b == b'\n').next().unwrap_or(&[]);
    let status_ok = {
        let text = String::from_utf8_lossy(first_line);
        let mut parts = text.split_whitespace();
        matches!(parts.next(), Some(v) if v.starts_with("HTTP/")) && parts.next() == Some("200")
    };
    if !status_ok {
        client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Err(std::io::ErrorKind::ConnectionRefused.into());
    }
    client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
    Ok(tunnel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn session_permissions_restrict_and_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("td-session-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let own = base.join("TeleStash");
        std::fs::create_dir_all(&own).unwrap();
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
        let session = own.join("session.sqlite");
        std::fs::write(&session, b"x").unwrap();
        std::fs::write(own.join("session.sqlite-wal"), b"x").unwrap();
        for name in ["session.sqlite", "session.sqlite-wal"] {
            std::fs::set_permissions(own.join(name), std::fs::Permissions::from_mode(0o644))
                .unwrap();
        }
        restrict_session_permissions(&session).unwrap();
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode(&own),
            0o755,
            "A folder with the same name outside the root must not change"
        );
        assert_eq!(mode(&session), 0o600);
        assert_eq!(mode(&own.join("session.sqlite-wal")), 0o600);
        let target = base.join("target.sqlite");
        std::fs::write(&target, b"x").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = own.join("link.sqlite");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(restrict_session_permissions(&link).is_err());
        assert_eq!(mode(&target), 0o644);
        let missing = base.join("no-such-dir").join("session.sqlite");
        assert!(restrict_session_permissions(&missing).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn session_bundle_roundtrip() {
        let bundle = encode_session_bundle(b"main-db", b"wal-bytes");
        assert_eq!(
            decode_session_bundle(&bundle).unwrap(),
            (b"main-db".to_vec(), b"wal-bytes".to_vec())
        );
        assert!(decode_session_bundle(b"junk").is_none());
        let mut truncated = bundle.clone();
        truncated.pop();
        assert!(decode_session_bundle(&truncated).is_none());
    }

    #[test]
    fn session_wal_read_error_is_not_empty() {
        let dir = std::env::temp_dir().join(format!("td-wal-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            read_session_wal(&dir.join("nope-wal")).unwrap(),
            Vec::<u8>::new()
        );
        std::fs::write(dir.join("s-wal"), b"wal").unwrap();
        assert_eq!(read_session_wal(&dir.join("s-wal")).unwrap(), b"wal");
        assert!(read_session_wal(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shutdown_drops_client_before_session_wrap() {
        let dir = std::env::temp_dir().join(format!("td-shutdown-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config = TelegramConfig {
            api_id: 12345,
            api_hash: "dummy".into(),
            session_path: dir.join("session.sqlite"),
            limits: RateLimits::default(),
            proxy_url: None,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut adapter = runtime.block_on(TelegramAdapter::connect(config)).unwrap();
        assert!(adapter.client.is_some());
        runtime.block_on(adapter.shutdown()).unwrap();
        assert!(
            adapter.client.is_none(),
            "Client/session handles must be released before wrapping"
        );
        drop(adapter);
        drop(runtime);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn own_state_folder_only_for_permission_tightening() {
        let roots = vec![
            std::path::PathBuf::from("/home/u"),
            std::path::PathBuf::from("/home/u/AppData/Local"),
        ];
        assert!(is_own_state_folder_in(
            std::path::Path::new("/home/u/.telegram-drive"),
            &roots
        ));
        assert!(is_own_state_folder_in(
            std::path::Path::new("/home/u/AppData/Local/TeleStash"),
            &roots
        ));
        assert!(!is_own_state_folder_in(
            std::path::Path::new("/home/u"),
            &roots
        ));
        assert!(!is_own_state_folder_in(
            std::path::Path::new("/home/u/Documents"),
            &roots
        ));
        assert!(!is_own_state_folder_in(
            std::path::Path::new("/tmp/TeleStash"),
            &roots
        ));
        assert!(!is_own_state_folder_in(
            std::path::Path::new("/tmp/shared"),
            &roots
        ));
    }

    #[test]
    fn config_validation() {
        let bad = TelegramConfig {
            api_id: 0,
            api_hash: String::new(),
            session_path: PathBuf::from("s.session"),
            limits: RateLimits::default(),
            proxy_url: None,
        };
        assert!(bad.validate().is_err());
        let good = TelegramConfig {
            api_id: 12345,
            api_hash: "dummy".into(),
            session_path: PathBuf::from("s.session"),
            limits: RateLimits::default(),
            proxy_url: None,
        };
        assert!(good.validate().is_ok());
    }

    #[test]
    fn proxy_url_parsing() {
        let parts = parse_proxy_url("http://user:p%40ss@proxy.example:3128").unwrap();
        assert_eq!(parts.host, "proxy.example");
        assert_eq!(parts.port, 3128);
        assert_eq!(parts.username.as_deref(), Some("user"));
        assert_eq!(parts.password.as_deref(), Some("p@ss"));
        let plain = parse_proxy_url("socks5://127.0.0.1:1080").unwrap();
        assert!(plain.username.is_none());
        assert!(parse_proxy_url("proxy.example:3128").is_err());
        assert!(parse_proxy_url("http://::1:3128").is_err());
        assert!(parse_proxy_url("http://::1").is_err());
        assert!(parse_proxy_url("socks5://2001:db8::1:1080").is_err());
        let v6 = parse_proxy_url("http://[::1]:3128").unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 3128);
        assert!(parse_proxy_url("http://[not-an-ip]:3128").is_err());
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
        assert!(parse_proxy_url("http://user:%FF@127.0.0.1:3128").is_err());
        assert!(parse_proxy_url("http://user:p%zz@127.0.0.1:3128").is_err());
        assert!(parse_proxy_url("http://user:p%@127.0.0.1:3128").is_err());
        let utf8 = parse_proxy_url("http://user:p%C3%A9@127.0.0.1:3128").unwrap();
        assert_eq!(utf8.password.as_deref(), Some("pé"));
    }

    #[test]
    fn connect_host_and_loopback_validation() {
        for good in [
            "149.154.167.51",
            "[2001:db8::1]",
            "dc1.telegram.org",
            "localhost",
            "a-b.example",
        ] {
            assert!(valid_connect_host(good), "{good} should work");
        }
        for bad in [
            "",
            "evil.com\r\nInjected: 1",
            "user@evil.com",
            "evil.com:443",
            "evil.com/path",
            "evil_host.com",
            "-evil.com",
            "evil-.com",
            "evil..com",
            ".evil.com",
            "evil.com.",
            "999.1.1.1",
            "1.2.3",
            "0x7f000001",
            "0x7f.0.0.1",
            "[not-an-ip]",
            "2001:db8::1",
        ] {
            assert!(!valid_connect_host(bad), "{bad:?} should be rejected");
        }
        assert!(is_loopback_host("127.0.0.2"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("localhost"));
        assert!(!is_loopback_host("192.168.1.1"));
        assert!(!is_loopback_host("proxy.example"));
        assert!(!is_loopback_host("localhost.evil.example"));
        assert!(all_loopback(
            ["127.0.0.1", "::1"].iter().map(|s| s.parse().unwrap())
        ));
        assert!(!all_loopback(
            ["127.0.0.1", "203.0.113.7"]
                .iter()
                .map(|s| s.parse().unwrap())
        ));
        assert!(!all_loopback(std::iter::empty()));
    }

    #[test]
    fn connect_response_stops_at_header_end() {
        use tokio::io::AsyncReadExt as _;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for header in [
            &b"HTTP/1.1 200 OK\r\nProxy-Agent: x\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\n\n"[..],
        ] {
            let mut wire = header.to_vec();
            wire.extend_from_slice(b"TUNNEL-DATA");
            let (response, rest) = runtime.block_on(async {
                let mut cursor = Cursor::new(wire);
                let response = read_connect_response(&mut cursor).await.unwrap();
                let mut rest = Vec::new();
                cursor.read_to_end(&mut rest).await.unwrap();
                (response, rest)
            });
            assert_eq!(response, header);
            assert_eq!(rest, b"TUNNEL-DATA");
        }
        let eof = runtime.block_on(async {
            let mut cursor = Cursor::new(b"HTTP/1.1 200 OK\r\n".to_vec());
            read_connect_response(&mut cursor).await
        });
        assert!(eof.is_err());
        let oversize = runtime.block_on(async {
            let mut cursor = Cursor::new(vec![b'x'; 9000]);
            read_connect_response(&mut cursor).await
        });
        assert!(oversize.is_err());
    }

    #[test]
    fn proxy_scheme_validation() {
        let mut config = TelegramConfig {
            api_id: 12345,
            api_hash: "dummy".into(),
            session_path: PathBuf::from("s.session"),
            limits: RateLimits::default(),
            proxy_url: Some("ftp://127.0.0.1:21".into()),
        };
        assert!(config.validate().is_err());
        config.proxy_url = Some("http://127.0.0.1:3128".into());
        assert!(config.validate().is_ok());
        config.proxy_url = Some("http://user:pass@proxy.example:3128".into());
        assert!(config.validate().is_err());
        config.proxy_url = Some("http://user:pass@127.0.0.1:3128".into());
        assert!(config.validate().is_ok());
        config.proxy_url = Some("http://user:pass@[::1]:3128".into());
        assert!(config.validate().is_ok());
        config.proxy_url = None;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn transfer_duration_math() {
        assert_eq!(transfer_duration(1024, None), Duration::ZERO);
        assert_eq!(
            transfer_duration(2 * 1024 * 1024, Some(2 * 1024 * 1024)),
            Duration::from_secs(1)
        );
        assert_eq!(transfer_duration(0, Some(100)), Duration::ZERO);
    }

    #[test]
    fn upload_reader_stops_when_metered() {
        use tokio::io::AsyncReadExt as _;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        crate::install::set_metered_now(true);
        let result = runtime.block_on(async {
            let mut reader = ThrottledReader::new(Cursor::new(vec![1u8; 64]), None);
            let mut buf = [0u8; 8];
            reader.read(&mut buf).await
        });
        crate::install::set_metered_now(false);
        assert!(result.is_err(), "The upload reader must stop when metered");
        let ok = runtime.block_on(async {
            let mut reader = ThrottledReader::new(Cursor::new(vec![1u8; 64]), None);
            let mut buf = [0u8; 8];
            reader.read(&mut buf).await
        });
        assert_eq!(ok.unwrap(), 8);
    }

    #[test]
    fn flood_policy_sleeps_full_wait() {
        let policy = FloodWaitPolicy::default();
        let ctx = RetryContext {
            fail_count: NonZeroU32::new(1).unwrap(),
            slept_so_far: Duration::ZERO,
            error: InvocationError::Rpc(RpcError {
                code: 420,
                name: "FLOOD_WAIT".into(),
                value: Some(3600),
                caused_by: None,
            }),
        };
        assert_eq!(
            policy.should_retry(&ctx),
            ControlFlow::Continue(Duration::from_secs(3600))
        );
    }

    #[test]
    fn flood_policy_zero_wait_breaks_instead_of_tight_loop() {
        let policy = FloodWaitPolicy::default();
        for value in [Some(0), Some(6 * 3600 + 1), None] {
            let ctx = RetryContext {
                fail_count: NonZeroU32::new(1).unwrap(),
                slept_so_far: Duration::ZERO,
                error: InvocationError::Rpc(RpcError {
                    code: 420,
                    name: "FLOOD_WAIT".into(),
                    value,
                    caused_by: None,
                }),
            };
            assert_eq!(policy.should_retry(&ctx), ControlFlow::Break(()));
        }
    }

    #[test]
    fn download_timeout_fires_on_stalled_chunk() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let stalled = runtime.block_on(with_download_timeout(
            Duration::from_millis(20),
            std::future::pending::<Result<u64>>(),
        ));
        assert!(matches!(stalled, Err(TelegramError::DownloadTimeout(_))));
        let ready = runtime.block_on(with_download_timeout(Duration::from_secs(5), async {
            Ok::<u64, TelegramError>(7)
        }));
        assert_eq!(ready.unwrap(), 7);
    }

    #[test]
    fn connect_bridge_requires_its_random_password() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let upstream = ProxyParts {
                host: "127.0.0.1".into(),
                port: 9,
                username: None,
                password: None,
            };
            let (url, task) = spawn_connect_bridge(upstream).await.unwrap();
            let parts = parse_proxy_url(&url).unwrap();
            let password = parts.password.clone().unwrap();
            assert_eq!(password.len(), 32);

            let mut client = tokio::net::TcpStream::connect(("127.0.0.1", parts.port))
                .await
                .unwrap();
            client.write_all(&[5, 1, 0]).await.unwrap();
            let mut reply = [0u8; 2];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 0xff]);

            let mut client = tokio::net::TcpStream::connect(("127.0.0.1", parts.port))
                .await
                .unwrap();
            client.write_all(&[5, 1, 2]).await.unwrap();
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 2]);
            client
                .write_all(&[1, 2, b't', b'd', 5, b'w', b'r', b'o', b'n', b'g'])
                .await
                .unwrap();
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [1, 1]);

            let mut client = tokio::net::TcpStream::connect(("127.0.0.1", parts.port))
                .await
                .unwrap();
            client.write_all(&[5, 1, 2]).await.unwrap();
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 2]);
            let mut auth = vec![1, 2, b't', b'd', password.len() as u8];
            auth.extend_from_slice(password.as_bytes());
            client.write_all(&auth).await.unwrap();
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [1, 0]);
            client
                .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
                .await
                .unwrap();
            let mut denied = [0u8; 10];
            client.read_exact(&mut denied).await.unwrap();
            assert_eq!(denied[1], 2);
            task.abort();
        });
    }

    #[test]
    fn password_step_survives_transient_errors() {
        let mut state = PasswordTokenState::<&str>::default();
        // Not at the step yet.
        assert!(state.take_for_attempt().is_none());
        // Code accepted, password needed: the stored token is
        // used for the first attempt.
        state.set("token-1");
        assert!(matches!(
            state.take_for_attempt(),
            Some(PasswordAttempt::Token("token-1"))
        ));
        // Transient error consumed that token: the next attempt
        // refetches instead of reporting "Not at the 2FA step",
        // and a failed refetch keeps it that way.
        state.note_transient_error();
        assert!(matches!(
            state.take_for_attempt(),
            Some(PasswordAttempt::Refetch)
        ));
        state.note_transient_error();
        assert!(matches!(
            state.take_for_attempt(),
            Some(PasswordAttempt::Refetch)
        ));
        // Wrong password returns a fresh token, used directly.
        state.set("token-2");
        assert!(matches!(
            state.take_for_attempt(),
            Some(PasswordAttempt::Token("token-2"))
        ));
        // Success (or sign-out / a fresh code request) clears
        // the step entirely.
        state.note_transient_error();
        state.clear();
        assert!(state.take_for_attempt().is_none());
    }

    #[test]
    fn password_token_validation_rejects_changed_2fa_state() {
        fn password() -> tl::types::account::Password {
            tl::types::account::Password {
                has_recovery: false,
                has_secure_values: false,
                has_password: true,
                current_algo: Some(
                    tl::enums::PasswordKdfAlgo::Sha256Sha256Pbkdf2Hmacsha512iter100000Sha256ModPow(
                        tl::types::PasswordKdfAlgoSha256Sha256Pbkdf2Hmacsha512iter100000Sha256ModPow {
                            salt1: vec![1],
                            salt2: vec![2],
                            g: 3,
                            p: vec![4],
                        },
                    ),
                ),
                srp_b: Some(vec![5]),
                srp_id: Some(6),
                hint: None,
                email_unconfirmed_pattern: None,
                new_algo: tl::enums::PasswordKdfAlgo::Unknown,
                new_secure_algo: tl::enums::SecurePasswordKdfAlgo::Unknown,
                secure_random: vec![7],
                pending_reset_date: None,
                login_email_pattern: None,
            }
        }
        // A complete result wraps as a token.
        assert!(validate_password_token(password()).is_ok());
        // Each field grammers unwraps (or panics on) missing
        // or empty is a clean restart-login error, not a token
        // that panics in check_password.
        let mut changed = password();
        changed.has_password = false;
        assert!(matches!(
            validate_password_token(changed),
            Err(TelegramError::PasswordStateChanged)
        ));
        let mut changed = password();
        changed.current_algo = None;
        assert!(matches!(
            validate_password_token(changed),
            Err(TelegramError::PasswordStateChanged)
        ));
        let mut changed = password();
        changed.current_algo = Some(tl::enums::PasswordKdfAlgo::Unknown);
        assert!(matches!(
            validate_password_token(changed),
            Err(TelegramError::PasswordStateChanged)
        ));
        let mut changed = password();
        changed.srp_b = None;
        assert!(matches!(
            validate_password_token(changed),
            Err(TelegramError::PasswordStateChanged)
        ));
        let mut changed = password();
        changed.srp_b = Some(Vec::new());
        assert!(matches!(
            validate_password_token(changed),
            Err(TelegramError::PasswordStateChanged)
        ));
        let mut changed = password();
        changed.srp_id = None;
        assert!(matches!(
            validate_password_token(changed),
            Err(TelegramError::PasswordStateChanged)
        ));
    }

    #[test]
    fn flood_policy_gives_up_after_max_tries() {
        let policy = FloodWaitPolicy::default();
        let ctx = RetryContext {
            fail_count: NonZeroU32::new(6).unwrap(),
            slept_so_far: Duration::ZERO,
            error: InvocationError::Rpc(RpcError {
                code: 420,
                name: "FLOOD_WAIT".into(),
                value: Some(10),
                caused_by: None,
            }),
        };
        assert_eq!(policy.should_retry(&ctx), ControlFlow::Break(()));
    }
}
