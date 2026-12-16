//! App engine: UI, td-core আর Telegram transport এর জোড়া।
//!
//! UI শুধু এই engine কে ডাকে, engine অবস্থা রাখে (setup ধাপ, lock,
//! index, queue, log, settings) আর আসল কাজ core দিয়ে করে channel এ
//! পাঠায় transport দিয়ে। Transport sync trait, আসল grammers adapter
//! async বলে তার wrapper ভিতরে block_on করে, test এ নকল transport
//! একই trait মেনে চলে, তাই setup থেকে upload পর্যন্ত পুরো পথ
//! আসল account ছাড়াই পরীক্ষা হয়।
//!
//! Dummy data নেই: data না থাকলে হিসাব শূন্য, তালিকা খালি।

use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use td_core::activity::{
    date_of, days_in_month, heat_level, month_activity, storage_stats, totals_by_device,
    ActivityFilter, LogEntry, LogKind, StorageStats,
};
use td_core::crypto::{open_with_master_key, seal_with_master_key};
use td_core::crypto::{
    unwrap_file_key, unwrap_master_key, wrap_file_key, wrap_master_key, FileKey, KdfParams,
    MasterKey, WrappedKey,
};
use td_core::devices::{Decision, DeviceAction, DeviceRegistry, DeviceState};
use td_core::index::{
    choose_latest_valid_snapshot_for, extract_snapshot_descriptor, make_caption, make_snapshot,
    names_collide, open_journal_batch, parse_caption, read_snapshot, rebuild_from_captions,
    seal_journal_batch, validate_name, DeviceId, DriveId, DriveIndex, FileEntry, FileId,
    FolderEntry, FolderId, JournalEnvelope, JournalRecord, PartCaption, ScannedCaption,
    ROOT_FOLDER_ID,
};
use td_core::parts::{split_and_encrypt_streaming, PartMeta, PartSinkEvent, DEFAULT_PART_SIZE};
use td_core::queue::UploadQueue;
use td_core::recovery::{normalize_code, RecoveryCodeSet, RecoveryEntry};
use td_core::versions::{check_duplicate, DuplicateDecision, VersionStore};

pub const RECORD_CAPTION_PREFIX: &str = "TDREC1:";
const DESCRIPTOR_MAGIC: &[u8; 8] = b"TDVAULT1";
const TZ_DHAKA_SECS: i64 = 6 * 3600;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("{0}")]
    Core(#[from] td_core::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Transport(String),
    #[error("{0}")]
    State(String),
    // ধরন জানা error: mount backend এগুলো দেখে VfsError ঠিক
    // করে, লেখার ভিতরে substring খুঁজে নয় (লেখা বদলালেই
    // ভুল ধরন হয়ে যেত)।
    #[error("{0}")]
    AlreadyExists(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    InvalidName(String),
    #[error("{0}")]
    Locked(String),
    /// একই content আগেই আছে/queue তে আছে।
    #[error("{0}")]
    Duplicate(String),
    /// Replace এ content হুবহু আগেরটাই: ওঠার কিছু নেই,
    /// staged ফেলে দেওয়া নিরাপদ। Duplicate থেকে আলাদা,
    /// ওখানে staged ফেললে সম্পাদনা/নতুন নাম হারাত।
    #[error("{0}")]
    Unchanged(String),
}

pub type Result<T> = std::result::Result<T, EngineError>;

fn state_err(msg: &str) -> EngineError {
    EngineError::State(msg.to_string())
}

/// File এর BLAKE3 hash আর মাপ, টুকরো করে পড়ে।
fn hash_file(path: &Path) -> Result<([u8; 32], u64)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut len = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        len = len.saturating_add(n as u64);
    }
    Ok((*hasher.finalize().as_bytes(), len))
}

fn file_matches_hash(path: &Path, manifest: &td_core::parts::Manifest) -> bool {
    match hash_file(path) {
        Ok((hash, len)) => hash == manifest.plaintext_blake3 && len == manifest.total_plaintext_len,
        Err(_) => false,
    }
}

/// Folder entry fsync (Unix): file বানানো/মোছা/rename এর
/// পর না করলে power loss এ entry টাই ফিরে আসতে বা হারাতে
/// পারে, file এর নিজের fsync যথেষ্ট নয়। Windows এ folder
/// handle এভাবে খোলা যায় না, NTFS journal এর ওপর ভরসা।
pub fn sync_dir(path: &Path) {
    #[cfg(unix)]
    if !path.as_os_str().is_empty() {
        if let Ok(dir) = std::fs::File::open(path) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// File লেখা atomic ভাবে: পাশে অস্থায়ী file এ লিখে rename।
/// মাঝপথে PC বন্ধ হলে আগের ভালো file টাই থাকে, অর্ধেক লেখা
/// queue/settings/pending দিয়ে app আটকায় না।
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    // একই process এর দুই thread একই file লিখলে tmp নাম
    // গুলিয়ে যাবে না: pid এর সাথে বাড়তি counter।
    static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let tmp = path.with_extension(format!(
        "{}.tmp-{}-{n}",
        path.extension().and_then(|e| e.to_str()).unwrap_or(""),
        std::process::id()
    ));
    let result = (|| -> Result<()> {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        // Rename এর আগে fsync: power গেলে অর্ধেক লেখা file
        // আসল নামে বসে থাকবে না (H3)।
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        if let Some(parent) = path.parent() {
            sync_dir(parent);
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Passphrase শক্তি যাচাই (M3)। পাঁচ-সাত শব্দের বাক্যই
/// ভালো; চার শব্দ চলবে যথেষ্ট লম্বা আর আলাদা আলাদা হলে;
/// একটানা লেখা হলে অন্তত 20 অক্ষর আর তিন ধরনের অক্ষর।
/// একই অক্ষর/শব্দ বারবার বা চেনা দুর্বল ধাঁচ চলবে না।
pub fn passphrase_strong_enough(passphrase: &str) -> bool {
    let lower = passphrase.to_lowercase();
    for weak in [
        "password",
        "123456",
        "qwerty",
        "letmein",
        "telegram",
        "telestash",
        "iloveyou",
    ] {
        if lower.contains(weak) {
            return false;
        }
    }
    let words: Vec<&str> = passphrase.split_whitespace().collect();
    let distinct: std::collections::BTreeSet<String> =
        words.iter().map(|w| w.to_lowercase()).collect();
    if words.len() >= 5 && distinct.len() >= 5 && passphrase.chars().count() >= 25 {
        return true;
    }
    if words.len() == 4 && distinct.len() == 4 && passphrase.chars().count() >= 20 {
        return true;
    }
    if words.len() <= 1 {
        let chars: Vec<char> = passphrase.chars().collect();
        if chars.len() < 20 {
            return false;
        }
        let classes = [
            chars.iter().any(|c| c.is_lowercase()),
            chars.iter().any(|c| c.is_uppercase()),
            chars.iter().any(|c| c.is_ascii_digit()),
            chars.iter().any(|c| !c.is_alphanumeric()),
        ]
        .iter()
        .filter(|present| **present)
        .count();
        let distinct_chars: std::collections::BTreeSet<char> = chars.iter().copied().collect();
        return classes >= 3 && distinct_chars.len() >= 10;
    }
    false
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelRef {
    pub id: i64,
    pub title: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginStep {
    Authorized { name: String },
    NeedsCode,
    NeedsPassword { hint: Option<String> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminPreset {
    PostOnly,
    Full,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminRef {
    pub user_id: i64,
    pub name: String,
    pub username: Option<String>,
    pub creator: bool,
    pub can_post: bool,
    pub can_delete: bool,
    pub can_add_admins: bool,
}

#[derive(Clone, Debug)]
pub struct ScannedMessage {
    pub message_id: i64,
    pub caption: String,
    /// Record message হলে document এর byte, part হলে None
    /// (part এর byte দরকার হলে download_part দিয়ে আসবে)।
    pub document: Option<Vec<u8>>,
}

/// Channel এর সাথে কথা বলার চুক্তি। আসল রূপ grammers wrapper,
/// test এ নকল channel। সব byte encrypted, আসল নাম এখানে আসে না।
/// নতুন channel এর default নাম। User Telegram থেকে যেকোনো
/// সময় বদলাতে পারবে, app বাধা দেয় না।
pub const DEFAULT_CHANNEL_NAME: &str = "Tele Stash Cloud";
/// App এর logo, channel এর ছবি হিসেবে বসে। Repository র
/// assets/logo.png থেকে সরাসরি নেওয়া।
pub const CHANNEL_LOGO_PNG: &[u8] = include_bytes!("../../../../assets/logo.png");

pub trait ChannelTransport {
    fn is_authorized(&mut self) -> Result<bool>;
    fn request_code(&mut self, phone: &str) -> Result<LoginStep>;
    fn submit_code(&mut self, code: &str) -> Result<LoginStep>;
    fn submit_password(&mut self, password: &str) -> Result<LoginStep>;
    fn sign_out(&mut self) -> Result<()> {
        Ok(())
    }
    /// App বন্ধের সময়: connection বন্ধ আর session file
    /// মোড়ানো (Windows এ DPAPI)। Default কিছু করে না।
    fn shutdown(&mut self) -> Result<()> {
        Ok(())
    }
    fn create_private_channel(&mut self, title: &str) -> Result<ChannelRef>;
    fn list_channels(&mut self) -> Result<Vec<ChannelRef>>;
    /// Channel এর ছবি বসানো। অধিকার না থাকলে error আসবে,
    /// engine সেটা channel বাছা আটকাতে ব্যবহার করে না।
    fn set_channel_photo(&mut self, _channel_id: i64, _photo_png: &[u8]) -> Result<()> {
        Err(state_err("channel ছবি বসানো এই transport এ নেই"))
    }
    /// Channel পুরোপুরি মোছা, শুধু cleanup এর জন্য। Owner
    /// অধিকার লাগে, ভুল channel এ ডাকা যাবে না।
    fn delete_channel(&mut self, _channel_id: i64) -> Result<()> {
        Err(state_err("channel মোছা এই transport এ নেই"))
    }
    fn upload_part(
        &mut self,
        channel_id: i64,
        opaque_name: &str,
        bytes: &[u8],
        caption: &str,
    ) -> Result<i64>;
    /// Disk এ থাকা part তোলা। আসল transport file stream করে
    /// পাঠাবে, পুরো part RAM এ উঠবে না। Default রূপটা ছোট
    /// test transport এর জন্য পড়ে নেয়।
    fn upload_part_file(
        &mut self,
        channel_id: i64,
        opaque_name: &str,
        path: &Path,
        caption: &str,
    ) -> Result<i64> {
        let bytes = std::fs::read(path)?;
        self.upload_part(channel_id, opaque_name, &bytes, caption)
    }
    fn download_part(&mut self, channel_id: i64, message_id: i64) -> Result<Vec<u8>>;
    /// Part সরাসরি writer এ নামানো, RAM এ পুরোটা নয়। আসল
    /// transport stream করে, test transport default পথে যায়।
    fn download_part_to_writer(
        &mut self,
        channel_id: i64,
        message_id: i64,
        writer: &mut dyn std::io::Write,
    ) -> Result<u64> {
        let bytes = self.download_part(channel_id, message_id)?;
        writer.write_all(&bytes)?;
        Ok(bytes.len() as u64)
    }
    /// ছোট record (descriptor/journal/snapshot) document হিসেবে,
    /// caption এ শুধু ধরন চেনার চিহ্ন, ভিতরের byte encrypted বা
    /// মোড়ানো।
    fn post_record(&mut self, channel_id: i64, kind: &str, bytes: &[u8]) -> Result<i64>;
    fn scan_channel(&mut self, channel_id: i64) -> Result<Vec<ScannedMessage>>;
    fn list_admins(&mut self, _channel_id: i64) -> Result<Vec<AdminRef>> {
        Err(state_err("admin তালিকা এই transport এ নেই"))
    }
    fn add_admin(&mut self, _channel_id: i64, _username: &str, _preset: AdminPreset) -> Result<()> {
        Err(state_err("admin যোগ করা এই transport এ নেই"))
    }
    /// Grace period শেষে আসল part message মোছা। Owner অধিকার
    /// লাগে, engine আগে যাচাই করে তবেই এটা ডাকে।
    /// Login করা account এর user id, owner যাচাইয়ের জন্য।
    fn self_user_id(&mut self) -> Result<Option<i64>> {
        Ok(None)
    }
    fn delete_messages(&mut self, _channel_id: i64, _message_ids: &[i64]) -> Result<usize> {
        Err(state_err("message মোছা এই transport এ নেই"))
    }
}

/// Session secret কোথায় থাকবে। আসল app এ OS keyring, test এ
/// memory। Secret এর ভিতরে DMK থাকে বলে এটা কখনো file এ নয়।
pub trait SessionStore: Send {
    /// Target drive অনুযায়ী আলাদা: এক drive এর session অন্য
    /// drive এর জায়গা দখল/মুছে দেবে না।
    fn save(&mut self, target: &str, secret: &str) -> Result<()>;
    fn load(&mut self, target: &str) -> Result<Option<String>>;
    fn clear(&mut self, target: &str) -> Result<()>;
}

#[derive(Default)]
pub struct MemorySessionStore {
    secrets: std::collections::HashMap<String, zeroize::Zeroizing<String>>,
}

impl SessionStore for MemorySessionStore {
    fn save(&mut self, target: &str, secret: &str) -> Result<()> {
        self.secrets.insert(
            target.to_string(),
            zeroize::Zeroizing::new(secret.to_string()),
        );
        Ok(())
    }
    fn load(&mut self, target: &str) -> Result<Option<String>> {
        Ok(self.secrets.get(target).map(|s| s.to_string()))
    }
    fn clear(&mut self, target: &str) -> Result<()> {
        self.secrets.remove(target);
        Ok(())
    }
}

/// OS keyring: Windows Credential Manager (DPAPI দিয়ে মোড়ানো),
/// Mac Keychain, Linux Secret Service।
pub struct KeyringSessionStore;

impl KeyringSessionStore {
    fn entry(target: &str) -> Result<keyring::Entry> {
        keyring::Entry::new("telegram-drive", target)
            .map_err(|e| EngineError::State(format!("keyring: {e}")))
    }
}

impl SessionStore for KeyringSessionStore {
    fn save(&mut self, target: &str, secret: &str) -> Result<()> {
        Self::entry(target)?
            .set_password(secret)
            .map_err(|e| EngineError::State(format!("keyring: {e}")))
    }
    fn load(&mut self, target: &str) -> Result<Option<String>> {
        match Self::entry(target)?.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(EngineError::State(format!("keyring: {e}"))),
        }
    }
    fn clear(&mut self, target: &str) -> Result<()> {
        match Self::entry(target)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(EngineError::State(format!("keyring: {e}"))),
        }
    }
}

/// Config না থাকলে এই transport, সব কাজে পরিষ্কার error দেয়,
/// ভুয়া সাফল্য দেখায় না।
pub struct UnavailableTransport {
    pub reason: String,
}

impl ChannelTransport for UnavailableTransport {
    fn is_authorized(&mut self) -> Result<bool> {
        Ok(false)
    }
    fn request_code(&mut self, _phone: &str) -> Result<LoginStep> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn submit_code(&mut self, _code: &str) -> Result<LoginStep> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn submit_password(&mut self, _password: &str) -> Result<LoginStep> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn create_private_channel(&mut self, _title: &str) -> Result<ChannelRef> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn list_channels(&mut self) -> Result<Vec<ChannelRef>> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn upload_part(&mut self, _c: i64, _n: &str, _b: &[u8], _cap: &str) -> Result<i64> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn download_part(&mut self, _c: i64, _m: i64) -> Result<Vec<u8>> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn post_record(&mut self, _c: i64, _k: &str, _b: &[u8]) -> Result<i64> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn scan_channel(&mut self, _c: i64) -> Result<Vec<ScannedMessage>> {
        Err(EngineError::Transport(self.reason.clone()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub dark: bool,
    pub drive_enabled: bool,
    pub autostart: bool,
    pub drive_letter: char,
    pub cache_limit_mb: u64,
    pub lock_timeout_min: u64,
    pub upload_limit_kbps: Option<u64>,
    pub download_limit_kbps: Option<u64>,
    /// Auto sync এর একটা folder, বেছে না দিলে None।
    pub sync_folder: Option<String>,
    pub sync_enabled: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            dark: true,
            drive_enabled: true,
            autostart: true,
            drive_letter: 'T',
            cache_limit_mb: 512,
            lock_timeout_min: 0,
            upload_limit_kbps: None,
            download_limit_kbps: None,
            sync_folder: None,
            sync_enabled: false,
        }
    }
}

impl Settings {
    pub fn encode(&self) -> String {
        format!(
            "dark={}\ndrive_enabled={}\nautostart={}\ndrive_letter={}\ncache_limit_mb={}\nlock_timeout_min={}\nupload_limit_kbps={}\ndownload_limit_kbps={}\nsync_folder={}\nsync_enabled={}\n",
            self.dark,
            self.drive_enabled,
            self.autostart,
            self.drive_letter,
            self.cache_limit_mb,
            self.lock_timeout_min,
            self.upload_limit_kbps.map(|v| v.to_string()).unwrap_or_default(),
            self.download_limit_kbps.map(|v| v.to_string()).unwrap_or_default(),
            self.sync_folder
                .clone()
                .unwrap_or_default()
                .replace(['\n', '\r'], " "),
            self.sync_enabled,
        )
    }

    pub fn decode(text: &str) -> Self {
        let mut s = Self::default();
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k.trim() {
                "dark" => s.dark = v.trim() == "true",
                "drive_enabled" => s.drive_enabled = v.trim() == "true",
                "autostart" => s.autostart = v.trim() == "true",
                "drive_letter" => {
                    // "XYZ" জাতীয় নষ্ট মান থেকে প্রথম অক্ষর ধরে
                    // নিলে app/service/installer আলাদা letter
                    // ভাবত। শুধু "X" বা "X:" আকারই চলবে।
                    // শুধু "X" বা "X:"। "X::" জাতীয় মান
                    // trim করে X বানালে service/installer এর
                    // কঠোর পড়ার সাথে letter অমিল হতো।
                    let value = v.trim().as_bytes();
                    let valid = (value.len() == 1 || (value.len() == 2 && value[1] == b':'))
                        && value[0].is_ascii_alphabetic();
                    if valid {
                        s.drive_letter = (value[0] as char).to_ascii_uppercase();
                    }
                }
                "cache_limit_mb" => s.cache_limit_mb = v.trim().parse().unwrap_or(s.cache_limit_mb),
                "lock_timeout_min" => {
                    s.lock_timeout_min = v.trim().parse().unwrap_or(s.lock_timeout_min)
                }
                "upload_limit_kbps" => s.upload_limit_kbps = v.trim().parse().ok(),
                "download_limit_kbps" => s.download_limit_kbps = v.trim().parse().ok(),
                "sync_folder" => {
                    let v = v.trim();
                    s.sync_folder = if v.is_empty() {
                        None
                    } else {
                        Some(v.to_string())
                    };
                }
                "sync_enabled" => s.sync_enabled = v.trim() == "true",
                _ => {}
            }
        }
        s
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_atomic(path, self.encode().as_bytes())
    }

    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .map(|t| Self::decode(&t))
            .unwrap_or_default()
    }
}

/// Vault descriptor: drive পরিচয়, passphrase দিয়ে মোড়ানো DMK,
/// recovery code গুলোর মোড়ক আর Used চিহ্ন। Channel এ রাখা নিরাপদ,
/// খুলতে passphrase বা code লাগে। শূন্য PC থেকে এটাই প্রথম দরকার।
#[derive(Clone, Debug)]
pub struct VaultDescriptor {
    pub drive_id: DriveId,
    pub passphrase_wrapped: WrappedKey,
    pub recovery: RecoveryCodeSet,
    /// DMK দিয়ে মোড়ানো drive_id। Keyring session থেকে পাওয়া
    /// DMK আসল কিনা যাচাইয়ে লাগে: নষ্ট/বদলানো session secret
    /// দিয়ে খালি drive খুলে তার ওপর snapshot বসানো যাবে না।
    /// পুরনো descriptor এ নেই, unlock এর পর যোগ হয়ে যায়।
    pub verifier: Option<([u8; 24], Vec<u8>)>,
    /// প্রতিবার বদলে বাড়ে। পুরনো descriptor আবার post করে
    /// (replay) পুরনো passphrase/code ফিরিয়ে আনা ঠেকাতে:
    /// বাছাই generation ধরে, message id ধরে নয়।
    pub generation: u64,
    /// DMK দিয়ে মোড়ানো metadata hash: generation, Used চিহ্ন,
    /// wrapped key, verifier সব বাঁধা। Channel এ লিখতে পারা
    /// কেউ generation বাড়িয়ে বা Used উল্টে descriptor বসালে
    /// unlock এর সময় MAC মিলবে না, ওই copy বাদ যাবে। পুরনো
    /// descriptor এ নেই।
    pub mac: Option<([u8; 24], Vec<u8>)>,
}

const DESCRIPTOR_VERIFIER_AAD: &[u8] = b"telegram-drive/descriptor-verifier/v1";
const DESCRIPTOR_MAC_AAD: &[u8] = b"telegram-drive/descriptor-mac/v1";

fn write_wrapped(out: &mut Vec<u8>, w: &WrappedKey) {
    out.extend_from_slice(&w.salt);
    out.extend_from_slice(&w.nonce);
    out.extend_from_slice(&w.kdf.memory_kib.to_be_bytes());
    out.extend_from_slice(&w.kdf.iterations.to_be_bytes());
    out.extend_from_slice(&w.kdf.parallelism.to_be_bytes());
    out.extend_from_slice(&(w.ciphertext.len() as u32).to_be_bytes());
    out.extend_from_slice(&w.ciphertext);
}

fn take<'a>(data: &'a [u8], off: &mut usize, n: usize) -> Result<&'a [u8]> {
    let end = off
        .checked_add(n)
        .ok_or_else(|| state_err("descriptor নষ্ট"))?;
    let slice = data
        .get(*off..end)
        .ok_or_else(|| state_err("descriptor নষ্ট"))?;
    *off = end;
    Ok(slice)
}

fn read_wrapped(data: &[u8], off: &mut usize) -> Result<WrappedKey> {
    let salt: [u8; 16] = take(data, off, 16)?.try_into().unwrap();
    let nonce: [u8; 24] = take(data, off, 24)?.try_into().unwrap();
    let u32_at = |data: &[u8], off: &mut usize| -> Result<u32> {
        Ok(u32::from_be_bytes(take(data, off, 4)?.try_into().unwrap()))
    };
    let kdf = KdfParams {
        memory_kib: u32_at(data, off)?,
        iterations: u32_at(data, off)?,
        parallelism: u32_at(data, off)?,
    };
    kdf.validate().map_err(|_| state_err("descriptor নষ্ট"))?;
    let len = u32_at(data, off)? as usize;
    if len != 48 {
        return Err(state_err("descriptor নষ্ট"));
    }
    let ciphertext = take(data, off, len)?.to_vec();
    Ok(WrappedKey {
        salt,
        nonce,
        ciphertext,
        kdf,
    })
}

impl VaultDescriptor {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_body();
        match &self.mac {
            Some((nonce, ct)) => {
                out.push(1);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
                out.extend_from_slice(ct);
            }
            None => out.push(0),
        }
        out
    }

    fn encode_body(&self) -> Vec<u8> {
        let mut out = DESCRIPTOR_MAGIC.to_vec();
        out.extend_from_slice(&self.drive_id);
        write_wrapped(&mut out, &self.passphrase_wrapped);
        out.extend_from_slice(&(self.recovery.entries.len() as u32).to_be_bytes());
        for entry in &self.recovery.entries {
            out.push(u8::from(entry.used));
            write_wrapped(&mut out, &entry.wrapped);
        }
        match &self.verifier {
            Some((nonce, ct)) => {
                out.push(1);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
                out.extend_from_slice(ct);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.generation.to_be_bytes());
        out
    }

    /// Verifier না থাকলে বসানো, থাকলে যেমন আছে।
    pub fn ensure_verifier(&mut self, dmk: &MasterKey) {
        if self.verifier.is_none() {
            self.verifier = Some(seal_with_master_key(
                dmk,
                DESCRIPTOR_VERIFIER_AAD,
                &self.drive_id,
            ));
        }
    }

    /// Metadata বদলের পর MAC নতুন করে বসানো। Generation
    /// বাড়ানোর পরেই ডাকতে হবে, নইলে MAC পুরনো generation
    /// ধরে থাকবে আর নিজের descriptor ই বাতিল হবে।
    pub fn seal_metadata(&mut self, dmk: &MasterKey) {
        self.ensure_verifier(dmk);
        let hash = blake3::hash(&self.encode_body());
        self.mac = Some(seal_with_master_key(
            dmk,
            DESCRIPTOR_MAC_AAD,
            hash.as_bytes(),
        ));
    }

    /// MAC যাচাই: generation/Used/wrapped/verifier একটাও
    /// বদলালে মিলবে না। MAC না থাকলে (পুরনো descriptor)
    /// false, যাচাই হয়নি বলে ধরা হয়।
    pub fn verify_metadata(&self, dmk: &MasterKey) -> bool {
        match &self.mac {
            None => false,
            Some((nonce, ct)) => open_with_master_key(dmk, DESCRIPTOR_MAC_AAD, nonce, ct)
                .is_ok_and(|plain| plain == blake3::hash(&self.encode_body()).as_bytes()),
        }
    }

    /// এই DMK এই descriptor এরই কিনা। Verifier না থাকলে
    /// false: যাচাই ছাড়া সত্যি বলা যাবে না। পুরনো descriptor
    /// passphrase/code খুলে যাচাই হয়, তারপর MAC বসে যায়।
    pub fn verify_dmk(&self, dmk: &MasterKey) -> bool {
        match &self.verifier {
            None => false,
            Some((nonce, ct)) => open_with_master_key(dmk, DESCRIPTOR_VERIFIER_AAD, nonce, ct)
                .is_ok_and(|plain| plain == self.drive_id),
        }
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        if !data.starts_with(DESCRIPTOR_MAGIC) {
            return Err(state_err("vault descriptor নয়"));
        }
        let mut off = DESCRIPTOR_MAGIC.len();
        let drive_id: DriveId = data
            .get(off..off + 16)
            .ok_or_else(|| state_err("descriptor নষ্ট"))?
            .try_into()
            .unwrap();
        off += 16;
        let passphrase_wrapped = read_wrapped(data, &mut off)?;
        let count = u32::from_be_bytes(
            data.get(off..off + 4)
                .ok_or_else(|| state_err("descriptor নষ্ট"))?
                .try_into()
                .unwrap(),
        ) as usize;
        off += 4;
        if count > 64 {
            return Err(state_err("descriptor নষ্ট"));
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let used_byte = *data.get(off).ok_or_else(|| state_err("descriptor নষ্ট"))?;
            if used_byte > 1 {
                return Err(state_err("descriptor নষ্ট"));
            }
            off += 1;
            let wrapped = read_wrapped(data, &mut off)?;
            entries.push(RecoveryEntry {
                wrapped,
                used: used_byte == 1,
            });
        }
        // Verifier অংশ: পুরনো descriptor এ থাকেই না।
        let verifier = match data.get(off) {
            None => None,
            Some(0) => {
                off += 1;
                None
            }
            Some(1) => {
                off += 1;
                let nonce: [u8; 24] = take(data, &mut off, 24)?.try_into().unwrap();
                let len = u32::from_be_bytes(take(data, &mut off, 4)?.try_into().unwrap()) as usize;
                if len > 1024 {
                    return Err(state_err("descriptor নষ্ট"));
                }
                Some((nonce, take(data, &mut off, len)?.to_vec()))
            }
            Some(_) => return Err(state_err("descriptor নষ্ট")),
        };
        // Generation: পুরনো descriptor এ নেই (0)।
        let generation = if off == data.len() {
            0
        } else {
            u64::from_be_bytes(take(data, &mut off, 8)?.try_into().unwrap())
        };
        // MAC: generation এর পরের অংশ, পুরনো descriptor এ নেই।
        let mac = match data.get(off) {
            None => None,
            Some(0) => {
                off += 1;
                None
            }
            Some(1) => {
                off += 1;
                let nonce: [u8; 24] = take(data, &mut off, 24)?.try_into().unwrap();
                let len = u32::from_be_bytes(take(data, &mut off, 4)?.try_into().unwrap()) as usize;
                if len > 1024 {
                    return Err(state_err("descriptor নষ্ট"));
                }
                Some((nonce, take(data, &mut off, len)?.to_vec()))
            }
            Some(_) => return Err(state_err("descriptor নষ্ট")),
        };
        if off != data.len() {
            return Err(state_err("descriptor নষ্ট"));
        }
        Ok(Self {
            drive_id,
            passphrase_wrapped,
            recovery: RecoveryCodeSet { entries },
            verifier,
            generation,
            mac,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetupState {
    NeedsLogin,
    NeedsCode,
    NeedsPassword,
    NeedsChannel,
    /// Passphrase বসাতে হবে। existing হলে channel এ আগের vault
    /// আছে, passphrase দিয়ে খুলতে হবে, নতুন বানানো নয়।
    NeedsPassphrase {
        existing: bool,
    },
    /// Code গুলো দেখানো হচ্ছে, লিখে মিলিয়ে নিলে Ready।
    ShowingRecoveryCodes,
    Locked,
    Ready,
}

struct PendingPart {
    meta: PartMeta,
    caption: String,
    /// Encrypted part এর অস্থায়ী file। Part RAM এ থাকে না,
    /// 512MiB part ও নয়, পুরো file তো নয়ই।
    path: PathBuf,
}

struct PendingUpload {
    entry: FileEntry,
    parts: Vec<PendingPart>,
    addresses: Vec<(u32, i64)>,
    spool_dir: PathBuf,
    /// Replace হলে যেই রূপের ওপর ভিত্তি করে লেখা: (content
    /// hash, revision)। Finalize এ অন্য কেউ content বদলে
    /// থাকলে চুপচাপ overwrite নয়, শুধু rename/move হলে
    /// সেটা বাঁচিয়ে নতুন version বসবে।
    base: Option<([u8; 32], u64)>,
}

impl PendingUpload {
    fn cleanup_spool(&self) {
        for part in &self.parts {
            let _ = std::fs::remove_file(&part.path);
        }
        let _ = std::fs::remove_dir(&self.spool_dir);
    }
}

#[derive(Clone, Copy, Default)]
struct KnownHead {
    snapshot_sequence: u64,
    snapshot_hash: [u8; 32],
    descriptor_generation: u64,
}

pub struct Engine<T: ChannelTransport> {
    pub transport: Arc<Mutex<T>>,
    pub state: SetupState,
    pub settings: Settings,
    pub account_name: Option<String>,
    pub channel: Option<ChannelRef>,
    /// Existing channel বাছার আসল তালিকা, UI এখান থেকে দেখায়।
    pub available_channels: Vec<ChannelRef>,
    /// Logo বসাতে ব্যর্থ হলে কারণ, channel কাজ আটকায় না।
    pub channel_photo_error: Option<String>,
    pub admins: Vec<AdminRef>,
    pub devices: DeviceRegistry,
    pub selected_device: Option<[u8; 16]>,
    pub activity_filter: ActivityFilter,
    pub activity_month_offset: i32,
    pub activity_selected_day: Option<u32>,
    pub session_error: Option<String>,
    /// Lock এর সময় keyring session মোছা ব্যর্থ হলে session
    /// দিয়ে আবার খোলা এই চলতি অবস্থায় বন্ধ, passphrase লাগবে।
    session_clear_failed: bool,
    session_store: Box<dyn SessionStore>,
    pub index: DriveIndex,
    pub queue: UploadQueue,
    pub log: Vec<LogEntry>,
    descriptor: Option<VaultDescriptor>,
    /// Channel এর সব descriptor copy, generation অনুযায়ী
    /// সাজানো। সবচেয়ে নতুনটা ভুয়া/বদলানো (MAC মেলে না) হলে
    /// পরের আসলটা দিয়ে unlock হবে, ভুয়া generation দিয়ে
    /// আসলটা আটকানো যাবে না।
    descriptor_candidates: Vec<VaultDescriptor>,
    dmk: Option<MasterKey>,
    /// Zeroizing: lock/reset এ drop হলেই memory মুছে যায় (H5)।
    passphrase_memory: Option<zeroize::Zeroizing<String>>,
    /// Recovery code দিয়ে ঢোকা হয়েছে, নতুন passphrase
    /// বসানোর পথ খোলা আছে (M3)।
    unlocked_via_recovery: bool,
    pending_codes: Vec<String>,
    pending: HashMap<u64, PendingUpload>,
    /// DMK দিয়ে মোড়ানো pending upload, unlock এর আগে খোলা যায় না।
    pending_sealed: Option<Vec<u8>>,
    device_id: [u8; 16],
    kdf: KdfParams,
    part_size: u64,
    snapshot_sequence: u64,
    snapshot_hash: [u8; 32],
    /// এই PC তে আগে দেখা সবচেয়ে নতুন snapshot। Channel থেকে
    /// নতুন snapshot মুছে পুরনোটা ফিরিয়ে আনলে (rollback)
    /// sequence পিছিয়ে যাওয়া ধরা পড়বে, লেখা বন্ধ থাকবে।
    known_snapshot_sequence: u64,
    known_snapshot_hash: [u8; 32],
    /// এই PC তে আগে দেখা সবচেয়ে নতুন আসল descriptor
    /// generation। Channel থেকে নতুন descriptor মুছে পুরনোটা
    /// ফিরিয়ে আনলে (rollback) পুরনো passphrase/code আবার
    /// জীবন্ত হবে না, unlock আটকাবে।
    known_descriptor_generation: u64,
    /// Drive অনুযায়ী মনে রাখা snapshot/descriptor মাথা।
    /// Channel বদলালে আগের drive এর চিহ্ন মুছে যাবে না,
    /// ফিরে এলে rollback আবার ধরা পড়বে। Local state এ থাকে।
    known_heads: HashMap<[u8; 16], KnownHead>,
    /// DeviceSeen/DeviceRejoined journal ব্যর্থ হলে আবার
    /// চেষ্টা বাকি আছে, sync এর সময় আবার যাবে।
    device_journal_pending: bool,
    snapshot_created_unix: Option<i64>,
    /// আগের version গুলো, journal ইতিহাস থেকে তৈরি হয়।
    pub versions: VersionStore,
    /// FilePurgeStarted গেছে কিন্তু FilePurged এখনো যায়নি এমন
    /// file: part মোছা মাঝপথে আটকেছে। পরের purge এ শেষ হবে।
    pending_purges: std::collections::BTreeMap<FileId, u64>,
    /// Journal/snapshot পড়া না গেলে index অসম্পূর্ণ: লেখা বন্ধ,
    /// নইলে অসম্পূর্ণ তালিকা snapshot হয়ে আসলটা ঢেকে দিত।
    index_incomplete: bool,
    /// Incomplete শুধু journal gap এর জন্য: owner মেনে নিলে
    /// snapshot বসিয়ে repair করা যাবে, অন্য কারণ থাকলে নয়।
    journal_gap_only: bool,
    /// Descriptor scan cap এ কাটা পড়েছে: unlock ব্যর্থ হলে
    /// "passphrase ভুল" নয়, আসলটা scan এর বাইরে থাকতে পারে।
    descriptor_scan_truncated: bool,
    scan_journal_incomplete: bool,
    /// Journal এ FilePurged হয়ে যাওয়া file। Caption rebuild এ
    /// পড়ে থাকা orphan part থেকে file ফিরে এলেও তালিকায়
    /// উঠবে না, purge শেষ মানেই শেষ।
    purged_file_ids: std::collections::BTreeSet<FileId>,
    /// অস্থায়ী cache folder, main বসায়। না থাকলে cache হয় না।
    pub cache_dir: Option<PathBuf>,
    /// Upload এর encrypted part অস্থায়ীভাবে যেখানে থাকে।
    /// না বসালে state dir এর ভিতরে।
    pub spool_dir: Option<PathBuf>,
    pub last_error: Option<String>,
    /// Mount (Explorer/FUSE) দিয়ে শেষ কাজের সময়। Lock timeout
    /// শুধু UI ছোঁয়া দেখলে drive ব্যবহারের মাঝপথেই lock হয়ে
    /// flush আটকে যেত, তাই mount এর কাজও activity।
    pub mount_activity_unix: i64,
}

fn random_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).expect("OS random source unavailable");
    id
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Upload এর প্রস্তুত ধাপ: engine lock ছেড়ে শুধু transport
/// lock ধরে part পাঠানো যায়, বড় part এর সময় UI/mount
/// আটকায় না। ফলাফল commit_upload দিয়ে ফেরত আসে।
pub struct PreparedUpload {
    pub job_id: u64,
    pub part_index: u32,
    pub channel_id: i64,
    pub opaque_name: String,
    pub path: PathBuf,
    pub caption: String,
}

pub enum QueueStep {
    /// আর কাজ নেই।
    Idle,
    /// এক ধাপ এগিয়েছে, আবার ডাকলে পরেরটা।
    Progressed,
    /// এই part টা পাঠাতে হবে, তারপর commit।
    Upload(PreparedUpload),
}

impl<T: ChannelTransport> Engine<T> {
    pub fn new(transport: T, settings: Settings) -> Self {
        Self::with_transport_handle(Arc::new(Mutex::new(transport)), settings)
    }

    /// আগের engine এর transport handle দিয়েই নতুন engine
    /// (একই session/channel অবস্থা ভাগ করে)।
    pub fn with_transport_handle(transport: Arc<Mutex<T>>, settings: Settings) -> Self {
        Self {
            transport,
            state: SetupState::NeedsLogin,
            settings,
            account_name: None,
            channel: None,
            available_channels: Vec::new(),
            channel_photo_error: None,
            admins: Vec::new(),
            devices: DeviceRegistry::new(),
            selected_device: None,
            activity_filter: ActivityFilter::All,
            activity_month_offset: 0,
            activity_selected_day: None,
            session_error: None,
            session_clear_failed: false,
            session_store: Box::new(MemorySessionStore::default()),
            index: DriveIndex::new(),
            queue: UploadQueue::new(),
            log: Vec::new(),
            descriptor: None,
            descriptor_candidates: Vec::new(),
            dmk: None,
            passphrase_memory: None,
            unlocked_via_recovery: false,
            pending_codes: Vec::new(),
            pending: HashMap::new(),
            pending_sealed: None,
            device_id: random_id(),
            kdf: KdfParams::default(),
            part_size: DEFAULT_PART_SIZE,
            snapshot_sequence: 0,
            snapshot_hash: [0u8; 32],
            known_snapshot_sequence: 0,
            known_snapshot_hash: [0u8; 32],
            known_descriptor_generation: 0,
            known_heads: HashMap::new(),
            device_journal_pending: false,
            snapshot_created_unix: None,
            versions: VersionStore::new(),
            pending_purges: Default::default(),
            index_incomplete: false,
            journal_gap_only: false,
            descriptor_scan_truncated: false,
            scan_journal_incomplete: false,
            purged_file_ids: Default::default(),
            cache_dir: None,
            spool_dir: None,
            last_error: None,
            mount_activity_unix: 0,
        }
    }

    /// Test এর জন্য দুর্বল KDF আর ছোট part, আসল app এ default।
    pub fn with_test_params(mut self) -> Self {
        self.kdf = KdfParams {
            memory_kib: 8 * 1024,
            iterations: 1,
            parallelism: 1,
        };
        self.part_size = 64 * 1024;
        self
    }

    pub fn with_session_store(mut self, store: Box<dyn SessionStore>) -> Self {
        self.session_store = store;
        self
    }

    /// Transport এর lock। Upload এর বড় part পাঠানোর সময়
    /// engine lock ছেড়ে শুধু এই lock ধরা হয়, UI/mount
    /// আটকায় না। Transport দরকার এমন কাজ তখন অপেক্ষা করবে।
    pub fn transport(&self) -> MutexGuard<'_, T> {
        self.transport.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn transport_handle(&self) -> Arc<Mutex<T>> {
        self.transport.clone()
    }

    pub fn device_id(&self) -> [u8; 16] {
        self.device_id
    }

    pub fn is_unlocked(&self) -> bool {
        self.dmk.is_some() && self.state == SetupState::Ready
    }

    fn spool_root(&self) -> PathBuf {
        self.spool_dir
            .clone()
            .unwrap_or_else(|| state_dir().join("pending-spool"))
    }

    fn require_unlocked(&self) -> Result<&MasterKey> {
        if !self.is_unlocked() {
            return Err(EngineError::Locked("drive locked বা setup শেষ হয়নি".into()));
        }
        Ok(self.dmk.as_ref().unwrap())
    }

    // ---- Login ধাপ ----

    pub fn check_authorized(&mut self) -> Result<bool> {
        let ok = self.transport().is_authorized()?;
        if ok && self.state == SetupState::NeedsLogin {
            self.state = SetupState::NeedsChannel;
        }
        Ok(ok)
    }

    pub fn login_phone(&mut self, phone: &str) -> Result<LoginStep> {
        // Session আগেই থাকলে আবার code চাওয়া নয়।
        if self.transport().is_authorized().unwrap_or(false) {
            self.state = SetupState::NeedsChannel;
            return Ok(LoginStep::Authorized {
                name: self.account_name.clone().unwrap_or_default(),
            });
        }
        if phone.trim().is_empty() {
            return Err(state_err("phone নম্বর দিতে হবে"));
        }
        let step = self.transport().request_code(phone.trim())?;
        self.apply_login_step(&step);
        Ok(step)
    }

    pub fn login_code(&mut self, code: &str) -> Result<LoginStep> {
        let step = self.transport().submit_code(code.trim())?;
        self.apply_login_step(&step);
        Ok(step)
    }

    pub fn login_password(&mut self, password: &str) -> Result<LoginStep> {
        let step = self.transport().submit_password(password)?;
        self.apply_login_step(&step);
        Ok(step)
    }

    fn apply_login_step(&mut self, step: &LoginStep) {
        match step {
            LoginStep::Authorized { name } => {
                self.account_name = Some(name.clone());
                self.state = SetupState::NeedsChannel;
            }
            LoginStep::NeedsCode => self.state = SetupState::NeedsCode,
            LoginStep::NeedsPassword { .. } => self.state = SetupState::NeedsPassword,
        }
    }

    // ---- Channel বাছা ----

    /// অন্য drive এ গেলে আগের drive এর অবস্থা ফেলে দেওয়া।
    /// নইলে পুরনো index/queue/device নতুন drive এ গুলিয়ে যেত,
    /// snapshot এর sequence/hash ও আগের drive এর থেকে যেত।
    fn reset_drive_state(&mut self) {
        self.remember_known_head();
        self.index = DriveIndex::new();
        self.queue = UploadQueue::new();
        self.log.clear();
        self.descriptor = None;
        self.descriptor_candidates.clear();
        self.dmk = None;
        self.passphrase_memory = None;
        self.unlocked_via_recovery = false;
        self.pending_codes.clear();
        for pending in self.pending.values() {
            pending.cleanup_spool();
        }
        self.pending.clear();
        self.pending_sealed = None;
        self.devices = DeviceRegistry::new();
        self.selected_device = None;
        self.admins.clear();
        self.snapshot_sequence = 0;
        self.snapshot_hash = [0u8; 32];
        self.known_snapshot_sequence = 0;
        self.known_snapshot_hash = [0u8; 32];
        self.known_descriptor_generation = 0;
        self.snapshot_created_unix = None;
        self.versions = VersionStore::new();
        self.pending_purges.clear();
        self.purged_file_ids.clear();
        self.last_error = None;
    }

    /// Unlock চেষ্টার descriptor তালিকা: candidates থাকলে
    /// সেটাই, নইলে হাতে থাকা একটা।
    fn descriptor_candidate_list(&self) -> Vec<VaultDescriptor> {
        if !self.descriptor_candidates.is_empty() {
            return self.descriptor_candidates.clone();
        }
        self.descriptor.clone().into_iter().collect()
    }

    /// Channel scan থেকে descriptor candidate সব: descriptor
    /// message আর snapshot header এর anchor copy দুটোই।
    /// শুধু descriptor message দেখলে নতুনটা মুছে/ভুয়া বসিয়ে
    /// পুরনো passphrase ফেরানো বা আসলটা আড়াল করা যেত;
    /// snapshot এর ভিতরের copy তখনো আসল generation টা ধরে
    /// রাখে। Ranking unauthenticated generation দিয়ে নয়:
    /// এই PC তে আগে আসল বলে জানা drive_id থাকলে শুধু সেই
    /// drive এর candidate, ভুয়া অন্য drive বাদ। বাকি যাচাই
    /// unlock এ MAC দিয়ে, generation শুধু আসলদের মধ্যে।
    fn collect_descriptor_candidates(
        &self,
        messages: &[ScannedMessage],
    ) -> Vec<(u64, i64, VaultDescriptor)> {
        let mut candidates: Vec<(u64, i64, VaultDescriptor)> = Vec::new();
        for m in messages {
            let descriptor = if m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor") {
                m.document
                    .as_deref()
                    .and_then(|b| VaultDescriptor::decode(b).ok())
            } else if m.caption == format!("{RECORD_CAPTION_PREFIX}snapshot") {
                m.document
                    .as_deref()
                    .and_then(extract_snapshot_descriptor)
                    .and_then(|d| VaultDescriptor::decode(&d).ok())
            } else {
                None
            };
            if let Some(d) = descriptor {
                candidates.push((d.generation, m.message_id, d));
            }
        }
        if candidates
            .iter()
            .any(|(_, _, d)| self.known_heads.contains_key(&d.drive_id))
        {
            candidates.retain(|(_, _, d)| self.known_heads.contains_key(&d.drive_id));
        }
        candidates.sort_by_key(|(generation, message_id, _)| {
            (
                std::cmp::Reverse(*generation),
                std::cmp::Reverse(*message_id),
            )
        });
        let mut seen: Vec<Vec<u8>> = Vec::new();
        candidates.retain(|(_, _, d)| {
            // MAC nonce আলাদা হলেও একই descriptor copy একটাই:
            // encode এ MAC থাকলে dedup ফাঁকি দিয়ে candidate
            // তালিকা ভরানো যেত।
            let mut bare = d.clone();
            bare.mac = None;
            let encoded = bare.encode();
            if seen.contains(&encoded) {
                false
            } else {
                seen.push(encoded);
                true
            }
        });
        candidates
    }

    /// বর্তমান drive এর মনে রাখা মাথা map এ তোলা। শুধু
    /// এগিয়ে যায়, পিছিয়ে নয়: rollback অবস্থায় save হলেও
    /// আগের নতুন চিহ্ন মুছবে না।
    fn remember_known_head(&mut self) {
        let Some(descriptor) = &self.descriptor else {
            return;
        };
        let drive_id = descriptor.drive_id;
        let sequence = self.known_snapshot_sequence.max(self.snapshot_sequence);
        let hash = if self.snapshot_sequence >= self.known_snapshot_sequence
            && self.snapshot_sequence > 0
        {
            self.snapshot_hash
        } else {
            self.known_snapshot_hash
        };
        let generation = self.known_descriptor_generation;
        let head = self.known_heads.entry(drive_id).or_default();
        if sequence > head.snapshot_sequence {
            head.snapshot_sequence = sequence;
            head.snapshot_hash = hash;
        } else if sequence == head.snapshot_sequence
            && sequence > 0
            && head.snapshot_hash == [0u8; 32]
        {
            head.snapshot_hash = hash;
        }
        head.descriptor_generation = head.descriptor_generation.max(generation);
    }

    /// Drive বাছার পর ওই drive এর মনে রাখা মাথা ফিরিয়ে আনা।
    /// পুরনো format এর চিহ্নে drive পরিচয় ছিল না, সেটা
    /// শূন্য পরিচয়ে থাকে আর প্রথম drive এই প্রযোজ্য হয়।
    fn apply_known_head(&mut self, drive_id: [u8; 16]) {
        self.apply_known_head_inner(drive_id, true);
    }

    fn apply_known_head_inner(&mut self, drive_id: [u8; 16], allow_legacy: bool) {
        if allow_legacy && !self.known_heads.contains_key(&drive_id) {
            if let Some(legacy) = self.known_heads.remove(&[0u8; 16]) {
                self.known_heads.insert(drive_id, legacy);
            }
        }
        let head = self.known_heads.get(&drive_id).copied().unwrap_or_default();
        self.known_snapshot_sequence = head.snapshot_sequence;
        self.known_snapshot_hash = head.snapshot_hash;
        self.known_descriptor_generation = head.descriptor_generation;
    }

    /// Legacy head শুধু MAC মেলা আসল drive এই যাবে। Channel
    /// এ ভুয়া বেশি generation এর descriptor থাকলে প্রথম
    /// candidate ধরে legacy চিহ্ন ভুয়া drive এ চলে যেত, আসল
    /// drive snapshot rollback যাচাই হারাত।
    fn claim_legacy_head(&mut self, drive_id: [u8; 16]) {
        self.apply_known_head_inner(drive_id, true);
    }

    /// আসল (MAC মেলা) descriptor দেখা গেছে: generation মনে
    /// রাখা, যাতে পরে নতুনটা মুছে পুরনোটা ফেরালে ধরা পড়ে।
    fn note_authentic_descriptor(&mut self, descriptor: &VaultDescriptor) {
        self.known_descriptor_generation =
            self.known_descriptor_generation.max(descriptor.generation);
        let head = self.known_heads.entry(descriptor.drive_id).or_default();
        head.descriptor_generation = head.descriptor_generation.max(descriptor.generation);
    }

    /// এই drive এ আগে এর চেয়ে নতুন descriptor দেখা গেছে কিনা।
    fn descriptor_rolled_back(&self, descriptor: &VaultDescriptor) -> bool {
        let known = self
            .known_heads
            .get(&descriptor.drive_id)
            .map(|h| h.descriptor_generation)
            .unwrap_or(0)
            .max(
                if self
                    .descriptor
                    .as_ref()
                    .is_some_and(|d| d.drive_id == descriptor.drive_id)
                {
                    self.known_descriptor_generation
                } else {
                    0
                },
            );
        descriptor.generation < known
    }

    pub fn create_channel(&mut self, title: &str) -> Result<ChannelRef> {
        let channel = self.transport().create_private_channel(title)?;
        // নতুন channel এ app এর logo default ছবি। ব্যর্থ হলে
        // channel তৈরি আটকায় না, কারণটা রেখে দেওয়া হয়।
        let photo_error = self
            .transport()
            .set_channel_photo(channel.id, CHANNEL_LOGO_PNG)
            .err()
            .map(|e| e.to_string());
        self.channel_photo_error = photo_error;
        self.reset_drive_state();
        self.channel = Some(channel.clone());
        self.state = SetupState::NeedsPassphrase { existing: false };
        Ok(channel)
    }

    pub fn list_channels(&mut self) -> Result<Vec<ChannelRef>> {
        let channels = self.transport().list_channels()?;
        self.available_channels = channels.clone();
        Ok(channels)
    }

    /// তালিকার index ধরে বাছা, UI তে ব্যবহারকারী যেটা ছুঁয়েছে।
    pub fn choose_channel_at(&mut self, index: usize) -> Result<bool> {
        let channel = self
            .available_channels
            .get(index)
            .cloned()
            .ok_or_else(|| state_err("ওই channel তালিকায় নেই"))?;
        self.choose_existing_channel(channel)
    }

    /// Existing channel এ user হ্যাঁ বললে logo বসানো। না বললে
    /// এই method ডাকাই হয় না, channel এর নিজের ছবি থাকে।
    pub fn apply_channel_logo(&mut self) -> Result<()> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        self.transport()
            .set_channel_photo(channel.id, CHANNEL_LOGO_PNG)?;
        self.channel_photo_error = None;
        Ok(())
    }

    // ---- Admin ----

    pub fn refresh_admins(&mut self) -> Result<Vec<AdminRef>> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let admins = self.transport().list_admins(channel.id)?;
        self.admins = admins;
        Ok(self.admins.clone())
    }

    pub fn add_admin(&mut self, username: &str, preset: AdminPreset) -> Result<()> {
        // Admin যোগ মালিকের কাজ: folder সীমাবদ্ধ/read-only
        // device নিজের account কে admin বানিয়ে সীমা এড়াতে
        // পারবে না। Lock অবস্থায়ও নয়।
        self.require_unlocked()?;
        self.authorize_owner_self()?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        // শুধু একটা leading @ চলবে। "@@user" বা ভিতরে ফাঁক
        // থাকা নাম trim করে ঠিক বানানো হবে না, বাতিল হবে।
        let username = username.trim();
        let username = username.strip_prefix('@').unwrap_or(username);
        if username.is_empty()
            || username.starts_with('@')
            || username.chars().any(|c| c.is_whitespace())
        {
            return Err(state_err("admin এর username দিতে হবে"));
        }
        self.transport().add_admin(channel.id, username, preset)?;
        let _ = self.refresh_admins();
        Ok(())
    }

    // ---- Session (keyring) আর device ----

    fn register_self_device(&mut self, now: i64, via_passphrase: bool) {
        let name = std::env::var("COMPUTERNAME")
            .ok()
            .filter(|n| !n.trim().is_empty())
            .or_else(|| {
                std::fs::read_to_string("/etc/hostname")
                    .ok()
                    .map(|n| n.trim().to_string())
                    .filter(|n| !n.is_empty())
            })
            .unwrap_or_else(|| "This device".to_string());
        if via_passphrase {
            self.devices.allow_rejoin(&self.device_id);
        }
        let is_new = self.devices.register(self.device_id, name.clone(), now);
        // Revoked অবস্থা থেকে শুধু passphrase দিয়ে ঢুকলেই আবার
        // সক্রিয়। Keyring session দিয়ে ঢুকলে নয়, নইলে revoke
        // করেও session থাকা device নিজে নিজে ফিরে আসত।
        // Blocked হলে হবে না, আগে unblock লাগবে।
        let reactivated = via_passphrase && self.devices.reactivate(&self.device_id, now);
        if self.selected_device.is_none() {
            self.selected_device = Some(self.device_id);
        }
        // নতুন device বা ফিরে আসা device এর খবর journal দিয়ে
        // অন্য device গুলোতে যাবে। Blocked হলে খবর নয়, আটকানোই
        // শেষ কথা, unlock এর পরের যাচাইয়ে ধরা পড়বে।
        let blocked = self
            .devices
            .devices
            .get(&self.device_id)
            .map(|d| d.state == DeviceState::Blocked)
            .unwrap_or(false);
        // Paused device journal এ কিছু লিখবে না, DeviceSeen ও
        // নয়: pause মানে metadata লেখাও বন্ধ। Resume হলে
        // pending খবরটা তখন যাবে।
        let paused = self
            .devices
            .devices
            .get(&self.device_id)
            .map(|d| d.state == DeviceState::Paused)
            .unwrap_or(false);
        if paused && (is_new || reactivated || self.device_journal_pending) {
            self.device_journal_pending = true;
        }
        if (is_new || reactivated || self.device_journal_pending)
            && !blocked
            && !paused
            && self.state == SetupState::Ready
            && self.channel.is_some()
            && self.descriptor.is_some()
        {
            // ফিরে আসা (reactivated) হলে DeviceRejoined, শুধু
            // সেটাই অন্য device এ revoke/remove তুলবে। নতুন
            // device হলে DeviceSeen, ওটা revoke উল্টায় না (H6)।
            let record = if reactivated {
                JournalRecord::DeviceRejoined {
                    id: self.device_id,
                    name,
                    at_unix: now,
                }
            } else {
                JournalRecord::DeviceSeen {
                    id: self.device_id,
                    name,
                    at_unix: now,
                }
            };
            match self.journal(record, now) {
                Ok(()) => self.device_journal_pending = false,
                Err(e) => {
                    // চুপচাপ ফেলা নয়: অন্য device এই device কে
                    // চিনবে না, পরের sync এ আবার চেষ্টা হবে।
                    self.device_journal_pending = true;
                    self.last_error =
                        Some(format!("device এর খবর channel এ যায়নি, আবার চেষ্টা হবে: {e}"));
                }
            }
        } else if (is_new || reactivated) && !blocked {
            // এখনো Ready নয় (recovery unlock এর মাঝপথ):
            // journal পরে যাবে, Ready হলে আবার register হবে।
            self.device_journal_pending = true;
        }
    }

    /// নিজের device blocked হলে drive খুলবে না, passphrase দিলেও
    /// নয়। Unlock এর শেষে এটা যাচাই হয়।
    fn ensure_self_not_blocked(&mut self) -> Result<()> {
        let blocked = self
            .devices
            .devices
            .get(&self.device_id)
            .map(|d| d.state == DeviceState::Blocked)
            .unwrap_or(false);
        if blocked {
            self.dmk = None;
            self.passphrase_memory = None;
            self.unlocked_via_recovery = false;
            self.state = SetupState::Locked;
            return Err(state_err(
                "এই device block করা আছে, অন্য device থেকে unblock করতে হবে",
            ));
        }
        Ok(())
    }

    /// Channel থেকে আবার পড়া: index, version ইতিহাস, device
    /// তালিকা। অন্য device এর revoke/block এখানেই কার্যকর হয়,
    /// নিজের device আটকালে drive lock হয়ে যাবে।
    pub fn sync_from_channel(&mut self) -> Result<bool> {
        if self.dmk.is_none() || self.channel.is_none() {
            return Err(state_err("আগে unlock করতে হবে"));
        }
        self.load_index_from_channel()?;
        match self.devices.devices.get(&self.device_id) {
            Some(d) if d.state == DeviceState::Blocked => {
                self.lock();
                Err(state_err("এই device block করা হয়েছে, drive lock"))
            }
            Some(d) if d.state == DeviceState::Revoked => {
                self.lock();
                Err(state_err(
                    "এই device এর session বাতিল হয়েছে, passphrase দিয়ে আবার ঢুকুন",
                ))
            }
            None if self.devices.removed.contains(&self.device_id) => {
                self.lock();
                Err(state_err("এই device তালিকা থেকে সরানো হয়েছে, drive lock"))
            }
            _ if self.device_journal_pending => {
                self.register_self_device(now_unix(), false);
                Ok(true)
            }
            None => {
                // তালিকায় নেই মানেই সরানো নয়: DeviceSeen
                // journal হারালে/পড়া না গেলে নিজের device
                // অনুপস্থিত থাকতে পারে। সরানোদের তালিকায়
                // থাকলেই শুধু lock, নইলে আবার নথিভুক্ত।
                self.register_self_device(now_unix(), false);
                Ok(true)
            }
            _ => Ok(true),
        }
    }

    pub(crate) fn authorize_self(
        &self,
        action: DeviceAction,
        folder: Option<&FolderId>,
        now: i64,
    ) -> Result<()> {
        self.authorize_self_transfer(action, folder, now, 0)
    }

    pub(crate) fn authorize_self_transfer(
        &self,
        action: DeviceAction,
        folder: Option<&FolderId>,
        now: i64,
        transfer_bytes: u64,
    ) -> Result<()> {
        match self.devices.authorize_transfer(
            &self.device_id,
            action,
            folder,
            &self.log,
            now,
            TZ_DHAKA_SECS,
            transfer_bytes,
        ) {
            Decision::Allow => Ok(()),
            Decision::Deny(reason) => Err(EngineError::Locked(format!(
                "এই device এর অনুমতি নেই: {reason:?}"
            ))),
        }
    }

    /// মালিকের কাজের অনুমতি: recovery code যোগ, passphrase
    /// বদল/reset, passphrase দেখা। Folder সীমাবদ্ধ বা
    /// read-only device এগুলো পারবে না: Modify folder ছাড়া
    /// ডাকলে সীমাবদ্ধ device ও পেরিয়ে যেত, নিজের recovery
    /// code বানিয়ে পুরো drive দখল বা passphrase বদলে
    /// মালিককে lock করা যেত।
    fn authorize_owner_self(&self) -> Result<()> {
        // অসম্পূর্ণ journal এ restriction record টাই হারিয়ে
        // থাকতে পারে: তখন মালিকের কাজ চললে সীমাবদ্ধ device
        // ওই ফাঁকে recovery code/passphrase বদলে ফেলত।
        if self.index_incomplete {
            return Err(state_err("তালিকা অসম্পূর্ণ, মালিকের কাজ বন্ধ রাখা হয়েছে"));
        }
        self.authorize_owner_self_allow_incomplete()
    }

    fn authorize_owner_self_allow_incomplete(&self) -> Result<()> {
        match self.devices.authorize_owner(&self.device_id) {
            Decision::Allow => Ok(()),
            Decision::Deny(reason) => Err(EngineError::Locked(format!(
                "এই device এর অনুমতি নেই: {reason:?}"
            ))),
        }
    }

    /// Folder rename/trash/restore এ নিজের folder আর parent
    /// দুটোতেই Modify লাগবে। শুধু parent দেখলে allowed
    /// parent এর ভিতরের না-দেখা folder (Recovery Codes সহ)
    /// বদলানো যেত; শুধু নিজেরটা দেখলে allowed folder টা
    /// parent এর তালিকা থেকে সরানো/নাম বদলানো যেত, অথচ
    /// parent টা device এর নাগালের বাইরে। Parent না থাকলে
    /// (orphan folder) মালিক device ছাড়া নয়, folder ছাড়া
    /// Modify যাচাই সীমাবদ্ধ device কেও পেরিয়ে যেত।
    fn authorize_folder_own_and_parent(
        &self,
        id: &FolderId,
        parent: Option<&FolderId>,
        now: i64,
    ) -> Result<()> {
        self.authorize_self(DeviceAction::Modify, Some(id), now)?;
        match parent {
            Some(parent) => self.authorize_self(DeviceAction::Modify, Some(parent), now),
            None => self.authorize_owner_self(),
        }
    }

    /// Mount এ folder টা সরাসরি ব্যবহার করা যাবে কিনা
    /// (ভিতরের file দেখা/পড়া)। Allowed folder তালিকা আর
    /// Recovery Codes লুকানো, দুটোই এখানে ধরা পড়ে।
    pub(crate) fn device_can_access_folder(&self, folder: &FolderId, now: i64) -> bool {
        self.authorize_self(DeviceAction::View, Some(folder), now)
            .is_ok()
    }

    /// Folder টা পেরিয়ে allowed folder এ যাওয়া যাবে কিনা।
    /// সরাসরি access থাকলে তো বটেই, allowed folder এর
    /// পূর্বপুরুষ হলেও পেরোনো যাবে, কিন্তু তখন ওই folder এর
    /// নিজের file দেখা যাবে না (সেটা access এর কাজ)।
    pub(crate) fn device_can_traverse_folder(&self, folder: &FolderId, now: i64) -> bool {
        if self.device_can_access_folder(folder, now) {
            return true;
        }
        if self.authorize_self(DeviceAction::View, None, now).is_err() {
            return false;
        }
        let Some(device) = self.devices.devices.get(&self.device_id) else {
            return false;
        };
        let Some(allowed) = &device.allowed_folders else {
            return false;
        };
        // Recovery Codes allowed তালিকায় থাকলেও আলাদা
        // অনুমতি ছাড়া তার দিকে পেরোনোও নয়, নইলে folder
        // টার নামই দেখা যেত।
        allowed.iter().any(|target| {
            if self.devices.recovery_folder_id.as_ref() == Some(target)
                && !device.recovery_codes_allowed
            {
                return false;
            }
            let mut cursor = Some(*target);
            let mut hops = 0usize;
            while let Some(current) = cursor {
                if &current == folder {
                    return true;
                }
                hops += 1;
                if hops > self.index.folders.len() + 1 {
                    return false;
                }
                cursor = self.index.folders.get(&current).and_then(|f| f.parent);
            }
            false
        })
    }

    /// কার্যকর গতি সীমা kbps এ: Settings আর এই device এর
    /// সীমার মধ্যে যেটা ছোট। Device সীমা শুধু তালিকায়
    /// থাকলে চলবে না, transport এ বসাতে হবে।
    pub fn effective_rate_limits_kbps(&self) -> (Option<u64>, Option<u64>) {
        let device = self.devices.devices.get(&self.device_id);
        let combine = |settings: Option<u64>, device_bps: Option<u64>| {
            let device_kbps = device_bps
                .filter(|v| *v > 0)
                .map(|v| (v.saturating_mul(8) / 1024).max(1));
            match (settings.filter(|v| *v > 0), device_kbps) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, b) => b,
            }
        };
        (
            combine(
                self.settings.upload_limit_kbps,
                device.and_then(|d| d.upload_limit_bps),
            ),
            combine(
                self.settings.download_limit_kbps,
                device.and_then(|d| d.download_limit_bps),
            ),
        )
    }

    fn save_session(&mut self) {
        let (Some(channel), Some(descriptor), Some(dmk)) =
            (&self.channel, &self.descriptor, &self.dmk)
        else {
            return;
        };
        // v2: session এই device id এর সাথে বাঁধা। device-id.txt
        // হারালে নতুন random id হবে, তখন keyring session দিয়ে
        // খুলবে না, passphrase লাগবে: নইলে revoked/blocked
        // device শুধু id file মুছেই নতুন device সেজে session
        // দিয়ে ঢুকে যেত।
        let secret = zeroize::Zeroizing::new(format!(
            "v2:{}:{}:{}:{}",
            channel.id,
            hex(&descriptor.drive_id),
            hex(&self.device_id),
            hex(&dmk.0)
        ));
        let target = format!("drive-{}", hex(&descriptor.drive_id));
        match self.session_store.save(&target, &secret) {
            Ok(()) => {
                self.session_error = None;
                self.session_clear_failed = false;
            }
            Err(e) => self.session_error = Some(e.to_string()),
        }
    }

    /// Keyring এ session থাকলে passphrase ছাড়াই খোলা। Channel আর
    /// descriptor আগে বাছা থাকতে হবে, drive মিললেই খুলবে।
    pub fn restore_session(&mut self) -> Result<bool> {
        if self.session_clear_failed {
            return Ok(false);
        }
        let (Some(channel), Some(descriptor)) = (&self.channel, &self.descriptor) else {
            return Ok(false);
        };
        let channel_id = channel.id;
        // সবচেয়ে নতুন candidate টা ভুয়া অন্য drive এর হলে
        // শুধু তার drive_id দিয়ে keyring খুঁজলে আসল session
        // পাওয়া যেত না। Candidate দের প্রতিটা drive_id ধরে
        // session খোঁজা হয়, MAC মেলা আসলটাই শেষ কথা।
        let candidates = self.descriptor_candidate_list();
        let mut drive_ids: Vec<DriveId> = vec![descriptor.drive_id];
        for candidate in &candidates {
            if !drive_ids.contains(&candidate.drive_id) {
                drive_ids.push(candidate.drive_id);
            }
        }
        let mut found: Option<(VaultDescriptor, MasterKey)> = None;
        for drive_id in drive_ids {
            let target = format!("drive-{}", hex(&drive_id));
            let Some(secret) = self.session_store.load(&target)? else {
                continue;
            };
            let secret = zeroize::Zeroizing::new(secret);
            let parts: Vec<&str> = secret.split(':').collect();
            if parts.len() != 5
                || parts[0] != "v2"
                || parts[1].parse::<i64>().ok() != Some(channel_id)
                || parts[2] != hex(&drive_id)
                || parts[3] != hex(&self.device_id)
            {
                continue;
            }
            let Some(key) = unhex32(parts[4]) else {
                continue;
            };
            let dmk = MasterKey(key);
            // Session DMK দিয়ে MAC যাচাই: বদলানো copy session
            // দিয়ে খুলবে না, পরের আসল candidate নেওয়া হবে।
            if let Some(authentic) = candidates
                .iter()
                .filter(|d| d.drive_id == drive_id && d.verify_metadata(&dmk))
                .max_by_key(|d| d.generation)
            {
                found = Some((authentic.clone(), dmk));
                break;
            }
        }
        let Some((authentic, dmk)) = found else {
            return Ok(false);
        };
        // নতুন descriptor মুছে পুরনোটা ফেরানো হলে session
        // দিয়েও খুলবে না, passphrase পথেও একই বাধা।
        if self.descriptor_rolled_back(&authentic) {
            self.last_error = Some(
                "channel এর vault descriptor আগের দেখা descriptor এর চেয়ে পুরনো, unlock বন্ধ রাখা হয়েছে"
                    .to_string(),
            );
            return Ok(false);
        }
        self.claim_legacy_head(authentic.drive_id);
        self.note_authentic_descriptor(&authentic);
        self.descriptor = Some(authentic);
        self.dmk = Some(dmk);
        if let Err(e) = self.load_index_from_channel() {
            self.dmk = None;
            return Err(e);
        }
        // Revoked/সরানো device session দিয়ে ঢুকতে পারবে না,
        // passphrase দিয়ে আসতে হবে। Register করার আগেই যাচাই,
        // নইলে সরানো device নতুন বলে আবার ঢুকে যেত।
        if self.devices.removed.contains(&self.device_id) {
            self.lock();
            return Err(state_err("এই device তালিকা থেকে সরানো হয়েছে"));
        }
        if self
            .devices
            .devices
            .get(&self.device_id)
            .is_some_and(|d| d.state == DeviceState::Revoked)
        {
            self.lock();
            return Err(state_err(
                "এই device এর session বাতিল হয়েছে, passphrase দিয়ে আবার ঢুকুন",
            ));
        }
        self.state = SetupState::Ready;
        self.register_self_device(now_unix(), false);
        self.ensure_self_not_blocked()?;
        self.restore_pending();
        Ok(true)
    }

    /// Device তালিকার স্থির ক্রম: নাম, তারপর পরিচয়। HashMap
    /// এর ক্রম প্রতিবার বদলাতে পারে, পর্দার সারি আর বাছাইয়ের
    /// index একই ক্রমে না থাকলে ভুল device বাছা হতো।
    fn sorted_devices(&self) -> Vec<&td_core::devices::DeviceRecord> {
        let mut devices: Vec<_> = self.devices.devices.values().collect();
        devices.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then_with(|| a.id.cmp(&b.id))
        });
        devices
    }

    pub fn device_rows(&self) -> Vec<String> {
        self.sorted_devices()
            .into_iter()
            .map(|d| {
                format!(
                    "{} — {:?}{}",
                    d.name,
                    d.state,
                    if d.id == self.device_id {
                        " (this device)"
                    } else {
                        ""
                    }
                )
            })
            .collect()
    }

    pub fn select_device_at(&mut self, index: usize) -> Result<()> {
        let id = self
            .sorted_devices()
            .get(index)
            .map(|d| d.id)
            .ok_or_else(|| state_err("ওই device নেই"))?;
        self.selected_device = Some(id);
        Ok(())
    }

    /// Device নিয়ন্ত্রণ: revoke, block, unblock, pause, resume,
    /// read-only চালু/বন্ধ, remove। বেছে নেওয়া device এর ওপর।
    pub fn device_control(&mut self, control: &str) -> Result<()> {
        self.require_unlocked()?;
        let id = self
            .selected_device
            .ok_or_else(|| state_err("device বাছা হয়নি"))?;
        // Device নিয়ন্ত্রণ মালিকের কাজ। শুধু নিজেকে আরও
        // আটকানো (block/revoke/pause/read-only-on) সীমাবদ্ধ
        // device ও পারবে; অন্য device বদলানো বা নিজের সীমা
        // তোলা (unblock/resume/read-only-off/reactivate/remove)
        // অনিয়ন্ত্রিত মালিক device ছাড়া নয়, নইলে সীমাবদ্ধ
        // device মালিককে block করে বা নিজেকে ছাড়িয়ে নিত।
        let self_tightening = id == self.device_id
            && matches!(control, "block" | "revoke" | "pause" | "read-only-on");
        if !self_tightening {
            self.authorize_owner_self()?;
        }
        let before = self.devices.clone();
        let done = match control {
            "revoke" => self.devices.revoke(&id),
            "block" => self.devices.block(&id),
            "unblock" => self.devices.unblock(&id),
            "pause" => self.devices.pause(&id),
            "resume" => self.devices.resume(&id),
            "read-only-on" | "read-only-off" => match self.devices.devices.get_mut(&id) {
                Some(d) => {
                    d.read_only = control == "read-only-on";
                    true
                }
                None => false,
            },
            "reactivate" => self.devices.reactivate(&id, now_unix()),
            "remove" => self.devices.remove(&id),
            _ => return Err(state_err("অজানা device নিয়ন্ত্রণ")),
        };
        if !done {
            self.devices = before;
            return Err(state_err("device নিয়ন্ত্রণ করা যায়নি"));
        }
        // নিয়ন্ত্রণ journal দিয়ে অন্য device এ ছড়াবে। Journal
        // fail হলে স্থানীয় বদলও ফিরিয়ে নেওয়া হয়, দুই জায়গায়
        // দুই অবস্থা থাকবে না।
        let now = now_unix();
        let record = if control == "remove" {
            JournalRecord::DeviceRemoved { id }
        } else {
            let d = self.devices.devices.get(&id).cloned();
            match d {
                Some(d) => JournalRecord::DeviceChanged {
                    id,
                    state_code: d.state.code(),
                    read_only: d.read_only,
                    upload_limit_bps: d.upload_limit_bps,
                    download_limit_bps: d.download_limit_bps,
                    monthly_limit_bytes: d.monthly_limit_bytes,
                    at_unix: now,
                },
                None => {
                    self.devices = before;
                    return Err(state_err("device নিয়ন্ত্রণ করা যায়নি"));
                }
            }
        };
        if let Err(e) = self.journal(record, now) {
            self.devices = before;
            return Err(e);
        }
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::DeviceEvent,
            file_id: None,
            name: Some(control.to_string()),
            bytes: 0,
            success: true,
        });
        if control == "remove" {
            self.selected_device = self.sorted_devices().first().map(|d| d.id);
        }
        // নিজের device আটকালে সঙ্গে সঙ্গে lock।
        if id == self.device_id && matches!(control, "block" | "revoke" | "remove") {
            self.lock();
        }
        Ok(())
    }

    /// Device এর গতি/মাসের সীমা বসানো, journal দিয়ে ছড়ায়।
    /// শুধু মালিক device। Journal ব্যর্থ হলে স্থানীয় বদল ফেরত।
    pub fn set_device_limits(
        &mut self,
        id: DeviceId,
        upload_limit_bps: Option<u64>,
        download_limit_bps: Option<u64>,
        monthly_limit_bytes: Option<u64>,
        now: i64,
    ) -> Result<()> {
        self.require_unlocked()?;
        self.authorize_owner_self()?;
        let before = self.devices.clone();
        let Some(d) = self.devices.devices.get_mut(&id) else {
            return Err(state_err("device নেই"));
        };
        d.upload_limit_bps = upload_limit_bps;
        d.download_limit_bps = download_limit_bps;
        d.monthly_limit_bytes = monthly_limit_bytes;
        let d = self.devices.devices.get(&id).unwrap().clone();
        let record = JournalRecord::DeviceChanged {
            id,
            state_code: d.state.code(),
            read_only: d.read_only,
            upload_limit_bps: d.upload_limit_bps,
            download_limit_bps: d.download_limit_bps,
            monthly_limit_bytes: d.monthly_limit_bytes,
            at_unix: now,
        };
        if let Err(e) = self.journal(record, now) {
            self.devices = before;
            return Err(e);
        }
        Ok(())
    }

    /// Device কোন folder দেখতে পারবে তা বসানো, journal দিয়ে
    /// ছড়ায় (tag 18)। শুধু মালিক device। Local devices.txt
    /// বদলে এই সীমা তোলা যাবে না: sync এ journal ই আসল।
    pub fn set_device_folder_access(
        &mut self,
        id: DeviceId,
        allowed_folders: Option<std::collections::BTreeSet<FolderId>>,
        recovery_codes_allowed: bool,
        now: i64,
    ) -> Result<()> {
        self.require_unlocked()?;
        self.authorize_owner_self()?;
        if !self.devices.devices.contains_key(&id) {
            return Err(state_err("device নেই"));
        }
        // Recovery Codes folder চেনা থাকলে তার পরিচয়ও
        // record এ যাবে, নইলে অন্য device নাম দেখে চিনতে
        // হতো আর নাম বদলালে gate ফাঁকি যেত।
        if self.devices.recovery_folder_id.is_none() {
            self.devices.recovery_folder_id = self
                .index
                .folders
                .values()
                .find(|f| !f.trashed && f.name == "Recovery Codes")
                .map(|f| f.id);
        }
        let before = self.devices.clone();
        let d = self.devices.devices.get_mut(&id).unwrap();
        d.allowed_folders = allowed_folders.clone();
        d.recovery_codes_allowed = recovery_codes_allowed;
        let record = JournalRecord::DeviceAccessChanged {
            id,
            allowed_folders: allowed_folders.map(|set| set.into_iter().collect()),
            recovery_codes_allowed,
            recovery_folder_id: self.devices.recovery_folder_id,
            at_unix: now,
        };
        if let Err(e) = self.journal(record, now) {
            self.devices = before;
            return Err(e);
        }
        Ok(())
    }

    /// Journal gap মেনে নিয়ে repair: শুধু মালিক, আর
    /// incomplete এর একমাত্র কারণ gap হলেই। Snapshot বসলে
    /// watermark/seen লেখা থাকে, পরের load এ gap আর ফেরে না।
    pub fn journal_gap_pending(&self) -> bool {
        self.index_incomplete && self.journal_gap_only
    }

    pub fn accept_journal_gap_and_repair(&mut self, now: i64) -> Result<()> {
        self.require_unlocked()?;
        self.authorize_owner_self_allow_incomplete()?;
        if !self.index_incomplete || !self.journal_gap_only {
            return Err(state_err("journal gap repair এর অবস্থা নেই"));
        }
        self.index_incomplete = false;
        match self.post_snapshot(now) {
            Ok(()) => {
                self.journal_gap_only = false;
                Ok(())
            }
            Err(e) => {
                self.index_incomplete = true;
                Err(e)
            }
        }
    }

    /// এই device এর পরিচয় নতুন করে বানানো। PC/state clone
    /// হলে দুই জায়গায় একই device id চলে, journal counter
    /// সংঘর্ষে record হারায় আর revoke/block দুটোকেই ধরে।
    /// এক জায়গায় reset করলে ওটা আলাদা device হয়ে যায়।
    /// শুধু passphrase দিয়ে খোলা অবস্থায় চলবে: session মাত্র
    /// থাকা (revoked হতে পারে এমন) device পরিচয় বদলে
    /// নিয়ন্ত্রণ এড়াতে পারবে না।
    pub fn reset_device_identity(&mut self, now: i64) -> Result<()> {
        self.require_unlocked()?;
        // নতুন পরিচয় মানে নতুন অনিয়ন্ত্রিত device: folder
        // সীমাবদ্ধ/read-only/paused device পরিচয় বদলে সীমা
        // এড়াতে পারবে না।
        self.authorize_owner_self()?;
        if self.passphrase_memory.is_none() {
            return Err(state_err(
                "device identity reset করতে passphrase দিয়ে unlock করে আবার চেষ্টা করুন",
            ));
        }
        let old_id = self.device_id;
        let name = self
            .devices
            .devices
            .get(&old_id)
            .map(|d| d.name.clone())
            .unwrap_or_else(|| "This device".to_string());
        let new_id = random_id();
        self.device_id = new_id;
        self.devices.register(new_id, name.clone(), now);
        self.selected_device = Some(new_id);
        if let Err(e) = self.journal(
            JournalRecord::DeviceSeen {
                id: new_id,
                name,
                at_unix: now,
            },
            now,
        ) {
            self.devices.devices.remove(&new_id);
            self.device_id = old_id;
            self.selected_device = Some(old_id);
            return Err(e);
        }
        // পুরনো identity বিশ্বস্ত তালিকায় থেকে যাবে না: clone
        // করা পুরনো id দিয়ে ঢোকা আটকাতেই reset, তাই পুরনোটা
        // সরানোর খবরও journal এ। ব্যর্থ হলে জানানো হয়, নতুন
        // identity তবু থাকে।
        self.devices.remove(&old_id);
        // Session নতুন id এর সাথে আবার বাঁধা, নইলে পরের
        // restart এ পুরনো id এর session মিলবে না।
        self.save_session();
        if let Err(e) = self.journal(JournalRecord::DeviceRemoved { id: old_id }, now) {
            self.last_error = Some(format!("পুরনো device identity সরানো যায়নি, আবার চেষ্টা করুন: {e}"));
            return Err(e);
        }
        Ok(())
    }

    /// UI limit row click: সীমা ধাপে ধাপে বদলায়, journal
    /// দিয়ে ছড়ায় (set_device_limits পথে)।
    pub fn cycle_selected_device_limit(&mut self, kind: &str, now: i64) -> Result<()> {
        let id = self
            .selected_device
            .ok_or_else(|| state_err("device বাছা হয়নি"))?;
        let d = self
            .devices
            .devices
            .get(&id)
            .cloned()
            .ok_or_else(|| state_err("device নেই"))?;
        let cycle_rate = |current: Option<u64>| match current {
            None => Some(1024 * 1024),
            Some(v) if v < 5 * 1024 * 1024 => Some(5 * 1024 * 1024),
            Some(v) if v < 10 * 1024 * 1024 => Some(10 * 1024 * 1024),
            _ => None,
        };
        let cycle_monthly = |current: Option<u64>| match current {
            None => Some(1024 * 1024 * 1024),
            Some(v) if v < 5 * 1024 * 1024 * 1024 => Some(5 * 1024 * 1024 * 1024),
            Some(v) if v < 10 * 1024 * 1024 * 1024 => Some(10 * 1024 * 1024 * 1024),
            _ => None,
        };
        let (up, down, monthly) = match kind {
            "upload" => (
                cycle_rate(d.upload_limit_bps),
                d.download_limit_bps,
                d.monthly_limit_bytes,
            ),
            "download" => (
                d.upload_limit_bps,
                cycle_rate(d.download_limit_bps),
                d.monthly_limit_bytes,
            ),
            "monthly" => (
                d.upload_limit_bps,
                d.download_limit_bps,
                cycle_monthly(d.monthly_limit_bytes),
            ),
            _ => return Err(state_err("অজানা limit")),
        };
        self.set_device_limits(id, up, down, monthly, now)
    }

    /// Device page এর আসল হিসাব: (মোট up, মোট down, এই মাস,
    /// শেষ সক্রিয়, upload limit, download limit, monthly limit)।
    pub fn selected_device_stats(
        &self,
    ) -> (String, String, String, String, String, String, String) {
        let none = || "No limit".to_string();
        let Some(d) = self
            .selected_device
            .and_then(|id| self.devices.devices.get(&id))
        else {
            return (
                "0 B".into(),
                "0 B".into(),
                "0 B up · 0 B down".into(),
                "Never".into(),
                none(),
                none(),
                none(),
            );
        };
        let totals = totals_by_device(&self.log);
        let (up, down) = totals.get(&d.id).copied().unwrap_or((0, 0));
        let today = date_of(now_unix(), TZ_DHAKA_SECS);
        let month = td_core::activity::device_month_bytes(
            &self.log,
            &d.id,
            today.year,
            today.month,
            TZ_DHAKA_SECS,
        );
        let rate = |v: Option<u64>| {
            v.map(|bps| format!("{}/s", format_bytes(bps)))
                .unwrap_or_else(none)
        };
        (
            format_bytes(up),
            format_bytes(down),
            format!(
                "{} up · {} down this month",
                format_bytes(month.0),
                format_bytes(month.1)
            ),
            if d.last_active_unix > 0 {
                d.last_active_unix.to_string()
            } else {
                "Never".into()
            },
            rate(d.upload_limit_bps),
            rate(d.download_limit_bps),
            d.monthly_limit_bytes.map(format_bytes).unwrap_or_else(none),
        )
    }

    pub fn selected_device_text(&self) -> String {
        let Some(id) = self.selected_device else {
            return "No device selected".to_string();
        };
        let Some(d) = self.devices.devices.get(&id) else {
            return "No device selected".to_string();
        };
        let totals = totals_by_device(&self.log);
        let (up, down) = totals.get(&id).copied().unwrap_or((0, 0));
        format!(
            "{}\nState: {:?} · Read only: {}\nUploaded {} · Downloaded {}\nLast active: {}",
            d.name,
            d.state,
            if d.read_only { "yes" } else { "no" },
            format_bytes(up),
            format_bytes(down),
            d.last_active_unix
        )
    }

    // ---- Heatmap আসল activity থেকে ----

    /// (মাসের লেখা, 35 ঘরের level, মাসের হিসাব, ব্যস্ত দিন, বেছে
    /// নেওয়া দিনের হিসাব)। Level -1 মানে ওই ঘরে দিন নেই।
    pub fn heatmap(&self, now: i64) -> (String, Vec<i32>, String, String, String) {
        let today = date_of(now, TZ_DHAKA_SECS);
        let offset = self.activity_month_offset.clamp(-1200, 1200);
        let total_months = (today.year as i64)
            .saturating_mul(12)
            .saturating_add(today.month as i64 - 1)
            .saturating_add(offset as i64);
        let year = total_months.div_euclid(12) as i32;
        let month = (total_months.rem_euclid(12) + 1) as i32;
        let month = month as u32;
        let activity = month_activity(
            &self.log,
            year,
            month,
            TZ_DHAKA_SECS,
            None,
            self.activity_filter,
        );
        let max = activity
            .days
            .iter()
            .map(|d| d.total(self.activity_filter))
            .max()
            .unwrap_or(0);
        let mut levels: Vec<i32> = activity
            .days
            .iter()
            .map(|d| heat_level(d.total(self.activity_filter), max) as i32)
            .collect();
        levels.resize(35, -1);
        let names = [
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ];
        let selected = self
            .activity_selected_day
            .filter(|d| *d >= 1 && *d <= days_in_month(year, month))
            .unwrap_or(if year == today.year && month == today.month {
                today.day
            } else {
                1
            });
        let day = activity.days[(selected - 1) as usize];
        (
            format!("{} {}", names[(month - 1) as usize], year),
            levels,
            format!(
                "{} up · {} down",
                format_bytes(activity.uploaded),
                format_bytes(activity.downloaded)
            ),
            activity
                .busiest_day
                .map(|d| {
                    format!(
                        "{} {} · {}",
                        names[(month - 1) as usize],
                        d.day,
                        format_bytes(d.total(self.activity_filter))
                    )
                })
                .unwrap_or_else(|| "—".to_string()),
            format!(
                "{} {} — Uploaded {} · Downloaded {}",
                names[(month - 1) as usize],
                selected,
                format_bytes(day.uploaded),
                format_bytes(day.downloaded)
            ),
        )
    }

    /// Existing channel: ভিতরে vault descriptor থাকলে সেটা পুরনো
    /// drive, passphrase দিয়ে খুলতে হবে। না থাকলে খালি channel,
    /// নতুন vault বসবে।
    pub fn choose_existing_channel(&mut self, channel: ChannelRef) -> Result<bool> {
        let messages = self.transport().scan_channel(channel.id)?;
        // সবচেয়ে নতুন descriptor টাই শেষ কথা। সেটা পড়া না গেলে
        // পুরনো descriptor এ ফিরে যাওয়া যাবে না: পুরনো
        // passphrase আর খরচ হওয়া recovery code আবার জীবন্ত
        // হয়ে যেত। Descriptor caption থাকা মানেই vault আছে,
        // খালি channel ধরে নতুন vault বসানোও যাবে না।
        let newest_descriptor = messages
            .iter()
            .filter(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor"))
            .max_by_key(|m| m.message_id);
        // সব descriptor copy candidate হিসেবে থাকে, generation
        // অনুযায়ী সাজানো। সবচেয়ে নতুনটা বদলানো হলে (MAC
        // মেলে না) unlock পরের আসলটা নেবে; কিন্তু আসল
        // নতুনটা passphrase এ না খুললে পুরনোটায় ফেরা হবে না,
        // পুরনো passphrase/code জীবন্ত হবে না।
        let candidates = self.collect_descriptor_candidates(&messages);
        if candidates.is_empty() {
            if newest_descriptor.is_some() {
                return Err(state_err(
                    "vault descriptor পড়া যায়নি, channel বা connection যাচাই করে আবার চেষ্টা করুন",
                ));
            }
            // Descriptor নেই অথচ Tele Stash এর part/record পড়ে
            // আছে: অনাথ data, নতুন vault বসালে আগের file
            // চিরদিন অকেজো হতো।
            let orphan = messages.iter().any(|m| {
                m.caption.starts_with("TD1.") || m.caption.starts_with(RECORD_CAPTION_PREFIX)
            });
            if orphan {
                return Err(state_err(
                    "এই channel এ আগের Tele Stash data আছে কিন্তু vault descriptor পাওয়া যায়নি। নতুন vault বসালে আগের file গুলো আর খুলবে না, তাই বসানো হয়নি। Descriptor থাকা channel বাছুন, বা সত্যিই খালি নতুন channel বানান।",
                ));
            }
        } else {
            // পড়া না যাওয়া নতুন descriptor message থাকলেও
            // lockout নয়: ভুয়া/বড় document বসিয়ে আসল unlock
            // আটকানো যেত। Snapshot anchor আর জানা generation
            // দিয়ে rollback যাচাই unlock এই হয়, এখানে শুধু
            // সতর্কতা।
            let newest_readable = candidates
                .iter()
                .map(|(_, id, _)| *id)
                .max()
                .unwrap_or(i64::MIN);
            if messages.iter().any(|m| {
                m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor")
                    && m.document.is_none()
                    && m.message_id > newest_readable
            }) {
                self.last_error =
                    Some("একটা vault descriptor পড়া যায়নি, বাকিগুলো দিয়ে যাচাই হবে".to_string());
            }
        }
        let descriptor = candidates.first().map(|(_, _, d)| d.clone());
        // Startup এ আগের channel আবার বাছলে local queue/log
        // থাকবে, অন্য channel এ গেলে আগের drive এর অবস্থা যাবে।
        if self
            .channel
            .as_ref()
            .is_some_and(|old| old.id != channel.id)
        {
            self.reset_drive_state();
        } else if self.dmk.is_some() {
            // একই channel আবার বাছা মানে নতুন করে unlock এর
            // ধাপ, আগের DMK ধরে রাখা যাবে না। Keyring session
            // ও মোছা, নইলে restore_session passphrase ছাড়াই
            // আবার খুলে দিত।
            if let Some(old) = &self.descriptor {
                let target = format!("drive-{}", hex(&old.drive_id));
                if let Err(e) = self.session_store.clear(&target) {
                    self.session_error = Some(e.to_string());
                    self.session_clear_failed = true;
                }
            }
            self.dmk = None;
            self.passphrase_memory = None;
        }
        self.channel = Some(channel);
        if let Some(d) = &descriptor {
            // একাধিক drive_id থাকলে প্রথমটা ভুয়া হতে পারে,
            // legacy head তখন কারো নয়, আসল unlock এর পর
            // claim হবে।
            let single_drive = candidates.iter().all(|(_, _, c)| c.drive_id == d.drive_id);
            self.apply_known_head_inner(d.drive_id, single_drive);
        }
        self.descriptor_candidates = candidates.into_iter().map(|(_, _, d)| d).collect();
        match descriptor {
            Some(d) => {
                self.descriptor = Some(d);
                self.state = SetupState::NeedsPassphrase { existing: true };
                Ok(true)
            }
            None => {
                self.descriptor = None;
                self.descriptor_candidates.clear();
                self.state = SetupState::NeedsPassphrase { existing: false };
                Ok(false)
            }
        }
    }

    // ---- Passphrase, recovery code, lock/unlock ----

    /// নতুন vault: DMK বানিয়ে passphrase আর ছয়টা recovery code
    /// দিয়ে মোড়ক, descriptor channel এ, তারপর code তালিকা
    /// দেখানোর অবস্থা। Code গুলো ফেরত আসে একবার দেখানোর জন্য।
    pub fn set_passphrase(&mut self, passphrase: &str) -> Result<Vec<String>> {
        // শুধু নতুন vault বসানোর ধাপেই। Existing vault এর ওপর
        // এটা চললে নতুন DMK বসে পুরনো file সব অকেজো হয়ে যেত।
        if self.state != (SetupState::NeedsPassphrase { existing: false })
            || self.descriptor.is_some()
        {
            return Err(state_err(
                "এই channel এ আগেই vault আছে, passphrase দিয়ে খুলুন",
            ));
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("আগে channel বাছতে হবে"))?;
        if !passphrase_strong_enough(passphrase) {
            return Err(state_err(
                "passphrase যথেষ্ট শক্ত নয়: পাঁচ-সাতটা আলাদা শব্দের বাক্য দিন, একই শব্দ বারবার নয়",
            ));
        }
        // বাছার পর channel এ অন্য কেউ vault/data বসিয়ে
        // থাকলে তার ওপর নতুন vault নয় (H4)। Scan ব্যর্থ হলে
        // এগোনো নয়, যাচাই ছাড়া বসানো যাবে না।
        let messages = self.transport().scan_channel(channel.id)?;
        if messages
            .iter()
            .any(|m| m.caption.starts_with("TD1.") || m.caption.starts_with(RECORD_CAPTION_PREFIX))
        {
            return Err(state_err(
                "এই channel এ আগেই Tele Stash data আছে, নতুন vault বসানো হয়নি। আগের passphrase দিয়ে খুলুন।",
            ));
        }
        let dmk = MasterKey::generate();
        let (recovery, codes) = RecoveryCodeSet::generate(&dmk, self.kdf)?;
        let mut descriptor = VaultDescriptor {
            drive_id: random_id(),
            passphrase_wrapped: wrap_master_key(passphrase.as_bytes(), &dmk, self.kdf)?,
            recovery,
            verifier: None,
            generation: 1,
            mac: None,
        };
        descriptor.seal_metadata(&dmk);
        self.post_record_verified(channel.id, "descriptor", &descriptor.encode())?;
        self.claim_legacy_head(descriptor.drive_id);
        self.note_authentic_descriptor(&descriptor);
        self.descriptor = Some(descriptor);
        self.dmk = Some(dmk);
        self.passphrase_memory = Some(zeroize::Zeroizing::new(passphrase.to_string()));
        self.index = DriveIndex::new();
        self.pending_codes = codes.clone();
        self.state = SetupState::ShowingRecoveryCodes;
        // Snapshot ব্যর্থ হলেও code গুলো দেখাতেই হবে, নইলে
        // ব্যবহারকারী code না দেখেই আটকে যাবেন। Journal/caption
        // থেকে index ফেরে, snapshot পরে আবার উঠবে।
        self.post_snapshot_best_effort(now_unix());
        Ok(codes)
    }

    /// লিখে রাখা code type করে মেলানো, ভুল লেখা ধরা পড়বে।
    pub fn confirm_codes_written(&mut self, typed: &str) -> Result<()> {
        if self.state != SetupState::ShowingRecoveryCodes {
            return Err(state_err("recovery code দেখানোর ধাপে নেই"));
        }
        let typed = normalize_code(typed);
        if !self
            .pending_codes
            .iter()
            .any(|c| normalize_code(c) == typed)
        {
            return Err(state_err("লেখা code মেলেনি, আবার দেখে লিখুন"));
        }
        self.pending_codes.clear();
        self.state = SetupState::Ready;
        self.register_self_device(now_unix(), true);
        self.save_session();
        Ok(())
    }

    pub fn pending_codes(&self) -> &[String] {
        &self.pending_codes
    }

    /// Unlock এর আগে channel এর সবচেয়ে নতুন descriptor টা
    /// আবার পড়া। অন্য device এ passphrase বদল বা recovery
    /// code খরচ হয়ে থাকলে পুরনো descriptor দিয়ে খোলা যাবে
    /// না, সেটাই আসল অবস্থা। Scan ব্যর্থ হলে হাতে থাকাটাই
    /// চলবে (offline এ পুরনো passphrase দিয়ে ঢোকা আটকাবে
    /// না), কিন্তু নতুনটা পড়া গেলে সেটাই শেষ কথা। Drive
    /// পরিচয় না মিললে বদলানো হয় না।
    fn refresh_descriptor_from_channel(&mut self) {
        let (Some(channel), Some(current)) = (self.channel.clone(), self.descriptor.clone()) else {
            return;
        };
        let Ok(messages) = self.transport().scan_channel(channel.id) else {
            return;
        };
        self.descriptor_scan_truncated = messages
            .iter()
            .any(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}truncated-descriptor"));
        // Current descriptor টা ভুয়া বেশি generation এর হলে
        // তার drive_id দিয়ে ছাঁকলে আসল candidate বাদ পড়ে
        // fresh PC তে unlock আটকে যেত। জানা drive হলেই
        // ছাঁকা, নইলে সব candidate MAC যাচাইয়ে যাবে।
        let current_known = self.known_heads.contains_key(&current.drive_id);
        let mut candidates: Vec<(u64, i64, VaultDescriptor)> = self
            .collect_descriptor_candidates(&messages)
            .into_iter()
            .filter(|(_, _, d)| !current_known || d.drive_id == current.drive_id)
            .collect();
        if candidates.is_empty() {
            return;
        }
        // পড়া না যাওয়া নতুন descriptor থাকলে আগেরটাই ধরে
        // রাখা নয়, বাকি candidate (snapshot anchor সহ) দিয়েই
        // যাচাই হবে: ভুয়া unreadable বসিয়ে lockout নয়, আর
        // আসল নতুনটা snapshot এ থাকলে সেটাই ধরা পড়বে।
        let newest_readable = candidates
            .iter()
            .map(|(_, id, _)| *id)
            .max()
            .unwrap_or(i64::MIN);
        if messages.iter().any(|m| {
            m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor")
                && m.document.is_none()
                && m.message_id > newest_readable
        }) {
            self.last_error = Some("একটা vault descriptor পড়া যায়নি, বাকিগুলো দিয়ে যাচাই হবে".to_string());
        }
        // হাতে থাকা descriptor টা channel এ না থাকলেও
        // candidate তালিকায় থাকে, ভুয়া নতুনটা MAC এ আটকালে
        // আসলটা দিয়ে unlock হবে।
        if !candidates
            .iter()
            .any(|(_, _, d)| d.encode() == current.encode())
        {
            candidates.push((current.generation, i64::MIN, current.clone()));
            candidates.sort_by_key(|(generation, message_id, _)| {
                (
                    std::cmp::Reverse(*generation),
                    std::cmp::Reverse(*message_id),
                )
            });
        }
        if candidates[0].0 >= current.generation {
            self.descriptor = Some(candidates[0].2.clone());
        }
        self.descriptor_candidates = candidates.into_iter().map(|(_, _, d)| d).collect();
    }

    /// Existing vault passphrase দিয়ে খোলা, তারপর channel থেকে
    /// index ফেরানো (snapshot, journal, না থাকলে caption)।
    pub fn unlock(&mut self, passphrase: &str) -> Result<()> {
        self.refresh_descriptor_from_channel();
        if self.descriptor.is_none() {
            return Err(state_err("vault descriptor নেই, আগে channel বাছুন"));
        }
        // Candidate সবগুলো চেষ্টা হয়। সবচেয়ে নতুনটা ভুয়া
        // হলে (channel এ লিখতে পারা কেউ generation বাড়িয়ে
        // বসিয়েছে) সেটা passphrase এ খুলবে না, কিন্তু আসলটা
        // পরের candidate এ আছে: শুধু প্রথমটায় থামলে ভুয়া
        // copy দিয়ে আসল unlock আটকানো যেত। আবার পুরনো
        // passphrase দিয়ে পুরনো copy খুললেও চলবে না: খোলা
        // DMK দিয়ে নতুন candidate গুলোর MAC যাচাই হয়,
        // কোনোটা আসল (MAC মেলে) হলে passphrase টা পুরনো,
        // বাতিল। ভুয়া নতুনটার MAC এই DMK দিয়ে মিলবে না।
        let candidates = self.descriptor_candidate_list();
        let mut chosen: Option<(VaultDescriptor, MasterKey)> = None;
        let mut opened_but_tampered = false;
        // একই মোড়কের ভুয়া copy অনেকগুলো বসালে প্রতিটার জন্য
        // Argon2 চালিয়ে unlock আটকে দেওয়া যেত। মোড়ক ধরে
        // একবারই খোলা হয়, তারপর ওই DMK দিয়ে সব candidate
        // এর MAC যাচাই (সস্তা) করে সবচেয়ে নতুন আসলটা বাছা।
        // মোড়ক ধরে খোলা DMK cache: ভুয়া copy একই মোড়ক
        // নিয়ে আগে এলে আসল candidate skip হয়ে unlock
        // আটকাত। Cache থাকলে Argon2 ও একবারই, আসলটাও
        // যাচাইয়ে যায়।
        let mut tried_wrapped: Vec<(&WrappedKey, Option<MasterKey>)> = Vec::new();
        for candidate in &candidates {
            let dmk = match tried_wrapped
                .iter()
                .find(|(w, _)| *w == &candidate.passphrase_wrapped)
            {
                Some((_, cached)) => match cached {
                    Some(dmk) => dmk.clone(),
                    None => continue,
                },
                None => {
                    let opened =
                        unwrap_master_key(passphrase.as_bytes(), &candidate.passphrase_wrapped)
                            .ok();
                    tried_wrapped.push((&candidate.passphrase_wrapped, opened.clone()));
                    match opened {
                        Some(dmk) => dmk,
                        None => continue,
                    }
                }
            };
            let authentic = candidates
                .iter()
                .filter(|c| {
                    // এই passphrase দিয়ে খোলা মোড়কটাই থাকতে
                    // হবে: শুধু MAC মিললেই নতুন descriptor
                    // বাছা যাবে না, নইলে পুরনো passphrase দিয়েও
                    // নতুনটায় ঢোকা যেত (DMK একই)।
                    c.drive_id == candidate.drive_id
                        && c.passphrase_wrapped == candidate.passphrase_wrapped
                        && (c.verify_metadata(&dmk)
                            || (c.mac.is_none()
                                && c.generation <= 1
                                && (c.verify_dmk(&dmk) || c.verifier.is_none())))
                })
                .max_by_key(|c| c.generation);
            match authentic {
                Some(c) => {
                    chosen = Some((c.clone(), dmk));
                    break;
                }
                None => opened_but_tampered = true,
            }
        }
        let Some((descriptor, dmk)) = chosen else {
            return Err(state_err(if opened_but_tampered {
                "vault descriptor মিলছে না, নষ্ট হতে পারে"
            } else if self.descriptor_scan_truncated {
                "vault descriptor scan সীমায় কাটা পড়েছে, আসল descriptor scan এর বাইরে থাকতে পারে"
            } else {
                "passphrase ভুল"
            }));
        };
        // এর চেয়ে নতুন আসল descriptor থাকলে এই passphrase
        // পুরনো, পুরনো copy দিয়ে ঢোকা যাবে না।
        if candidates.iter().any(|c| {
            c.drive_id == descriptor.drive_id
                && c.generation > descriptor.generation
                && c.verify_metadata(&dmk)
        }) {
            return Err(state_err("passphrase ভুল"));
        }
        // নতুন descriptor channel থেকে মুছে পুরনোটা ফেরানো
        // হলে এই PC এর মনে থাকা generation দিয়ে ধরা পড়বে।
        if self.descriptor_rolled_back(&descriptor) {
            return Err(state_err(
                "channel এর vault descriptor আগের দেখা descriptor এর চেয়ে পুরনো, unlock বন্ধ রাখা হয়েছে",
            ));
        }
        self.note_authentic_descriptor(&descriptor);
        self.descriptor = Some(descriptor);
        self.dmk = Some(dmk);
        self.passphrase_memory = Some(zeroize::Zeroizing::new(passphrase.to_string()));
        if let Err(e) = self.load_index_from_channel() {
            self.dmk = None;
            self.passphrase_memory = None;
            return Err(e);
        }
        self.unlocked_via_recovery = false;
        self.state = SetupState::Ready;
        self.register_self_device(now_unix(), true);
        self.ensure_self_not_blocked()?;
        self.restore_pending();
        self.save_session();
        self.upgrade_descriptor_verifier();
        Ok(())
    }

    /// পুরনো descriptor এ verifier না থাকলে এখন বসিয়ে channel
    /// এ তোলা। ব্যর্থ হলে unlock আটকায় না, পরেরবার আবার হবে।
    fn upgrade_descriptor_verifier(&mut self) {
        let (Some(channel), Some(mut descriptor), Some(dmk)) = (
            self.channel.clone(),
            self.descriptor.clone(),
            self.dmk.clone(),
        ) else {
            return;
        };
        if descriptor.verify_metadata(&dmk) {
            return;
        }
        descriptor.generation = descriptor.generation.saturating_add(1);
        descriptor.seal_metadata(&dmk);
        if self
            .post_record_verified(channel.id, "descriptor", &descriptor.encode())
            .is_ok()
        {
            self.note_authentic_descriptor(&descriptor);
            self.descriptor = Some(descriptor);
        }
    }

    /// Descriptor বদলের পর পুরনো copy মোছা। পুরনো descriptor
    /// message আর পুরনো snapshot এর header এ আগের passphrase /
    /// খরচ হওয়া recovery code এর মোড়ক থেকে যায়: app নতুনটাই
    /// বাছে বলে স্বাভাবিক পথে পুরনোটা চলে না, কিন্তু channel
    /// পড়তে পারা কেউ পুরনো copy থেকে DMK খুলতে পারত। তাই
    /// নতুন descriptor ওঠার পর পুরনো descriptor message মোছা
    /// হয়, আর বর্তমান descriptor থাকা snapshot থাকলে বাকি
    /// snapshot ও মোছা হয়। মোছা ব্যর্থ হলে (যেমন PostOnly
    /// uploader) বদলটা তবু থাকে, কারণ last_error এ জানানো হয়।
    /// ডাকার আগে index ঠিক অবস্থায় থাকতে হবে, কারণ ভিতরে
    /// বর্তমান descriptor দিয়ে নতুন snapshot ওঠে।
    fn cleanup_superseded_descriptors(&mut self) {
        let Some(channel) = self.channel.clone() else {
            return;
        };
        let Some(dmk) = self.dmk.clone() else {
            return;
        };
        // বর্তমান descriptor থাকা snapshot আগে, নইলে পুরনো
        // snapshot মুছলে fallback anchor হারাত। Snapshot
        // বসাতে গিয়ে descriptor upgrade হলে (MAC বসানো)
        // বর্তমান রূপটা তার পরেই ধরা হয়।
        self.post_snapshot_best_effort(now_unix());
        let Some(descriptor) = self.descriptor.clone() else {
            return;
        };
        let scan_result = self.transport().scan_channel(channel.id);
        let messages = match scan_result {
            Ok(m) => m,
            Err(e) => {
                self.last_error = Some(format!("পুরনো descriptor যাচাই হয়নি: {e}"));
                return;
            }
        };
        let current = descriptor.encode();
        // শুধু যাচাই করা পুরনো copy মোছা হবে। অন্য device এর
        // মধ্যে নতুন আসল descriptor বসিয়ে থাকলে (generation
        // বেশি, MAC মেলে) সেটা মোছা যাবে না: এই device পুরনো
        // অবস্থা থেকে cleanup চালিয়ে নতুনটাই মুছে দিত, পুরনো
        // passphrase/code আবার জীবন্ত হতো। পড়া/বোঝা না যাওয়া
        // descriptor ও মোছা নয়, নতুন format এর হতে পারে।
        let mut delete: Vec<i64> = Vec::new();
        for m in messages
            .iter()
            .filter(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor"))
        {
            let Some(document) = m.document.as_deref() else {
                continue;
            };
            if document == current.as_slice() {
                continue;
            }
            let Ok(other) = VaultDescriptor::decode(document) else {
                continue;
            };
            // একই generation এ আলাদা আসল descriptor মানেও
            // concurrent বদল (দুই device একই ভিত্তি থেকে
            // বাড়িয়েছে)। কোনটা জিতবে cleanup ঠিক করবে না,
            // মোছা যাবে না, নইলে অন্য device এর বদল হারিয়ে
            // পুরনো passphrase/code ফিরত।
            if other.drive_id == descriptor.drive_id
                && other.generation >= descriptor.generation
                && other.verify_metadata(&dmk)
            {
                self.last_error =
                    Some("অন্য device এ নতুন vault descriptor বসেছে, পুরনো copy মোছা হয়নি".to_string());
                continue;
            }
            if other.drive_id != descriptor.drive_id {
                continue;
            }
            delete.push(m.message_id);
        }
        // Snapshot মোছার আগে প্রতিটা যাচাই: DMK দিয়ে খোলে,
        // এই drive এরই, ভিতরের descriptor বোঝা যায়। ভুয়া
        // snapshot এ বর্তমান descriptor এর copy বসিয়ে আসল
        // snapshot গুলো মোছানো যাবে না, আর অন্য device এর
        // নতুন snapshot (sequence বেশি) বা নতুন descriptor
        // থাকা snapshot ও মোছা যাবে না। যাচাই না হওয়া
        // snapshot থাকলে snapshot মোছাই বন্ধ।
        let snapshots: Vec<&ScannedMessage> = messages
            .iter()
            .filter(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}snapshot"))
            .collect();
        let mut validated: Vec<(&ScannedMessage, u64, Vec<u8>)> = Vec::new();
        let mut unvalidated_snapshot = false;
        for m in &snapshots {
            let Some(document) = m.document.as_deref() else {
                unvalidated_snapshot = true;
                continue;
            };
            match read_snapshot(document, &dmk, None) {
                Ok(snapshot) if snapshot.drive_id == descriptor.drive_id => {
                    validated.push((m, snapshot.meta.sequence, snapshot.descriptor));
                }
                _ => unvalidated_snapshot = true,
            }
        }
        // বর্তমান descriptor থাকা সবচেয়ে নতুন বৈধ snapshot।
        let current_snapshot_sequence = validated
            .iter()
            .filter(|(_, _, embedded)| embedded == &current)
            .map(|(_, sequence, _)| *sequence)
            .max();
        if let (Some(anchor_sequence), false) = (current_snapshot_sequence, unvalidated_snapshot) {
            for (m, sequence, embedded) in &validated {
                if embedded == &current || *sequence >= anchor_sequence {
                    continue;
                }
                // ভিতরে নতুন আসল descriptor থাকলে রাখা।
                let embedded_newer = VaultDescriptor::decode(embedded).is_ok_and(|d| {
                    d.drive_id == descriptor.drive_id
                        && d.generation >= descriptor.generation
                        && d.verify_metadata(&dmk)
                });
                if !embedded_newer {
                    delete.push(m.message_id);
                }
            }
        }
        if delete.is_empty() {
            return;
        }
        delete.sort_unstable();
        delete.dedup();
        let delete_result = self.transport().delete_messages(channel.id, &delete);
        match delete_result {
            Ok(deleted) if deleted < delete.len() => {
                self.last_error = Some(
                    "পুরনো descriptor copy সব মোছা যায়নি, owner account দিয়ে আবার চেষ্টা করুন".to_string(),
                );
            }
            Ok(_) => {}
            Err(e) => {
                self.last_error = Some(format!(
                    "পুরনো descriptor copy মোছা যায়নি ({e}), owner account দিয়ে আবার চেষ্টা করুন"
                ));
            }
        }
    }

    /// Recovery code দিয়ে খোলা। Code Used হয়ে descriptor আবার
    /// channel এ ওঠে, যাতে দ্বিতীয়বার না চলে।
    pub fn unlock_with_recovery_code(&mut self, code: &str) -> Result<()> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("আগে channel বাছতে হবে"))?;
        // অন্য device এ code টা এরই মধ্যে খরচ হয়ে থাকলে
        // পুরনো descriptor দিয়ে আবার চলবে না।
        self.refresh_descriptor_from_channel();
        if self.descriptor.is_none() {
            return Err(state_err("vault descriptor নেই"));
        }
        // কোন entry টা এই code এর, index সহ সরাসরি বের করা।
        // আগের Used entry থাকলে position() সেটাই ফেরত দিয়ে
        // race যাচাই বাদ পড়ে যেত। সব candidate চেষ্টা হয়:
        // সবচেয়ে নতুনটা ভুয়া হলে code টা তাতে মিলবে না,
        // কিন্তু আসলটা পরেরটায় আছে, ভুয়া copy দিয়ে unlock
        // আটকানো যাবে না। পুরনো copy দিয়ে খরচ হওয়া code
        // ফিরবেও না: খোলা DMK দিয়ে নতুন candidate এর MAC
        // যাচাই হয়, আসল নতুন থাকলে code টা ওখানেই শেষ কথা।
        let normalized = normalize_code(code);
        let candidates = self.descriptor_candidate_list();
        let mut chosen: Option<(VaultDescriptor, MasterKey, usize)> = None;
        let mut failure: Option<EngineError> = None;
        // একই মোড়কের ভুয়া copy বারবার Argon2 চালাবে না,
        // কিন্তু cache করা DMK দিয়ে আসল candidate ও যাচাই
        // হবে: skip করলে ভুয়া copy আসল recovery আটকাত।
        let mut tried_wrapped: Vec<(&WrappedKey, Option<MasterKey>)> = Vec::new();
        for candidate in &candidates {
            let mut matched: Option<(&WrappedKey, MasterKey)> = None;
            for entry in candidate.recovery.entries.iter() {
                let opened = match tried_wrapped.iter().find(|(w, _)| *w == &entry.wrapped) {
                    Some((_, cached)) => cached.clone(),
                    None => {
                        let opened = unwrap_master_key(normalized.as_bytes(), &entry.wrapped).ok();
                        tried_wrapped.push((&entry.wrapped, opened.clone()));
                        opened
                    }
                };
                if let Some(dmk) = opened {
                    matched = Some((&entry.wrapped, dmk));
                    break;
                }
            }
            let Some((matched_wrapped, dmk)) = matched else {
                continue;
            };
            let authentic = candidates
                .iter()
                .filter(|c| c.drive_id == candidate.drive_id)
                .filter_map(|c| {
                    let index = c
                        .recovery
                        .entries
                        .iter()
                        .position(|e| &e.wrapped == matched_wrapped)?;
                    let ok = c.verify_metadata(&dmk)
                        || (c.mac.is_none()
                            && c.generation <= 1
                            && (c.verify_dmk(&dmk) || c.verifier.is_none()));
                    ok.then_some((c, index))
                })
                .max_by_key(|(c, _)| c.generation);
            match authentic {
                Some((c, index)) => {
                    chosen = Some((c.clone(), dmk, index));
                    break;
                }
                None => {
                    failure = Some(state_err("vault descriptor মিলছে না, নষ্ট হতে পারে"));
                }
            }
        }
        let Some((original, dmk, redeemed_index)) = chosen else {
            return Err(failure.unwrap_or_else(|| td_core::Error::RecoveryCodeNotFound.into()));
        };
        // এর চেয়ে নতুন আসল descriptor থাকলে code এর অবস্থা
        // ওখানেই ঠিক করা: খরচ হয়ে থাকলে বা তালিকা বদলে
        // থাকলে পুরনো copy দিয়ে চলবে না।
        if let Some(newer) = candidates
            .iter()
            .filter(|c| {
                c.drive_id == original.drive_id
                    && c.generation > original.generation
                    && c.verify_metadata(&dmk)
            })
            .max_by_key(|c| c.generation)
        {
            // নতুন তালিকায় code টা খরচ হলে Used, তালিকা
            // বদলে code টাই না থাকলে Used নয়, অচল code।
            let used = newer
                .recovery
                .entries
                .get(redeemed_index)
                .is_some_and(|e| e.used);
            return Err(if used {
                td_core::Error::RecoveryCodeUsed.into()
            } else {
                td_core::Error::RecoveryCodeNotFound.into()
            });
        }
        if original.recovery.entries[redeemed_index].used {
            return Err(td_core::Error::RecoveryCodeUsed.into());
        }
        if self.descriptor_rolled_back(&original) {
            return Err(state_err(
                "channel এর vault descriptor আগের দেখা descriptor এর চেয়ে পুরনো, unlock বন্ধ রাখা হয়েছে",
            ));
        }
        self.claim_legacy_head(original.drive_id);
        self.note_authentic_descriptor(&original);
        let mut descriptor = original.clone();
        let used_before: Vec<bool> = descriptor.recovery.entries.iter().map(|e| e.used).collect();
        descriptor.recovery.entries[redeemed_index].used = true;
        let redeemed_index = Some(redeemed_index);
        descriptor.generation = descriptor.generation.saturating_add(1);
        descriptor.seal_metadata(&dmk);
        // Code খরচের চিহ্ন channel এ তোলার আগে index পড়া আর
        // blocked যাচাই শেষ: কোনোটা ব্যর্থ হলে code টা খরচ
        // হয়নি, আবার চলবে। আগে post করে পরে load ব্যর্থ হলে
        // delete ব্যর্থ হলেই code পুড়ে যেত।
        self.descriptor = Some(original.clone());
        self.dmk = Some(dmk.clone());
        self.passphrase_memory = None;
        if let Err(e) = self.load_index_from_channel() {
            self.dmk = None;
            self.state = SetupState::NeedsPassphrase { existing: true };
            return Err(e);
        }
        self.register_self_device(now_unix(), true);
        if let Err(e) = self.ensure_self_not_blocked() {
            self.state = SetupState::NeedsPassphrase { existing: true };
            return Err(e);
        }
        // আগে থেকে পড়া না যাওয়া descriptor থাকলে সেটা
        // concurrent জয়ী নয়, ভুয়া বসিয়ে recovery চিরদিন
        // আটকানো যেত। শুধু post এর জানালায় আসা অজানা
        // descriptor এই race আটকাবে।
        let preexisting_unreadable: Vec<i64> = self
            .transport()
            .scan_channel(channel.id)
            .map(|messages| {
                messages
                    .iter()
                    .filter(|m| {
                        m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor")
                            && m.document.is_none()
                    })
                    .map(|m| m.message_id)
                    .collect()
            })
            .unwrap_or_default();
        let posted = match self.post_record_verified(channel.id, "descriptor", &descriptor.encode())
        {
            Ok(id) => id,
            Err(e) => {
                self.dmk = None;
                self.state = SetupState::NeedsPassphrase { existing: true };
                return Err(e);
            }
        };
        // একই মুহূর্তে অন্য device ও একই code খরচ করে থাকলে
        // দুটো Used descriptor channel এ থাকবে। যার message
        // আগে (ছোট id) সেটাই জিতেছে, পরেরটা নিজে lock হয়ে
        // যাবে, এক code দুইবার চলবে না। আগের descriptor
        // download না হলে জয়ী আছে কিনা জানা যায় না: নিজেরটা
        // মুছে আবার চেষ্টা করতে বলা, code খরচ ধরা নয়।
        if let Some(index) = redeemed_index {
            let scan_result = self.transport().scan_channel(channel.id);
            match scan_result {
                Ok(messages) => {
                    let unknown_earlier = messages.iter().any(|m| {
                        m.message_id < posted
                            && !preexisting_unreadable.contains(&m.message_id)
                            && m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor")
                            && m.document.is_none()
                    });
                    let lost_race = messages.iter().any(|m| {
                        m.message_id < posted
                            && m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor")
                            && m.document
                                .as_deref()
                                .and_then(|b| VaultDescriptor::decode(b).ok())
                                .is_some_and(|d| {
                                    d.drive_id == descriptor.drive_id
                                        && d.verify_metadata(&dmk)
                                        && d.recovery.entries.get(index).is_some_and(|e| e.used)
                                        && !used_before.get(index).copied().unwrap_or(true)
                                })
                    });
                    if lost_race || unknown_earlier {
                        let _ = self.transport().delete_messages(channel.id, &[posted]);
                        self.refresh_descriptor_from_channel();
                        self.dmk = None;
                        self.state = SetupState::NeedsPassphrase { existing: true };
                        return Err(state_err(if lost_race {
                            "এই recovery code টা অন্য device এ এরই মধ্যে ব্যবহার হয়েছে"
                        } else {
                            "recovery code যাচাই সম্পূর্ণ হয়নি, আবার চেষ্টা করুন"
                        }));
                    }
                }
                Err(e) => {
                    let _ = self.transport().delete_messages(channel.id, &[posted]);
                    self.dmk = None;
                    self.state = SetupState::NeedsPassphrase { existing: true };
                    return Err(EngineError::State(format!(
                        "recovery code যাচাই হয়নি, আবার চেষ্টা করুন: {e}"
                    )));
                }
            }
        }
        self.note_authentic_descriptor(&descriptor);
        self.descriptor = Some(descriptor);
        self.unlocked_via_recovery = true;
        self.state = SetupState::Ready;
        self.register_self_device(now_unix(), true);
        self.restore_pending();
        self.save_session();
        // খরচ হওয়া code এর পুরনো মোড়ক থাকা copy মোছা।
        self.cleanup_superseded_descriptors();
        Ok(())
    }

    /// Recovery code দিয়ে ঢোকার পর নতুন passphrase বসানো
    /// (M3)। পুরনো passphrase জানা নেই বলেই code ব্যবহার
    /// হয়েছে, তাই পুরনোটা চাওয়া হয় না; DMK নতুন passphrase
    /// দিয়ে আবার মোড়া হয়, বাকি recovery code আগের মতোই
    /// চলে। শুধু recovery দিয়ে ঢোকা অবস্থাতেই চলবে।
    pub fn reset_passphrase_after_recovery(&mut self, new: &str) -> Result<()> {
        if !self.unlocked_via_recovery {
            return Err(state_err(
                "নতুন passphrase বসাতে recovery code দিয়ে ঢুকতে হবে, নয়তো পুরনো passphrase দিয়ে বদলান",
            ));
        }
        // Read-only/paused/revoked device passphrase বদলাতে
        // পারবে না: এটা মালিকের কাজ, সাধারণ file কাজ নয়।
        self.authorize_owner_self()?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let dmk = self.require_unlocked()?.clone();
        let mut descriptor = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("vault নেই"))?;
        if !passphrase_strong_enough(new) {
            return Err(state_err(
                "passphrase যথেষ্ট শক্ত নয়: পাঁচ-সাতটা আলাদা শব্দের বাক্য দিন, একই শব্দ বারবার নয়",
            ));
        }
        descriptor.passphrase_wrapped = wrap_master_key(new.as_bytes(), &dmk, self.kdf)?;
        descriptor.generation = descriptor.generation.saturating_add(1);
        descriptor.seal_metadata(&dmk);
        self.post_record_verified(channel.id, "descriptor", &descriptor.encode())?;
        self.note_authentic_descriptor(&descriptor);
        self.descriptor = Some(descriptor);
        self.passphrase_memory = Some(zeroize::Zeroizing::new(new.to_string()));
        self.unlocked_via_recovery = false;
        self.cleanup_superseded_descriptors();
        Ok(())
    }

    pub fn needs_passphrase_reset(&self) -> bool {
        self.unlocked_via_recovery && self.is_unlocked()
    }

    pub fn lock(&mut self) {
        // Lock মানে keyring session ও মুছে যাবে, আবার passphrase।
        let target = self
            .descriptor
            .as_ref()
            .map(|d| format!("drive-{}", hex(&d.drive_id)));
        if let Some(target) = target {
            if let Err(e) = self.session_store.clear(&target) {
                self.session_error = Some(e.to_string());
                self.session_clear_failed = true;
                self.last_error = Some("session মোছা যায়নি, passphrase ছাড়া আবার খুলবে না".to_string());
            }
        }
        // MasterKey drop হলেই memory মুছে যায় (ZeroizeOnDrop)।
        self.dmk = None;
        self.passphrase_memory = None;
        self.unlocked_via_recovery = false;
        self.pending_codes.clear();
        // Plaintext cache lock এর পর পড়ে থাকবে না (H5)।
        // মোছা ব্যর্থ হলে চুপ নয়, জানানো হয়।
        if let Err(e) = self.clear_cache() {
            self.last_error = Some(format!("cache মোছা যায়নি: {e}"));
        }
        if self.descriptor.is_some() {
            self.state = SetupState::Locked;
        }
    }

    /// শুধু unlock অবস্থায়, Account page এর চোখের বোতামের জন্য।
    /// Folder সীমাবদ্ধ/read-only device passphrase দেখতেও
    /// পারবে না, এটা মালিকের তথ্য।
    pub fn reveal_passphrase(&self) -> Option<&str> {
        if self.is_unlocked() && self.authorize_owner_self().is_ok() {
            self.passphrase_memory.as_ref().map(|p| p.as_str())
        } else {
            None
        }
    }

    pub fn add_recovery_code(&mut self) -> Result<String> {
        // Setup এর code দেখানোর অবস্থায় চললে pending_codes
        // বদলে গিয়ে আসল ছয়টা code হারাত। শুধু Ready অবস্থায়।
        if self.state != SetupState::Ready {
            return Err(state_err("আগে setup শেষ করে drive খুলুন"));
        }
        self.authorize_owner_self()?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let dmk = self.require_unlocked()?.clone();
        let mut descriptor = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("vault নেই"))?;
        let code = descriptor.recovery.add_code(&dmk, self.kdf)?;
        descriptor.generation = descriptor.generation.saturating_add(1);
        descriptor.seal_metadata(&dmk);
        self.post_record_verified(channel.id, "descriptor", &descriptor.encode())?;
        self.note_authentic_descriptor(&descriptor);
        self.descriptor = Some(descriptor);
        self.pending_codes = vec![code.clone()];
        self.cleanup_superseded_descriptors();
        Ok(code)
    }

    /// Passphrase বদল: পুরনোটা যাচাই করে DMK নতুন passphrase
    /// দিয়ে আবার মোড়ক, descriptor channel এ। File আবার
    /// encrypt করতে হয় না, recovery code গুলো আগের মতোই চলে।
    pub fn change_passphrase(&mut self, old: &str, new: &str) -> Result<()> {
        self.authorize_owner_self()?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let dmk = self.require_unlocked()?.clone();
        let mut descriptor = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("vault নেই"))?;
        // পুরনো passphrase ঠিক কিনা মোড়ক খুলে যাচাই, আর সেটা
        // এই drive এরই DMK কিনা।
        let old_dmk = unwrap_master_key(old.as_bytes(), &descriptor.passphrase_wrapped)
            .map_err(|_| state_err("পুরনো passphrase ভুল"))?;
        if old_dmk.0 != dmk.0 {
            return Err(state_err("vault descriptor মিলছে না, নষ্ট হতে পারে"));
        }
        if !passphrase_strong_enough(new) {
            return Err(state_err(
                "passphrase যথেষ্ট শক্ত নয়: পাঁচ-সাতটা আলাদা শব্দের বাক্য দিন, একই শব্দ বারবার নয়",
            ));
        }
        descriptor.passphrase_wrapped = wrap_master_key(new.as_bytes(), &dmk, self.kdf)?;
        descriptor.generation = descriptor.generation.saturating_add(1);
        descriptor.seal_metadata(&dmk);
        self.post_record_verified(channel.id, "descriptor", &descriptor.encode())?;
        self.note_authentic_descriptor(&descriptor);
        self.descriptor = Some(descriptor);
        self.passphrase_memory = Some(zeroize::Zeroizing::new(new.to_string()));
        self.cleanup_superseded_descriptors();
        Ok(())
    }

    pub fn log_out(&mut self) -> Result<()> {
        self.transport().sign_out()?;
        self.lock();
        self.account_name = None;
        self.state = SetupState::NeedsLogin;
        Ok(())
    }

    pub fn health_text(&self) -> String {
        match (&self.channel, self.is_unlocked()) {
            (Some(channel), true) => format!(
                "OK · {} · {} files · snapshot {}",
                channel.title,
                self.index.files.len(),
                self.snapshot_sequence
            ),
            (Some(_), false) => "Locked".to_string(),
            (None, _) => "No channel".to_string(),
        }
    }

    pub fn recovery_status(&self) -> Vec<bool> {
        self.descriptor
            .as_ref()
            .map(|d| d.recovery.entries.iter().map(|e| e.used).collect())
            .unwrap_or_default()
    }

    fn load_index_from_channel(&mut self) -> Result<()> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let dmk = self
            .dmk
            .as_ref()
            .ok_or_else(|| state_err("locked"))?
            .clone();
        let drive_id = self.descriptor.as_ref().map(|d| d.drive_id);
        let messages = self.transport().scan_channel(channel.id)?;
        self.index_incomplete = false;
        self.journal_gap_only = false;
        let snapshot_scan_truncated = messages
            .iter()
            .any(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}truncated-snapshot"));
        let mut warnings: Vec<String> = Vec::new();

        let snapshot_messages: Vec<&ScannedMessage> = messages
            .iter()
            .filter(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}snapshot"))
            .collect();
        let missing_snapshots = snapshot_messages
            .iter()
            .filter(|m| m.document.is_none())
            .count();
        let snapshot_blobs: Vec<Vec<u8>> = snapshot_messages
            .iter()
            .filter_map(|m| m.document.clone())
            .collect();
        // সব journal record, sequence অনুযায়ী। Device তালিকা আর
        // version ইতিহাস পুরো journal থেকেই তৈরি হয়, snapshot এর
        // আগের ঘটনাও বাদ যায় না। পড়া না যাওয়া batch চুপচাপ
        // বাদ নয়, সতর্কতা থাকবে।
        let mut all_records: Vec<JournalEnvelope> = Vec::new();
        let mut unreadable_journals = 0usize;
        let mut corrupted_journals = 0usize;
        let mut missing_journals = 0usize;
        for m in messages
            .iter()
            .filter(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}journal"))
        {
            match &m.document {
                Some(blob) => match open_journal_batch(&dmk, blob) {
                    Ok(batch) => all_records.extend(batch),
                    Err(_) => {
                        // আসল journal batch এর magic (TDJRNL01/02)
                        // আর nonce+tag এর জায়গা থাকলেও AEAD
                        // মিলছে না: এটা নষ্ট হয়ে যাওয়া আসল
                        // record হতে পারে, অসম্পূর্ণ তালিকার ওপর
                        // লিখলে আসল পরিবর্তন ঢেকে যাবে, তাই
                        // লেখা বন্ধ। Magic ই নেই এমন blob ভুয়া
                        // জঞ্জাল: একটা বসিয়ে চিরদিন লেখা বন্ধ
                        // রাখা যাবে না, সতর্কতা থাকবে, লেখা চলবে।
                        // Download ব্যর্থ (document নেই) আলাদা:
                        // আসল record হতে পারে, তখনও লেখা বন্ধ।
                        if blob.len() >= 8 + 24 + 16
                            && (&blob[..8] == b"TDJRNL02" || &blob[..8] == b"TDJRNL01")
                        {
                            corrupted_journals += 1;
                        } else {
                            unreadable_journals += 1;
                        }
                    }
                },
                None => missing_journals += 1,
            }
        }
        if unreadable_journals > 0 {
            warnings.push(format!("{unreadable_journals} journal record পড়া যায়নি"));
        }
        if corrupted_journals > 0 {
            warnings.push(format!(
                "{corrupted_journals} journal record নষ্ট, লেখা বন্ধ রাখা হয়েছে"
            ));
        }
        if missing_journals > 0 {
            warnings.push(format!("{missing_journals} journal record download হয়নি"));
        }
        // ক্রম timestamp/device/counter। Dedup শুধু হুবহু একই
        // record এ; একই counter অন্য device থেকে আলাদা
        // record, দুটোই থাকবে, revoke হারাবে না (H1)। একই
        // (device, counter) এ আলাদা record হলে দুটোই রাখা
        // হয় device হিসাবের জন্য, index replay দ্বিতীয়টাকে
        // conflict বলে দেখাবে।
        all_records.sort_by(td_core::index::journal_order);
        let mut deduped: Vec<JournalEnvelope> = Vec::with_capacity(all_records.len());
        let mut seen_identities: std::collections::HashSet<([u8; 16], u64)> =
            std::collections::HashSet::new();
        for record in all_records {
            // সাজানো বলে হুবহু একই record পাশাপাশি থাকে।
            if deduped.last() == Some(&record) {
                continue;
            }
            if !seen_identities.insert((record.device_id, record.sequence)) {
                if record.device_id == self.device_id {
                    // নিজের id থেকেই দুই রকম record মানে এই
                    // device এর পরিচয় আরেক জায়গায় চলছে (clone
                    // করা PC/state), নয়তো আগের লেখা আবার
                    // ব্যবহার হয়েছে। একটা record conflict হয়ে
                    // হারাতে পারে, পরিচয় বদলানোই পথ।
                    warnings.push(
                        "এই device এর পরিচয় আরেক জায়গায়ও চলছে বলে মনে হচ্ছে (একই device id থেকে দুই রকম journal record)। Devices পাতা থেকে এই device এর identity reset করুন, নইলে record হারাতে পারে"
                            .into(),
                    );
                } else {
                    warnings.push(format!(
                        "journal record {} একই device থেকে দুই রকম, দুটোই রাখা হয়েছে",
                        record.sequence
                    ));
                }
            }
            deduped.push(record);
        }
        let all_records = deduped;
        let journal_record_count = all_records.len();
        self.scan_journal_incomplete = missing_journals > 0 || corrupted_journals > 0;
        self.rebuild_versions_and_devices(&all_records);

        let snapshot = choose_latest_valid_snapshot_for(&snapshot_blobs, &dmk, drive_id.as_ref());
        let mut journal_gap = false;
        let note_conflicts = |conflicts: &[td_core::index::Conflict],
                              warnings: &mut Vec<String>,
                              journal_gap: &mut bool| {
            if conflicts.iter().any(|c| {
                matches!(c.kind, td_core::index::ConflictKind::SequenceGap { .. })
                    || c.also_gap.is_some()
            }) {
                *journal_gap = true;
            }
            if !conflicts.is_empty() {
                warnings.push(format!("{} journal record মেলেনি", conflicts.len()));
            }
        };
        if missing_snapshots > 0 || missing_journals > 0 || corrupted_journals > 0 {
            self.index_incomplete = true;
        }
        if missing_snapshots > 0 {
            warnings.push(format!(
                "{missing_snapshots} snapshot download হয়নি, পুরনো snapshot থেকে তালিকা আসতে পারে"
            ));
        }
        if snapshot.is_none() && !snapshot_blobs.is_empty() {
            warnings.push("কোনো snapshot পড়া যায়নি, caption থেকে তালিকা ফেরানো হয়েছে".into());
        }
        if snapshot_scan_truncated {
            warnings
                .push("snapshot scan সীমায় কাটা পড়েছে, পুরনো snapshot scan এর বাইরে থাকতে পারে".into());
        }
        // Snapshot বন্যায় আসলগুলো scan এর বাইরে গেলে
        // snapshot None হয়ে rollback যাচাই এড়িয়ে যেত।
        // আগে নতুন snapshot দেখা থাকলে এখন একটাও বৈধ না
        // পাওয়া মানেই অসম্পূর্ণ, লেখা বন্ধ।
        if snapshot.is_none() && self.known_snapshot_sequence > 0 {
            self.index_incomplete = true;
            warnings.push("আগে দেখা snapshot এখন পাওয়া যাচ্ছে না, লেখা বন্ধ রাখা হয়েছে".into());
        }
        if let Some(snapshot) = snapshot {
            // Rollback: এই PC আগে এর চেয়ে নতুন snapshot
            // দেখেছে, channel এ এখন পুরনোটাই সবচেয়ে নতুন।
            // নতুনটা মোছা/ফিরিয়ে আনা হয়েছে ধরে লেখা বন্ধ,
            // নইলে পুরনো অবস্থার ওপর লিখে আসলটা ঢেকে যেত।
            if snapshot.meta.sequence < self.known_snapshot_sequence {
                self.index_incomplete = true;
                warnings.push(
                    "channel এর snapshot আগের দেখা snapshot এর চেয়ে পুরনো, লেখা বন্ধ রাখা হয়েছে".into(),
                );
            } else if snapshot.meta.sequence == self.known_snapshot_sequence
                && self.known_snapshot_sequence > 0
                && snapshot.meta.hash != self.known_snapshot_hash
            {
                // একই sequence এ অন্য hash মানে fork: সতর্কতা
                // দিয়ে এগোলে fork টাই নতুন মাথা হয়ে যেত।
                self.index_incomplete = true;
                warnings.push("একই sequence এ অন্য snapshot পাওয়া গেছে, লেখা বন্ধ রাখা হয়েছে".into());
            } else if snapshot.meta.sequence == self.known_snapshot_sequence.saturating_add(1)
                && self.known_snapshot_sequence > 0
                && snapshot.meta.previous_hash != self.known_snapshot_hash
            {
                // জানা মাথার ঠিক পরের sequence অথচ আগের hash
                // মেলে না: fork। আরও এগিয়ে থাকলে মাঝের
                // snapshot cleanup এ মুছে যাওয়া বৈধ হতে পারে,
                // তাই সেখানে কড়া যাচাই নয়।
                self.index_incomplete = true;
                warnings.push(
                    "snapshot এর আগের hash জানা snapshot এর সাথে মেলে না, লেখা বন্ধ রাখা হয়েছে".into(),
                );
            }
            if snapshot.meta.sequence >= self.known_snapshot_sequence && !self.index_incomplete {
                self.known_snapshot_sequence = snapshot.meta.sequence;
                self.known_snapshot_hash = snapshot.meta.hash;
                self.remember_known_head();
            }
            self.snapshot_sequence = snapshot.meta.sequence;
            self.snapshot_hash = snapshot.meta.hash;
            self.snapshot_created_unix = Some(snapshot.created_unix);
            let legacy = snapshot.meta.version < 3;
            let legacy_sequence = snapshot.journal_sequence;
            self.index = snapshot.index;
            if legacy && legacy_sequence > 0 {
                // পুরনো snapshot এ per-device হিসাব নেই, শুধু
                // scalar। ওই পর্যন্ত record snapshot এ আছে ধরে
                // চিহ্ন দেওয়া হয়, তবে একই counter এ দুই device
                // এর সংঘর্ষ থাকলে সেই record গুলো আবার replay
                // হয়: আগের code একটা ফেলে দিয়েছিল, সেটা
                // ফেরানোর চেষ্টা, conflict হলে দেখা যাবে।
                let mut colliding: Vec<JournalEnvelope> = Vec::new();
                for record in all_records.iter().filter(|r| r.sequence <= legacy_sequence) {
                    let collision = all_records.iter().any(|other| {
                        other.sequence == record.sequence && other.device_id != record.device_id
                    });
                    if collision {
                        colliding.push(record.clone());
                    } else {
                        self.index
                            .journal_mark_applied(&record.device_id, record.sequence);
                    }
                }
                if !colliding.is_empty() {
                    warnings.push(format!(
                        "পুরনো journal এ {} record এর counter সংঘর্ষ ছিল, আবার মেলানো হয়েছে",
                        colliding.len()
                    ));
                    let report = self.index.replay_journal(colliding);
                    note_conflicts(&report.conflicts, &mut warnings, &mut journal_gap);
                }
            }
            let records: Vec<JournalEnvelope> = all_records
                .into_iter()
                .filter(|r| !self.index.journal_applied(&r.device_id, r.sequence))
                .collect();
            let report = self.index.replay_journal(records);
            note_conflicts(&report.conflicts, &mut warnings, &mut journal_gap);
        } else {
            let scanned: Vec<ScannedCaption> = messages
                .iter()
                .filter(|m| m.caption.starts_with("TD1."))
                .map(|m| ScannedCaption {
                    text: m.caption.clone(),
                    message_id: m.message_id,
                })
                .collect();
            let report =
                rebuild_from_captions(&dmk, &drive_id.unwrap_or([0u8; 16]), &scanned, now_unix());
            if !report.conflicts.is_empty() {
                warnings.push(format!(
                    "caption থেকে ফেরাতে {} জায়গায় অমিল",
                    report.conflicts.len()
                ));
            }
            if !report.incomplete_files.is_empty() {
                warnings.push(format!(
                    "{} file এর সব part পাওয়া যায়নি",
                    report.incomplete_files.len()
                ));
            }
            self.index = report.index;
            if !all_records.is_empty() {
                let replay = self.index.replay_journal(all_records);
                note_conflicts(&replay.conflicts, &mut warnings, &mut journal_gap);
            }
        }
        if journal_gap {
            // মাঝের journal record নেই: অসম্পূর্ণ তালিকার ওপর
            // লিখলে বা snapshot বসালে ফাঁকটা স্থায়ী হয়ে যেত।
            // লেখা বন্ধ; মালিক মেনে নিলে repair পথ আছে।
            self.journal_gap_only = !self.index_incomplete;
            self.index_incomplete = true;
            warnings.push("journal এ মাঝের record পাওয়া যায়নি, লেখা বন্ধ রাখা হয়েছে".into());
        }
        // Purge মাঝপথে আটকে থাকা file তালিকায় ফিরবে না,
        // caption rebuild এ উঠে এলেও নয়। Part বাকি থাকলে
        // পরের purge চালালে মোছা শেষ হবে।
        for id in &self.index.purging {
            self.pending_purges.entry(*id).or_insert(0);
        }
        for id in self.pending_purges.keys() {
            self.index.files.remove(id);
        }
        if !self.pending_purges.is_empty() {
            warnings.push(format!(
                "{} file এর purge অসম্পূর্ণ, trash purge আবার চালালে শেষ হবে",
                self.pending_purges.len()
            ));
        }
        // Purge শেষ হওয়া file orphan caption থেকে ফিরবে না।
        for id in &self.purged_file_ids {
            self.index.files.remove(id);
        }
        // Trashed অথচ সময় জানা নেই (caption rebuild বা পুরনো
        // snapshot): এখন থেকে grace period ধরা হবে আর snapshot
        // এ লিখে রাখা হবে, নইলে প্রতিবার load এ সময় পিছিয়ে
        // purge কখনোই হতো না। আসল trash এর সময় এর চেয়ে
        // আগের হলেও grace শুধু লম্বা হয়, আগে মোছা হয় না।
        let load_now = now_unix();
        let mut stamped = 0usize;
        for file in self.index.files.values_mut() {
            if file.trashed && file.trashed_unix.is_none() {
                file.trashed_unix = Some(load_now);
                stamped += 1;
            }
        }
        for folder in self.index.folders.values_mut() {
            if folder.trashed && folder.trashed_unix.is_none() {
                folder.trashed_unix = Some(load_now);
                stamped += 1;
            }
        }
        if stamped > 0 {
            warnings.push(format!(
                "{stamped} trashed জিনিসের trash এর সময় জানা ছিল না, এখন থেকে 30 দিন ধরা হয়েছে"
            ));
        }
        self.last_error = if warnings.is_empty() {
            None
        } else {
            Some(warnings.join("; "))
        };
        // Compaction (M5): journal অনেক বড় হলে নতুন snapshot
        // বসিয়ে পরের load এর replay ছোট রাখা। পুরনো journal
        // message মোছা হয় না: device/version ইতিহাস ওখান
        // থেকেই আসে, আর মোছা অন্য device এর হিসাব ভাঙতে
        // পারত। Snapshot ব্যর্থ হলে load ব্যর্থ নয়।
        if (journal_record_count >= 500 || stamped > 0)
            && self
                .authorize_self(DeviceAction::Modify, None, now_unix())
                .is_ok()
        {
            let warnings_text = self.last_error.clone();
            self.post_snapshot_best_effort(now_unix());
            if warnings_text.is_some() {
                self.last_error = warnings_text;
            }
        }
        Ok(())
    }

    /// Journal ইতিহাস থেকে আগের version আর device তালিকা।
    /// Device ঘটনা পরপর প্রয়োগ হয়, শেষ অবস্থাই থাকে। নিজের
    /// device এর স্থানীয় নাম/সীমা journal এ না থাকলে মুছে যায় না,
    /// ঘটনা শুধু যেটা বলে সেটাই বদলায়।
    fn rebuild_versions_and_devices(&mut self, records: &[JournalEnvelope]) {
        let journal_incomplete = self.scan_journal_incomplete;
        // Journal ই আসল হিসাব: local devices.txt থেকে আসা
        // সীমা/সীমাবদ্ধতা আগে মুছে journal record দিয়ে আবার
        // বসানো হয়। নইলে সীমাবদ্ধ device নিজের devices.txt
        // বদলে folder সীমা তুলে মালিকের কাজ করতে পারত।
        // কিন্তু journal অসম্পূর্ণ হলে restriction record টাই
        // হারিয়ে থাকতে পারে: তখন মুছলে fail-open হতো, তাই
        // স্থানীয় সীমাই থাকে আর মালিকের কাজ বন্ধ থাকে।
        if journal_incomplete {
            // নিচের replay তবু চলবে, শুধু reset টা নয়।
        } else {
            for d in self.devices.devices.values_mut() {
                d.read_only = false;
                d.upload_limit_bps = None;
                d.download_limit_bps = None;
                d.monthly_limit_bytes = None;
                d.allowed_folders = None;
                d.recovery_codes_allowed = false;
            }
            self.devices.recovery_folder_id = None;
        }
        self.versions = VersionStore::new();
        self.pending_purges.clear();
        self.purged_file_ids.clear();
        let mut current: HashMap<FileId, (FileEntry, i64)> = HashMap::new();
        // Index replay যে record বাতিল করে, version/device/
        // purge হিসাবেও সেটা চলবে না। নইলে বাতিল FilePurged
        // জীবন্ত file সরিয়ে দিত, বাতিল FileUpdated ভুয়া
        // version বানাত। গোড়া থেকে simulation replay করে
        // যাচাই। ব্যতিক্রম: একই পরিচয়ে আলাদা device record
        // (clone) দ্বিতীয়টাও চলবে, revoke হারাবে না।
        let mut sim = DriveIndex::new();
        for env in records {
            let mut duplicate_tightening = false;
            let accepted = match sim.apply_journal(env) {
                Ok(()) => true,
                Err(c) if matches!(c.kind, td_core::index::ConflictKind::SequenceGap { .. }) => {
                    sim.journal_applied(&env.device_id, env.sequence)
                }
                Err(c)
                    if matches!(c.kind, td_core::index::ConflictKind::DuplicateSequence)
                        && match &env.record {
                            // Clone করা device একই counter এ
                            // DeviceRejoined/Active বসিয়ে revoke
                            // উল্টাতে পারবে না। Duplicate counter এ
                            // শুধু কড়া করা (revoke/block/pause/
                            // read-only/remove) চলবে, যাতে আসল
                            // revoke ও হারায় না।
                            JournalRecord::DeviceRemoved { .. } => true,
                            // Duplicate counter এ access record
                            // শুধু কড়া দিক merge হবে (নিচে)।
                            JournalRecord::DeviceAccessChanged {
                                allowed_folders,
                                recovery_codes_allowed,
                                ..
                            } => allowed_folders.is_some() || !recovery_codes_allowed,
                            JournalRecord::DeviceChanged {
                                state_code,
                                read_only,
                                upload_limit_bps,
                                download_limit_bps,
                                monthly_limit_bytes,
                                ..
                            } => {
                                *state_code != 0
                                    || *read_only
                                    || upload_limit_bps.is_some()
                                    || download_limit_bps.is_some()
                                    || monthly_limit_bytes.is_some()
                            }
                            _ => false,
                        } =>
                {
                    duplicate_tightening = true;
                    true
                }
                Err(_) => false,
            };
            if !accepted {
                continue;
            }
            match &env.record {
                JournalRecord::FileAdded { entry } => {
                    self.purged_file_ids.remove(&entry.id);
                    current.insert(entry.id, ((**entry).clone(), env.timestamp_unix));
                }
                JournalRecord::FileUpdated { entry, .. } => {
                    if let Some((old, created)) = current.get(&entry.id) {
                        self.versions.record_current(
                            old,
                            *created,
                            env.timestamp_unix,
                            env.device_id,
                        );
                    }
                    current.insert(entry.id, ((**entry).clone(), env.timestamp_unix));
                }
                JournalRecord::FilePurgeStarted { id, base_revision } => {
                    self.pending_purges.insert(*id, *base_revision);
                }
                JournalRecord::FilePurged { id, .. } => {
                    self.pending_purges.remove(id);
                    self.purged_file_ids.insert(*id);
                    current.remove(id);
                    self.versions.remove_file(id);
                }
                JournalRecord::DeviceSeen { id, name, at_unix } => {
                    // DeviceSeen শুধু পরিচয়/নাম। Revoke বা
                    // remove এটা উল্টাবে না, পুরনো record আবার
                    // পড়লেও নয় (H6)। সরানো device register
                    // হয় না, চিহ্ন থাকে।
                    let is_new = self.devices.register(*id, name.clone(), *at_unix);
                    if !is_new {
                        if let Some(d) = self.devices.devices.get_mut(id) {
                            d.name = name.clone();
                            d.last_active_unix = (*at_unix).max(d.last_active_unix);
                        }
                    }
                }
                JournalRecord::DeviceRejoined { id, name, at_unix } => {
                    // Passphrase দিয়ে ফেরা: সরানো চিহ্ন সরবে,
                    // revoked থেকে সক্রিয়, blocked হলে নয়।
                    self.devices.allow_rejoin(id);
                    let is_new = self.devices.register(*id, name.clone(), *at_unix);
                    if !is_new {
                        if let Some(d) = self.devices.devices.get_mut(id) {
                            d.name = name.clone();
                            if d.state == DeviceState::Revoked {
                                d.state = DeviceState::Active;
                            }
                        }
                    }
                }
                JournalRecord::DeviceChanged {
                    id,
                    state_code,
                    read_only,
                    upload_limit_bps,
                    download_limit_bps,
                    monthly_limit_bytes,
                    at_unix,
                } => {
                    if !self.devices.devices.contains_key(id) {
                        self.devices.register(*id, "Device".to_string(), *at_unix);
                    }
                    if let Some(d) = self.devices.devices.get_mut(id) {
                        if duplicate_tightening {
                            // Duplicate counter এর record পুরোটা
                            // বসবে না, শুধু কড়া দিকটা merge:
                            // Blocked থেকে Active/Revoked/Paused
                            // নামা, read-only বা limit ওঠা চলবে
                            // না। অজানা state_code উপেক্ষা।
                            let severity = |state: DeviceState| match state {
                                DeviceState::Active => 0,
                                DeviceState::Paused => 1,
                                DeviceState::Revoked => 2,
                                DeviceState::Blocked => 3,
                            };
                            if let Some(state) = DeviceState::from_code(*state_code) {
                                if severity(state) > severity(d.state) {
                                    d.state = state;
                                }
                            }
                            d.read_only = d.read_only || *read_only;
                            let tighter = |old: Option<u64>, new: Option<u64>| match (old, new) {
                                (Some(a), Some(b)) => Some(a.min(b)),
                                (Some(a), None) => Some(a),
                                (None, b) => b,
                            };
                            d.upload_limit_bps = tighter(d.upload_limit_bps, *upload_limit_bps);
                            d.download_limit_bps =
                                tighter(d.download_limit_bps, *download_limit_bps);
                            d.monthly_limit_bytes =
                                tighter(d.monthly_limit_bytes, *monthly_limit_bytes);
                        } else {
                            if let Some(state) = DeviceState::from_code(*state_code) {
                                d.state = state;
                            }
                            d.read_only = *read_only;
                            d.upload_limit_bps = *upload_limit_bps;
                            d.download_limit_bps = *download_limit_bps;
                            d.monthly_limit_bytes = *monthly_limit_bytes;
                        }
                    }
                }
                JournalRecord::DeviceAccessChanged {
                    id,
                    allowed_folders,
                    recovery_codes_allowed,
                    recovery_folder_id,
                    at_unix,
                } => {
                    if !self.devices.devices.contains_key(id) {
                        self.devices.register(*id, "Device".to_string(), *at_unix);
                    }
                    if recovery_folder_id.is_some() {
                        self.devices.recovery_folder_id = *recovery_folder_id;
                    }
                    if let Some(d) = self.devices.devices.get_mut(id) {
                        if duplicate_tightening {
                            // শুধু কড়া দিক: folder তালিকা
                            // ছোট হওয়া, recovery অনুমতি ওঠা নয়।
                            if let Some(new) = allowed_folders {
                                let new_set: std::collections::BTreeSet<FolderId> =
                                    new.iter().copied().collect();
                                d.allowed_folders = Some(match &d.allowed_folders {
                                    Some(old) => old.intersection(&new_set).copied().collect(),
                                    None => new_set,
                                });
                            }
                            d.recovery_codes_allowed =
                                d.recovery_codes_allowed && *recovery_codes_allowed;
                        } else {
                            d.allowed_folders = allowed_folders
                                .as_ref()
                                .map(|folders| folders.iter().copied().collect());
                            d.recovery_codes_allowed = *recovery_codes_allowed;
                        }
                    }
                }
                JournalRecord::DeviceRemoved { id } => {
                    self.devices.remove(id);
                }
                _ => {}
            }
        }
    }

    fn post_snapshot(&mut self, now: i64) -> Result<()> {
        if self.index_incomplete {
            return Err(state_err("তালিকা অসম্পূর্ণ, snapshot বসানো হয়নি"));
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let mut descriptor = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("vault নেই"))?;
        let dmk = self
            .dmk
            .as_ref()
            .ok_or_else(|| state_err("locked"))?
            .clone();
        // Snapshot header এর descriptor copy ও MAC সহ যাবে,
        // নইলে anchor থেকে বদলানো copy ফিরত। MAC বসানো মানে
        // descriptor বদলানো, তাই generation বাড়িয়ে আসল
        // descriptor record হিসেবেও channel এ উঠবে: শুধু
        // snapshot এর ভিতরে নতুন রূপ থাকলে cleanup আসল
        // descriptor message টাকে পুরনো ভেবে মুছে দিত, আর
        // একই generation এ দুই রকম আসল copy থাকত।
        if !descriptor.verify_metadata(&dmk) {
            descriptor.generation = descriptor.generation.saturating_add(1);
            descriptor.seal_metadata(&dmk);
            self.post_record_verified(channel.id, "descriptor", &descriptor.encode())?;
            self.note_authentic_descriptor(&descriptor);
            self.descriptor = Some(descriptor.clone());
        }
        let sequence = self
            .snapshot_sequence
            .max(self.known_snapshot_sequence)
            .saturating_add(1);
        let (meta, blob) = make_snapshot(
            &self.index,
            descriptor.drive_id,
            &dmk,
            sequence,
            self.snapshot_hash,
            now,
            &descriptor.encode(),
        );
        self.transport()
            .post_record(channel.id, "snapshot", &blob)?;
        self.snapshot_sequence = sequence;
        self.snapshot_hash = meta.hash;
        self.known_snapshot_sequence = sequence;
        self.known_snapshot_hash = meta.hash;
        self.snapshot_created_unix = Some(now);
        self.remember_known_head();
        Ok(())
    }

    /// Snapshot শুধু তাড়াতাড়ি ফেরার জন্য, journal আর caption
    /// ই আসল হিসাব। Snapshot উঠতে ব্যর্থ হলে মূল কাজটা ব্যর্থ
    /// বলে দেখানো হবে না, কারণটা last_error এ থাকবে।
    fn post_snapshot_best_effort(&mut self, now: i64) {
        if let Err(e) = self.post_snapshot(now) {
            self.last_error = Some(format!("snapshot ওঠেনি: {e}"));
        }
    }

    /// Record post, উত্তর হারালে scan করে যাচাই: record টা
    /// channel এ পৌঁছে থাকলে সফলই, আবার post করে duplicate
    /// বানানো নয়। Scan ও ব্যর্থ হলে আসল error।
    fn post_record_verified(&mut self, channel_id: i64, kind: &str, bytes: &[u8]) -> Result<i64> {
        let posted = self.transport().post_record(channel_id, kind, bytes);
        match posted {
            Ok(id) => Ok(id),
            Err(e) => {
                let caption = format!("{RECORD_CAPTION_PREFIX}{kind}");
                if let Ok(messages) = self.transport().scan_channel(channel_id) {
                    if let Some(found) = messages
                        .iter()
                        .find(|m| m.caption == caption && m.document.as_deref() == Some(bytes))
                    {
                        return Ok(found.message_id);
                    }
                }
                Err(e)
            }
        }
    }

    fn journal(&mut self, record: JournalRecord, now: i64) -> Result<()> {
        if self.index_incomplete {
            return Err(state_err(
                "তালিকা অসম্পূর্ণ পড়া হয়েছে (journal/snapshot download ব্যর্থ), লেখা বন্ধ। Connection ঠিক করে app আবার খুলুন",
            ));
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let dmk = self.require_unlocked()?.clone();
        let env = JournalEnvelope {
            // Per-device counter: অন্য device এর counter এর
            // সাথে মিললেও পরিচয় আলাদা (H1)।
            sequence: self.index.next_journal_counter(&self.device_id),
            device_id: self.device_id,
            timestamp_unix: now,
            // Lamport: দেখা সব record এর পরে, causal ক্রম
            // একই second হলেও ঠিক থাকে।
            lamport: self.index.journal_lamport.saturating_add(1),
            record,
        };
        // আগে স্থানীয়ভাবে প্রয়োগ করে যাচাই, channel এ পাঠানো
        // ব্যর্থ হলে আগের অবস্থা ফিরিয়ে আনা। নইলে স্থানীয় index
        // channel থেকে এগিয়ে গিয়ে দুই device দুই রকম দেখত।
        let backup = self.index.clone();
        if let Err(c) = self.index.apply_journal(&env) {
            // SequenceGap সতর্কতা, record প্রয়োগ হয়ে থাকলে
            // ব্যর্থতা নয়, channel এ যাবে। প্রয়োগ না হলে
            // আসল conflict টাই ব্যর্থতা।
            if !(matches!(c.kind, td_core::index::ConflictKind::SequenceGap { .. })
                && self.index.journal_applied(&env.device_id, env.sequence))
            {
                self.index = backup;
                return Err(state_err(&format!("journal conflict: {:?}", c.kind)));
            }
        }
        let blob = seal_journal_batch(&dmk, std::slice::from_ref(&env));
        let post_result = self.post_record_verified(channel.id, "journal", &blob);
        if let Err(e) = post_result {
            self.index = backup;
            // Counter টা পোড়ানো থাকল: post ব্যর্থ দেখালেও
            // record টা channel এ পৌঁছে থাকতে পারে (উত্তর
            // হারানো), একই counter আবার ব্যবহার করলে একই
            // পরিচয়ে দুই রকম record হয়ে একটা হারাত। ফাঁক
            // থাকলে SequenceGap সতর্কতা আসবে, record হারাবে না।
            self.index.journal_mark_seen(&env.device_id, env.sequence);
            self.index.journal_lamport = self.index.journal_lamport.max(env.lamport);
            return Err(e);
        }
        Ok(())
    }

    // ---- Folder, trash ----

    /// নাম চলবে কিনা আর ওই folder এ নামটা ফাঁকা কিনা।
    fn check_name_available(
        &self,
        folder: &FolderId,
        name: &str,
        exclude_file: Option<&FileId>,
        exclude_folder: Option<&FolderId>,
    ) -> Result<()> {
        validate_name(name).map_err(|_| {
            EngineError::InvalidName("এই নাম চলবে না: খালি, শেষে dot/space, CON জাতীয় সংরক্ষিত নাম, বা / \\ : * ? \" < > | থাকলে হয় না".into())
        })?;
        let taken = self.index.files.values().any(|f| {
            !f.trashed
                && &f.folder == folder
                && Some(&f.id) != exclude_file
                && names_collide(&f.name, name)
        }) || self.index.folders.values().any(|f| {
            !f.trashed
                && f.parent.as_ref() == Some(folder)
                && Some(&f.id) != exclude_folder
                && names_collide(&f.name, name)
        });
        if taken {
            return Err(EngineError::AlreadyExists(
                "একই নামে আগেই আছে, নাম বদলে আবার চেষ্টা করুন".into(),
            ));
        }
        Ok(())
    }

    fn check_folder_usable(&self, folder: &FolderId) -> Result<()> {
        match self.index.folders.get(folder) {
            Some(f) if !f.trashed => Ok(()),
            Some(_) => Err(EngineError::NotFound("folder টা trash এ আছে".into())),
            None => Err(EngineError::NotFound("folder নেই".into())),
        }
    }

    pub fn create_folder(&mut self, parent: FolderId, name: &str, now: i64) -> Result<FolderId> {
        self.require_unlocked()?;
        self.check_folder_usable(&parent)?;
        self.check_name_available(&parent, name, None, None)?;
        self.authorize_self(DeviceAction::Modify, Some(&parent), now)?;
        let id = random_id();
        let entry = FolderEntry {
            id,
            parent: Some(parent),
            name: name.to_string(),
            revision: 1,
            trashed: false,
            trashed_unix: None,
        };
        self.journal(JournalRecord::FolderCreated { entry }, now)?;
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::FolderCreate,
            file_id: None,
            name: Some(name.to_string()),
            bytes: 0,
            success: true,
        });
        Ok(id)
    }

    pub fn trash_file(&mut self, id: FileId, now: i64) -> Result<()> {
        self.require_unlocked()?;
        let file = self
            .index
            .files
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        if file.trashed {
            return Err(state_err("file আগেই trash এ আছে"));
        }
        let (base, folder) = (file.revision, file.folder);
        self.authorize_self(DeviceAction::Modify, Some(&folder), now)?;
        self.journal(
            JournalRecord::FileTrashed {
                id,
                at_unix: now,
                base_revision: base,
            },
            now,
        )
    }

    pub fn restore_file(&mut self, id: FileId, now: i64) -> Result<()> {
        self.require_unlocked()?;
        let file = self
            .index
            .files
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        if !file.trashed {
            return Err(state_err("file trash এ নেই"));
        }
        let (base, folder, name) = (file.revision, file.folder, file.name.clone());
        self.check_folder_usable(&folder)?;
        self.check_name_available(&folder, &name, Some(&id), None)?;
        self.authorize_self(DeviceAction::Modify, Some(&folder), now)?;
        self.journal(
            JournalRecord::FileRestored {
                id,
                base_revision: base,
            },
            now,
        )
    }

    pub fn rename_file(&mut self, id: FileId, name: &str, now: i64) -> Result<()> {
        self.require_unlocked()?;
        let file = self
            .index
            .files
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        let (base, folder) = (file.revision, file.folder);
        self.check_name_available(&folder, name, Some(&id), None)?;
        self.authorize_self(DeviceAction::Modify, Some(&folder), now)?;
        self.journal(
            JournalRecord::FileRenamed {
                id,
                name: name.to_string(),
                base_revision: base,
            },
            now,
        )?;
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::Rename,
            file_id: Some(id),
            name: Some(name.to_string()),
            bytes: 0,
            success: true,
        });
        Ok(())
    }

    pub fn move_file(&mut self, id: FileId, folder: FolderId, now: i64) -> Result<()> {
        self.require_unlocked()?;
        self.check_folder_usable(&folder)?;
        let file = self
            .index
            .files
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        let (base, name, source) = (file.revision, file.name.clone(), file.folder);
        self.check_name_available(&folder, &name, Some(&id), None)?;
        // উৎস আর গন্তব্য দুটোতেই অনুমতি লাগবে: শুধু গন্তব্য
        // দেখলে allowed folder এ টেনে এনে লুকানো folder এর
        // file বের করে আনা যেত।
        self.authorize_self(DeviceAction::Modify, Some(&source), now)?;
        self.authorize_self(DeviceAction::Modify, Some(&folder), now)?;
        self.journal(
            JournalRecord::FileMoved {
                id,
                folder,
                base_revision: base,
            },
            now,
        )?;
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::Move,
            file_id: Some(id),
            name: None,
            bytes: 0,
            success: true,
        });
        Ok(())
    }

    pub fn rename_folder(&mut self, id: FolderId, name: &str, now: i64) -> Result<()> {
        self.require_unlocked()?;
        if id == ROOT_FOLDER_ID {
            return Err(state_err("root folder এর নাম বদলানো যাবে না"));
        }
        let folder = self
            .index
            .folders
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("folder নেই".into()))?;
        let (base, parent) = (folder.revision, folder.parent);
        if let Some(parent) = parent {
            self.check_name_available(&parent, name, None, Some(&id))?;
        } else {
            validate_name(name).map_err(|_| EngineError::InvalidName("এই নাম চলবে না".into()))?;
        }
        self.authorize_folder_own_and_parent(&id, parent.as_ref(), now)?;
        self.journal(
            JournalRecord::FolderRenamed {
                id,
                name: name.to_string(),
                base_revision: base,
            },
            now,
        )
    }

    pub fn trash_folder(&mut self, id: FolderId, now: i64) -> Result<()> {
        self.require_unlocked()?;
        if id == ROOT_FOLDER_ID {
            return Err(state_err("root folder মোছা যাবে না"));
        }
        let folder = self
            .index
            .folders
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("folder নেই".into()))?;
        if folder.trashed {
            return Err(state_err("folder আগেই trash এ আছে"));
        }
        let (base, parent) = (folder.revision, folder.parent);
        self.authorize_folder_own_and_parent(&id, parent.as_ref(), now)?;
        self.journal(
            JournalRecord::FolderTrashed {
                id,
                at_unix: now,
                base_revision: base,
            },
            now,
        )
    }

    pub fn restore_folder(&mut self, id: FolderId, now: i64) -> Result<()> {
        self.require_unlocked()?;
        let folder = self
            .index
            .folders
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("folder নেই".into()))?;
        if !folder.trashed {
            return Err(state_err("folder trash এ নেই"));
        }
        let (base, parent, name) = (folder.revision, folder.parent, folder.name.clone());
        if let Some(parent) = parent {
            self.check_folder_usable(&parent)?;
            self.check_name_available(&parent, &name, None, Some(&id))?;
        }
        // নিজের folder আর parent দুটোতেই অনুমতি: Recovery
        // Codes folder হলে parent allowed হলেও নিজের যাচাইয়ে
        // আটকাবে, আলাদা অনুমতি ছাড়া ফেরানো যাবে না।
        self.authorize_folder_own_and_parent(&id, parent.as_ref(), now)?;
        self.journal(
            JournalRecord::FolderRestored {
                id,
                base_revision: base,
            },
            now,
        )
    }

    pub fn move_folder(&mut self, id: FolderId, parent: FolderId, now: i64) -> Result<()> {
        self.require_unlocked()?;
        if id == ROOT_FOLDER_ID {
            return Err(state_err("root folder সরানো যাবে না"));
        }
        self.check_folder_usable(&parent)?;
        let folder = self
            .index
            .folders
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("folder নেই".into()))?;
        let (base, name) = (folder.revision, folder.name.clone());
        // নিজের ভিতরে নিজেকে ঢোকানো যাবে না।
        let mut cursor = Some(parent);
        let mut hops = 0;
        while let Some(current) = cursor {
            if current == id {
                return Err(state_err("folder নিজের ভিতরে সরানো যাবে না"));
            }
            hops += 1;
            if hops > self.index.folders.len() + 1 {
                return Err(state_err("folder কাঠামো নষ্ট"));
            }
            cursor = self.index.folders.get(&current).and_then(|f| f.parent);
        }
        self.check_name_available(&parent, &name, None, Some(&id))?;
        self.authorize_self(DeviceAction::Modify, Some(&id), now)?;
        if let Some(source_parent) = folder.parent {
            self.authorize_self(DeviceAction::Modify, Some(&source_parent), now)?;
        }
        self.authorize_self(DeviceAction::Modify, Some(&parent), now)?;
        self.journal(
            JournalRecord::FolderMoved {
                id,
                parent,
                base_revision: base,
            },
            now,
        )
    }

    // ---- Upload queue চালানো ----

    /// File পড়ে encrypt করে queue তে যোগ। আসল ওঠা run_queue এ।
    pub fn enqueue_upload(
        &mut self,
        folder: FolderId,
        name: &str,
        data: &[u8],
        now: i64,
    ) -> Result<u64> {
        self.enqueue_inner(
            folder,
            name,
            Cursor::new(data),
            now,
            None,
            Some((*blake3::hash(data).as_bytes(), data.len() as u64)),
        )
    }

    /// একই file এর নতুন version তোলা। আগের রূপ version হিসেবে
    /// থেকে যাবে, ফেরানো যাবে। Content একই হলে তোলা হবে না।
    pub fn enqueue_replace_upload(
        &mut self,
        file_id: FileId,
        data: &[u8],
        now: i64,
    ) -> Result<u64> {
        let current = self
            .index
            .files
            .get(&file_id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        if current.trashed {
            return Err(state_err("trash এ থাকা file বদলানো যাবে না, আগে restore করুন"));
        }
        self.enqueue_inner(
            current.folder,
            &current.name.clone(),
            Cursor::new(data),
            now,
            Some(current),
            Some((*blake3::hash(data).as_bytes(), data.len() as u64)),
        )
    }

    /// Disk এর file থেকে নতুন version, পুরোটা RAM এ না তুলে।
    pub fn enqueue_replace_upload_file(
        &mut self,
        file_id: FileId,
        path: &Path,
        now: i64,
    ) -> Result<u64> {
        let current = self
            .index
            .files
            .get(&file_id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        if current.trashed {
            return Err(state_err("trash এ থাকা file বদলানো যাবে না, আগে restore করুন"));
        }
        let known = hash_file(path)?;
        let file = std::fs::File::open(path)?;
        self.enqueue_inner(
            current.folder,
            &current.name.clone(),
            file,
            now,
            Some(current),
            Some(known),
        )
    }

    /// Content duplicate/unchanged কিনা। Spool এর আগে hash
    /// দিয়ে আর পরে manifest দিয়ে, একই নিয়ম দুই জায়গায়।
    fn check_content_duplicate(
        &self,
        folder: FolderId,
        name: &str,
        replacing: Option<&FileEntry>,
        hash: &[u8; 32],
        len: u64,
    ) -> Result<()> {
        if let Some(current) = replacing {
            if &current.manifest.plaintext_blake3 == hash
                && current.manifest.total_plaintext_len == len
            {
                return Err(EngineError::Unchanged(
                    "content একই, নতুন version তোলার দরকার নেই".into(),
                ));
            }
        } else {
            match check_duplicate(&self.index, &folder, name, hash, len) {
                DuplicateDecision::Proceed => {}
                DuplicateDecision::AlreadyExists { name: existing, .. } => {
                    return Err(EngineError::Duplicate(format!(
                        "একই file আগেই আছে: {existing}, আবার তোলা হলো না"
                    )));
                }
                DuplicateDecision::NameConflict { .. } => {
                    return Err(EngineError::AlreadyExists(
                        "একই নামে আলাদা file আছে, নাম বদলে আবার চেষ্টা করুন".into(),
                    ));
                }
            }
        }
        // খালি file queue তে থাকলেও আরেকটা খালি file চলবে:
        // সব খালি file এর hash এক বলে আটকানো যাবে না।
        if len > 0
            && self.pending.values().any(|p| {
                &p.entry.manifest.plaintext_blake3 == hash
                    && p.entry.manifest.total_plaintext_len == len
            })
        {
            return Err(EngineError::Duplicate(
                "একই file queue তেই আছে, আবার তোলা হলো না".into(),
            ));
        }
        Ok(())
    }

    fn enqueue_inner<R: Read>(
        &mut self,
        folder: FolderId,
        name: &str,
        reader: R,
        now: i64,
        replacing: Option<FileEntry>,
        known: Option<([u8; 32], u64)>,
    ) -> Result<u64> {
        let dmk = self.require_unlocked()?.clone();
        self.check_folder_usable(&folder)?;
        if replacing.is_none() {
            self.check_name_available(&folder, name, None, None)?;
        } else {
            validate_name(name).map_err(|_| EngineError::InvalidName("এই নাম চলবে না".into()))?;
        }
        self.authorize_self_transfer(
            DeviceAction::Upload,
            Some(&folder),
            now,
            known.map(|(_, len)| len).unwrap_or(0),
        )?;
        let descriptor = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("vault নেই"))?;
        let file_id = replacing.as_ref().map(|e| e.id).unwrap_or_else(random_id);
        // একই file এর অসমাপ্ত job থাকলে দ্বিতীয়টা আগেরটার
        // pending মুছে দিত, তাই আগেই আটকানো।
        if self.pending.values().any(|p| p.entry.id == file_id)
            || self
                .queue
                .jobs
                .iter()
                .any(|j| j.file_id == file_id && !j.is_finished())
        {
            return Err(EngineError::Duplicate(
                "এই file এর upload আগেই queue তে আছে".into(),
            ));
        }
        // Duplicate/unchanged আগেই ধরা: নইলে প্রতিটা flush
        // retry পুরো file আবার encrypt করে spool বানাত,
        // শেষে duplicate বলে ফেলে দিত। Hash জানা থাকলে
        // spool এর আগেই সিদ্ধান্ত।
        if let Some((hash, len)) = known {
            self.check_content_duplicate(folder, name, replacing.as_ref(), &hash, len)?;
        }
        // Encrypted part গুলো disk এ spool হয়, RAM এ শুধু একটা
        // chunk আর একটা part এর ciphertext থাকে split এর সময়,
        // তারপর সেটাও disk এ। বড় file এ RAM ভরবে না।
        let spool_dir = self.spool_root().join(hex(&random_id()[..8]));
        std::fs::create_dir_all(&spool_dir)?;
        // Spool folder এর entry ও টেকসই: pending.bin এ এই
        // path লেখা হবে, power loss এ folder হারালে resume
        // অর্ধেক part নিয়ে আটকাত।
        sync_dir(&self.spool_root());
        // Spool root নিজে নতুন বানানো হলে তার entry parent এ:
        // parent sync না হলে power loss এ root টাই হারাত।
        if let Some(parent) = self.spool_root().parent() {
            sync_dir(parent);
        }
        let result = self.enqueue_spooled(
            folder,
            name,
            reader,
            now,
            replacing,
            &dmk,
            &descriptor,
            file_id,
            &spool_dir,
        );
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&spool_dir);
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_spooled<R: Read>(
        &mut self,
        folder: FolderId,
        name: &str,
        reader: R,
        now: i64,
        replacing: Option<FileEntry>,
        dmk: &MasterKey,
        descriptor: &VaultDescriptor,
        file_id: FileId,
        spool_dir: &Path,
    ) -> Result<u64> {
        let file_key = FileKey::generate();
        let mut spooled: Vec<(PartMeta, PathBuf)> = Vec::new();
        // Chunk record ধরে spool file এ লেখা: part যত বড়ই
        // হোক (default 512MiB) RAM এ একটা chunk ই থাকে।
        let mut current_part: Option<(u32, std::fs::File, PathBuf)> = None;
        let manifest = split_and_encrypt_streaming(
            reader,
            file_id,
            &file_key,
            self.part_size,
            // Chunk part এর চেয়ে বড় হলে ছোট part মাপ কাজ করে না।
            td_core::crypto::CHUNK_SIZE.min(self.part_size as usize),
            |event| {
                use std::io::Write as _;
                match event {
                    PartSinkEvent::Record { part_index, bytes } => {
                        if current_part
                            .as_ref()
                            .is_none_or(|(index, _, _)| *index != part_index)
                        {
                            let path = spool_dir.join(format!("part-{part_index}.bin"));
                            let file = std::fs::File::create(&path)?;
                            current_part = Some((part_index, file, path));
                        }
                        let (_, file, _) = current_part.as_mut().unwrap();
                        file.write_all(bytes)?;
                        Ok(())
                    }
                    PartSinkEvent::Finished(meta) => {
                        let (_, file, path) = current_part
                            .take()
                            .ok_or(td_core::Error::Malformed("spool part missing"))?;
                        file.sync_all()?;
                        drop(file);
                        spooled.push((meta.clone(), path));
                        Ok(())
                    }
                }
            },
        )?;
        // Duplicate আবার যাচাই: hash জানা না থাকলে, বা
        // hash করার পর file বদলে গেলে, এখানেই ধরা পড়বে।
        self.check_content_duplicate(
            folder,
            name,
            replacing.as_ref(),
            &manifest.plaintext_blake3,
            manifest.total_plaintext_len,
        )?;
        let total_len = manifest.total_plaintext_len;
        let entry = FileEntry {
            id: file_id,
            folder,
            name: name.to_string(),
            manifest,
            wrapped_file_key: wrap_file_key(dmk, &file_key),
            revision: replacing
                .as_ref()
                .map(|e| e.revision.saturating_add(1))
                .unwrap_or(1),
            trashed: false,
            trashed_unix: None,
            part_addresses: Vec::new(),
            missing_parts: Vec::new(),
        };
        let mut parts = Vec::new();
        for (meta, path) in spooled {
            let caption = make_caption(
                dmk,
                &PartCaption::from_entry(descriptor.drive_id, &entry, &meta),
            )?;
            parts.push(PendingPart {
                meta,
                caption,
                path,
            });
        }
        // Part file গুলো নিজে fsync হয়েছে, এবার spool
        // folder এর entry গুলোও: pending save এর আগে, নইলে
        // power loss এ pending থাকত, part file থাকত না।
        sync_dir(spool_dir);
        let parts_total = parts.len() as u32;
        let job_id = self
            .queue
            .enqueue(file_id, name.to_string(), total_len, parts_total, now);
        self.pending.insert(
            job_id,
            PendingUpload {
                entry,
                parts,
                addresses: Vec::new(),
                spool_dir: spool_dir.to_path_buf(),
                base: replacing
                    .as_ref()
                    .map(|old| (old.manifest.plaintext_blake3, old.revision)),
            },
        );
        Ok(job_id)
    }

    /// Disk এর file queue তে, পুরোটা RAM এ না তুলে। নাম file
    /// এর নিজের নামটাই।
    pub fn enqueue_upload_file(&mut self, folder: FolderId, path: &Path, now: i64) -> Result<u64> {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .ok_or_else(|| state_err("file এর নাম পাওয়া যায়নি"))?;
        self.enqueue_upload_file_as(folder, path, &name, now)
    }

    /// Disk এর file নির্দিষ্ট নামে queue তে। Mount staging এর
    /// জন্য: staging file টা আসল নামে কপি করার দরকার নেই,
    /// কপি করতে গিয়ে একই নামের অন্য file মুছে যেত।
    pub fn enqueue_upload_file_as(
        &mut self,
        folder: FolderId,
        path: &Path,
        name: &str,
        now: i64,
    ) -> Result<u64> {
        let meta = std::fs::metadata(path)?;
        if !meta.is_file() {
            return Err(state_err("এটা file নয়"));
        }
        let known = hash_file(path)?;
        let file = std::fs::File::open(path)?;
        self.enqueue_inner(folder, name, file, now, None, Some(known))
    }

    /// Queue তে থাকা job টা কোন file এর। Mount flush এর পর
    /// file index এ না আসা পর্যন্ত staged রূপটা ধরে রাখতে
    /// backend এর এটা লাগে।
    pub fn pending_file_id(&self, job_id: u64) -> Option<FileId> {
        self.pending.get(&job_id).map(|p| p.entry.id)
    }

    /// Queue থেকে job বাতিল, spool file সহ পরিষ্কার।
    pub fn cancel_upload(&mut self, job_id: u64) -> bool {
        let cancelled = self.queue.cancel_job(job_id);
        // Done job cancel হয়নি মানে pending টা finalize এর
        // অপেক্ষায় আছে, সেটা মুছলে উঠে যাওয়া file তালিকায়
        // আর ঢুকত না।
        if cancelled {
            if let Some(pending) = self.pending.remove(&job_id) {
                pending.cleanup_spool();
            }
        }
        cancelled
    }

    /// Queue র এক ধাপ: একটা part ওঠা, নয়তো শেষ job এর journal
    /// আর snapshot। পেছনের thread এটা বারবার ডাকে, ধাপের মাঝে
    /// lock ছেড়ে দেয় বলে UI আটকায় না। ফেরত: আরও কাজ বাকি কিনা।
    pub fn prepare_queue_step(&mut self, now: i64) -> Result<QueueStep> {
        self.require_unlocked()?;
        self.authorize_self(DeviceAction::Upload, None, now)?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        // সব part উঠে গেছে কিন্তু index এ ঢোকেনি এমন job থাকলে
        // আগে সেটা শেষ করা (restart এর পরের অবস্থা)। এটা শুধু
        // journal লেখা, pause থাকলেও শেষ করা নিরাপদ।
        let unfinalized = self
            .queue
            .jobs
            .iter()
            .find(|j| j.state == td_core::queue::JobState::Done && self.pending.contains_key(&j.id))
            .map(|j| j.id);
        if let Some(job_id) = unfinalized {
            self.finalize_upload(job_id, now)?;
            return Ok(QueueStep::Progressed);
        }
        // Pause মানে pause: চলমান job এর পরের part ও উঠবে না।
        if self.queue.paused_all || self.queue.metered_pause {
            return Ok(QueueStep::Idle);
        }
        // চলমান job থাকলে সেটাই, নইলে সারির পরেরটা।
        let active = self
            .queue
            .jobs
            .iter()
            .find(|j| j.state == td_core::queue::JobState::Active)
            .map(|j| j.id);
        let job_id = match active {
            Some(id) => id,
            None => match self.queue.next_ready(now) {
                Some(id) => {
                    if !self.queue.mark_active(id) {
                        return Ok(QueueStep::Idle);
                    }
                    id
                }
                None => return Ok(QueueStep::Idle),
            },
        };
        if !self.pending.contains_key(&job_id) {
            self.queue
                .mark_failed(job_id, now, "pending data নেই, আবার যোগ করতে হবে".into());
            return Ok(QueueStep::Progressed);
        }
        // Queue তে ঢোকার সময় folder অনুমতি ছিল, এখন নাও
        // থাকতে পারে (restriction বদলেছে, folder trash):
        // part ওঠার আগেই আবার যাচাই। Replace হলে আসল
        // file এর folder ও।
        {
            let pending = self.pending.get(&job_id).unwrap();
            let entry_folder = pending.entry.folder;
            let old_folder = self.index.files.get(&pending.entry.id).map(|f| f.folder);
            self.authorize_self(DeviceAction::Upload, Some(&entry_folder), now)?;
            self.check_folder_usable(&entry_folder)?;
            if let Some(old_folder) = old_folder {
                if old_folder != entry_folder {
                    self.authorize_self(DeviceAction::Upload, Some(&old_folder), now)?;
                    self.check_folder_usable(&old_folder)?;
                }
            }
        }
        let next_part = self.queue.job(job_id).and_then(|j| j.next_part());
        if let Some(part_index) = next_part {
            let (opaque, path, caption, meta, quota_bytes) = {
                let pending = self.pending.get(&job_id).unwrap();
                let part = pending
                    .parts
                    .iter()
                    .find(|part| part.meta.index == part_index)
                    .ok_or_else(|| state_err("pending part নেই"))?;
                // Quota plaintext মাপে, enqueue এর হিসাবের
                // সাথে মিলিয়ে: ciphertext overhead ধরলে ঠিক
                // সীমার সমান file enqueue পেরিয়ে prepare এ
                // চিরদিন আটকে থাকত। আগের ওঠা part গুলোও
                // যোগ, log finalize এর আগে বসে না বলে।
                let manifest = &pending.entry.manifest;
                let part_plain = |m: &td_core::parts::PartMeta| {
                    let start = m.first_chunk as u64 * manifest.chunk_size as u64;
                    (m.chunk_count as u64 * manifest.chunk_size as u64)
                        .min(manifest.total_plaintext_len.saturating_sub(start))
                };
                let uploaded_plain: u64 = pending
                    .addresses
                    .iter()
                    .filter_map(|(index, _)| manifest.parts.iter().find(|m| m.index == *index))
                    .map(part_plain)
                    .sum();
                // অন্য pending job এর ওঠা part ও যোগ: log
                // finalize এর আগে বসে না, নইলে দুই job মিলিয়ে
                // মাসের সীমা পেরিয়ে যেত।
                let other_uploaded_plain: u64 = self
                    .pending
                    .iter()
                    .filter(|(id, _)| **id != job_id)
                    .map(|(_, other)| {
                        let other_manifest = &other.entry.manifest;
                        other
                            .addresses
                            .iter()
                            .filter_map(|(index, _)| {
                                other_manifest.parts.iter().find(|m| m.index == *index)
                            })
                            .map(|m| {
                                let start = m.first_chunk as u64 * other_manifest.chunk_size as u64;
                                (m.chunk_count as u64 * other_manifest.chunk_size as u64)
                                    .min(other_manifest.total_plaintext_len.saturating_sub(start))
                            })
                            .sum::<u64>()
                    })
                    .sum();
                (
                    format!("part-{}-{}", hex8(&pending.entry.id), part.meta.index),
                    part.path.clone(),
                    part.caption.clone(),
                    part.meta.clone(),
                    uploaded_plain
                        .saturating_add(other_uploaded_plain)
                        .saturating_add(part_plain(&part.meta)),
                )
            };
            let upload_folder = self.pending.get(&job_id).map(|p| p.entry.folder);
            self.authorize_self_transfer(
                DeviceAction::Upload,
                upload_folder.as_ref(),
                now,
                quota_bytes,
            )?;
            // Spool file নষ্ট/বদলানো হলে সেটা channel এ তুলে
            // file টা চিরদিনের জন্য নষ্ট করা যাবে না: hash আর
            // মাপ manifest এর সাথে মিললেই upload।
            match hash_file(&path) {
                Ok((hash, len)) if hash == meta.blake3 && len == meta.ciphertext_len => {}
                _ => {
                    self.queue.mark_failed(
                        job_id,
                        now,
                        "spool file হারিয়ে গেছে বা নষ্ট, file টা আবার যোগ করতে হবে".into(),
                    );
                    return Ok(QueueStep::Progressed);
                }
            }
            return Ok(QueueStep::Upload(PreparedUpload {
                job_id,
                part_index,
                channel_id: channel.id,
                opaque_name: opaque,
                path,
                caption,
            }));
        }
        // সব part ওঠা অথচ job Done নয় (retry এর পরের অবস্থা):
        // Done করে finalize, নইলে এই ধাপ অনন্ত ঘুরত।
        if let Some(job) = self.queue.jobs.iter_mut().find(|j| j.id == job_id) {
            job.state = td_core::queue::JobState::Done;
            job.next_retry_unix = None;
        }
        self.finalize_upload(job_id, now)?;
        Ok(QueueStep::Progressed)
    }

    /// পাঠানো part এর ফলাফল বসানো। মাঝখানে lock/pause/cancel
    /// হয়ে থাকলেও হিসাব নষ্ট হয় না: ঠিকানা pending এ থাকে,
    /// finalize unlock অবস্থাতেই হয়।
    pub fn commit_upload(
        &mut self,
        prepared: &PreparedUpload,
        result: Result<i64>,
        now: i64,
    ) -> Result<bool> {
        let job_id = prepared.job_id;
        let part_index = prepared.part_index;
        if !self.pending.contains_key(&job_id) || self.queue.job(job_id).is_none() {
            // Job বাতিল/সরানো হয়ে গেছে, part channel এ orphan
            // পড়ে থাকবে, caption rebuild এ duplicate ধরা পড়ে।
            return Ok(self.queue.has_unfinished_work());
        }
        match result {
            Ok(message_id) if message_id <= 0 => {
                self.queue
                    .mark_failed(job_id, now, "upload এর উত্তর ঠিক নেই, আবার চেষ্টা হবে".into());
                Ok(self.queue.has_unfinished_work())
            }
            Ok(message_id) => {
                if let Some(pending) = self.pending.get_mut(&job_id) {
                    pending.addresses.retain(|(index, _)| *index != part_index);
                    pending.addresses.push((part_index, message_id));
                }
                self.queue.mark_part_done(job_id, part_index);
                let done = self
                    .queue
                    .job(job_id)
                    .map(|j| j.state == td_core::queue::JobState::Done)
                    .unwrap_or(false);
                if done && self.is_unlocked() {
                    self.finalize_upload(job_id, now)?;
                }
                Ok(true)
            }
            Err(e) => {
                self.queue.mark_failed(job_id, now, e.to_string());
                Ok(self.queue.has_unfinished_work())
            }
        }
    }

    /// Queue র এক ধাপ একসাথে (test আর সরাসরি চালানোর জন্য)।
    /// আসল app এর worker prepare/commit আলাদা করে চালায়,
    /// যাতে part পাঠানোর সময় engine lock ধরা না থাকে।
    pub fn run_queue_step(&mut self, now: i64) -> Result<bool> {
        match self.prepare_queue_step(now)? {
            QueueStep::Idle => Ok(false),
            QueueStep::Progressed => Ok(true),
            QueueStep::Upload(prepared) => {
                let result = self.transport().upload_part_file(
                    prepared.channel_id,
                    &prepared.opaque_name,
                    &prepared.path,
                    &prepared.caption,
                );
                self.commit_upload(&prepared, result, now)
            }
        }
    }

    /// সব part ওঠার পর file টা index এ ঢোকানো: journal এ
    /// FileAdded, log, snapshot। এটা না হলে part channel এ
    /// থাকলেও file তালিকায় আসে না।
    /// Finalize আটকে গেলে job Failed চিহ্নিত, যাতে Done+pending
    /// অবস্থায় পুরো queue চিরদিন আটকে না থাকে। Pending থাকে,
    /// ব্যবহারকারী দেখে সিদ্ধান্ত নিতে পারবে।
    fn fail_finalize(&mut self, job_id: u64, message: &str) {
        if let Some(job) = self.queue.jobs.iter_mut().find(|j| j.id == job_id) {
            job.state = td_core::queue::JobState::Failed;
            job.next_retry_unix = None;
            job.last_error = Some(message.to_string());
        }
        self.last_error = Some(message.to_string());
    }

    fn finalize_upload(&mut self, job_id: u64, now: i64) -> Result<()> {
        // Purge হয়ে যাওয়া file এর pending replacement
        // finalize হলে file টা ফিরে আসত। Purge ই শেষ কথা।
        if let Some(pending) = self.pending.get(&job_id) {
            if self.purged_file_ids.contains(&pending.entry.id)
                || self.pending_purges.contains_key(&pending.entry.id)
            {
                let message = "file টা purge হয়ে গেছে, upload বসানো হয়নি";
                self.fail_finalize(job_id, message);
                return Err(state_err(message));
            }
        }
        // Part ঠিকানা যাচাই finalize এর আগেই: প্রতিটা part এর
        // ঠিক একটা বৈধ message id, duplicate index এ আলাদা
        // ঠিকানা হলে দ্বন্দ্ব, চুপচাপ একটা বেছে নেওয়া নয় (H3)।
        let addresses_complete = self.pending.get(&job_id).is_some_and(|pending| {
            let mut by_index: std::collections::BTreeMap<u32, i64> =
                std::collections::BTreeMap::new();
            for (index, message_id) in &pending.addresses {
                if *message_id <= 0 || *message_id > i32::MAX as i64 {
                    return false;
                }
                match by_index.get(index) {
                    Some(existing) if existing != message_id => return false,
                    Some(_) => {}
                    None => {
                        by_index.insert(*index, *message_id);
                    }
                }
            }
            let mut message_ids: Vec<i64> = by_index.values().copied().collect();
            message_ids.sort_unstable();
            message_ids.dedup();
            if message_ids.len() != by_index.len() {
                return false;
            }
            let got: Vec<u32> = by_index.keys().copied().collect();
            got == pending
                .entry
                .manifest
                .parts
                .iter()
                .map(|m| m.index)
                .collect::<Vec<_>>()
        });
        if !addresses_complete {
            let message = "সব part এর ঠিকানা নেই, upload আবার চেষ্টা করতে হবে";
            self.fail_finalize(job_id, message);
            return Err(state_err(message));
        }
        let (mut entry, base) = {
            let pending = self
                .pending
                .get(&job_id)
                .ok_or_else(|| state_err("pending upload নেই"))?;
            let mut entry = pending.entry.clone();
            let base = pending.base;
            let mut addresses = pending.addresses.clone();
            addresses.sort_by_key(|(index, _)| *index);
            addresses.dedup_by_key(|(index, _)| *index);
            // সব part এর ঠিকানা না থাকলে file তালিকায় ঢুকবে না,
            // আধা file দেখানোর চেয়ে job টা আটকে থাকা ভালো।
            let expected: Vec<u32> = entry.manifest.parts.iter().map(|m| m.index).collect();
            let got: Vec<u32> = addresses.iter().map(|(index, _)| *index).collect();
            if got != expected {
                return Err(state_err("সব part এর ঠিকানা নেই, upload আবার চেষ্টা করতে হবে"));
            }
            entry.part_addresses = addresses;
            (entry, base)
        };
        // Finalize ও metadata লেখা: queue চলার মাঝে device
        // pause/restrict হলে বা folder trash হলে এখানেই
        // আটকাবে, job Done অবস্থায় থাকবে, অনুমতি ফিরলে
        // আবার চেষ্টা হবে (fail করে সম্পাদনা ফেলা নয়)।
        {
            let effective_folder = self
                .index
                .files
                .get(&entry.id)
                .map(|f| f.folder)
                .unwrap_or(entry.folder);
            self.authorize_self(DeviceAction::Upload, Some(&effective_folder), now)?;
            self.check_folder_usable(&effective_folder)?;
            if entry.folder != effective_folder {
                self.authorize_self(DeviceAction::Upload, Some(&entry.folder), now)?;
            }
        }
        entry.missing_parts.clear();
        let bytes = entry.manifest.total_plaintext_len;
        let file_id = entry.id;
        // Idempotent finalize (H2): journal আগেই channel এ
        // গেছে কিন্তু pending পরিষ্কার হওয়ার আগে app বন্ধ
        // হয়েছিল, restart এ আবার finalize ডাকলে একই
        // revision+manifest+ঠিকানা দেখে done, দ্বিতীয় journal
        // বা revision বাড়ানো নয়।
        if let Some(old) = self.index.files.get(&file_id) {
            let same_content = old.manifest == entry.manifest
                && old.part_addresses == entry.part_addresses
                && !old.trashed;
            let already_final = same_content
                && (old.revision == entry.revision
                    || base.is_some_and(|(_, base_revision)| {
                        old.revision == base_revision.saturating_add(1)
                    }));
            if already_final {
                if let Some(pending) = self.pending.remove(&job_id) {
                    pending.cleanup_spool();
                }
                self.post_snapshot_best_effort(now);
                return Ok(());
            }
        }
        // আগের রূপ থাকলে এটা নতুন version: পুরনোটা version
        // হিসেবে রেখে FileUpdated journal।
        let journal_result = if let Some(old) = self.index.files.get(&file_id).cloned() {
            if old.trashed {
                let message = "file টা trash এ গেছে, upload বসানো হয়নি";
                self.fail_finalize(job_id, message);
                return Err(state_err(message));
            }
            if let Some((base_hash, _)) = base {
                if old.manifest.plaintext_blake3 != base_hash {
                    // মাঝখানে অন্য version উঠেছে: চুপচাপ সেটা
                    // মুছে এইটা বসানো যাবে না।
                    let message = "মাঝখানে file এর নতুন version উঠেছে, upload বসানো হয়নি";
                    self.fail_finalize(job_id, message);
                    return Err(state_err(message));
                }
            } else if entry.revision != old.revision.saturating_add(1) {
                let message = "version revision মিলছে না, আবার চেষ্টা করুন";
                self.fail_finalize(job_id, message);
                return Err(state_err(message));
            }
            // শুধু rename/move হয়ে থাকলে সেটা বাঁচবে, content
            // নতুনটাই বসবে।
            entry.name = old.name.clone();
            entry.folder = old.folder;
            entry.revision = old.revision.saturating_add(1);
            let result = self.journal(
                JournalRecord::FileUpdated {
                    entry: Box::new(entry.clone()),
                    base_revision: old.revision,
                },
                now,
            );
            if result.is_ok() {
                self.versions.record_current(&old, now, now, self.device_id);
            }
            result
        } else {
            self.journal(
                JournalRecord::FileAdded {
                    entry: Box::new(entry.clone()),
                },
                now,
            )
        };
        if let Err(e) = journal_result {
            // অবস্থার দ্বন্দ্ব (নাম দখল, folder trash) হলে আবার
            // চেষ্টায় সারবে না, job Failed। Transport ব্যর্থতা
            // হলে Done+pending থেকে পরের ধাপে আবার চেষ্টা হবে।
            if matches!(e, EngineError::State(_)) {
                self.fail_finalize(job_id, &e.to_string());
            }
            return Err(e);
        }
        let name = entry.name.clone();
        if let Some(pending) = self.pending.remove(&job_id) {
            pending.cleanup_spool();
        }
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::Upload,
            file_id: Some(file_id),
            name: Some(name),
            bytes,
            success: true,
        });
        self.post_snapshot_best_effort(now);
        Ok(())
    }

    /// Queue র তৈরি job গুলো চালানো, ধাপে ধাপে শেষ পর্যন্ত।
    /// Pause থাকলে কিছু হয় না। আসল app এ পেছনের thread ধাপ
    /// ধরে চালায়, এটা test আর একবারে চালানোর জন্য।
    pub fn run_queue(&mut self, now: i64) -> Result<usize> {
        let before = self
            .queue
            .jobs
            .iter()
            .filter(|j| j.state == td_core::queue::JobState::Done)
            .count();
        while self.run_queue_step(now)? {}
        let after = self
            .queue
            .jobs
            .iter()
            .filter(|j| j.state == td_core::queue::JobState::Done)
            .count();
        Ok(after - before)
    }

    pub fn pause_queue(&mut self) {
        self.queue.paused_all = true;
    }

    pub fn resume_queue(&mut self) {
        self.queue.paused_all = false;
    }

    pub fn download_file(&mut self, id: FileId, now: i64) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.download_to_writer(id, &mut out, now)?;
        Ok(out)
    }

    /// File নামিয়ে writer এ, part ধরে ধরে। পুরো file বা সব
    /// part একসাথে RAM এ থাকে না। Transactional: decrypt
    /// আগে spool এর অস্থায়ী file এ, সব part আর পুরো file এর
    /// hash মিললেই কেবল writer এ copy হয়। মাঝপথে part
    /// নষ্ট/হারানো হলে writer এ এক byte ও যায় না, আধা
    /// plaintext আসল file বলে চলতে পারে না। Log সফল
    /// হলেই যায়।
    pub fn download_to_writer<W: std::io::Write>(
        &mut self,
        id: FileId,
        writer: &mut W,
        now: i64,
    ) -> Result<u64> {
        let dmk = self.require_unlocked()?.clone();
        let entry = self
            .index
            .files
            .get(&id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        self.authorize_self_transfer(
            DeviceAction::Download,
            Some(&entry.folder),
            now,
            entry.manifest.total_plaintext_len,
        )?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        if !entry.missing_parts.is_empty() {
            return Err(state_err("file এর কিছু part channel এ নেই"));
        }
        let file_key = unwrap_file_key(&dmk, &entry.wrapped_file_key.0, &entry.wrapped_file_key.1)?;
        let mut addresses = entry.part_addresses.clone();
        addresses.sort_by_key(|(index, _)| *index);
        addresses.dedup_by_key(|(index, _)| *index);
        if addresses.len() != entry.manifest.parts.len() {
            return Err(state_err("file এর সব part এর ঠিকানা নেই"));
        }
        let mut decryptor = td_core::parts::PartDecryptor::new(&entry.manifest, &file_key)?;
        // প্রতিটা part অস্থায়ী file এ নামে, সেখান থেকে টুকরো
        // ধরে spool এর plaintext file এ decrypt হয়। 512MiB
        // part ও RAM এ ওঠে না। Writer এ copy সবার শেষে,
        // finish এ পুরো file এর hash মেলার পর।
        let spool = self.spool_root();
        std::fs::create_dir_all(&spool)?;
        let plain_tmp = spool.join(format!("download-plain-{}", hex(&random_id()[..8])));
        let result = (|| -> Result<u64> {
            let mut plain = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&plain_tmp)?;
            for (index, message_id) in &addresses {
                let expected = entry
                    .manifest
                    .parts
                    .iter()
                    .find(|m| m.index == *index)
                    .map(|m| m.ciphertext_len)
                    .unwrap_or(0);
                let tmp = spool.join(format!("download-{}", hex(&random_id()[..8])));
                let part_result = (|| -> Result<()> {
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&tmp)?;
                    let got = self.transport().download_part_to_writer(
                        channel.id,
                        *message_id,
                        &mut file,
                    )?;
                    file.sync_all()?;
                    drop(file);
                    if got != expected {
                        return Err(state_err("part এর মাপ মিলছে না, channel এর file নষ্ট হতে পারে"));
                    }
                    let mut file = std::fs::File::open(&tmp)?;
                    decryptor.decrypt_part_reader(&mut file, &mut plain)?;
                    Ok(())
                })();
                let _ = std::fs::remove_file(&tmp);
                part_result?;
            }
            let written = decryptor.finish(&mut plain)?;
            plain.sync_all()?;
            drop(plain);
            // যাচাই শেষ, এখনই writer এ। Copy নিজে ব্যর্থ হলে
            // writer এ আধা থাকতে পারে, সেটা writer এর নিজের
            // সমস্যা; যাচাই না হওয়া data কখনোই যায় না।
            let mut plain = std::fs::File::open(&plain_tmp)?;
            let copied = std::io::copy(&mut plain, writer)?;
            if copied != written {
                return Err(state_err("download copy অসম্পূর্ণ হয়েছে"));
            }
            writer.flush()?;
            Ok(written)
        })();
        let _ = std::fs::remove_file(&plain_tmp);
        let written = result?;
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::Download,
            file_id: Some(id),
            name: Some(entry.name.clone()),
            bytes: written,
            success: true,
        });
        Ok(written)
    }

    // ---- Trash purge, version, health, cache, auto sync ----

    /// Trash এর সারি UI র জন্য: (file_id, নাম, কত দিন বাকি)।
    pub fn trash_rows(&self, now: i64) -> Vec<(FileId, String, i64)> {
        // Lock অবস্থায় বা folder সীমার বাইরের file এর নাম
        // দেখানো হবে না।
        if !self.is_unlocked() {
            return Vec::new();
        }
        let mut rows: Vec<(FileId, String, i64)> = self
            .index
            .files
            .values()
            .filter(|f| f.trashed && self.device_can_access_folder(&f.folder, now))
            .map(|f| {
                let left = f
                    .trashed_unix
                    .map(|t| (td_core::index::TRASH_GRACE_SECS - (now - t)).max(0) / 86_400)
                    .unwrap_or(30);
                (f.id, f.name.clone(), left)
            })
            .collect();
        rows.sort_by(|a, b| a.1.cmp(&b.1));
        rows
    }

    /// 30 দিন পেরোনো trash এর আসল part মোছা। শর্ত তিনটা:
    /// grace period শেষ, ব্যবহারকারীর স্পষ্ট অনুমতি
    /// (`owner_confirmed`), আর এই account channel এর creator
    /// (owner)। PostOnly uploader দিয়ে মোছা যাবে না, সেটাই
    /// নকশা। দুই ধাপে হয়: আগে FilePurgeStarted journal
    /// (restore বন্ধ), তারপর part মোছা, শেষে FilePurged।
    /// মাঝে crash হলে pending purge পরেরবার শেষ হয়।
    pub fn purge_trash(&mut self, now: i64, owner_confirmed: bool) -> Result<usize> {
        self.require_unlocked()?;
        self.authorize_self(DeviceAction::Modify, None, now)?;
        if !owner_confirmed {
            return Err(state_err("আসল মোছার আগে owner এর স্পষ্ট অনুমতি লাগবে"));
        }
        // নতুন candidate আর আগের অসম্পূর্ণ purge দুটোই।
        let mut candidates = self.index.purge_candidates(now);
        for id in self.pending_purges.keys() {
            if !candidates.contains(id) {
                candidates.push(*id);
            }
        }
        // Folder সীমার বাইরের file purge হবে না। Entry নেই
        // এমন pending purge এর folder জানা নেই, সেটা শুধু
        // অনিয়ন্ত্রিত মালিক device শেষ করতে পারবে।
        candidates.retain(|id| match self.index.files.get(id) {
            Some(file) => self
                .authorize_self(DeviceAction::Modify, Some(&file.folder), now)
                .is_ok(),
            None => self.authorize_owner_self().is_ok(),
        });
        if candidates.is_empty() {
            return Ok(0);
        }
        // Owner যাচাই: admin তালিকায় creator এই account কিনা।
        let admins = self.refresh_admins()?;
        let self_id = self.transport().self_user_id()?;
        let is_owner = self_id.is_some()
            && admins
                .iter()
                .any(|a| a.creator && Some(a.user_id) == self_id);
        if !is_owner {
            return Err(state_err(
                "শুধু channel owner আসল part মুছতে পারবে, এই account owner নয়",
            ));
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let dmk = self.require_unlocked()?.clone();
        // অন্য file/version যেসব part ব্যবহার করছে সেগুলো নয়।
        let candidate_set: std::collections::BTreeSet<FileId> =
            candidates.iter().copied().collect();
        let mut keep: std::collections::BTreeSet<i64> = Default::default();
        for file in self.index.files.values() {
            if candidate_set.contains(&file.id) {
                continue;
            }
            keep.extend(file.part_addresses.iter().map(|(_, m)| *m));
        }
        keep.extend(self.versions.part_addresses_except(&candidate_set));
        // Caption scan সবসময়, entry থাকলেও: একই part দুবার
        // ওঠা, পুরনো revision এর part, বা version হিসাব হারানো
        // part index এর ঠিকানায় থাকে না, শুধু entry ধরে মুছলে
        // সেগুলো orphan হয়ে channel এ থেকে যেত আর caption
        // rebuild এ purge হওয়া file ফিরিয়ে আনতে পারত। Scan
        // ব্যর্থ হলে intent record এর আগেই থামা, অর্ধেক মোছা নয়।
        let mut caption_parts: std::collections::BTreeMap<FileId, Vec<(u64, i64)>> =
            Default::default();
        let messages = self.transport().scan_channel(channel.id)?;
        for m in messages.iter().filter(|m| m.caption.starts_with("TD1.")) {
            if m.message_id <= 0 || m.message_id > i64::from(i32::MAX) {
                continue;
            }
            if let Ok(caption) = parse_caption(&dmk, &m.caption) {
                if candidate_set.contains(&caption.file_id) {
                    caption_parts
                        .entry(caption.file_id)
                        .or_default()
                        .push((caption.revision, m.message_id));
                }
            }
        }
        let mut purged = 0;
        let mut deleted: std::collections::BTreeSet<i64> = Default::default();
        let mut errors: Vec<String> = Vec::new();
        for id in candidates {
            let entry = self.index.files.get(&id).cloned();
            let (name, base_revision, bytes) = match &entry {
                Some(e) => (e.name.clone(), e.revision, e.manifest.total_plaintext_len),
                // Resumed purge: entry তালিকায় নেই, কিন্তু
                // FilePurgeStarted এর base_revision journal
                // থেকে মনে আছে। 0 বসালে অন্য device এ
                // revision mismatch হয়ে completion আটকাত।
                None => (
                    String::new(),
                    self.pending_purges.get(&id).copied().unwrap_or(0),
                    0,
                ),
            };
            // অন্য device এর নতুন revision channel এ থাকলে
            // এই purge পুরনো অবস্থা ধরে চলছে: নতুন part
            // মোছা যাবে না, completion ও নয়। Sync করে আবার।
            if base_revision > 0
                && caption_parts
                    .get(&id)
                    .is_some_and(|parts| parts.iter().any(|(rev, _)| *rev > base_revision))
            {
                errors.push(format!(
                    "{name}: নতুন revision পাওয়া গেছে, purge বন্ধ, sync করে আবার চেষ্টা করুন"
                ));
                continue;
            }
            // ধাপ ১: intent record আগে। এটা গেলেই file তালিকা
            // থেকে সরে, restore বন্ধ। এটা ব্যর্থ হলে part ছোঁয়া
            // হয় না, file আগের মতোই trash এ থাকে।
            if entry.is_some() && !self.pending_purges.contains_key(&id) {
                if let Err(e) =
                    self.journal(JournalRecord::FilePurgeStarted { id, base_revision }, now)
                {
                    errors.push(format!("{name}: {e}"));
                    continue;
                }
                self.pending_purges.insert(id, base_revision);
                // তালিকা থেকে সরানো, কিন্তু index.purging এ
                // entry র ঠিকানা snapshot এ থেকে যায়।
                self.index.files.remove(&id);
            }
            // ধাপ ২: আসল part মোছা। Entry, version আর caption
            // scan তিন জায়গার ঠিকানাই, যাতে কোনো copy orphan
            // না থাকে।
            let mut message_ids: Vec<i64> = Vec::new();
            if let Some(e) = &entry {
                message_ids.extend(e.part_addresses.iter().map(|(_, m)| *m));
            }
            for v in self.versions.versions_of(&id) {
                message_ids.extend(v.part_addresses.iter().map(|(_, m)| *m));
            }
            if let Some(parts) = caption_parts.get(&id) {
                // শুধু purge হওয়া revision পর্যন্ত part।
                // base জানা না থাকলে (0) আগের আচরণ।
                message_ids.extend(
                    parts
                        .iter()
                        .filter(|(rev, _)| base_revision == 0 || *rev <= base_revision)
                        .map(|(_, m)| *m),
                );
            }
            message_ids.retain(|m| !keep.contains(m) && !deleted.contains(m));
            message_ids.sort_unstable();
            message_ids.dedup();
            if !message_ids.is_empty() {
                let delete_result = self.transport().delete_messages(channel.id, &message_ids);
                match delete_result {
                    Err(e) => {
                        // Intent record আছে, pending থাকল। পরের
                        // purge এ বাকি part মুছে শেষ হবে, file
                        // restore করা যাবে না।
                        errors.push(format!("{name}: {e}"));
                        continue;
                    }
                    Ok(count) if count < message_ids.len() => {
                        // কম মোছা মানে কিছু আগেই মোছা ছিল হতে
                        // পারে, আবার কিছু রয়েও যেতে পারে। Scan
                        // করে দেখা: লক্ষ্য message এখনো থাকলে
                        // completion নয়, pending থাকবে।
                        let scan_result = self.transport().scan_channel(channel.id);
                        match scan_result {
                            Ok(messages) => {
                                let remaining =
                                    messages.iter().any(|m| message_ids.contains(&m.message_id));
                                if remaining {
                                    errors.push(format!("{name}: সব part মোছা যায়নি, আবার চেষ্টা হবে"));
                                    continue;
                                }
                            }
                            Err(e) => {
                                errors.push(format!("{name}: মোছা যাচাই হয়নি: {e}"));
                                continue;
                            }
                        }
                        deleted.extend(message_ids.iter().copied());
                    }
                    Ok(_) => {
                        deleted.extend(message_ids.iter().copied());
                    }
                }
            }
            // ধাপ ৩: completion record। এটা ব্যর্থ হলেও pending
            // থাকে, পরের purge এ part আর নেই দেখে শুধু এই
            // record টাই যাবে।
            if let Err(e) = self.journal(JournalRecord::FilePurged { id, base_revision }, now) {
                errors.push(format!("{name}: {e}"));
                continue;
            }
            self.pending_purges.remove(&id);
            self.purged_file_ids.insert(id);
            self.versions.remove_file(&id);
            // Local cache copy ও যাবে, নইলে purge এর পরও
            // plaintext copy PC তে পড়ে থাকত।
            self.remove_cache_for_file(&id);
            self.log.push(LogEntry {
                at_unix: now,
                device_id: self.device_id,
                kind: LogKind::TrashEmpty,
                file_id: Some(id),
                name: if name.is_empty() { None } else { Some(name) },
                bytes,
                success: true,
            });
            purged += 1;
        }
        if purged > 0 {
            self.post_snapshot_best_effort(now);
        }
        if !errors.is_empty() {
            self.last_error = Some(format!("purge এ সমস্যা: {}", errors.join("; ")));
        }
        Ok(purged)
    }

    /// সব আগের version এর সারি UI র জন্য:
    /// (file_id, revision, লেখা)।
    pub fn version_rows(&self) -> Vec<(FileId, u64, String)> {
        let mut rows = Vec::new();
        if !self.is_unlocked() {
            return rows;
        }
        let now = now_unix();
        for file in self
            .index
            .files
            .values()
            .filter(|f| !f.trashed && self.device_can_access_folder(&f.folder, now))
        {
            for v in self.versions.versions_of(&file.id) {
                rows.push((
                    file.id,
                    v.revision,
                    format!(
                        "{} — version {} · {}",
                        file.name,
                        v.revision,
                        format_bytes(v.manifest.total_plaintext_len)
                    ),
                ));
            }
        }
        rows.sort_by(|a, b| a.2.cmp(&b.2));
        rows
    }

    /// আগের version ফেরানো: পুরনো রূপটাই নতুন revision হয়ে
    /// বসে, বর্তমান রূপটাও version হয়ে থাকে, ইতিহাস মোছে না।
    pub fn restore_version(&mut self, file_id: FileId, revision: u64, now: i64) -> Result<()> {
        self.require_unlocked()?;
        let current = self
            .index
            .files
            .get(&file_id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        // Folder ছাড়া Modify যাচাই সীমাবদ্ধ device কেও
        // লুকানো folder এর file বদলাতে দিত।
        self.authorize_self(DeviceAction::Modify, Some(&current.folder), now)?;
        if current.trashed {
            return Err(state_err(
                "file টা trash এ আছে, আগে restore করে তারপর version ফেরান",
            ));
        }
        self.check_folder_usable(&current.folder)?;
        let restored = self
            .versions
            .restore_entry(&current, revision)
            .ok_or_else(|| state_err("ওই version নেই"))?;
        self.journal(
            JournalRecord::FileUpdated {
                entry: Box::new(restored),
                base_revision: current.revision,
            },
            now,
        )?;
        // Journal সফল হলেই বর্তমান রূপ version হিসেবে যাবে,
        // ব্যর্থ হলে ইতিহাসে ভুয়া entry থাকবে না।
        self.versions
            .record_current(&current, now, now, self.device_id);
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::Restore,
            file_id: Some(file_id),
            name: Some(current.name.clone()),
            bytes: 0,
            success: true,
        });
        self.post_snapshot_best_effort(now);
        Ok(())
    }

    /// Health check আসল পরীক্ষা দিয়ে: channel পড়া যায় কিনা,
    /// admin কয়জন আর owner কে, তালিকার part গুলো channel এ
    /// আছে কিনা, snapshot কত পুরনো, recovery code কয়টা বাকি,
    /// queue তে fail আছে কিনা। ফেরত: (সারসংক্ষেপ, সারি গুলো)।
    /// কোনো পরীক্ষা fail হলে সেটা লুকানো হয় না।
    pub fn health_check(&mut self, now: i64) -> (String, Vec<(String, String)>) {
        let mut rows: Vec<(String, String)> = Vec::new();
        let mut worst = 0; // 0 সবুজ, 1 হলুদ, 2 লাল
        let mut mark = |level: i32| {
            if level > worst {
                worst = level;
            }
        };
        if !self.is_unlocked() {
            return (
                "Locked".to_string(),
                vec![("Drive".into(), "Locked".into())],
            );
        }
        let channel = self.channel.clone();
        // Channel আর part উপস্থিতি এক scan এই।
        let mut present: std::collections::BTreeSet<i64> = Default::default();
        let mut descriptor_seen = false;
        let mut scan_ok = false;
        match &channel {
            Some(ch) => match self.transport().scan_channel(ch.id) {
                Ok(messages) => {
                    scan_ok = true;
                    for m in &messages {
                        present.insert(m.message_id);
                        if m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor") {
                            descriptor_seen = true;
                        }
                    }
                    rows.push((
                        "Channel".into(),
                        format!("OK · {} · {} messages", ch.title, messages.len()),
                    ));
                }
                Err(e) => {
                    mark(2);
                    rows.push(("Channel".into(), format!("Problem · {e}")));
                }
            },
            None => {
                mark(2);
                rows.push(("Channel".into(), "No channel".into()));
            }
        }
        if descriptor_seen {
            rows.push(("Vault descriptor".into(), "OK · in channel".into()));
        } else {
            mark(1);
            rows.push((
                "Vault descriptor".into(),
                "Not found in scan · snapshot header copy may still work".into(),
            ));
        }
        match self.refresh_admins() {
            Ok(admins) => {
                let creator = admins.iter().find(|a| a.creator);
                let post_only = admins
                    .iter()
                    .filter(|a| a.can_post && !a.can_delete)
                    .count();
                if admins.len() < 2 {
                    mark(1);
                }
                rows.push((
                    "Admins".into(),
                    format!(
                        "{} admins · owner {} · {} post-only{}",
                        admins.len(),
                        creator.map(|a| a.name.as_str()).unwrap_or("unknown"),
                        post_only,
                        if admins.len() < 2 {
                            " · add a recovery admin"
                        } else {
                            ""
                        }
                    ),
                ));
            }
            Err(e) => {
                mark(1);
                rows.push(("Admins".into(), format!("Could not check · {e}")));
            }
        }
        let mut missing = 0usize;
        let mut total_parts = 0usize;
        for file in self.index.files.values() {
            for (_, message_id) in &file.part_addresses {
                total_parts += 1;
                if scan_ok && !present.contains(message_id) {
                    missing += 1;
                }
            }
        }
        if missing > 0 {
            mark(2);
            rows.push((
                "Index".into(),
                format!("Problem · {missing} of {total_parts} parts missing from channel"),
            ));
        } else {
            rows.push((
                "Index".into(),
                format!(
                    "OK · {} files · {} parts present",
                    self.index.files.len(),
                    total_parts
                ),
            ));
        }
        match self.snapshot_created_unix {
            Some(created) => {
                let age_days = (now - created).max(0) / 86_400;
                if age_days > 7 {
                    mark(1);
                }
                rows.push((
                    "Last backup snapshot".into(),
                    format!(
                        "#{} · {}",
                        self.snapshot_sequence,
                        if age_days == 0 {
                            "today".to_string()
                        } else {
                            format!("{age_days} days ago")
                        }
                    ),
                ));
            }
            None => {
                mark(1);
                rows.push(("Last backup snapshot".into(), "Never".into()));
            }
        }
        let codes = self.recovery_status();
        let left = codes.iter().filter(|u| !**u).count();
        if left == 0 {
            mark(2);
        } else if left <= 2 {
            mark(1);
        }
        rows.push((
            "Recovery codes".into(),
            format!("{left} of {} left", codes.len()),
        ));
        let failed = self
            .queue
            .jobs
            .iter()
            .filter(|j| j.state == td_core::queue::JobState::Failed)
            .count();
        if failed > 0 {
            mark(1);
            rows.push(("Upload queue".into(), format!("{failed} failed")));
        } else {
            rows.push(("Upload queue".into(), "OK".into()));
        }
        let summary = match worst {
            0 => "All good".to_string(),
            1 => "Needs attention".to_string(),
            _ => "Problem found".to_string(),
        };
        (summary, rows)
    }

    // ---- Cache: অস্থায়ী, সীমা মানে, মোছা যায় ----

    fn cache_path(&self, file_id: &FileId, revision: u64) -> Option<PathBuf> {
        self.cache_dir
            .as_ref()
            .map(|d| d.join(format!("{}-r{revision}.bin", hex(file_id))))
    }

    /// Cache folder এ অন্য কিছু থাকলে সেটা আমাদের নয়, মোছা
    /// বা হিসাব কোনোটাতেই ধরা হবে না।
    fn is_cache_file_name(name: &str) -> bool {
        // আসল cache `<id>-r<rev>.bin`, নামানোর অস্থায়ী রূপ
        // `<id>-r<rev>.part-<hex>`। অস্থায়ীটা বাদ দিলে crash এর
        // পর আধা plaintext cache এ পড়ে থাকত, lock এর
        // clear_cache ও সেটা ছুঁত না।
        let stem = match name.strip_suffix(".bin") {
            Some(stem) => stem,
            None => match name.split_once(".part-") {
                Some((stem, suffix))
                    if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_hexdigit()) =>
                {
                    stem
                }
                _ => return false,
            },
        };
        let Some((id, revision)) = stem.split_once("-r") else {
            return false;
        };
        id.len() == 32
            && id.chars().all(|c| c.is_ascii_hexdigit())
            && !revision.is_empty()
            && revision.chars().all(|c| c.is_ascii_digit())
    }

    pub fn cache_used_bytes(&self) -> u64 {
        let Some(dir) = &self.cache_dir else {
            return 0;
        };
        std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|e| Self::is_cache_file_name(&e.file_name().to_string_lossy()))
                    .filter_map(|e| e.metadata().ok())
                    .filter(|m| m.is_file())
                    .map(|m| m.len())
                    .sum()
            })
            .unwrap_or(0)
    }

    /// সীমা পেরোলে সবচেয়ে পুরনো cache আগে যাবে।
    pub fn prune_cache(&self) -> Result<u64> {
        self.prune_cache_except(None)
    }

    fn prune_cache_except(&self, keep: Option<&Path>) -> Result<u64> {
        let Some(dir) = &self.cache_dir else {
            return Ok(0);
        };
        let limit = self.settings.cache_limit_mb.saturating_mul(1024 * 1024);
        let mut files: Vec<(std::time::SystemTime, PathBuf, u64)> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                if !Self::is_cache_file_name(&entry.file_name().to_string_lossy()) {
                    continue;
                }
                if let Ok(meta) = entry.metadata() {
                    if meta.is_file() {
                        files.push((
                            meta.modified().unwrap_or(std::time::UNIX_EPOCH),
                            entry.path(),
                            meta.len(),
                        ));
                    }
                }
            }
        }
        files.sort_by_key(|(t, _, _)| *t);
        let mut total: u64 = files.iter().map(|(_, _, len)| *len).sum();
        let mut removed = 0u64;
        for (_, path, len) in files {
            if total <= limit {
                break;
            }
            if Some(path.as_path()) == keep {
                continue;
            }
            if std::fs::remove_file(&path).is_ok() {
                total -= len;
                removed += len;
            }
        }
        Ok(removed)
    }

    /// একটা file এর সব revision এর cache copy মোছা।
    fn remove_cache_for_file(&self, id: &FileId) {
        let Some(dir) = &self.cache_dir else {
            return;
        };
        let prefix = format!("{}-r", hex(id));
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with(&prefix) && Self::is_cache_file_name(&name) {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }

    pub fn clear_cache(&self) -> Result<u64> {
        let Some(dir) = &self.cache_dir else {
            return Ok(0);
        };
        let mut removed = 0u64;
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                if !Self::is_cache_file_name(&entry.file_name().to_string_lossy()) {
                    continue;
                }
                if let Ok(meta) = entry.metadata() {
                    if meta.is_file() && std::fs::remove_file(entry.path()).is_ok() {
                        removed += meta.len();
                    }
                }
            }
        }
        Ok(removed)
    }

    /// File cache এ নামানো, আগের cache থাকলে hash মিলিয়ে
    /// সেটাই। Cache নষ্ট হলে আবার নামে, ভুল file খোলে না।
    pub fn download_to_cache(&mut self, id: FileId, now: i64) -> Result<PathBuf> {
        // Cache hit হলেও lock/অনুমতি যাচাই আগে: lock অবস্থায়
        // plaintext cache এর path ফেরত দেওয়া যাবে না।
        self.require_unlocked()?;
        let entry = self
            .index
            .files
            .get(&id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        // Cache hit এ network transfer নেই, quota নয়, শুধু
        // দেখার অনুমতি। Miss হলে download_to_writer মাপসহ
        // quota যাচাই করবে।
        self.authorize_self(DeviceAction::View, Some(&entry.folder), now)?;
        let path = self
            .cache_path(&id, entry.revision)
            .ok_or_else(|| state_err("cache folder বসানো নেই"))?;
        if path.exists() {
            if file_matches_hash(&path, &entry.manifest) {
                // Hit হলেও বাকি cache সীমায় রাখা: এই file টা
                // ব্যবহারের সময় থাকবে, বাকিগুলো পুরনো আগে যাবে।
                let _ = self.prune_cache_except(Some(&path));
                return Ok(path);
            }
            let _ = std::fs::remove_file(&path);
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // অস্থায়ী file এ নামিয়ে তারপর rename: মাঝপথে বন্ধ হলে
        // আধা cache file আসল বলে চলবে না।
        let tmp = path.with_extension(format!("part-{}", hex(&random_id()[..4])));
        let result = (|| -> Result<()> {
            let mut file = std::fs::File::create(&tmp)?;
            self.download_to_writer(id, &mut file, now)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, &path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result?;
        // সদ্য নামানো file টা prune এ যাবে না, সেটা একাই সীমার
        // চেয়ে বড় হলেও নয়, নইলে ফেরত দেওয়া path মিথ্যা হতো।
        self.prune_cache_except(Some(&path))?;
        Ok(path)
    }

    /// Cache file ব্যবহার শেষ: সীমার চেয়ে বড় একটা file
    /// cache এ রেখে দিলে সীমা অর্থহীন হয়ে যেত (একাই সীমা
    /// পেরিয়ে চিরদিন থাকত)। ব্যবহারের সময় path টা থাকে,
    /// শেষ হলে বড় file টা মুছে যায়, পরেরবার আবার নামবে।
    pub fn release_cache_file(&self, path: &Path) {
        let limit = self.settings.cache_limit_mb.saturating_mul(1024 * 1024);
        if std::fs::metadata(path).is_ok_and(|m| m.len() > limit) {
            let _ = std::fs::remove_file(path);
        }
    }

    // ---- Auto sync: একটা বেছে দেওয়া folder ----

    /// বেছে দেওয়া folder এর নতুন file queue তে, বদলানো file
    /// নতুন version হিসেবে, একই content আবার নয়। শুধু ওই
    /// folder এর উপরের স্তর, ভিতরের folder নয়। ফেরত: কয়টা
    /// queue তে গেল। আসল ওঠা queue worker এর কাজ।
    pub fn sync_folder_once(&mut self, folder: FolderId, dir: &Path, now: i64) -> Result<usize> {
        self.require_unlocked()?;
        self.check_folder_usable(&folder)?;
        let mut queued = 0;
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                entries.push(entry.path());
            }
        }
        entries.sort();
        let mut errors: Vec<String> = Vec::new();
        for path in entries {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if name.is_empty() || name.starts_with('.') {
                continue;
            }
            let existing = self
                .index
                .files
                .values()
                .find(|f| !f.trashed && f.folder == folder && names_collide(&f.name, &name))
                .map(|f| {
                    (
                        f.id,
                        f.manifest.plaintext_blake3,
                        f.manifest.total_plaintext_len,
                    )
                });
            // আগে শুধু hash মিলিয়ে দেখা: একই content হলে
            // encrypt/spool কিছুই হবে না। প্রতি sync এ পুরো
            // folder আবার encrypt করা আগের আচরণ ছিল।
            if let Some((_, hash, len)) = existing {
                match hash_file(&path) {
                    Ok((file_hash, file_len)) if file_hash == hash && file_len == len => {
                        continue;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        errors.push(format!("{name}: {e}"));
                        continue;
                    }
                }
            }
            if self
                .pending
                .values()
                .any(|p| p.entry.folder == folder && names_collide(&p.entry.name, &name))
            {
                continue;
            }
            let result = match existing {
                Some((id, _, _)) => self.enqueue_replace_upload_file(id, &path, now),
                None => self.enqueue_upload_file(folder, &path, now),
            };
            match result {
                Ok(_) => queued += 1,
                // একই content বা queue তে আগেই আছে, এটা ব্যর্থতা
                // নয়, sync এর স্বাভাবিক অবস্থা।
                Err(EngineError::Duplicate(_)) => {}
                // একটা file আটকালে বাকিগুলো থামবে না।
                Err(e) => errors.push(format!("{name}: {e}")),
            }
        }
        if !errors.is_empty() {
            self.last_error = Some(format!("sync এ সমস্যা: {}", errors.join("; ")));
        }
        Ok(queued)
    }

    /// Settings এ বেছে দেওয়া folder থাকলে sync, না থাকলে 0।
    pub fn auto_sync_once(&mut self, now: i64) -> Result<usize> {
        if !self.settings.sync_enabled {
            return Ok(0);
        }
        let Some(dir) = self.settings.sync_folder.clone() else {
            return Ok(0);
        };
        self.sync_folder_once(td_core::index::ROOT_FOLDER_ID, Path::new(&dir), now)
    }

    // ---- UI র জন্য হিসাব, সব আসল data থেকে ----

    pub fn stats(&self, now: i64) -> StorageStats {
        if self.authorize_self(DeviceAction::View, None, now).is_err() {
            return storage_stats(&DriveIndex::new(), &[], now, TZ_DHAKA_SECS);
        }
        storage_stats(&self.index, &self.log, now, TZ_DHAKA_SECS)
    }

    pub fn recent_files(&self, limit: usize) -> Vec<String> {
        if !self.is_unlocked() {
            return Vec::new();
        }
        let now = now_unix();
        let mut files: Vec<&FileEntry> = self
            .index
            .files
            .values()
            .filter(|f| !f.trashed && self.device_can_access_folder(&f.folder, now))
            .collect();
        files.sort_by_key(|f| std::cmp::Reverse(f.revision));
        files.iter().take(limit).map(|f| f.name.clone()).collect()
    }

    pub fn active_job(&self) -> Option<(String, u32)> {
        if !self.is_unlocked() {
            return None;
        }
        self.queue
            .jobs
            .iter()
            .find(|j| {
                matches!(
                    j.state,
                    td_core::queue::JobState::Active | td_core::queue::JobState::Queued
                )
            })
            .map(|j| (j.name.clone(), j.progress_percent()))
    }

    pub fn queue_summary(&self) -> String {
        if !self.is_unlocked() || self.queue.jobs.is_empty() {
            return "Queue is empty".to_string();
        }
        self.queue
            .jobs
            .iter()
            .map(|j| format!("{} — {:?} {}%", j.name, j.state, j.progress_percent()))
            .collect::<Vec<_>>()
            .join("\n")
    }

    // ---- Pending upload file এ রাখা (PC বন্ধ হলেও ফিরবে) ----

    fn encode_pending(&self) -> Option<Vec<u8>> {
        let dmk = self.dmk.as_ref()?;
        if self.pending.is_empty() {
            return None;
        }
        let mut plain = Vec::new();
        let put_u32 = |out: &mut Vec<u8>, v: u32| out.extend_from_slice(&v.to_be_bytes());
        let put_u64 = |out: &mut Vec<u8>, v: u64| out.extend_from_slice(&v.to_be_bytes());
        let put_bytes = |out: &mut Vec<u8>, b: &[u8]| {
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            out.extend_from_slice(b);
        };
        // V3: part এর byte নয়, spool file এর path, সাথে
        // replace এর base hash/revision। Save করা blob ছোট
        // থাকে, বারবার লিখলেও খরচ কম।
        plain.extend_from_slice(b"TDP3");
        put_u32(&mut plain, self.pending.len() as u32);
        for (job_id, pending) in &self.pending {
            put_u64(&mut plain, *job_id);
            let e = &pending.entry;
            plain.extend_from_slice(&e.id);
            plain.extend_from_slice(&e.folder);
            put_bytes(&mut plain, e.name.as_bytes());
            let m = &e.manifest;
            plain.extend_from_slice(&m.file_id);
            put_u64(&mut plain, m.total_plaintext_len);
            put_u64(&mut plain, m.part_size);
            put_u32(&mut plain, m.chunk_size);
            plain.extend_from_slice(&m.nonce_prefix);
            plain.extend_from_slice(&m.plaintext_blake3);
            put_u32(&mut plain, m.parts.len() as u32);
            for part in &m.parts {
                put_u32(&mut plain, part.index);
                put_u64(&mut plain, part.ciphertext_len);
                plain.extend_from_slice(&part.blake3);
                put_u32(&mut plain, part.first_chunk);
                put_u32(&mut plain, part.chunk_count);
            }
            plain.extend_from_slice(&e.wrapped_file_key.0);
            put_bytes(&mut plain, &e.wrapped_file_key.1);
            put_u64(&mut plain, e.revision);
            match &pending.base {
                Some((hash, revision)) => {
                    plain.push(1);
                    plain.extend_from_slice(hash);
                    put_u64(&mut plain, *revision);
                }
                None => plain.push(0),
            }
            put_u32(&mut plain, pending.addresses.len() as u32);
            for (index, message_id) in &pending.addresses {
                put_u32(&mut plain, *index);
                plain.extend_from_slice(&message_id.to_be_bytes());
            }
            put_bytes(&mut plain, pending.spool_dir.to_string_lossy().as_bytes());
            put_u32(&mut plain, pending.parts.len() as u32);
            for part in &pending.parts {
                put_u32(&mut plain, part.meta.index);
                put_bytes(&mut plain, part.path.to_string_lossy().as_bytes());
                put_bytes(&mut plain, part.caption.as_bytes());
            }
        }
        let (nonce, ciphertext) =
            seal_with_master_key(dmk, b"telegram-drive/pending-upload/v1", &plain);
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ciphertext);
        Some(out)
    }

    /// Pending এ নেই এমন spool folder মোছা: crash এর পর
    /// পড়ে থাকা encrypted part, কোনো job এর নয় (Low)।
    /// শুধু restore_pending এর পর ডাকা হয়, যখন কোনটা
    /// জীবন্ত pending তা জানা আছে।
    fn cleanup_orphan_spool(&self) {
        // Spool root স্পষ্ট বসানো না থাকলে default জায়গায়
        // হাত নয়, ওটা অন্য instance এর হতে পারে।
        if self.spool_dir.is_none() {
            return;
        }
        let root = self.spool_root();
        let Ok(entries) = std::fs::read_dir(&root) else {
            return;
        };
        let live: std::collections::BTreeSet<PathBuf> = self
            .pending
            .values()
            .map(|pending| pending.spool_dir.clone())
            .collect();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() && !live.contains(&path) {
                // pending.bin হারালে/নষ্ট হলে spool folder ই
                // অসমাপ্ত upload এর একমাত্র encrypted copy হতে
                // পারে। চুপচাপ মোছা নয়, পড়ে থাকবে, হিসাব
                // ফিরলে বা ব্যবহারকারী নিজে সরালে যাবে।
                continue;
            } else if path.is_file() {
                // Download এর অস্থায়ী part ও এখানেই থাকে,
                // পড়ে থাকলে সেটা orphan।
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    /// Queue job এর নাম disk এ থাকে না (plaintext নয়),
    /// unlock এর পর pending/index থেকে ফেরে।
    fn backfill_queue_names(&mut self) {
        for job in &mut self.queue.jobs {
            if !job.name.is_empty() {
                continue;
            }
            if let Some(pending) = self.pending.get(&job.id) {
                job.name = pending.entry.name.clone();
            } else if let Some(file) = self.index.files.get(&job.file_id) {
                job.name = file.name.clone();
            }
        }
    }

    fn restore_pending(&mut self) {
        // সফল না হলে sealed blob ফেলা হয় না: ভুল drive এ
        // unlock বা pending আগেই থাকলে আসল pending হারাত।
        let (Some(sealed), Some(dmk)) = (self.pending_sealed.clone(), self.dmk.clone()) else {
            // Sealed pending নেই মানে জীবন্ত spool ও নেই,
            // পড়ে থাকা সবই orphan। DMK না থাকলে (locked)
            // কিছু মোছা নয়, pending আছে কিনা জানা নেই।
            if self.pending_sealed.is_none() && self.dmk.is_some() && self.pending.is_empty() {
                self.cleanup_orphan_spool();
            }
            self.backfill_queue_names();
            return;
        };
        if sealed.len() < 24 || !self.pending.is_empty() {
            return;
        }
        let nonce: [u8; 24] = sealed[..24].try_into().unwrap();
        let Ok(plain) = open_with_master_key(
            &dmk,
            b"telegram-drive/pending-upload/v1",
            &nonce,
            &sealed[24..],
        ) else {
            return;
        };
        let v3 = plain.starts_with(b"TDP3");
        let v2 = v3 || plain.starts_with(b"TDP2");
        let mut off = if v2 { 4 } else { 0 };
        let mut take = |n: usize| -> Option<&[u8]> {
            let slice = plain.get(off..off + n)?;
            off += n;
            Some(slice)
        };
        // Closure borrow সমস্যা এড়াতে macro ধরনের ছোট helper inline।
        macro_rules! u32_at {
            () => {
                match take(4) {
                    Some(b) => u32::from_be_bytes(b.try_into().unwrap()),
                    None => return,
                }
            };
        }
        macro_rules! u64_at {
            () => {
                match take(8) {
                    Some(b) => u64::from_be_bytes(b.try_into().unwrap()),
                    None => return,
                }
            };
        }
        macro_rules! bytes_at {
            () => {{
                let len = u32_at!() as usize;
                match take(len) {
                    Some(b) => b.to_vec(),
                    None => return,
                }
            }};
        }
        macro_rules! arr16 {
            () => {
                match take(16) {
                    Some(b) => {
                        let mut a = [0u8; 16];
                        a.copy_from_slice(b);
                        a
                    }
                    None => return,
                }
            };
        }
        macro_rules! arr32 {
            () => {
                match take(32) {
                    Some(b) => {
                        let mut a = [0u8; 32];
                        a.copy_from_slice(b);
                        a
                    }
                    None => return,
                }
            };
        }
        let count = u32_at!();
        let mut restored: HashMap<u64, PendingUpload> = HashMap::new();
        for _ in 0..count {
            let job_id = u64_at!();
            let id = arr16!();
            let folder = arr16!();
            let name = String::from_utf8_lossy(&bytes_at!()).to_string();
            let file_id = arr16!();
            let total_plaintext_len = u64_at!();
            let part_size = u64_at!();
            let chunk_size = u32_at!();
            let nonce_prefix = arr16!();
            let plaintext_blake3 = arr32!();
            let part_count = u32_at!();
            let mut manifest_parts = Vec::new();
            for _ in 0..part_count {
                let index = u32_at!();
                let ciphertext_len = u64_at!();
                let blake3 = arr32!();
                let first_chunk = u32_at!();
                let chunk_count = u32_at!();
                manifest_parts.push(PartMeta {
                    index,
                    ciphertext_len,
                    blake3,
                    first_chunk,
                    chunk_count,
                });
            }
            let wrapped_nonce: [u8; 24] = match take(24) {
                Some(b) => b.try_into().unwrap(),
                None => return,
            };
            let wrapped_ct = bytes_at!();
            let revision = u64_at!();
            let base = if v3 {
                match take(1) {
                    Some([1]) => {
                        let hash = arr32!();
                        let base_revision = u64_at!();
                        Some((hash, base_revision))
                    }
                    Some([0]) => None,
                    _ => return,
                }
            } else {
                None
            };
            let address_count = u32_at!();
            let mut addresses = Vec::new();
            for _ in 0..address_count {
                let index = u32_at!();
                let message_id = match take(8) {
                    Some(b) => i64::from_be_bytes(b.try_into().unwrap()),
                    None => return,
                };
                addresses.push((index, message_id));
            }
            let spool_dir = if v2 {
                PathBuf::from(String::from_utf8_lossy(&bytes_at!()).to_string())
            } else {
                self.spool_root().join(format!("restored-{job_id}"))
            };
            let stored_count = u32_at!();
            let mut parts = Vec::new();
            for _ in 0..stored_count {
                let index = u32_at!();
                let stored = bytes_at!();
                let caption = String::from_utf8_lossy(&bytes_at!()).to_string();
                let Some(meta) = manifest_parts.iter().find(|m| m.index == index).cloned() else {
                    return;
                };
                let path = if v2 {
                    PathBuf::from(String::from_utf8_lossy(&stored).to_string())
                } else {
                    // পুরনো format এ part byte ভিতরেই ছিল, spool
                    // file এ নামিয়ে দেওয়া হয়।
                    if std::fs::create_dir_all(&spool_dir).is_err() {
                        return;
                    }
                    let path = spool_dir.join(format!("part-{index}.bin"));
                    if std::fs::write(&path, &stored).is_err() {
                        return;
                    }
                    path
                };
                parts.push(PendingPart {
                    meta,
                    caption,
                    path,
                });
            }
            // গঠন যাচাই: নষ্ট pending দিয়ে ভুয়া entry, অন্য
            // file এর spool path মুছে ফেলা, বা অর্ধেক part নিয়ে
            // finalize আটকে থাকা চলবে না।
            let manifest = td_core::parts::Manifest {
                file_id,
                total_plaintext_len,
                part_size,
                chunk_size,
                nonce_prefix,
                plaintext_blake3,
                parts: manifest_parts,
            };
            let mut address_indexes = std::collections::BTreeSet::new();
            let mut part_indexes = std::collections::BTreeSet::new();
            if file_id != id
                || validate_name(&name).is_err()
                || manifest.validate().is_err()
                || wrapped_ct.len() != 48
                || parts.len() != manifest.parts.len()
                || addresses.iter().any(|(index, message_id)| {
                    *message_id <= 0
                        || *index as usize >= manifest.parts.len()
                        || !address_indexes.insert(*index)
                })
                || parts.iter().any(|part| {
                    !part_indexes.insert(part.meta.index)
                        || part.path.parent() != Some(spool_dir.as_path())
                })
                || restored.contains_key(&job_id)
                || restored.values().any(|p: &PendingUpload| p.entry.id == id)
            {
                self.last_error = Some("pending upload এর হিসাব নষ্ট, ফেরানো যায়নি".into());
                return;
            }
            restored.insert(
                job_id,
                PendingUpload {
                    entry: FileEntry {
                        id,
                        folder,
                        name,
                        manifest,
                        wrapped_file_key: (wrapped_nonce, wrapped_ct),
                        revision,
                        trashed: false,
                        trashed_unix: None,
                        part_addresses: Vec::new(),
                        missing_parts: Vec::new(),
                    },
                    parts,
                    addresses,
                    spool_dir,
                    base,
                },
            );
        }
        // Spool file হারিয়ে থাকলে job চুপচাপ আটকে থাকবে
        // না: কোন file এর part নেই তা জানানো হয়, queue ধাপে
        // job failed হবে, pending হিসাব মোছা হয় না।
        let missing_spool: Vec<String> = restored
            .values()
            .filter(|pending| {
                pending.parts.iter().any(|part| {
                    !pending
                        .addresses
                        .iter()
                        .any(|(index, _)| *index == part.meta.index)
                        && !part.path.exists()
                })
            })
            .map(|pending| pending.entry.name.clone())
            .collect();
        if !missing_spool.is_empty() {
            self.last_error = Some(format!(
                "অসমাপ্ত upload এর spool file পাওয়া যায়নি ({}), file আবার যোগ করতে হবে",
                missing_spool.join(", ")
            ));
        }
        self.pending = restored;
        self.pending_sealed = None;
        // Crash save এর মাঝখানে হলে queue.bin আর pending.bin
        // আলাদা generation এর হতে পারে (hash mismatch)।
        // Pending এর ঠিকানাই সত্য: queue র parts_done সেটা
        // দিয়ে মেলানো, নইলে Done অথচ ঠিকানা নেই এমন job
        // চিরদিন আটকে থাকত, বা ওঠা part আবার উঠত।
        let pending_jobs: Vec<(
            u64,
            FileId,
            u32,
            std::collections::BTreeSet<u32>,
            String,
            u64,
        )> = self
            .pending
            .iter()
            .map(|(job_id, pending)| {
                (
                    *job_id,
                    pending.entry.id,
                    pending.entry.manifest.parts.len() as u32,
                    pending.addresses.iter().map(|(i, _)| *i).collect(),
                    pending.entry.name.clone(),
                    pending.entry.manifest.total_plaintext_len,
                )
            })
            .collect();
        for (job_id, file_id, parts_total, done, name, total) in pending_jobs {
            let complete = done.len() as u32 >= parts_total;
            match self.queue.jobs.iter_mut().find(|j| j.id == job_id) {
                Some(job) => {
                    job.file_id = file_id;
                    job.parts_total = parts_total;
                    job.parts_done = done;
                    if complete
                        && matches!(
                            job.state,
                            td_core::queue::JobState::Queued
                                | td_core::queue::JobState::Active
                                | td_core::queue::JobState::WaitingRetry
                        )
                    {
                        job.state = td_core::queue::JobState::Done;
                        job.next_retry_unix = None;
                    } else if !complete && job.state == td_core::queue::JobState::Done {
                        job.state = td_core::queue::JobState::Queued;
                    }
                }
                None => {
                    let mut job = td_core::queue::UploadJob::new(
                        job_id,
                        file_id,
                        name,
                        total,
                        parts_total,
                        now_unix(),
                    );
                    job.parts_done = done;
                    if complete {
                        job.state = td_core::queue::JobState::Done;
                    }
                    self.queue.jobs.push(job);
                }
            }
        }
        self.backfill_queue_names();
        self.cleanup_orphan_spool();
    }

    /// Save ব্যর্থ হলে error last_error এও থাকে, caller
    /// ফলাফল না দেখলেও চুপচাপ হারায় না (H3)।
    pub fn save_local_state(&mut self, dir: &Path) -> Result<()> {
        match self.save_local_state_inner(dir) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.last_error = Some(format!("local state save হয়নি: {e}"));
                Err(e)
            }
        }
    }

    fn save_local_state_inner(&mut self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir)?;
        self.settings.save(&dir.join("settings.txt"))?;
        write_atomic(&dir.join("queue.bin"), &self.queue.encode())?;
        write_atomic(
            &dir.join("log.bin"),
            &td_core::activity::encode_log(&self.log),
        )?;
        if let Some(channel) = &self.channel {
            write_atomic(
                &dir.join("channel.txt"),
                format!(
                    "{}\n{}\n",
                    channel.id,
                    channel.title.replace(['\n', '\r'], " ")
                )
                .as_bytes(),
            )?;
        }
        write_atomic(&dir.join("device-id.txt"), hex(&self.device_id).as_bytes())?;
        // আগে দেখা সবচেয়ে নতুন snapshot/descriptor এর চিহ্ন,
        // rollback ধরার জন্য। Drive অনুযায়ী আলাদা সারি:
        // channel বদলে save হলেও আগের drive এর চিহ্ন মুছবে
        // না, আর এক drive এর sequence অন্য drive এ লাগবে না।
        // গোপন কিছু নয়, শুধু sequence, hash, generation।
        self.remember_known_head();
        let mut heads: Vec<_> = self.known_heads.iter().collect();
        heads.sort_by_key(|(drive_id, _)| **drive_id);
        let mut head_text = String::new();
        for (drive_id, head) in heads {
            head_text.push_str(&format!(
                "{} {} {} {}\n",
                hex(drive_id),
                head.snapshot_sequence,
                hex(&head.snapshot_hash),
                head.descriptor_generation
            ));
        }
        write_atomic(&dir.join("snapshot-head.txt"), head_text.as_bytes())?;
        // Device তালিকা: নাম, অবস্থা, read-only, সীমা। গোপন কিছু নয়।
        let mut devices_text = String::new();
        for d in self.devices.devices.values() {
            devices_text.push_str(&format!(
                "{}|{}|{:?}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                hex(&d.id),
                d.name.replace(['|', '\n', '\r'], " "),
                d.state,
                d.read_only,
                d.first_seen_unix,
                d.last_active_unix,
                d.upload_limit_bps
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
                d.download_limit_bps
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
                d.monthly_limit_bytes
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
                d.allowed_folders
                    .as_ref()
                    .map(|folders| folders.iter().map(|f| hex(f)).collect::<Vec<_>>().join(","))
                    .unwrap_or_else(|| "*".to_string()),
                d.recovery_codes_allowed,
                self.devices
                    .recovery_folder_id
                    .map(|f| hex(&f))
                    .unwrap_or_default(),
            ));
        }
        // সরানো device এর চিহ্নও থাকবে, restart এর পর journal
        // না পড়া পর্যন্ত সেটা আবার ঢুকতে পারবে না।
        for id in &self.devices.removed {
            devices_text.push_str(&format!("#removed:{}\n", hex(id)));
        }
        write_atomic(&dir.join("devices.txt"), devices_text.as_bytes())?;
        // Pending upload DMK দিয়ে মোড়ানো। Locked অবস্থায় আগের
        // মোড়ানো file যেমন আছে তেমনই থাকবে, খালি দিয়ে মুছবে না।
        if self.dmk.is_some() {
            match self.encode_pending() {
                Some(sealed) => write_atomic(&dir.join("pending.bin"), &sealed)?,
                // এখনো খোলা হয়নি এমন sealed pending থাকলে
                // file টা মোছা যাবে না।
                None if self.pending_sealed.is_none() => {
                    let _ = std::fs::remove_file(dir.join("pending.bin"));
                }
                None => {}
            }
        }
        // Generation commit সবার শেষে: সব file লেখা শেষ
        // হলেই এই marker বসে, ভিতরে প্রতিটা file এর hash।
        // মাঝপথে power গেলে পরের load এ hash মিলবে না,
        // অর্ধেক লেখা state চুপচাপ বিশ্বাস করা হবে না (H3)।
        // Channel ই আসল হিসাব, local state শুধু cache/queue।
        let generation = std::fs::read_to_string(dir.join("state-commit.txt"))
            .ok()
            .and_then(|text| {
                text.lines()
                    .next()?
                    .strip_prefix("generation=")?
                    .parse::<u64>()
                    .ok()
            })
            .unwrap_or(0)
            .saturating_add(1);
        let mut commit = format!("generation={generation}\n");
        for name in [
            "settings.txt",
            "queue.bin",
            "log.bin",
            "channel.txt",
            "device-id.txt",
            "snapshot-head.txt",
            "devices.txt",
            "pending.bin",
        ] {
            match std::fs::read(dir.join(name)) {
                Ok(bytes) => commit.push_str(&format!(
                    "{name}={}\n",
                    hex(blake3::hash(&bytes).as_bytes())
                )),
                Err(_) => commit.push_str(&format!("{name}=-\n")),
            }
        }
        write_atomic(&dir.join("state-commit.txt"), commit.as_bytes())?;
        Ok(())
    }

    pub fn load_local_state(&mut self, dir: &Path) {
        // Generation commit যাচাই: hash না মিললে আগের save
        // মাঝপথে থেমেছিল। Tolerant load চলবে, কিন্তু
        // সতর্কতা থাকবে, queue/pending গুলিয়ে থাকতে পারে।
        if let Ok(commit) = std::fs::read_to_string(dir.join("state-commit.txt")) {
            let mut mismatched = Vec::new();
            for line in commit.lines().skip(1) {
                let Some((name, expected)) = line.split_once('=') else {
                    continue;
                };
                if name.contains('/') || name.contains('\\') {
                    continue;
                }
                let actual = std::fs::read(dir.join(name))
                    .map(|bytes| hex(blake3::hash(&bytes).as_bytes()))
                    .unwrap_or_else(|_| "-".to_string());
                if actual != expected {
                    mismatched.push(name.to_string());
                }
            }
            if !mismatched.is_empty() {
                self.last_error = Some(format!(
                    "local state অর্ধেক লেখা অবস্থায় পাওয়া গেছে ({}), channel থেকে হিসাব মিলিয়ে নেওয়া হবে",
                    mismatched.join(", ")
                ));
            }
        }
        self.settings = Settings::load(&dir.join("settings.txt"));
        if let Ok(bytes) = std::fs::read(dir.join("queue.bin")) {
            if let Some(queue) = UploadQueue::decode(&bytes) {
                self.queue = queue;
            }
        }
        if let Ok(bytes) = std::fs::read(dir.join("log.bin")) {
            if let Some(mut log) = td_core::activity::decode_log(&bytes) {
                // পুরনো log.bin এ নাম plaintext থাকতে পারে:
                // memory তেও রাখা নয়, পরের save এ file থেকেও
                // মুছে যাবে।
                for entry in &mut log {
                    entry.name = None;
                }
                self.log = log;
            }
        }
        if let Ok(text) = std::fs::read_to_string(dir.join("device-id.txt")) {
            if let Some(id) = unhex16(text.trim()) {
                self.device_id = id;
            }
        }
        if let Ok(text) = std::fs::read_to_string(dir.join("snapshot-head.txt")) {
            let lines: Vec<&str> = text.lines().collect();
            // পুরনো format: দুই সারিতে sequence আর hash, drive
            // পরিচয় ছিল না। শূন্য পরিচয়ে রাখা হয়, প্রথম
            // বাছা drive এই প্রযোজ্য হবে।
            let legacy = lines.len() == 2
                && lines[0].trim().parse::<u64>().is_ok()
                && unhex32(lines[1].trim()).is_some();
            if legacy {
                self.known_heads.insert(
                    [0u8; 16],
                    KnownHead {
                        snapshot_sequence: lines[0].trim().parse().unwrap_or(0),
                        snapshot_hash: unhex32(lines[1].trim()).unwrap_or([0u8; 32]),
                        descriptor_generation: 0,
                    },
                );
            } else {
                for line in lines {
                    let f: Vec<&str> = line.split_whitespace().collect();
                    if f.len() != 4 {
                        continue;
                    }
                    if let (Some(drive_id), Ok(sequence), Some(hash), Ok(generation)) = (
                        unhex16(f[0]),
                        f[1].parse::<u64>(),
                        unhex32(f[2]),
                        f[3].parse::<u64>(),
                    ) {
                        let head = self.known_heads.entry(drive_id).or_default();
                        if sequence > head.snapshot_sequence {
                            head.snapshot_sequence = sequence;
                            head.snapshot_hash = hash;
                        }
                        head.descriptor_generation = head.descriptor_generation.max(generation);
                    }
                }
            }
            // Descriptor আগেই বাছা থাকলে ওই drive এর চিহ্ন
            // এখনই কার্যকর।
            if let Some(descriptor) = self.descriptor.clone() {
                self.apply_known_head(descriptor.drive_id);
            }
        }
        if let Ok(text) = std::fs::read_to_string(dir.join("devices.txt")) {
            for line in text.lines() {
                if let Some(hex_id) = line.strip_prefix("#removed:") {
                    if let Some(id) = unhex16(hex_id.trim()) {
                        self.devices.removed.insert(id);
                    }
                    continue;
                }
                let f: Vec<&str> = line.split('|').collect();
                if f.len() < 9 {
                    continue;
                }
                let Some(id) = unhex16(f[0]) else { continue };
                self.devices
                    .register(id, f[1].to_string(), f[5].parse().unwrap_or(0));
                if let Some(d) = self.devices.devices.get_mut(&id) {
                    d.state = match f[2] {
                        "Revoked" => DeviceState::Revoked,
                        "Blocked" => DeviceState::Blocked,
                        "Paused" => DeviceState::Paused,
                        _ => DeviceState::Active,
                    };
                    d.read_only = f[3] == "true";
                    d.first_seen_unix = f[4].parse().unwrap_or(0);
                    d.last_active_unix = f[5].parse().unwrap_or(0);
                    d.upload_limit_bps = f[6].parse().ok();
                    d.download_limit_bps = f[7].parse().ok();
                    d.monthly_limit_bytes = f[8].parse().ok();
                    if f.len() > 9 && f[9] != "*" {
                        d.allowed_folders = Some(f[9].split(',').filter_map(unhex16).collect());
                    }
                    if f.len() > 10 {
                        d.recovery_codes_allowed = f[10] == "true";
                    }
                    if f.len() > 11 {
                        if let Some(folder) = unhex16(f[11]) {
                            self.devices.recovery_folder_id = Some(folder);
                        }
                    }
                }
            }
        }
        if let Ok(bytes) = std::fs::read(dir.join("pending.bin")) {
            self.pending_sealed = Some(bytes);
        }
    }
}

fn hex8(id: &[u8; 16]) -> String {
    id[..4].iter().map(|b| format!("{b:02x}")).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex16(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn unhex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn state_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("TD_HOME") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    // Windows এ profile এর .telegram-drive ই আসল জায়গা
    // (আগের state ওখানেই, বদলালে হারাত)। সেটা না থাকলে
    // LOCALAPPDATA, HOME নয়: HOME অন্য tool বসিয়ে থাকতে পারে।
    #[cfg(windows)]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                return PathBuf::from(profile).join(".telegram-drive");
            }
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.trim().is_empty() {
                return PathBuf::from(local).join("TeleStash");
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home).join(".telegram-drive");
            }
        }
    }
    // শেষ ভরসা temp, কিন্তু সবার জন্য একই অনুমানযোগ্য নাম নয়:
    // shared temp এ অন্য user আগে থেকে ওই নামে symlink/folder
    // বসিয়ে state নিজের দিকে টানতে পারত। User নাম থাকলে
    // সেটা, না থাকলে এই process এর নিজের নাম।
    let who = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .ok()
        .map(|name| {
            name.chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                .collect::<String>()
        })
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("pid-{}", std::process::id()));
    std::env::temp_dir().join(format!("telegram-drive-state-{who}"))
}

/// State folder নিরাপদে বানানো: symlink হলে চলবে না (অন্য
/// কেউ বসিয়ে থাকলে state তার folder এ যেত), Unix এ শুধু
/// owner এর অধিকার।
pub fn ensure_state_dir(dir: &Path) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "state folder symlink, ব্যবহার করা যাবে না",
            ));
        }
    }
    std::fs::create_dir_all(dir)?;
    if std::fs::symlink_metadata(dir)?.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "state folder symlink, ব্যবহার করা যাবে না",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use td_core::index::ROOT_FOLDER_ID;

    /// নকল channel, শুধু test এর ভিতরে। আসল Telegram নয়,
    /// কিন্তু engine এর সব ধাপ একই পথে যায়।
    #[derive(Default)]
    struct FakeTransport {
        authorized: bool,
        channels: Vec<ChannelRef>,
        next_channel: i64,
        next_message: i64,
        messages: Vec<(i64, i64, String, Vec<u8>)>, // channel, id, caption, bytes
        fail_uploads: bool,
        fail_records: bool,
        admins: Vec<AdminRef>,
    }

    impl FakeTransport {
        fn post(&mut self, channel_id: i64, caption: String, bytes: Vec<u8>) -> i64 {
            self.next_message += 1;
            let id = self.next_message;
            self.messages.push((channel_id, id, caption, bytes));
            id
        }
        fn contains_plaintext(&self, needle: &[u8]) -> bool {
            self.messages.iter().any(|(_, _, caption, bytes)| {
                bytes.windows(needle.len()).any(|w| w == needle)
                    || caption
                        .as_bytes()
                        .windows(needle.len())
                        .any(|w| w == needle)
            })
        }
    }

    impl ChannelTransport for FakeTransport {
        fn is_authorized(&mut self) -> Result<bool> {
            Ok(self.authorized)
        }
        fn request_code(&mut self, _phone: &str) -> Result<LoginStep> {
            Ok(LoginStep::NeedsCode)
        }
        fn submit_code(&mut self, code: &str) -> Result<LoginStep> {
            if code == "12345" {
                Ok(LoginStep::NeedsPassword { hint: None })
            } else {
                Err(EngineError::Transport("code ভুল".into()))
            }
        }
        fn submit_password(&mut self, password: &str) -> Result<LoginStep> {
            if password == "hunter2" {
                self.authorized = true;
                Ok(LoginStep::Authorized {
                    name: "Test User".into(),
                })
            } else {
                Err(EngineError::Transport("password ভুল".into()))
            }
        }
        fn create_private_channel(&mut self, title: &str) -> Result<ChannelRef> {
            self.next_channel += 1;
            let channel = ChannelRef {
                id: 100 + self.next_channel,
                title: title.to_string(),
            };
            self.channels.push(channel.clone());
            Ok(channel)
        }
        fn list_channels(&mut self) -> Result<Vec<ChannelRef>> {
            Ok(self.channels.clone())
        }
        fn upload_part(
            &mut self,
            channel_id: i64,
            _name: &str,
            bytes: &[u8],
            caption: &str,
        ) -> Result<i64> {
            if self.fail_uploads {
                return Err(EngineError::Transport("network নেই".into()));
            }
            assert!(caption.len() <= 1024);
            Ok(self.post(channel_id, caption.to_string(), bytes.to_vec()))
        }
        fn download_part(&mut self, channel_id: i64, message_id: i64) -> Result<Vec<u8>> {
            self.messages
                .iter()
                .find(|(c, id, _, _)| *c == channel_id && *id == message_id)
                .map(|(_, _, _, bytes)| bytes.clone())
                .ok_or_else(|| EngineError::Transport("message নেই".into()))
        }
        fn post_record(&mut self, channel_id: i64, kind: &str, bytes: &[u8]) -> Result<i64> {
            if self.fail_records {
                return Err(EngineError::Transport("record যায়নি".into()));
            }
            Ok(self.post(
                channel_id,
                format!("{RECORD_CAPTION_PREFIX}{kind}"),
                bytes.to_vec(),
            ))
        }
        fn list_admins(&mut self, _channel_id: i64) -> Result<Vec<AdminRef>> {
            Ok(self.admins.clone())
        }
        fn add_admin(
            &mut self,
            _channel_id: i64,
            username: &str,
            preset: AdminPreset,
        ) -> Result<()> {
            self.admins.push(AdminRef {
                user_id: 1000 + self.admins.len() as i64,
                name: username.to_string(),
                username: Some(username.to_string()),
                creator: false,
                can_post: true,
                can_delete: preset == AdminPreset::Full,
                can_add_admins: preset == AdminPreset::Full,
            });
            Ok(())
        }
        fn self_user_id(&mut self) -> Result<Option<i64>> {
            Ok(Some(42))
        }
        fn delete_messages(&mut self, channel_id: i64, ids: &[i64]) -> Result<usize> {
            let before = self.messages.len();
            self.messages
                .retain(|(c, id, _, _)| !(*c == channel_id && ids.contains(id)));
            Ok(before - self.messages.len())
        }
        fn scan_channel(&mut self, channel_id: i64) -> Result<Vec<ScannedMessage>> {
            Ok(self
                .messages
                .iter()
                .filter(|(c, _, _, _)| *c == channel_id)
                .map(|(_, id, caption, bytes)| ScannedMessage {
                    message_id: *id,
                    caption: caption.clone(),
                    document: if caption.starts_with(RECORD_CAPTION_PREFIX) {
                        Some(bytes.clone())
                    } else {
                        None
                    },
                })
                .collect())
        }
    }

    fn setup_engine() -> (Engine<FakeTransport>, Vec<String>) {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.spool_dir =
            Some(std::env::temp_dir().join(format!("td-spool-test-{}-{n}", std::process::id())));
        engine.login_phone("+8801000000000").unwrap();
        assert_eq!(engine.state, SetupState::NeedsCode);
        engine.login_code("12345").unwrap();
        assert_eq!(engine.state, SetupState::NeedsPassword);
        engine.login_password("hunter2").unwrap();
        assert_eq!(engine.state, SetupState::NeedsChannel);
        engine.create_channel("Tele Stash").unwrap();
        assert_eq!(
            engine.state,
            SetupState::NeedsPassphrase { existing: false }
        );
        let codes = engine
            .set_passphrase("river lantern mango bridge cloud")
            .unwrap();
        assert_eq!(codes.len(), 6);
        assert_eq!(engine.state, SetupState::ShowingRecoveryCodes);
        // ভুল লেখা ধরা পড়বে।
        assert!(engine
            .confirm_codes_written("wrong wrong wrong wrong wrong")
            .is_err());
        engine.confirm_codes_written(&codes[0]).unwrap();
        assert_eq!(engine.state, SetupState::Ready);
        (engine, codes)
    }

    #[test]
    fn setup_upload_download_lock_unlock() {
        let (mut engine, _codes) = setup_engine();
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let job = engine
            .enqueue_upload(ROOT_FOLDER_ID, "secret-photo.jpg", &data, 1_700_000_000)
            .unwrap();
        assert_eq!(engine.run_queue(1_700_000_000).unwrap(), 1);
        assert_eq!(
            engine.queue.job(job).unwrap().state,
            td_core::queue::JobState::Done
        );
        // Channel এ আসল নাম বা data plaintext নেই।
        assert!(!engine.transport().contains_plaintext(b"secret-photo"));
        let stats = engine.stats(1_700_000_000);
        assert_eq!(stats.file_count, 1);
        assert!(stats.total_stored_bytes > 0);
        assert_eq!(engine.recent_files(3), vec!["secret-photo.jpg".to_string()]);

        let file_id = *engine.index.files.keys().next().unwrap();
        let back = engine.download_file(file_id, 1_700_000_100).unwrap();
        assert_eq!(back, data);

        // Lock করলে কাজ আটকায়, passphrase দেখা যায় না।
        engine.lock();
        assert_eq!(engine.state, SetupState::Locked);
        assert!(engine.reveal_passphrase().is_none());
        assert!(engine.enqueue_upload(ROOT_FOLDER_ID, "x", b"y", 0).is_err());
        // ভুল passphrase খোলে না, ঠিকটা খোলে, index ফেরে।
        assert!(engine.unlock("wrong passphrase here now").is_err());
        engine.unlock("river lantern mango bridge cloud").unwrap();
        assert_eq!(engine.state, SetupState::Ready);
        assert_eq!(engine.index.files.len(), 1);
        assert_eq!(
            engine.reveal_passphrase(),
            Some("river lantern mango bridge cloud")
        );
    }

    #[test]
    fn failed_download_writes_nothing_to_writer() {
        let (mut engine, _codes) = setup_engine();
        let data: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "corrupt.bin", &data, 1_700_000_000)
            .unwrap();
        engine.run_queue(1_700_000_000).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let message_id = engine.index.files[&file_id].part_addresses[0].1;
        // Channel এর part এর শেষ byte নষ্ট: decrypt/hash মিলবে
        // না। Transactional download এ writer এ আধা plaintext
        // যাবে না, আগের লেখা হুবহু থাকবে।
        {
            let mut transport = engine.transport();
            let message = transport
                .messages
                .iter_mut()
                .find(|(_, id, _, _)| *id == message_id)
                .unwrap();
            let last = message.3.len() - 1;
            message.3[last] ^= 0xff;
        }
        let mut out = b"keep".to_vec();
        assert!(engine
            .download_to_writer(file_id, &mut out, 1_700_000_100)
            .is_err());
        assert_eq!(out, b"keep");
    }

    #[test]
    fn existing_channel_recovery_and_caption_rebuild() {
        let (mut engine, codes) = setup_engine();
        let data = b"hello telegram drive".to_vec();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "note.txt", &data, 1_700_000_000)
            .unwrap();
        engine.run_queue(1_700_000_000).unwrap();
        let channel = engine.channel.clone().unwrap();

        // নতুন PC: শুধু transport (channel) আর code, local কিছু নয়।
        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        fresh.login_phone("+8801000000000").unwrap();
        fresh.login_code("12345").unwrap();
        fresh.login_password("hunter2").unwrap();
        let existing = fresh.choose_existing_channel(channel).unwrap();
        assert!(existing);
        assert_eq!(fresh.state, SetupState::NeedsPassphrase { existing: true });
        fresh.unlock_with_recovery_code(&codes[1]).unwrap();
        assert_eq!(fresh.index.files.len(), 1);
        assert!(fresh.recovery_status()[1]);
        // একই code দ্বিতীয়বার চলবে না।
        fresh.lock();
        assert!(fresh.unlock_with_recovery_code(&codes[1]).is_err());
        // অন্য code চলবে।
        fresh.unlock_with_recovery_code(&codes[2]).unwrap();
        let file_id = *fresh.index.files.keys().next().unwrap();
        assert_eq!(fresh.download_file(file_id, 1_700_000_200).unwrap(), data);
    }

    #[test]
    fn queue_pause_and_failure_retry_state() {
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"abc", 100)
            .unwrap();
        engine.pause_queue();
        assert_eq!(engine.run_queue(100).unwrap(), 0);
        engine.resume_queue();
        engine.transport().fail_uploads = true;
        assert_eq!(engine.run_queue(100).unwrap(), 0);
        let job = &engine.queue.jobs[0];
        assert_eq!(job.state, td_core::queue::JobState::WaitingRetry);
        engine.transport().fail_uploads = false;
        // Retry র সময় হলে আবার চলে।
        assert_eq!(engine.run_queue(100 + 60).unwrap(), 1);
        assert_eq!(engine.index.files.len(), 1);
    }

    #[test]
    fn folder_trash_restore_and_settings_roundtrip() {
        let (mut engine, _codes) = setup_engine();
        let folder = engine.create_folder(ROOT_FOLDER_ID, "Photos", 100).unwrap();
        engine
            .enqueue_upload(folder, "p.jpg", b"jpeg-bytes", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        engine.trash_file(file_id, 200).unwrap();
        assert_eq!(engine.stats(200).trash_count, 1);
        engine.restore_file(file_id, 300).unwrap();
        assert_eq!(engine.stats(300).trash_count, 0);

        let settings = Settings {
            dark: false,
            drive_letter: 'X',
            upload_limit_kbps: Some(256),
            ..Settings::default()
        };
        assert_eq!(Settings::decode(&settings.encode()), settings);
        // "X::" trim করে X হবে না, default T থাকবে।
        assert_eq!(Settings::decode("drive_letter=X::\n").drive_letter, 'T');
        assert_eq!(Settings::decode("drive_letter=x:\n").drive_letter, 'X');
        assert_eq!(Settings::decode("drive_letter=XY\n").drive_letter, 'T');
    }

    #[test]
    fn existing_channel_list_choose_second() {
        let (mut engine, _codes) = setup_engine();
        // আরও দুটো channel বানিয়ে তালিকায় রাখা, দ্বিতীয়টা বাছা।
        engine.transport().create_private_channel("Other").unwrap();
        let list = engine.list_channels().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(engine.available_channels.len(), 2);
        // প্রথমটা নিজে থেকে নয়: index 1 বাছলে সেটাই আসবে, খালি
        // channel বলে নতুন passphrase ধাপ।
        let existing = engine.choose_channel_at(1).unwrap();
        assert!(!existing);
        assert_eq!(engine.channel.as_ref().unwrap().title, "Other");
        assert!(engine.choose_channel_at(9).is_err());
    }

    #[test]
    fn admin_add_and_list() {
        let (mut engine, _codes) = setup_engine();
        engine
            .add_admin("@uploader", AdminPreset::PostOnly)
            .unwrap();
        engine.add_admin("recovery", AdminPreset::Full).unwrap();
        let admins = engine.refresh_admins().unwrap();
        assert_eq!(admins.len(), 2);
        assert!(admins[0].can_post && !admins[0].can_delete && !admins[0].can_add_admins);
        assert!(admins[1].can_delete && admins[1].can_add_admins);
        assert!(engine.add_admin("  ", AdminPreset::Full).is_err());
        // "@@user" trim করে ঠিক বানানো হবে না।
        assert!(engine.add_admin("@@uploader", AdminPreset::Full).is_err());
        assert!(engine.add_admin("@up loader", AdminPreset::Full).is_err());
    }

    #[test]
    fn forged_newest_descriptor_does_not_block_unlock() {
        let (mut engine, _codes) = setup_engine();
        let channel_id = engine.channel.as_ref().unwrap().id;
        let old_descriptor = engine.descriptor.clone().unwrap().encode();
        engine
            .change_passphrase(
                "river lantern mango bridge cloud",
                "ocean velvet harbor meadow stone",
            )
            .unwrap();
        // পুরনো copy আবার post, আর generation বাড়ানো ভুয়া
        // copy যার মোড়ক অন্য DMK এর: আসল unlock আটকাবে না,
        // পুরনো passphrase ও ফিরবে না।
        engine.transport().post(
            channel_id,
            format!("{RECORD_CAPTION_PREFIX}descriptor"),
            old_descriptor,
        );
        let mut forged = engine.descriptor.clone().unwrap();
        forged.generation += 100;
        forged.passphrase_wrapped = wrap_master_key(
            b"attacker guessed passphrase words",
            &MasterKey::generate(),
            engine.kdf,
        )
        .unwrap();
        engine.transport().post(
            channel_id,
            format!("{RECORD_CAPTION_PREFIX}descriptor"),
            forged.encode(),
        );
        engine.lock();
        assert!(engine.unlock("river lantern mango bridge cloud").is_err());
        engine.unlock("ocean velvet harbor meadow stone").unwrap();
        assert_eq!(engine.state, SetupState::Ready);
    }

    #[test]
    fn fake_descriptor_other_drive_copied_wrap_does_not_block_fresh_unlock() {
        let (engine, codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        // ভুয়া descriptor: অন্য drive_id, বেশি generation,
        // কিন্তু মোড়ক আসলটারই copy। Fresh PC তে এটা প্রথম
        // candidate হলেও আসল unlock/recovery আটকাবে না।
        let mut fake = engine.descriptor.clone().unwrap();
        fake.drive_id = [9u8; 16];
        fake.generation += 100;
        engine.transport().post(
            channel.id,
            format!("{RECORD_CAPTION_PREFIX}descriptor"),
            fake.encode(),
        );
        // আগে থেকে পড়া না যাওয়া descriptor ও recovery
        // আটকাবে না।
        engine.transport().post(
            channel.id,
            format!("{RECORD_CAPTION_PREFIX}descriptor"),
            vec![0u8; 40_000],
        );
        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        fresh.login_phone("+8801000000000").unwrap();
        fresh.login_code("12345").unwrap();
        fresh.login_password("hunter2").unwrap();
        fresh.choose_existing_channel(channel).unwrap();
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        assert_eq!(fresh.state, SetupState::Ready);
        fresh.lock();
        assert!(fresh.recent_files(3).is_empty());
        assert!(fresh.active_job().is_none());
        assert_eq!(fresh.queue_summary(), "Queue is empty");
        fresh.unlock_with_recovery_code(&codes[0]).unwrap();
        assert_eq!(fresh.state, SetupState::Ready);
    }

    #[test]
    fn deleted_newest_descriptor_rollback_is_blocked() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-rollback-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let channel = engine.channel.clone().unwrap();
        let old_descriptor = engine.descriptor.clone().unwrap().encode();
        engine
            .change_passphrase(
                "river lantern mango bridge cloud",
                "ocean velvet harbor meadow stone",
            )
            .unwrap();
        engine.save_local_state(&dir).unwrap();
        // নতুন descriptor মুছে পুরনোটা ফিরিয়ে আনা।
        engine
            .transport()
            .messages
            .retain(|(_, _, caption, _)| caption != &format!("{RECORD_CAPTION_PREFIX}descriptor"));
        engine.transport().post(
            channel.id,
            format!("{RECORD_CAPTION_PREFIX}descriptor"),
            old_descriptor,
        );
        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        fresh.load_local_state(&dir);
        fresh.login_phone("+8801000000000").unwrap();
        fresh.login_code("12345").unwrap();
        fresh.login_password("hunter2").unwrap();
        fresh.choose_existing_channel(channel).unwrap();
        assert!(fresh.unlock("river lantern mango bridge cloud").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn folder_restricted_device_cannot_do_owner_actions() {
        let (mut engine, _codes) = setup_engine();
        let folder = engine.create_folder(ROOT_FOLDER_ID, "Photos", 100).unwrap();
        // সীমা বসার আগে root এ version, trash আর লুকানো
        // folder তৈরি, Photos এও trash candidate।
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "secret.bin", b"v1", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let secret_id = *engine.index.files.keys().next().unwrap();
        engine
            .enqueue_replace_upload(secret_id, b"v2", 101)
            .unwrap();
        engine.run_queue(101).unwrap();
        engine
            .enqueue_upload(folder, "keep.bin", b"keep", 102)
            .unwrap();
        engine.run_queue(102).unwrap();
        let keep_id = engine
            .index
            .files
            .values()
            .find(|f| f.name == "keep.bin")
            .unwrap()
            .id;
        let hidden = engine.create_folder(ROOT_FOLDER_ID, "Hidden", 103).unwrap();
        engine.trash_folder(hidden, 104).unwrap();
        engine.trash_file(secret_id, 105).unwrap();
        engine.trash_file(keep_id, 105).unwrap();
        engine.transport().admins.push(AdminRef {
            user_id: 42,
            name: "Owner".into(),
            username: None,
            creator: true,
            can_post: true,
            can_delete: true,
            can_add_admins: true,
        });
        // নিজের device কে একটা folder এ সীমাবদ্ধ করা হলো।
        engine
            .devices
            .devices
            .get_mut(&engine.device_id)
            .unwrap()
            .allowed_folders = Some([folder].into_iter().collect());
        assert!(engine.add_recovery_code().is_err());
        assert!(engine.add_admin("uploader", AdminPreset::Full).is_err());
        assert!(engine.reset_device_identity(200).is_err());
        // অন্য device নিয়ন্ত্রণ আর নিজের সীমা তোলা নয়,
        // নিজেকে আটকানো চলবে (এখানে pause করে দেখা নয়,
        // তাতে বাকি যাচাই আটকাত)।
        engine.devices.register([9; 16], "Other".into(), 200);
        engine.selected_device = Some([9; 16]);
        assert!(engine.device_control("block").is_err());
        engine.selected_device = Some(engine.device_id);
        assert!(engine.device_control("read-only-off").is_err());
        // Trash/version সারিতে শুধু allowed folder।
        let trash = engine.trash_rows(200);
        assert_eq!(trash.len(), 1);
        assert_eq!(trash[0].1, "keep.bin");
        assert!(engine.version_rows().is_empty());
        assert!(engine.restore_version(secret_id, 1, 200).is_err());
        assert!(engine.restore_folder(hidden, 200).is_err());
        // Purge শুধু allowed folder এর candidate, root এরটা
        // trash এই থেকে যাবে।
        let purged = engine.purge_trash(105 + 31 * 86_400, true).unwrap();
        assert_eq!(purged, 1);
        assert!(engine.index.files.contains_key(&secret_id));
        assert!(!engine.index.files.contains_key(&keep_id));
        assert!(engine
            .change_passphrase(
                "river lantern mango bridge cloud",
                "ocean velvet harbor meadow stone",
            )
            .is_err());
        assert!(engine.reveal_passphrase().is_none());
        // সীমা তুললে মালিকের কাজ আবার চলে।
        engine
            .devices
            .devices
            .get_mut(&engine.device_id)
            .unwrap()
            .allowed_folders = None;
        assert!(engine.add_recovery_code().is_ok());
    }

    #[test]
    fn folder_rename_trash_restore_need_own_and_parent() {
        let (mut engine, _codes) = setup_engine();
        let parent = engine.create_folder(ROOT_FOLDER_ID, "Photos", 100).unwrap();
        let child = engine.create_folder(parent, "Child", 101).unwrap();
        let trashed = engine.create_folder(parent, "Old", 102).unwrap();
        engine.trash_folder(trashed, 103).unwrap();
        let set_allowed = |engine: &mut Engine<FakeTransport>, folders: &[FolderId]| {
            engine
                .devices
                .devices
                .get_mut(&engine.device_id)
                .unwrap()
                .allowed_folders = Some(folders.iter().copied().collect());
        };
        // Parent allowed, নিজের folder নয়: rename/trash/
        // restore তিনটাই আটকাবে।
        set_allowed(&mut engine, &[parent]);
        assert!(engine.rename_folder(child, "Kid", 200).is_err());
        assert!(engine.trash_folder(child, 200).is_err());
        assert!(engine.restore_folder(trashed, 200).is_err());
        // নিজের folder allowed, parent নয়: তাও আটকাবে।
        set_allowed(&mut engine, &[child, trashed]);
        assert!(engine.rename_folder(child, "Kid", 200).is_err());
        assert!(engine.trash_folder(child, 200).is_err());
        assert!(engine.restore_folder(trashed, 200).is_err());
        // দুটোই allowed হলে তিনটাই চলবে।
        set_allowed(&mut engine, &[parent, child, trashed]);
        engine.rename_folder(child, "Kid", 200).unwrap();
        engine.trash_folder(child, 201).unwrap();
        engine.restore_folder(trashed, 202).unwrap();
    }

    #[test]
    fn device_rows_sorted_and_selection_matches() {
        let (mut engine, _codes) = setup_engine();
        let b_id = [2u8; 16];
        let a_id = [1u8; 16];
        engine.devices.register(b_id, "Zebra".to_string(), 100);
        engine.devices.register(a_id, "apple".to_string(), 100);
        let rows = engine.device_rows();
        let apple_row = rows.iter().position(|r| r.starts_with("apple")).unwrap();
        let zebra_row = rows.iter().position(|r| r.starts_with("Zebra")).unwrap();
        assert!(apple_row < zebra_row);
        engine.select_device_at(apple_row).unwrap();
        assert_eq!(engine.selected_device, Some(a_id));
        engine.select_device_at(zebra_row).unwrap();
        assert_eq!(engine.selected_device, Some(b_id));
    }

    #[test]
    fn known_head_persists_per_drive() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-known-head-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.post_snapshot_best_effort(1_700_000_000);
        engine.save_local_state(&dir).unwrap();
        let drive_id = engine.descriptor.as_ref().unwrap().drive_id;
        let mut fresh = Engine::new(FakeTransport::default(), Settings::default());
        fresh.load_local_state(&dir);
        let head = fresh.known_heads.get(&drive_id).copied().unwrap();
        assert!(head.snapshot_sequence > 0);
        assert!(head.descriptor_generation > 0);
        // Drive বদলের reset এ চিহ্ন মুছবে না।
        fresh.reset_drive_state();
        assert!(fresh.known_heads.contains_key(&drive_id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_restore_and_lock_clears() {
        let (mut engine, _codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        // একই session store ভাগ করে নতুন engine, যেন app আবার খুলল।
        let store_secret = engine
            .session_store
            .load(&format!(
                "drive-{}",
                hex(&engine.descriptor.as_ref().unwrap().drive_id)
            ))
            .unwrap();
        assert!(store_secret.is_some(), "unlock এর পর session থাকবে");
        let transport = engine.transport_handle();
        let mut store = MemorySessionStore::default();
        store
            .save(
                &format!(
                    "drive-{}",
                    hex(&engine.descriptor.as_ref().unwrap().drive_id)
                ),
                &store_secret.unwrap(),
            )
            .unwrap();
        let mut fresh = Engine::with_transport_handle(transport, Settings::default())
            .with_test_params()
            .with_session_store(Box::new(store));
        fresh.choose_existing_channel(channel).unwrap();
        // device-id হারিয়ে নতুন id হলে session চলবে না।
        assert!(!fresh.restore_session().unwrap());
        assert!(!fresh.is_unlocked());
        fresh.device_id = engine.device_id;
        assert!(fresh.restore_session().unwrap());
        assert_eq!(fresh.state, SetupState::Ready);
        // Lock করলে session মুছে যাবে, আর ফিরবে না।
        fresh.lock();
        assert!(fresh
            .session_store
            .load(&format!(
                "drive-{}",
                hex(&fresh.descriptor.as_ref().unwrap().drive_id)
            ))
            .unwrap()
            .is_none());
        assert!(!fresh.restore_session().unwrap());
    }

    #[test]
    fn pending_upload_survives_restart() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-pending-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data: Vec<u8> = (0..2_500_000u32).map(|i| (i % 241) as u8).collect();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "big.bin", &data, 1_700_000_000)
            .unwrap();
        // এক ধাপ চালিয়ে অর্ধেক অবস্থায় save, যেন PC বন্ধ হলো।
        assert!(engine.run_queue_step(1_700_000_000).unwrap());
        engine.save_local_state(&dir).unwrap();
        assert!(dir.join("pending.bin").exists());
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        fresh.load_local_state(&dir);
        fresh.choose_existing_channel(channel).unwrap();
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        // বাকি ধাপ চালালে file সম্পূর্ণ উঠবে, আগের part আবার নয়।
        let before = fresh.transport().messages.len();
        fresh.run_queue(1_700_000_100).unwrap();
        assert_eq!(fresh.index.files.len(), 1);
        let file_id = *fresh.index.files.keys().next().unwrap();
        assert_eq!(fresh.download_file(file_id, 1_700_000_200).unwrap(), data);
        assert!(fresh.transport().messages.len() > before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forged_journal_junk_warns_corrupted_journal_blocks_writes() {
        let (mut engine, _codes) = setup_engine();
        let channel_id = engine.channel.clone().unwrap().id;
        // Magic ছাড়া ভুয়া journal blob: সতর্কতা, লেখা চলবে।
        engine
            .transport()
            .post_record(channel_id, "journal", b"not a journal at all, forged junk")
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(!engine.index_incomplete);
        engine
            .create_folder(ROOT_FOLDER_ID, "StillWritable", 100)
            .unwrap();
        // আসল magic সহ নষ্ট blob: আসল record হতে পারে,
        // অসম্পূর্ণ তালিকার ওপর লেখা বন্ধ।
        let mut corrupted = b"TDJRNL02".to_vec();
        corrupted.extend_from_slice(&[7u8; 64]);
        engine
            .transport()
            .post_record(channel_id, "journal", &corrupted)
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(engine.index_incomplete);
        assert!(engine
            .create_folder(ROOT_FOLDER_ID, "Blocked", 101)
            .is_err());
    }

    #[test]
    fn device_access_journal_authoritative_over_local_tamper() {
        let (mut engine, _codes) = setup_engine();
        let folder = engine
            .create_folder(ROOT_FOLDER_ID, "Allowed", 100)
            .unwrap();
        let other = [9u8; 16];
        engine.devices.register(other, "Other".into(), 100);
        engine
            .set_device_folder_access(other, Some([folder].into_iter().collect()), false, 101)
            .unwrap();
        // Local tamper: restriction lifted in memory/devices.txt.
        engine
            .devices
            .devices
            .get_mut(&other)
            .unwrap()
            .allowed_folders = None;
        engine
            .devices
            .devices
            .get_mut(&other)
            .unwrap()
            .recovery_codes_allowed = true;
        engine.sync_from_channel().unwrap();
        let d = engine.devices.devices.get(&other).unwrap();
        assert_eq!(d.allowed_folders, Some([folder].into_iter().collect()));
        assert!(!d.recovery_codes_allowed);
    }

    #[test]
    fn journal_gap_blocks_writes_until_owner_repair() {
        let (mut engine, _codes) = setup_engine();
        // Burn a counter: journal post fails after counter use,
        // next record leaves a gap other loads will see.
        engine.transport().fail_records = true;
        let _ = engine.create_folder(ROOT_FOLDER_ID, "Lost", 100);
        engine.transport().fail_records = false;
        engine
            .create_folder(ROOT_FOLDER_ID, "AfterGap", 101)
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(engine.index_incomplete);
        assert!(engine
            .create_folder(ROOT_FOLDER_ID, "Blocked", 102)
            .is_err());
        engine.accept_journal_gap_and_repair(103).unwrap();
        engine.sync_from_channel().unwrap();
        assert!(!engine.index_incomplete);
        engine
            .create_folder(ROOT_FOLDER_ID, "Writable", 104)
            .unwrap();
    }

    #[test]
    fn journal_failure_rolls_back_and_guards_hold() {
        let (mut engine, _codes) = setup_engine();
        // Vault থাকা অবস্থায় আবার set_passphrase চলবে না।
        assert!(engine
            .set_passphrase("another passphrase here now")
            .is_err());
        // নামের নিয়ম।
        assert!(engine.create_folder(ROOT_FOLDER_ID, "CON", 100).is_err());
        assert!(engine.create_folder(ROOT_FOLDER_ID, "a/b", 100).is_err());
        assert!(engine.create_folder(ROOT_FOLDER_ID, "Photos", 100).is_ok());
        assert!(engine.create_folder(ROOT_FOLDER_ID, "photos", 100).is_err());
        assert!(engine.rename_folder(ROOT_FOLDER_ID, "Root", 100).is_err());
        // Journal channel এ না গেলে স্থানীয় index বদলাবে না,
        // কিন্তু counter টা পোড়ানো থাকবে: post পৌঁছে উত্তর
        // হারিয়ে থাকলে একই counter আবার ব্যবহারে একই
        // পরিচয়ে দুই রকম record হয়ে একটা হারাত।
        let before = engine.index.folders.len();
        let counter_before = engine.index.next_journal_counter(&engine.device_id);
        engine.transport().fail_records = true;
        assert!(engine.create_folder(ROOT_FOLDER_ID, "Videos", 100).is_err());
        assert_eq!(engine.index.folders.len(), before);
        assert_eq!(
            engine.index.next_journal_counter(&engine.device_id),
            counter_before + 1
        );
        engine.transport().fail_records = false;
        assert!(engine.create_folder(ROOT_FOLDER_ID, "Videos", 100).is_ok());
        assert_eq!(
            engine.index.next_journal_counter(&engine.device_id),
            counter_before + 2
        );
    }

    #[test]
    fn reset_device_identity_needs_passphrase_and_rotates() {
        let (mut engine, _codes) = setup_engine();
        let old_id = engine.device_id;
        engine.reset_device_identity(1_700_000_000).unwrap();
        assert_ne!(engine.device_id, old_id);
        assert!(!engine.devices.devices.contains_key(&old_id));
        assert!(engine.devices.removed.contains(&old_id));
        assert!(engine.devices.devices.contains_key(&engine.device_id));
        // Session মাত্র থাকলে (passphrase হাতে নেই) reset নয়।
        engine.passphrase_memory = None;
        let current = engine.device_id;
        assert!(engine.reset_device_identity(1_700_000_100).is_err());
        assert_eq!(engine.device_id, current);
    }

    #[test]
    fn trashed_without_time_is_stamped_and_persisted() {
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "old.bin", b"old data", 1_700_000_000)
            .unwrap();
        engine.run_queue(1_700_000_000).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        engine.trash_file(file_id, 1_700_000_000).unwrap();
        // পুরনো snapshot/caption rebuild এর অবস্থা: trashed
        // অথচ সময় নেই। Snapshot এ ওভাবেই তুলে দেওয়া হলো।
        engine.index.files.get_mut(&file_id).unwrap().trashed_unix = None;
        engine.post_snapshot_best_effort(1_700_000_100);
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        fresh.login_phone("+8801000000000").unwrap();
        fresh.login_code("12345").unwrap();
        fresh.login_password("hunter2").unwrap();
        fresh.choose_existing_channel(channel.clone()).unwrap();
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        let stamped = fresh.index.files[&file_id]
            .trashed_unix
            .expect("load এ trash এর সময় বসার কথা");
        assert_eq!(
            fresh.index.purge_candidates(stamped + 31 * 86_400),
            vec![file_id]
        );
        // আবার load এ সময় পিছিয়ে যাবে না, snapshot এ লেখা আছে।
        let transport = fresh.transport_handle();
        let mut fresh2 =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        fresh2.login_phone("+8801000000000").unwrap();
        fresh2.login_code("12345").unwrap();
        fresh2.login_password("hunter2").unwrap();
        fresh2.choose_existing_channel(channel).unwrap();
        fresh2.unlock("river lantern mango bridge cloud").unwrap();
        // দ্বিতীয় load সেকেন্ডের সীমানা পেরোলে stamp ১ সেকেন্ড
        // এদিক-ওদিক হতে পারে; আসল কথা সময় পিছিয়ে যাবে না।
        let stamped2 = fresh2.index.files[&file_id].trashed_unix.unwrap();
        assert!(
            stamped2 >= stamped && stamped2 - stamped <= 2,
            "{stamped2} vs {stamped}"
        );
    }

    #[test]
    fn pause_stops_active_job_too() {
        let (mut engine, _codes) = setup_engine();
        let data: Vec<u8> = (0..2_500_000u32).map(|i| (i % 241) as u8).collect();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "big.bin", &data, 100)
            .unwrap();
        assert!(engine.run_queue_step(100).unwrap());
        engine.pause_queue();
        assert!(!engine.run_queue_step(100).unwrap());
        engine.resume_queue();
        assert_eq!(engine.run_queue(100).unwrap(), 1);
    }

    #[test]
    fn cache_prune_keeps_fresh_download_and_foreign_files() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("keep-me.txt"), b"not cache").unwrap();
        engine.cache_dir = Some(dir.clone());
        engine.settings.cache_limit_mb = 0;
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello cache", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let path = engine.download_to_cache(file_id, 200).unwrap();
        assert!(path.exists(), "সদ্য নামানো cache prune এ যাবে না");
        assert!(dir.join("keep-me.txt").exists(), "অন্যের file মোছা হবে না");
        // সীমার (0) চেয়ে বড় file ব্যবহার শেষে cache এ থাকবে না।
        engine.release_cache_file(&path);
        assert!(!path.exists(), "বড় cache file release এ মুছবে");
        let path = engine.download_to_cache(file_id, 200).unwrap();
        engine.clear_cache().unwrap();
        assert!(!path.exists());
        assert!(dir.join("keep-me.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_state_dir_refuses_symlink() {
        let base = std::env::temp_dir().join(format!("td-state-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        assert!(ensure_state_dir(&base.join("link")).is_err());
        assert!(ensure_state_dir(&base.join("fresh")).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn wrong_dmk_session_does_not_unlock() {
        let (engine, _codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut store = MemorySessionStore::default();
        store
            .save(
                &format!(
                    "drive-{}",
                    hex(&engine.descriptor.as_ref().unwrap().drive_id)
                ),
                &hex(&[9u8; 32]),
            )
            .unwrap();
        let mut fresh = Engine::with_transport_handle(transport, Settings::default())
            .with_test_params()
            .with_session_store(Box::new(store));
        fresh.choose_existing_channel(channel).unwrap();
        assert!(!fresh.restore_session().unwrap());
        assert!(!fresh.is_unlocked());
    }

    #[test]
    fn device_control_blocks_self_and_heatmap_real_data() {
        let (mut engine, _codes) = setup_engine();
        let now = 1_700_000_000;
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello", now)
            .unwrap();
        engine.run_queue(now).unwrap();
        // Heatmap এ আসল upload দেখা যাবে।
        let (_month, levels, totals, busiest, _selected) = engine.heatmap(now);
        assert!(levels.iter().any(|l| *l > 0));
        assert!(totals.contains("up"));
        assert_ne!(busiest, "—");
        assert_eq!(engine.device_rows().len(), 1);
        engine.select_device_at(0).unwrap();
        // Read-only হলে upload আটকায়।
        engine.device_control("read-only-on").unwrap();
        assert!(engine
            .enqueue_upload(ROOT_FOLDER_ID, "b.bin", b"x", now)
            .is_err());
        // Read-only device নিজের সীমা নিজে তুলতে পারবে না।
        assert!(engine.device_control("read-only-off").is_err());
        // অন্য মালিক device তুলেছে ধরে সরাসরি বদল।
        engine
            .devices
            .devices
            .get_mut(&engine.device_id)
            .unwrap()
            .read_only = false;
        assert!(engine
            .enqueue_upload(ROOT_FOLDER_ID, "b.bin", b"x", now)
            .is_ok());
        engine.run_queue(now).unwrap();
        // Revoke করলে lock, passphrase দিয়ে ফেরা যায়।
        engine.select_device_at(0).unwrap();
        engine.device_control("revoke").unwrap();
        assert!(!engine.is_unlocked());
        engine.unlock("river lantern mango bridge cloud").unwrap();
        assert!(engine.is_unlocked());
        // নিজের device block করলে drive lock, passphrase দিলেও
        // খুলবে না। Unblock অন্য device থেকে journal দিয়ে আসতে
        // হবে, mock test এ দুই device দিয়ে যাচাই হয়।
        engine.select_device_at(0).unwrap();
        engine.device_control("block").unwrap();
        assert!(!engine.is_unlocked());
        assert!(engine
            .enqueue_upload(ROOT_FOLDER_ID, "c.bin", b"x", now)
            .is_err());
        assert!(engine.unlock("river lantern mango bridge cloud").is_err());
    }

    #[test]
    fn finalize_upload_is_idempotent() {
        // H2: finalize হয়ে যাওয়া upload আবার finalize ডাকলে
        // done, দ্বিতীয় journal/revision নয়।
        let (mut engine, _codes) = setup_engine();
        let job = engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello idempotent", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let revision = engine.index.files[&file_id].revision;
        let messages_before = engine.transport().messages.len();
        // Pending আবার বসানো, যেন restart এ pending.bin থেকে
        // ফিরেছে কিন্তু journal আগেই গেছে।
        let entry = engine.index.files[&file_id].clone();
        engine.pending.insert(
            job,
            PendingUpload {
                addresses: entry.part_addresses.clone(),
                entry,
                parts: Vec::new(),
                spool_dir: engine.spool_root().join("idempotent-test"),
                base: None,
            },
        );
        engine.finalize_upload(job, 200).unwrap();
        assert_eq!(engine.index.files[&file_id].revision, revision);
        assert!(!engine.pending.contains_key(&job));
        // Snapshot যেতে পারে, journal নয়।
        let journals = engine.transport().messages[messages_before..]
            .iter()
            .filter(|(_, _, caption, _)| caption.ends_with("journal"))
            .count();
        assert_eq!(journals, 0);
    }

    #[test]
    fn orphan_channel_refuses_new_vault() {
        // H4: descriptor নেই কিন্তু TD1. part আছে এমন channel
        // এ নতুন vault নয়।
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"data", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let channel = engine.channel.clone().unwrap();
        // Descriptor message মুছে ফেলা অবস্থা।
        engine
            .transport()
            .messages
            .retain(|(_, _, caption, _)| !caption.ends_with("descriptor"));
        // Snapshot anchor থাকলে সেটা দিয়েই পুরনো vault চেনা
        // যাবে, নতুন বসানো নয়।
        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        assert!(fresh.choose_existing_channel(channel.clone()).unwrap());
        assert_eq!(fresh.state, SetupState::NeedsPassphrase { existing: true });
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        assert_eq!(fresh.index.files.len(), 1);
        // Snapshot ও মুছলে অনাথ data: স্পষ্ট error, নতুন
        // vault এর ধাপ নয়।
        fresh
            .transport()
            .messages
            .retain(|(_, _, caption, _)| !caption.ends_with("snapshot"));
        let transport = fresh.transport_handle();
        let mut orphan =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        let err = orphan.choose_existing_channel(channel).unwrap_err();
        assert!(err.to_string().contains("descriptor"), "{err}");
    }

    #[test]
    fn passphrase_strength_and_recovery_reset() {
        assert!(!passphrase_strong_enough("aaaaaaaaaaaaaaaaaaaa"));
        assert!(!passphrase_strong_enough("wrong wrong wrong wrong"));
        assert!(!passphrase_strong_enough("password123456789012"));
        assert!(!passphrase_strong_enough("three word phrase"));
        assert!(passphrase_strong_enough("river lantern mango bridge cloud"));
        assert!(passphrase_strong_enough("another passphrase here now"));
        assert!(passphrase_strong_enough("Xk9!mQ2#vL8$pR4&nW7z"));

        let (engine, codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        fresh.choose_existing_channel(channel).unwrap();
        // Recovery ছাড়া reset নয়।
        assert!(fresh
            .reset_passphrase_after_recovery("new river lantern mango cloud")
            .is_err());
        fresh.unlock_with_recovery_code(&codes[1]).unwrap();
        assert!(fresh.needs_passphrase_reset());
        fresh
            .reset_passphrase_after_recovery("new river lantern mango cloud")
            .unwrap();
        assert!(!fresh.needs_passphrase_reset());
        fresh.lock();
        assert!(fresh.unlock("river lantern mango bridge cloud").is_err());
        fresh.unlock("new river lantern mango cloud").unwrap();
    }

    #[test]
    fn device_seen_does_not_undo_revoke() {
        // H6: DeviceSeen revoke/remove উল্টাবে না, শুধু
        // DeviceRejoined (passphrase দিয়ে ফেরা) পারবে।
        let (mut engine, _codes) = setup_engine();
        let other = [42u8; 16];
        let env = |sequence: u64, record: JournalRecord| JournalEnvelope {
            sequence,
            device_id: other,
            timestamp_unix: 100 + sequence as i64,
            lamport: sequence,
            record,
        };
        engine.rebuild_versions_and_devices(&[
            env(
                1,
                JournalRecord::DeviceSeen {
                    id: other,
                    name: "Other".into(),
                    at_unix: 100,
                },
            ),
            env(
                2,
                JournalRecord::DeviceChanged {
                    id: other,
                    state_code: 1,
                    read_only: false,
                    upload_limit_bps: None,
                    download_limit_bps: None,
                    monthly_limit_bytes: None,
                    at_unix: 101,
                },
            ),
            env(
                3,
                JournalRecord::DeviceSeen {
                    id: other,
                    name: "Other".into(),
                    at_unix: 102,
                },
            ),
        ]);
        assert_eq!(engine.devices.devices[&other].state, DeviceState::Revoked);
        // Duplicate counter এ Active+read-only বসিয়ে Blocked
        // নামানো বা limit তোলা যাবে না, শুধু কড়া merge।
        engine.rebuild_versions_and_devices(&[
            env(
                1,
                JournalRecord::DeviceSeen {
                    id: [43u8; 16],
                    name: "Other".into(),
                    at_unix: 100,
                },
            ),
            env(
                2,
                JournalRecord::DeviceChanged {
                    id: [43u8; 16],
                    state_code: 2,
                    read_only: true,
                    upload_limit_bps: Some(100),
                    download_limit_bps: None,
                    monthly_limit_bytes: None,
                    at_unix: 101,
                },
            ),
            env(
                2,
                JournalRecord::DeviceChanged {
                    id: [43u8; 16],
                    state_code: 0,
                    read_only: true,
                    upload_limit_bps: None,
                    download_limit_bps: None,
                    monthly_limit_bytes: None,
                    at_unix: 102,
                },
            ),
        ]);
        assert_eq!(
            engine.devices.devices[&[43u8; 16]].state,
            DeviceState::Blocked
        );
        assert_eq!(
            engine.devices.devices[&[43u8; 16]].upload_limit_bps,
            Some(100)
        );
        engine.rebuild_versions_and_devices(&[env(
            4,
            JournalRecord::DeviceRejoined {
                id: other,
                name: "Other".into(),
                at_unix: 103,
            },
        )]);
        assert_eq!(engine.devices.devices[&other].state, DeviceState::Active);
        // Remove এর পর DeviceSeen দিয়ে ফেরা নয়।
        engine.rebuild_versions_and_devices(&[
            env(5, JournalRecord::DeviceRemoved { id: other }),
            env(
                6,
                JournalRecord::DeviceSeen {
                    id: other,
                    name: "Other".into(),
                    at_unix: 104,
                },
            ),
        ]);
        assert!(!engine.devices.devices.contains_key(&other));
        assert!(engine.devices.removed.contains(&other));
    }

    #[test]
    fn rejected_records_do_not_rebuild_versions_or_purge() {
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "live.bin", b"live data", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let entry = engine.index.files.values().next().unwrap().clone();
        let env = |sequence: u64, record: JournalRecord| JournalEnvelope {
            sequence,
            device_id: [9u8; 16],
            timestamp_unix: 100 + sequence as i64,
            lamport: sequence,
            record,
        };
        // জীবন্ত file এর FilePurged index বাতিল করে; rebuild
        // এও purged ধরা যাবে না, নইলে load এ file সরত।
        engine.rebuild_versions_and_devices(&[
            env(
                1,
                JournalRecord::FileAdded {
                    entry: Box::new(entry.clone()),
                },
            ),
            env(
                2,
                JournalRecord::FilePurged {
                    id: entry.id,
                    base_revision: entry.revision,
                },
            ),
        ]);
        assert!(!engine.purged_file_ids.contains(&entry.id));
        assert!(engine.pending_purges.is_empty());
    }

    #[test]
    fn lock_clears_plaintext_cache() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-lock-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.cache_dir = Some(dir.clone());
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello cache", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let path = engine.download_to_cache(file_id, 200).unwrap();
        assert!(path.exists());
        // Crash এ পড়ে থাকা আধা নামানো cache tmp ও lock এ যাবে।
        let tmp = path.with_extension("part-abcd1234");
        std::fs::write(&tmp, b"half plaintext").unwrap();
        engine.lock();
        assert!(!path.exists(), "lock এর পর plaintext cache থাকবে না");
        assert!(!tmp.exists(), "lock এর পর cache tmp ও থাকবে না");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn descriptor_metadata_tamper_breaks_mac() {
        let (engine, _codes) = setup_engine();
        let descriptor = engine.descriptor.clone().unwrap();
        let dmk = engine.dmk.clone().unwrap();
        assert!(descriptor.verify_metadata(&dmk));
        assert!(descriptor.verify_dmk(&dmk));
        // Generation বাড়িয়ে ভুয়া নতুন সাজানো যাবে না।
        let mut tampered = descriptor.clone();
        tampered.generation = 999;
        assert!(!tampered.verify_metadata(&dmk));
        // Used flag উল্টালেও MAC ভাঙবে।
        let mut tampered = descriptor.clone();
        tampered.recovery.entries[0].used = !tampered.recovery.entries[0].used;
        assert!(!tampered.verify_metadata(&dmk));
        // Verifier সরালে verify_dmk সত্য বলবে না।
        let mut tampered = descriptor.clone();
        tampered.verifier = None;
        assert!(!tampered.verify_dmk(&dmk));
        assert!(!tampered.verify_metadata(&dmk));
        // Encode/decode ঘুরে MAC থাকে।
        let decoded = VaultDescriptor::decode(&descriptor.encode()).unwrap();
        assert!(decoded.verify_metadata(&dmk));
    }

    #[test]
    fn journal_duplicate_rename_is_idempotent() {
        let (mut engine, _codes) = setup_engine();
        let folder = engine.create_folder(ROOT_FOLDER_ID, "Docs", 100).unwrap();
        engine.rename_folder(folder, "Papers", 101).unwrap();
        // Lost response এর পর একই record আবার এলে conflict নয়।
        let mut index = engine.index.clone();
        let env = td_core::index::JournalEnvelope {
            sequence: 4,
            device_id: engine.device_id,
            timestamp_unix: 102,
            lamport: 4,
            record: JournalRecord::FolderRenamed {
                id: folder,
                name: "Papers".into(),
                base_revision: 1,
            },
        };
        index.apply_journal(&env).unwrap();
        assert_eq!(index.folders[&folder].name, "Papers");
    }
}
