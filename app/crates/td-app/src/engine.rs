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
    choose_latest_valid_snapshot, make_caption, make_snapshot, open_journal_batch,
    rebuild_from_captions, seal_journal_batch, DriveId, DriveIndex, FileEntry, FileId, FolderEntry,
    FolderId, JournalEnvelope, JournalRecord, PartCaption, ScannedCaption,
};
use td_core::parts::{reassemble_and_decrypt, split_and_encrypt, PartMeta, DEFAULT_PART_SIZE};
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
}

pub type Result<T> = std::result::Result<T, EngineError>;

fn state_err(msg: &str) -> EngineError {
    EngineError::State(msg.to_string())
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
    fn download_part(&mut self, channel_id: i64, message_id: i64) -> Result<Vec<u8>>;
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
    fn delete_messages(&mut self, _channel_id: i64, _message_ids: &[i64]) -> Result<()> {
        Err(state_err("message মোছা এই transport এ নেই"))
    }
}

/// Session secret কোথায় থাকবে। আসল app এ OS keyring, test এ
/// memory। Secret এর ভিতরে DMK থাকে বলে এটা কখনো file এ নয়।
pub trait SessionStore: Send {
    fn save(&mut self, secret: &str) -> Result<()>;
    fn load(&mut self) -> Result<Option<String>>;
    fn clear(&mut self) -> Result<()>;
}

#[derive(Default)]
pub struct MemorySessionStore {
    secret: Option<String>,
}

impl SessionStore for MemorySessionStore {
    fn save(&mut self, secret: &str) -> Result<()> {
        self.secret = Some(secret.to_string());
        Ok(())
    }
    fn load(&mut self) -> Result<Option<String>> {
        Ok(self.secret.clone())
    }
    fn clear(&mut self) -> Result<()> {
        self.secret = None;
        Ok(())
    }
}

/// OS keyring: Windows Credential Manager (DPAPI দিয়ে মোড়ানো),
/// Mac Keychain, Linux Secret Service।
pub struct KeyringSessionStore;

impl KeyringSessionStore {
    fn entry() -> Result<keyring::Entry> {
        keyring::Entry::new("telegram-drive", "drive-session")
            .map_err(|e| EngineError::State(format!("keyring: {e}")))
    }
}

impl SessionStore for KeyringSessionStore {
    fn save(&mut self, secret: &str) -> Result<()> {
        Self::entry()?
            .set_password(secret)
            .map_err(|e| EngineError::State(format!("keyring: {e}")))
    }
    fn load(&mut self) -> Result<Option<String>> {
        match Self::entry()?.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(EngineError::State(format!("keyring: {e}"))),
        }
    }
    fn clear(&mut self) -> Result<()> {
        match Self::entry()?.delete_credential() {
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
            self.sync_folder.clone().unwrap_or_default(),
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
                    if let Some(c) = v.trim().chars().next() {
                        s.drive_letter = c.to_ascii_uppercase();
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
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, self.encode())?;
        Ok(())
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
}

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
    let len = u32_at(data, off)? as usize;
    if len > 4096 {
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
        let mut out = DESCRIPTOR_MAGIC.to_vec();
        out.extend_from_slice(&self.drive_id);
        write_wrapped(&mut out, &self.passphrase_wrapped);
        out.extend_from_slice(&(self.recovery.entries.len() as u32).to_be_bytes());
        for entry in &self.recovery.entries {
            out.push(u8::from(entry.used));
            write_wrapped(&mut out, &entry.wrapped);
        }
        out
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
            let used = *data.get(off).ok_or_else(|| state_err("descriptor নষ্ট"))? != 0;
            off += 1;
            let wrapped = read_wrapped(data, &mut off)?;
            entries.push(RecoveryEntry { wrapped, used });
        }
        Ok(Self {
            drive_id,
            passphrase_wrapped,
            recovery: RecoveryCodeSet { entries },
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

struct PendingUpload {
    entry: FileEntry,
    parts: Vec<(PartMeta, Vec<u8>, String)>,
    addresses: Vec<(u32, i64)>,
}

pub struct Engine<T: ChannelTransport> {
    pub transport: T,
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
    session_store: Box<dyn SessionStore>,
    pub index: DriveIndex,
    pub queue: UploadQueue,
    pub log: Vec<LogEntry>,
    descriptor: Option<VaultDescriptor>,
    dmk: Option<MasterKey>,
    passphrase_memory: Option<String>,
    pending_codes: Vec<String>,
    pending: HashMap<u64, PendingUpload>,
    /// DMK দিয়ে মোড়ানো pending upload, unlock এর আগে খোলা যায় না।
    pending_sealed: Option<Vec<u8>>,
    device_id: [u8; 16],
    kdf: KdfParams,
    part_size: u64,
    snapshot_sequence: u64,
    snapshot_hash: [u8; 32],
    snapshot_created_unix: Option<i64>,
    /// আগের version গুলো, journal ইতিহাস থেকে তৈরি হয়।
    pub versions: VersionStore,
    /// অস্থায়ী cache folder, main বসায়। না থাকলে cache হয় না।
    pub cache_dir: Option<PathBuf>,
    pub last_error: Option<String>,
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

impl<T: ChannelTransport> Engine<T> {
    pub fn new(transport: T, settings: Settings) -> Self {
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
            session_store: Box::new(MemorySessionStore::default()),
            index: DriveIndex::new(),
            queue: UploadQueue::new(),
            log: Vec::new(),
            descriptor: None,
            dmk: None,
            passphrase_memory: None,
            pending_codes: Vec::new(),
            pending: HashMap::new(),
            pending_sealed: None,
            device_id: random_id(),
            kdf: KdfParams::default(),
            part_size: DEFAULT_PART_SIZE,
            snapshot_sequence: 0,
            snapshot_hash: [0u8; 32],
            snapshot_created_unix: None,
            versions: VersionStore::new(),
            cache_dir: None,
            last_error: None,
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

    pub fn device_id(&self) -> [u8; 16] {
        self.device_id
    }

    pub fn is_unlocked(&self) -> bool {
        self.dmk.is_some() && self.state == SetupState::Ready
    }

    fn require_unlocked(&self) -> Result<&MasterKey> {
        if !self.is_unlocked() {
            return Err(state_err("drive locked বা setup শেষ হয়নি"));
        }
        Ok(self.dmk.as_ref().unwrap())
    }

    // ---- Login ধাপ ----

    pub fn check_authorized(&mut self) -> Result<bool> {
        let ok = self.transport.is_authorized()?;
        if ok && self.state == SetupState::NeedsLogin {
            self.state = SetupState::NeedsChannel;
        }
        Ok(ok)
    }

    pub fn login_phone(&mut self, phone: &str) -> Result<LoginStep> {
        if phone.trim().is_empty() {
            return Err(state_err("phone নম্বর দিতে হবে"));
        }
        let step = self.transport.request_code(phone.trim())?;
        self.apply_login_step(&step);
        Ok(step)
    }

    pub fn login_code(&mut self, code: &str) -> Result<LoginStep> {
        let step = self.transport.submit_code(code.trim())?;
        self.apply_login_step(&step);
        Ok(step)
    }

    pub fn login_password(&mut self, password: &str) -> Result<LoginStep> {
        let step = self.transport.submit_password(password)?;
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

    pub fn create_channel(&mut self, title: &str) -> Result<ChannelRef> {
        let channel = self.transport.create_private_channel(title)?;
        // নতুন channel এ app এর logo default ছবি। ব্যর্থ হলে
        // channel তৈরি আটকায় না, কারণটা রেখে দেওয়া হয়।
        self.channel_photo_error = self
            .transport
            .set_channel_photo(channel.id, CHANNEL_LOGO_PNG)
            .err()
            .map(|e| e.to_string());
        self.channel = Some(channel.clone());
        self.descriptor = None;
        self.state = SetupState::NeedsPassphrase { existing: false };
        Ok(channel)
    }

    pub fn list_channels(&mut self) -> Result<Vec<ChannelRef>> {
        let channels = self.transport.list_channels()?;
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
        self.transport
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
        self.admins = self.transport.list_admins(channel.id)?;
        Ok(self.admins.clone())
    }

    pub fn add_admin(&mut self, username: &str, preset: AdminPreset) -> Result<()> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let username = username.trim().trim_start_matches('@');
        if username.is_empty() {
            return Err(state_err("admin এর username দিতে হবে"));
        }
        self.transport.add_admin(channel.id, username, preset)?;
        let _ = self.refresh_admins();
        Ok(())
    }

    // ---- Session (keyring) আর device ----

    fn register_self_device(&mut self, now: i64) {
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
        let is_new = self.devices.register(self.device_id, name.clone(), now);
        // Revoked অবস্থা থেকে passphrase দিয়ে ঢুকলেই আবার সক্রিয়।
        // Blocked হলে হবে না, আগে unblock লাগবে।
        let reactivated = self.devices.reactivate(&self.device_id, now);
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
        if (is_new || reactivated)
            && !blocked
            && self.state == SetupState::Ready
            && self.channel.is_some()
            && self.descriptor.is_some()
        {
            let _ = self.journal(
                JournalRecord::DeviceSeen {
                    id: self.device_id,
                    name,
                    at_unix: now,
                },
                now,
            );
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
            None => {
                self.lock();
                Err(state_err("এই device তালিকা থেকে সরানো হয়েছে, drive lock"))
            }
            _ => Ok(true),
        }
    }

    fn authorize_self(
        &self,
        action: DeviceAction,
        folder: Option<&FolderId>,
        now: i64,
    ) -> Result<()> {
        match self.devices.authorize(
            &self.device_id,
            action,
            folder,
            &self.log,
            now,
            TZ_DHAKA_SECS,
        ) {
            Decision::Allow => Ok(()),
            Decision::Deny(reason) => {
                Err(state_err(&format!("এই device এর অনুমতি নেই: {reason:?}")))
            }
        }
    }

    fn save_session(&mut self) {
        let (Some(channel), Some(descriptor), Some(dmk)) =
            (&self.channel, &self.descriptor, &self.dmk)
        else {
            return;
        };
        let secret = format!(
            "v1:{}:{}:{}",
            channel.id,
            hex(&descriptor.drive_id),
            hex(&dmk.0)
        );
        match self.session_store.save(&secret) {
            Ok(()) => self.session_error = None,
            Err(e) => self.session_error = Some(e.to_string()),
        }
    }

    /// Keyring এ session থাকলে passphrase ছাড়াই খোলা। Channel আর
    /// descriptor আগে বাছা থাকতে হবে, drive মিললেই খুলবে।
    pub fn restore_session(&mut self) -> Result<bool> {
        let Some(secret) = self.session_store.load()? else {
            return Ok(false);
        };
        let parts: Vec<&str> = secret.split(':').collect();
        let (Some(channel), Some(descriptor)) = (&self.channel, &self.descriptor) else {
            return Ok(false);
        };
        if parts.len() != 4
            || parts[0] != "v1"
            || parts[1].parse::<i64>().ok() != Some(channel.id)
            || parts[2] != hex(&descriptor.drive_id)
        {
            return Ok(false);
        }
        let Some(key) = unhex32(parts[3]) else {
            return Ok(false);
        };
        self.dmk = Some(MasterKey(key));
        self.load_index_from_channel()?;
        self.state = SetupState::Ready;
        self.register_self_device(now_unix());
        self.ensure_self_not_blocked()?;
        self.restore_pending();
        Ok(true)
    }

    pub fn device_rows(&self) -> Vec<String> {
        self.devices
            .devices
            .values()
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
            .devices
            .devices
            .keys()
            .nth(index)
            .copied()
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
            "remove" => self.devices.devices.remove(&id).is_some(),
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
            self.selected_device = self.devices.devices.keys().next().copied();
        }
        // নিজের device আটকালে সঙ্গে সঙ্গে lock।
        if id == self.device_id && matches!(control, "block" | "revoke" | "remove") {
            self.lock();
        }
        Ok(())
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
        let mut year = today.year;
        let mut month = today.month as i32 + self.activity_month_offset;
        while month < 1 {
            month += 12;
            year -= 1;
        }
        while month > 12 {
            month -= 12;
            year += 1;
        }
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
        let messages = self.transport.scan_channel(channel.id)?;
        let descriptor = messages.iter().rev().find_map(|m| {
            if m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor") {
                m.document
                    .as_deref()
                    .and_then(|d| VaultDescriptor::decode(d).ok())
            } else {
                None
            }
        });
        self.channel = Some(channel);
        match descriptor {
            Some(d) => {
                self.descriptor = Some(d);
                self.state = SetupState::NeedsPassphrase { existing: true };
                Ok(true)
            }
            None => {
                self.descriptor = None;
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
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("আগে channel বাছতে হবে"))?;
        if passphrase.split_whitespace().count() < 3 && passphrase.chars().count() < 16 {
            return Err(state_err("passphrase আরও লম্বা হতে হবে, পাঁচ-সাত শব্দ ভালো"));
        }
        let dmk = MasterKey::generate();
        let (recovery, codes) = RecoveryCodeSet::generate(&dmk, self.kdf)?;
        let descriptor = VaultDescriptor {
            drive_id: random_id(),
            passphrase_wrapped: wrap_master_key(passphrase.as_bytes(), &dmk, self.kdf)?,
            recovery,
        };
        self.transport
            .post_record(channel.id, "descriptor", &descriptor.encode())?;
        self.descriptor = Some(descriptor);
        self.dmk = Some(dmk);
        self.passphrase_memory = Some(passphrase.to_string());
        self.index = DriveIndex::new();
        self.pending_codes = codes.clone();
        self.state = SetupState::ShowingRecoveryCodes;
        self.post_snapshot(now_unix())?;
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
        self.register_self_device(now_unix());
        self.save_session();
        Ok(())
    }

    pub fn pending_codes(&self) -> &[String] {
        &self.pending_codes
    }

    /// Existing vault passphrase দিয়ে খোলা, তারপর channel থেকে
    /// index ফেরানো (snapshot, journal, না থাকলে caption)।
    pub fn unlock(&mut self, passphrase: &str) -> Result<()> {
        let descriptor = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("vault descriptor নেই, আগে channel বাছুন"))?;
        let dmk = unwrap_master_key(passphrase.as_bytes(), &descriptor.passphrase_wrapped)
            .map_err(|_| state_err("passphrase ভুল"))?;
        self.dmk = Some(dmk);
        self.passphrase_memory = Some(passphrase.to_string());
        self.load_index_from_channel()?;
        self.state = SetupState::Ready;
        self.register_self_device(now_unix());
        self.ensure_self_not_blocked()?;
        self.restore_pending();
        self.save_session();
        Ok(())
    }

    /// Recovery code দিয়ে খোলা। Code Used হয়ে descriptor আবার
    /// channel এ ওঠে, যাতে দ্বিতীয়বার না চলে।
    pub fn unlock_with_recovery_code(&mut self, code: &str) -> Result<()> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("আগে channel বাছতে হবে"))?;
        let mut descriptor = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("vault descriptor নেই"))?;
        let dmk = descriptor.recovery.redeem(code)?;
        self.transport
            .post_record(channel.id, "descriptor", &descriptor.encode())?;
        self.descriptor = Some(descriptor);
        self.dmk = Some(dmk);
        self.passphrase_memory = None;
        self.load_index_from_channel()?;
        self.state = SetupState::Ready;
        self.register_self_device(now_unix());
        self.ensure_self_not_blocked()?;
        self.restore_pending();
        self.save_session();
        Ok(())
    }

    pub fn lock(&mut self) {
        // Lock মানে keyring session ও মুছে যাবে, আবার passphrase।
        if let Err(e) = self.session_store.clear() {
            self.session_error = Some(e.to_string());
        }
        // MasterKey drop হলেই memory মুছে যায় (ZeroizeOnDrop)।
        self.dmk = None;
        self.passphrase_memory = None;
        self.pending_codes.clear();
        if self.descriptor.is_some() {
            self.state = SetupState::Locked;
        }
    }

    /// শুধু unlock অবস্থায়, Account page এর চোখের বোতামের জন্য।
    pub fn reveal_passphrase(&self) -> Option<&str> {
        if self.is_unlocked() {
            self.passphrase_memory.as_deref()
        } else {
            None
        }
    }

    pub fn add_recovery_code(&mut self) -> Result<String> {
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
        self.transport
            .post_record(channel.id, "descriptor", &descriptor.encode())?;
        self.descriptor = Some(descriptor);
        self.pending_codes = vec![code.clone()];
        Ok(code)
    }

    /// Passphrase বদল: পুরনোটা যাচাই করে DMK নতুন passphrase
    /// দিয়ে আবার মোড়ক, descriptor channel এ। File আবার
    /// encrypt করতে হয় না, recovery code গুলো আগের মতোই চলে।
    pub fn change_passphrase(&mut self, old: &str, new: &str) -> Result<()> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let dmk = self.require_unlocked()?.clone();
        let mut descriptor = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("vault নেই"))?;
        // পুরনো passphrase ঠিক কিনা মোড়ক খুলে যাচাই।
        unwrap_master_key(old.as_bytes(), &descriptor.passphrase_wrapped)
            .map_err(|_| state_err("পুরনো passphrase ভুল"))?;
        if new.split_whitespace().count() < 3 && new.chars().count() < 16 {
            return Err(state_err("passphrase আরও লম্বা হতে হবে, পাঁচ-সাত শব্দ ভালো"));
        }
        descriptor.passphrase_wrapped = wrap_master_key(new.as_bytes(), &dmk, self.kdf)?;
        self.transport
            .post_record(channel.id, "descriptor", &descriptor.encode())?;
        self.descriptor = Some(descriptor);
        self.passphrase_memory = Some(new.to_string());
        Ok(())
    }

    pub fn log_out(&mut self) -> Result<()> {
        self.transport.sign_out()?;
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
        let messages = self.transport.scan_channel(channel.id)?;

        let snapshot_blobs: Vec<Vec<u8>> = messages
            .iter()
            .filter(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}snapshot"))
            .filter_map(|m| m.document.clone())
            .collect();
        // সব journal record, sequence অনুযায়ী। Device তালিকা আর
        // version ইতিহাস পুরো journal থেকেই তৈরি হয়, snapshot এর
        // আগের ঘটনাও বাদ যায় না।
        let mut all_records: Vec<JournalEnvelope> = Vec::new();
        for m in messages
            .iter()
            .filter(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}journal"))
        {
            if let Some(blob) = &m.document {
                if let Ok(batch) = open_journal_batch(&dmk, blob) {
                    all_records.extend(batch);
                }
            }
        }
        all_records.sort_by_key(|r| r.sequence);
        all_records.dedup_by_key(|r| r.sequence);
        self.rebuild_versions_and_devices(&all_records);

        if let Some(snapshot) = choose_latest_valid_snapshot(&snapshot_blobs, &dmk) {
            self.snapshot_sequence = snapshot.meta.sequence;
            self.snapshot_hash = snapshot.meta.hash;
            self.snapshot_created_unix = Some(snapshot.created_unix);
            self.index = snapshot.index;
            let records: Vec<JournalEnvelope> = all_records
                .into_iter()
                .filter(|r| r.sequence > self.index.last_journal_sequence)
                .collect();
            self.index.replay_journal(records);
        } else {
            let scanned: Vec<ScannedCaption> = messages
                .iter()
                .filter(|m| m.caption.starts_with("TD1."))
                .map(|m| ScannedCaption {
                    text: m.caption.clone(),
                    message_id: m.message_id,
                })
                .collect();
            let report = rebuild_from_captions(&dmk, &scanned);
            self.index = report.index;
            if !all_records.is_empty() {
                self.index.replay_journal(all_records);
            }
        }
        Ok(())
    }

    /// Journal ইতিহাস থেকে আগের version আর device তালিকা।
    /// Device ঘটনা পরপর প্রয়োগ হয়, শেষ অবস্থাই থাকে। নিজের
    /// device এর স্থানীয় নাম/সীমা journal এ না থাকলে মুছে যায় না,
    /// ঘটনা শুধু যেটা বলে সেটাই বদলায়।
    fn rebuild_versions_and_devices(&mut self, records: &[JournalEnvelope]) {
        self.versions = VersionStore::new();
        let mut current: HashMap<FileId, (FileEntry, i64)> = HashMap::new();
        for env in records {
            match &env.record {
                JournalRecord::FileAdded { entry } => {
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
                JournalRecord::FilePurged { id, .. } => {
                    current.remove(id);
                    self.versions.remove_file(id);
                }
                JournalRecord::DeviceSeen { id, name, at_unix } => {
                    let is_new = self.devices.register(*id, name.clone(), *at_unix);
                    if !is_new {
                        if let Some(d) = self.devices.devices.get_mut(id) {
                            d.name = name.clone();
                            // ফিরে আসার খবর মানে revoked থেকে সক্রিয়,
                            // blocked হলে নয়।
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
                        if let Some(state) = DeviceState::from_code(*state_code) {
                            d.state = state;
                        }
                        d.read_only = *read_only;
                        d.upload_limit_bps = *upload_limit_bps;
                        d.download_limit_bps = *download_limit_bps;
                        d.monthly_limit_bytes = *monthly_limit_bytes;
                    }
                }
                JournalRecord::DeviceRemoved { id } => {
                    self.devices.devices.remove(id);
                }
                _ => {}
            }
        }
    }

    fn post_snapshot(&mut self, now: i64) -> Result<()> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let descriptor = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("vault নেই"))?;
        let dmk = self
            .dmk
            .as_ref()
            .ok_or_else(|| state_err("locked"))?
            .clone();
        self.snapshot_sequence += 1;
        let (meta, blob) = make_snapshot(
            &self.index,
            descriptor.drive_id,
            &dmk,
            self.snapshot_sequence,
            self.snapshot_hash,
            now,
            &descriptor.encode(),
        );
        self.transport.post_record(channel.id, "snapshot", &blob)?;
        self.snapshot_hash = meta.hash;
        self.snapshot_created_unix = Some(now);
        Ok(())
    }

    fn journal(&mut self, record: JournalRecord, now: i64) -> Result<()> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let dmk = self.require_unlocked()?.clone();
        let env = JournalEnvelope {
            sequence: self.index.last_journal_sequence + 1,
            device_id: self.device_id,
            timestamp_unix: now,
            record,
        };
        self.index
            .apply_journal(&env)
            .map_err(|c| state_err(&format!("journal conflict: {:?}", c.kind)))?;
        let blob = seal_journal_batch(&dmk, &[env]);
        self.transport.post_record(channel.id, "journal", &blob)?;
        Ok(())
    }

    // ---- Folder, trash ----

    pub fn create_folder(&mut self, parent: FolderId, name: &str, now: i64) -> Result<FolderId> {
        self.require_unlocked()?;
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
        self.authorize_self(DeviceAction::Modify, None, now)?;
        let base = self
            .index
            .files
            .get(&id)
            .map(|f| f.revision)
            .ok_or_else(|| state_err("file নেই"))?;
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
        self.authorize_self(DeviceAction::Modify, None, now)?;
        let base = self
            .index
            .files
            .get(&id)
            .map(|f| f.revision)
            .ok_or_else(|| state_err("file নেই"))?;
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
        self.authorize_self(DeviceAction::Modify, None, now)?;
        if name.trim().is_empty() {
            return Err(state_err("নাম খালি হতে পারে না"));
        }
        let base = self
            .index
            .files
            .get(&id)
            .map(|f| f.revision)
            .ok_or_else(|| state_err("file নেই"))?;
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
        self.authorize_self(DeviceAction::Modify, Some(&folder), now)?;
        if !self.index.folders.contains_key(&folder) {
            return Err(state_err("folder নেই"));
        }
        let base = self
            .index
            .files
            .get(&id)
            .map(|f| f.revision)
            .ok_or_else(|| state_err("file নেই"))?;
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
        self.authorize_self(DeviceAction::Modify, None, now)?;
        if name.trim().is_empty() {
            return Err(state_err("নাম খালি হতে পারে না"));
        }
        let base = self
            .index
            .folders
            .get(&id)
            .map(|f| f.revision)
            .ok_or_else(|| state_err("folder নেই"))?;
        self.journal(
            JournalRecord::FolderRenamed {
                id,
                name: name.to_string(),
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
        self.enqueue_inner(folder, name, data, now, None)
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
            .ok_or_else(|| state_err("file নেই"))?;
        if current.trashed {
            return Err(state_err("trash এ থাকা file বদলানো যাবে না, আগে restore করুন"));
        }
        self.enqueue_inner(
            current.folder,
            &current.name.clone(),
            data,
            now,
            Some(current),
        )
    }

    fn enqueue_inner(
        &mut self,
        folder: FolderId,
        name: &str,
        data: &[u8],
        now: i64,
        replacing: Option<FileEntry>,
    ) -> Result<u64> {
        self.authorize_self(DeviceAction::Upload, Some(&folder), now)?;
        let dmk = self.require_unlocked()?.clone();
        let descriptor = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("vault নেই"))?;
        let file_id = replacing.as_ref().map(|e| e.id).unwrap_or_else(random_id);
        let file_key = FileKey::generate();
        let mut collected: Vec<(PartMeta, Vec<u8>)> = Vec::new();
        let manifest = split_and_encrypt(
            Cursor::new(data.to_vec()),
            file_id,
            &file_key,
            self.part_size,
            // Chunk part এর চেয়ে বড় হলে ছোট part মাপ কাজ করে না।
            td_core::crypto::CHUNK_SIZE.min(self.part_size as usize),
            |meta, bytes| {
                collected.push((meta.clone(), bytes.to_vec()));
                Ok(())
            },
        )?;
        // Duplicate: একই content আগেই থাকলে আবার তোলা নয়,
        // একই নামে আলাদা content হলে চুপচাপ overwrite নয়।
        if let Some(current) = &replacing {
            if current.manifest.plaintext_blake3 == manifest.plaintext_blake3
                && current.manifest.total_plaintext_len == manifest.total_plaintext_len
            {
                return Err(state_err("content একই, নতুন version তোলার দরকার নেই"));
            }
        } else {
            match check_duplicate(
                &self.index,
                &folder,
                name,
                &manifest.plaintext_blake3,
                manifest.total_plaintext_len,
            ) {
                DuplicateDecision::Proceed => {}
                DuplicateDecision::AlreadyExists { name: existing, .. } => {
                    return Err(state_err(&format!(
                        "একই file আগেই আছে: {existing}, আবার তোলা হলো না"
                    )));
                }
                DuplicateDecision::NameConflict { .. } => {
                    return Err(state_err("একই নামে আলাদা file আছে, নাম বদলে আবার চেষ্টা করুন"));
                }
            }
        }
        if self.pending.values().any(|p| {
            p.entry.manifest.plaintext_blake3 == manifest.plaintext_blake3
                && p.entry.manifest.total_plaintext_len == manifest.total_plaintext_len
        }) {
            return Err(state_err("একই file queue তেই আছে, আবার তোলা হলো না"));
        }
        let entry = FileEntry {
            id: file_id,
            folder,
            name: name.to_string(),
            manifest,
            wrapped_file_key: wrap_file_key(&dmk, &file_key),
            revision: replacing.as_ref().map(|e| e.revision + 1).unwrap_or(1),
            trashed: false,
            trashed_unix: None,
            part_addresses: Vec::new(),
            missing_parts: Vec::new(),
        };
        let mut parts = Vec::new();
        for (meta, bytes) in collected {
            let caption = make_caption(
                &dmk,
                &PartCaption::from_entry(descriptor.drive_id, &entry, &meta),
            )?;
            parts.push((meta, bytes, caption));
        }
        let parts_total = parts.len() as u32;
        let job_id = self.queue.enqueue(
            file_id,
            name.to_string(),
            data.len() as u64,
            parts_total,
            now,
        );
        self.pending.insert(
            job_id,
            PendingUpload {
                entry,
                parts,
                addresses: Vec::new(),
            },
        );
        Ok(job_id)
    }

    pub fn enqueue_upload_file(&mut self, folder: FolderId, path: &Path, now: i64) -> Result<u64> {
        let mut data = Vec::new();
        std::fs::File::open(path)?.read_to_end(&mut data)?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".to_string());
        self.enqueue_upload(folder, &name, &data, now)
    }

    /// Queue র এক ধাপ: একটা part ওঠা, নয়তো শেষ job এর journal
    /// আর snapshot। পেছনের thread এটা বারবার ডাকে, ধাপের মাঝে
    /// lock ছেড়ে দেয় বলে UI আটকায় না। ফেরত: আরও কাজ বাকি কিনা।
    pub fn run_queue_step(&mut self, now: i64) -> Result<bool> {
        self.require_unlocked()?;
        self.authorize_self(DeviceAction::Upload, None, now)?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        // সব part উঠে গেছে কিন্তু index এ ঢোকেনি এমন job থাকলে
        // আগে সেটা শেষ করা (restart এর পরের অবস্থা)।
        let unfinalized = self
            .queue
            .jobs
            .iter()
            .find(|j| j.state == td_core::queue::JobState::Done && self.pending.contains_key(&j.id))
            .map(|j| j.id);
        if let Some(job_id) = unfinalized {
            self.finalize_upload(job_id, now)?;
            return Ok(true);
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
                        return Ok(false);
                    }
                    id
                }
                None => return Ok(false),
            },
        };
        if !self.pending.contains_key(&job_id) {
            self.queue
                .mark_failed(job_id, now, "pending data নেই, আবার যোগ করতে হবে".into());
            return Ok(true);
        }
        let next_part = self.queue.job(job_id).and_then(|j| j.next_part());
        if let Some(part_index) = next_part {
            let (opaque, bytes, caption) = {
                let pending = self.pending.get(&job_id).unwrap();
                let (meta, bytes, caption) = pending
                    .parts
                    .iter()
                    .find(|(m, _, _)| m.index == part_index)
                    .ok_or_else(|| state_err("pending part নেই"))?;
                (
                    format!("part-{}-{}", hex8(&pending.entry.id), meta.index),
                    bytes.clone(),
                    caption.clone(),
                )
            };
            match self
                .transport
                .upload_part(channel.id, &opaque, &bytes, &caption)
            {
                Ok(message_id) => {
                    if let Some(pending) = self.pending.get_mut(&job_id) {
                        pending.addresses.push((part_index, message_id));
                    }
                    self.queue.mark_part_done(job_id, part_index);
                    if self
                        .queue
                        .job(job_id)
                        .map(|j| j.state == td_core::queue::JobState::Done)
                        .unwrap_or(false)
                    {
                        self.finalize_upload(job_id, now)?;
                    }
                    return Ok(true);
                }
                Err(e) => {
                    self.queue.mark_failed(job_id, now, e.to_string());
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// সব part ওঠার পর file টা index এ ঢোকানো: journal এ
    /// FileAdded, log, snapshot। এটা না হলে part channel এ
    /// থাকলেও file তালিকায় আসে না।
    fn finalize_upload(&mut self, job_id: u64, now: i64) -> Result<()> {
        let mut entry = {
            let pending = self
                .pending
                .get(&job_id)
                .ok_or_else(|| state_err("pending upload নেই"))?;
            let mut entry = pending.entry.clone();
            let mut addresses = pending.addresses.clone();
            addresses.sort_by_key(|(index, _)| *index);
            entry.part_addresses = addresses;
            entry
        };
        entry.missing_parts.clear();
        let bytes = entry.manifest.total_plaintext_len;
        let name = entry.name.clone();
        let file_id = entry.id;
        // আগের রূপ থাকলে এটা নতুন version: পুরনোটা version
        // হিসেবে রেখে FileUpdated journal।
        if let Some(old) = self.index.files.get(&file_id).cloned() {
            if entry.revision != old.revision + 1 {
                return Err(state_err("version revision মিলছে না, আবার চেষ্টা করুন"));
            }
            self.versions.record_current(&old, now, now, self.device_id);
            self.journal(
                JournalRecord::FileUpdated {
                    entry: Box::new(entry),
                    base_revision: old.revision,
                },
                now,
            )?;
        } else {
            self.journal(
                JournalRecord::FileAdded {
                    entry: Box::new(entry),
                },
                now,
            )?;
        }
        self.pending.remove(&job_id);
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::Upload,
            file_id: Some(file_id),
            name: Some(name),
            bytes,
            success: true,
        });
        self.post_snapshot(now)?;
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
        self.authorize_self(DeviceAction::Download, None, now)?;
        let dmk = self.require_unlocked()?.clone();
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let entry = self
            .index
            .files
            .get(&id)
            .cloned()
            .ok_or_else(|| state_err("file নেই"))?;
        if !entry.missing_parts.is_empty() {
            return Err(state_err("file এর কিছু part channel এ নেই"));
        }
        let file_key = unwrap_file_key(&dmk, &entry.wrapped_file_key.0, &entry.wrapped_file_key.1)?;
        let mut parts: HashMap<u32, Vec<u8>> = HashMap::new();
        for (index, message_id) in &entry.part_addresses {
            let bytes = self.transport.download_part(channel.id, *message_id)?;
            parts.insert(*index, bytes);
        }
        let mut out = Vec::new();
        reassemble_and_decrypt(&entry.manifest, &file_key, &parts, &mut out)?;
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::Download,
            file_id: Some(id),
            name: Some(entry.name.clone()),
            bytes: out.len() as u64,
            success: true,
        });
        Ok(out)
    }

    // ---- Trash purge, version, health, cache, auto sync ----

    /// Trash এর সারি UI র জন্য: (file_id, নাম, কত দিন বাকি)।
    pub fn trash_rows(&self, now: i64) -> Vec<(FileId, String, i64)> {
        let mut rows: Vec<(FileId, String, i64)> = self
            .index
            .files
            .values()
            .filter(|f| f.trashed)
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
    /// নকশা। মোছা হলে journal এ FilePurged যায়, অন্য device
    /// sync করলে তালিকা থেকেও সরে।
    pub fn purge_trash(&mut self, now: i64, owner_confirmed: bool) -> Result<usize> {
        self.require_unlocked()?;
        self.authorize_self(DeviceAction::Modify, None, now)?;
        if !owner_confirmed {
            return Err(state_err("আসল মোছার আগে owner এর স্পষ্ট অনুমতি লাগবে"));
        }
        let candidates = self.index.purge_candidates(now);
        if candidates.is_empty() {
            return Ok(0);
        }
        // Owner যাচাই: admin তালিকায় creator এই account কিনা।
        let admins = self.refresh_admins()?;
        let self_id = self.transport.self_user_id()?;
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
        // অন্য file/version যেসব part ব্যবহার করছে সেগুলো নয়।
        let candidate_set: std::collections::BTreeSet<FileId> =
            candidates.iter().copied().collect();
        let mut keep: std::collections::BTreeSet<i64> = Default::default();
        for file in self.index.files.values() {
            if candidate_set.contains(&file.id) {
                continue;
            }
            keep.extend(file.part_addresses.iter().map(|(_, m)| *m));
            for v in self.versions.versions_of(&file.id) {
                keep.extend(v.part_addresses.iter().map(|(_, m)| *m));
            }
        }
        let mut purged = 0;
        for id in candidates {
            let Some(entry) = self.index.files.get(&id).cloned() else {
                continue;
            };
            let mut message_ids: Vec<i64> = entry.part_addresses.iter().map(|(_, m)| *m).collect();
            for v in self.versions.versions_of(&id) {
                message_ids.extend(v.part_addresses.iter().map(|(_, m)| *m));
            }
            message_ids.retain(|m| !keep.contains(m));
            message_ids.sort_unstable();
            message_ids.dedup();
            if !message_ids.is_empty() {
                self.transport.delete_messages(channel.id, &message_ids)?;
            }
            self.journal(
                JournalRecord::FilePurged {
                    id,
                    base_revision: entry.revision,
                },
                now,
            )?;
            self.versions.remove_file(&id);
            self.log.push(LogEntry {
                at_unix: now,
                device_id: self.device_id,
                kind: LogKind::TrashEmpty,
                file_id: Some(id),
                name: Some(entry.name.clone()),
                bytes: entry.manifest.total_plaintext_len,
                success: true,
            });
            purged += 1;
        }
        if purged > 0 {
            self.post_snapshot(now)?;
        }
        Ok(purged)
    }

    /// সব আগের version এর সারি UI র জন্য:
    /// (file_id, revision, লেখা)।
    pub fn version_rows(&self) -> Vec<(FileId, u64, String)> {
        let mut rows = Vec::new();
        for file in self.index.files.values() {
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
        self.authorize_self(DeviceAction::Modify, None, now)?;
        let current = self
            .index
            .files
            .get(&file_id)
            .cloned()
            .ok_or_else(|| state_err("file নেই"))?;
        let restored = self
            .versions
            .restore_entry(&current, revision)
            .ok_or_else(|| state_err("ওই version নেই"))?;
        self.versions
            .record_current(&current, now, now, self.device_id);
        self.journal(
            JournalRecord::FileUpdated {
                entry: Box::new(restored),
                base_revision: current.revision,
            },
            now,
        )?;
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::Restore,
            file_id: Some(file_id),
            name: Some(current.name.clone()),
            bytes: 0,
            success: true,
        });
        self.post_snapshot(now)?;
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
        match &channel {
            Some(ch) => match self.transport.scan_channel(ch.id) {
                Ok(messages) => {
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
                if !present.is_empty() && !present.contains(message_id) {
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

    pub fn cache_used_bytes(&self) -> u64 {
        let Some(dir) = &self.cache_dir else {
            return 0;
        };
        std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .flatten()
                    .filter_map(|e| e.metadata().ok())
                    .filter(|m| m.is_file())
                    .map(|m| m.len())
                    .sum()
            })
            .unwrap_or(0)
    }

    /// সীমা পেরোলে সবচেয়ে পুরনো cache আগে যাবে।
    pub fn prune_cache(&self) -> Result<u64> {
        let Some(dir) = &self.cache_dir else {
            return Ok(0);
        };
        let limit = self.settings.cache_limit_mb.saturating_mul(1024 * 1024);
        let mut files: Vec<(std::time::SystemTime, PathBuf, u64)> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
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
            if std::fs::remove_file(&path).is_ok() {
                total -= len;
                removed += len;
            }
        }
        Ok(removed)
    }

    pub fn clear_cache(&self) -> Result<u64> {
        let Some(dir) = &self.cache_dir else {
            return Ok(0);
        };
        let mut removed = 0u64;
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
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
        let entry = self
            .index
            .files
            .get(&id)
            .cloned()
            .ok_or_else(|| state_err("file নেই"))?;
        let path = self
            .cache_path(&id, entry.revision)
            .ok_or_else(|| state_err("cache folder বসানো নেই"))?;
        if let Ok(bytes) = std::fs::read(&path) {
            if *blake3::hash(&bytes).as_bytes() == entry.manifest.plaintext_blake3
                && bytes.len() as u64 == entry.manifest.total_plaintext_len
            {
                return Ok(path);
            }
            let _ = std::fs::remove_file(&path);
        }
        let bytes = self.download_file(id, now)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, &bytes)?;
        self.prune_cache()?;
        Ok(path)
    }

    // ---- Auto sync: একটা বেছে দেওয়া folder ----

    /// বেছে দেওয়া folder এর নতুন file queue তে, বদলানো file
    /// নতুন version হিসেবে, একই content আবার নয়। শুধু ওই
    /// folder এর উপরের স্তর, ভিতরের folder নয়। ফেরত: কয়টা
    /// queue তে গেল। আসল ওঠা queue worker এর কাজ।
    pub fn sync_folder_once(&mut self, folder: FolderId, dir: &Path, now: i64) -> Result<usize> {
        self.require_unlocked()?;
        let mut queued = 0;
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                entries.push(entry.path());
            }
        }
        entries.sort();
        for path in entries {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if name.is_empty() || name.starts_with('.') {
                continue;
            }
            let data = std::fs::read(&path)?;
            let existing = self
                .index
                .files
                .values()
                .find(|f| !f.trashed && f.folder == folder && f.name == name)
                .map(|f| f.id);
            let result = match existing {
                Some(id) => self.enqueue_replace_upload(id, &data, now),
                None => self.enqueue_upload(folder, &name, &data, now),
            };
            match result {
                Ok(_) => queued += 1,
                // একই content বা queue তে আগেই আছে, এটা ব্যর্থতা
                // নয়, sync এর স্বাভাবিক অবস্থা।
                Err(e) if e.to_string().contains("একই") => {}
                Err(e) => return Err(e),
            }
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
        storage_stats(&self.index, &self.log, now, TZ_DHAKA_SECS)
    }

    pub fn recent_files(&self, limit: usize) -> Vec<String> {
        let mut files: Vec<&FileEntry> = self.index.files.values().filter(|f| !f.trashed).collect();
        files.sort_by_key(|f| std::cmp::Reverse(f.revision));
        files.iter().take(limit).map(|f| f.name.clone()).collect()
    }

    pub fn active_job(&self) -> Option<(String, u32)> {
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
        if self.queue.jobs.is_empty() {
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
            put_u32(&mut plain, pending.addresses.len() as u32);
            for (index, message_id) in &pending.addresses {
                put_u32(&mut plain, *index);
                plain.extend_from_slice(&message_id.to_be_bytes());
            }
            put_u32(&mut plain, pending.parts.len() as u32);
            for (meta, bytes, caption) in &pending.parts {
                put_u32(&mut plain, meta.index);
                put_bytes(&mut plain, bytes);
                put_bytes(&mut plain, caption.as_bytes());
            }
        }
        let (nonce, ciphertext) =
            seal_with_master_key(dmk, b"telegram-drive/pending-upload/v1", &plain);
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ciphertext);
        Some(out)
    }

    fn restore_pending(&mut self) {
        let (Some(sealed), Some(dmk)) = (self.pending_sealed.take(), self.dmk.clone()) else {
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
        let mut off = 0usize;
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
            let stored_count = u32_at!();
            let mut parts = Vec::new();
            for _ in 0..stored_count {
                let index = u32_at!();
                let bytes = bytes_at!();
                let caption = String::from_utf8_lossy(&bytes_at!()).to_string();
                let Some(meta) = manifest_parts.iter().find(|m| m.index == index).cloned() else {
                    return;
                };
                parts.push((meta, bytes, caption));
            }
            restored.insert(
                job_id,
                PendingUpload {
                    entry: FileEntry {
                        id,
                        folder,
                        name,
                        manifest: td_core::parts::Manifest {
                            file_id,
                            total_plaintext_len,
                            part_size,
                            chunk_size,
                            nonce_prefix,
                            plaintext_blake3,
                            parts: manifest_parts,
                        },
                        wrapped_file_key: (wrapped_nonce, wrapped_ct),
                        revision,
                        trashed: false,
                        trashed_unix: None,
                        part_addresses: Vec::new(),
                        missing_parts: Vec::new(),
                    },
                    parts,
                    addresses,
                },
            );
        }
        self.pending = restored;
    }

    pub fn save_local_state(&self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir)?;
        self.settings.save(&dir.join("settings.txt"))?;
        std::fs::write(dir.join("queue.bin"), self.queue.encode())?;
        std::fs::write(
            dir.join("log.bin"),
            td_core::activity::encode_log(&self.log),
        )?;
        if let Some(channel) = &self.channel {
            std::fs::write(
                dir.join("channel.txt"),
                format!("{}\n{}\n", channel.id, channel.title),
            )?;
        }
        std::fs::write(dir.join("device-id.txt"), hex(&self.device_id))?;
        // Device তালিকা: নাম, অবস্থা, read-only, সীমা। গোপন কিছু নয়।
        let mut devices_text = String::new();
        for d in self.devices.devices.values() {
            devices_text.push_str(&format!(
                "{}|{}|{:?}|{}|{}|{}|{}|{}|{}\n",
                hex(&d.id),
                d.name.replace('|', " "),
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
            ));
        }
        std::fs::write(dir.join("devices.txt"), devices_text)?;
        // Pending upload DMK দিয়ে মোড়ানো। Locked অবস্থায় আগের
        // মোড়ানো file যেমন আছে তেমনই থাকবে, খালি দিয়ে মুছবে না।
        if self.dmk.is_some() {
            match self.encode_pending() {
                Some(sealed) => std::fs::write(dir.join("pending.bin"), sealed)?,
                None => {
                    let _ = std::fs::remove_file(dir.join("pending.bin"));
                }
            }
        }
        Ok(())
    }

    pub fn load_local_state(&mut self, dir: &Path) {
        self.settings = Settings::load(&dir.join("settings.txt"));
        if let Ok(bytes) = std::fs::read(dir.join("queue.bin")) {
            if let Some(queue) = UploadQueue::decode(&bytes) {
                self.queue = queue;
            }
        }
        if let Ok(bytes) = std::fs::read(dir.join("log.bin")) {
            if let Some(log) = td_core::activity::decode_log(&bytes) {
                self.log = log;
            }
        }
        if let Ok(text) = std::fs::read_to_string(dir.join("device-id.txt")) {
            if let Some(id) = unhex16(text.trim()) {
                self.device_id = id;
            }
        }
        if let Ok(text) = std::fs::read_to_string(dir.join("devices.txt")) {
            for line in text.lines() {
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
        return PathBuf::from(dir);
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".telegram-drive")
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
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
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
        assert!(!engine.transport.contains_plaintext(b"secret-photo"));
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
    fn existing_channel_recovery_and_caption_rebuild() {
        let (mut engine, codes) = setup_engine();
        let data = b"hello telegram drive".to_vec();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "note.txt", &data, 1_700_000_000)
            .unwrap();
        engine.run_queue(1_700_000_000).unwrap();
        let channel = engine.channel.clone().unwrap();

        // নতুন PC: শুধু transport (channel) আর code, local কিছু নয়।
        let transport = std::mem::take(&mut engine.transport);
        let mut fresh = Engine::new(transport, Settings::default()).with_test_params();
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
        engine.transport.fail_uploads = true;
        assert_eq!(engine.run_queue(100).unwrap(), 0);
        let job = &engine.queue.jobs[0];
        assert_eq!(job.state, td_core::queue::JobState::WaitingRetry);
        engine.transport.fail_uploads = false;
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
    }

    #[test]
    fn existing_channel_list_choose_second() {
        let (mut engine, _codes) = setup_engine();
        // আরও দুটো channel বানিয়ে তালিকায় রাখা, দ্বিতীয়টা বাছা।
        engine.transport.create_private_channel("Other").unwrap();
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
    }

    #[test]
    fn session_restore_and_lock_clears() {
        let (mut engine, _codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        // একই session store ভাগ করে নতুন engine, যেন app আবার খুলল।
        let store_secret = engine.session_store.load().unwrap();
        assert!(store_secret.is_some(), "unlock এর পর session থাকবে");
        let transport = std::mem::take(&mut engine.transport);
        let mut store = MemorySessionStore::default();
        store.save(&store_secret.unwrap()).unwrap();
        let mut fresh = Engine::new(transport, Settings::default())
            .with_test_params()
            .with_session_store(Box::new(store));
        fresh.choose_existing_channel(channel).unwrap();
        assert!(fresh.restore_session().unwrap());
        assert_eq!(fresh.state, SetupState::Ready);
        // Lock করলে session মুছে যাবে, আর ফিরবে না।
        fresh.lock();
        assert!(fresh.session_store.load().unwrap().is_none());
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
        let transport = std::mem::take(&mut engine.transport);
        let mut fresh = Engine::new(transport, Settings::default()).with_test_params();
        fresh.load_local_state(&dir);
        fresh.choose_existing_channel(channel).unwrap();
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        // বাকি ধাপ চালালে file সম্পূর্ণ উঠবে, আগের part আবার নয়।
        let before = fresh.transport.messages.len();
        fresh.run_queue(1_700_000_100).unwrap();
        assert_eq!(fresh.index.files.len(), 1);
        let file_id = *fresh.index.files.keys().next().unwrap();
        assert_eq!(fresh.download_file(file_id, 1_700_000_200).unwrap(), data);
        assert!(fresh.transport.messages.len() > before);
        let _ = std::fs::remove_dir_all(&dir);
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
        engine.device_control("read-only-off").unwrap();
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
}
