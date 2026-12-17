//! Telegram adapter, grammers 0.12 দিয়ে।
//!
//! দায়িত্ব: login ধাপ (phone, code, 2FA), private channel বানানো
//! বা বেছে নেওয়া, admin তালিকা আর অধিকার, encrypted part document
//! হিসেবে caption সহ তোলা, part নামানো, channel history scan,
//! FLOOD_WAIT পুরো মেনে অপেক্ষা, আর নিজের বসানো গতি সীমা।
//!
//! যা এখানে নেই: encryption, index, queue। ওগুলো td-core আর
//! উপরের স্তরের কাজ, adapter শুধু encrypted bytes ওঠানামা করে।
//! আসল filename বা path এখানে আসে না, document এর নাম opaque।
//!
//! api_id/api_hash এই adapter এর বাইরে থেকে আসে: release
//! build এ compile-time secret, নয়তো runtime config। Public
//! repository তে কোনো আসল credential যাবে না। Session file
//! SqliteSession এ থাকে; Windows এ app পরিষ্কারভাবে বন্ধ হলে
//! session.sqlite (+WAL) DPAPI দিয়ে মোড়ানো থাকে, খোলার সময়
//! আবার খোলে। চলমান অবস্থায় আর crash এর পর plaintext file
//! থাকে; তখন state folder আর session file গুলোতে protected
//! DACL (শুধু SYSTEM আর owner) বসানো থাকে, যাতে অন্য local
//! user পড়তে না পারে। একই user এর process তবু পারবে, DPAPI
//! current-user scope ও সেটাই; সেটা সীমা।
//!
//! অনিশ্চিত, আসল account দিয়ে ছোট পরীক্ষা ছাড়া বলা যাবে না:
//! channel বানানো raw TL function দিয়ে করা হয়েছে, grammers এর
//! সহজ function এ channel বানানো নেই। Admin অধিকার বসানোর
//! builder আছে, কিন্তু post-only admin সত্যিই delete আটকায় কিনা
//! আর flood আচরণ কেমন, তা আসল account এর পরীক্ষায়
//! দেখতে হবে।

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

/// Caption এর সীমা free account এ 1024 character, নকশা এটা ধরেই।
pub const MAX_CAPTION_CHARS: usize = 1024;
/// এক part এর সর্বোচ্চ আকার, free account এর 2GB সীমার নিচে।
pub const MAX_PART_BYTES: u64 = 2 * 1024 * 1024 * 1024 - 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum TelegramError {
    #[error("config ঠিক নেই: {0}")]
    Config(String),
    #[error("Telegram error: {0}")]
    Invocation(#[from] InvocationError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("login হয়নি: {0}")]
    SignIn(String),
    #[error("আগে login করতে হবে")]
    NotAuthorized,
    #[error("channel পাওয়া যায়নি")]
    ChannelNotFound,
    #[error("caption {0} character, সীমা {MAX_CAPTION_CHARS}")]
    CaptionTooLong(usize),
    #[error("part {0} byte, সীমা {MAX_PART_BYTES} byte, আগে টুকরো করতে হবে")]
    PartTooLarge(u64),
    #[error("message পাওয়া যায়নি, মুছে গেছে হতে পারে")]
    MessageNotFound,
    #[error("message এ document নেই")]
    NoDocument,
    #[error("download আটকে গেছে, {0} second ধরে কোনো সাড়া নেই, আবার চেষ্টা করুন")]
    DownloadTimeout(u64),
}

/// Part download এ একটা chunk এর জন্য সর্বোচ্চ অপেক্ষা।
/// Connection ঝুলে গেলে worker চিরদিন আটকে থাকত, error ও
/// আসত না। Chunk সাধারণত 512KiB, 180 second মানে গতি
/// প্রায় 3KiB/s এর নিচে, সেটা মৃত connection ধরেই error
/// ফেরত, উপরের স্তর আবার চেষ্টা করবে। Flood wait এর লম্বা
/// ঘুমও এতে কাটতে পারে, তখনও error দেখিয়ে পরে retry ই
/// ভালো, ঘণ্টার পর ঘণ্টা নীরব ঝুলে থাকার চেয়ে।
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

/// গতি সীমা। PLAN অনুযায়ী upload মানুষের ব্যবহারের মতো ধীরে
/// ছড়িয়ে দেওয়া হবে, যন্ত্রের মতো ঝাঁক বেঁধে নয়।
#[derive(Clone, Debug)]
pub struct RateLimits {
    /// Upload এর সর্বোচ্চ গতি byte/second, None মানে সীমা নেই।
    pub upload_bytes_per_sec: Option<u64>,
    /// Download এর সর্বোচ্চ গতি byte/second, None মানে সীমা নেই।
    pub download_bytes_per_sec: Option<u64>,
    /// দুটো message পাঠানোর মধ্যে ন্যূনতম ফাঁক।
    pub min_message_interval: Duration,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self {
            // দিনে প্রায় 100MB ব্যবহারে এই গতি যথেষ্ট, flood এর
            // ধারেকাছেও যাওয়া হবে না।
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
    /// Proxy URL, None মানে সরাসরি connection (সাধারণ user এর
    /// ক্ষেত্রে এটাই)। socks5:// সরাসরি grammers এ যায়,
    /// http:// হলে ভিতরে ছোট SOCKS5-to-CONNECT tunnel বসে,
    /// কারণ grammers শুধু SOCKS5 বোঝে। Credential থাকতে
    /// পারে, তাই এটা কখনো print বা log হবে না।
    pub proxy_url: Option<String>,
}

impl std::fmt::Debug for TelegramConfig {
    /// api_hash আর proxy credential কখনো Debug এ যাবে না।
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
    /// Config যাচাই। api_id/api_hash বাইরে থেকে আসবে, হয় ব্যবহারকারীর
    /// ব্যক্তিগত build এর config, নয়তো ব্যবহারকারীর দেওয়া।
    pub fn validate(&self) -> Result<()> {
        if self.api_id <= 0 {
            return Err(TelegramError::Config("api_id নেই".into()));
        }
        if self.api_hash.trim().is_empty() {
            return Err(TelegramError::Config("api_hash নেই".into()));
        }
        if self.session_path.as_os_str().is_empty() {
            return Err(TelegramError::Config("session path নেই".into()));
        }
        if let Some(proxy) = &self.proxy_url {
            // Credential error message এ যাবে না, শুধু scheme।
            let scheme = proxy.split("://").next().unwrap_or("");
            if !matches!(scheme, "socks5" | "http") {
                // https proxy তে TLS ছাড়া CONNECT পাঠালে credential
                // আর গন্তব্য খোলা যেত, তাই সেটা নেওয়া হয় না।
                return Err(TelegramError::Config(format!(
                    "proxy scheme চলবে না: {scheme} (socks5 বা http লাগবে)"
                )));
            }
            let parts = parse_proxy_url(proxy)?;
            // Authenticated HTTP proxy তে Basic credential
            // plaintext এ যায়: loopback ছাড়া নেওয়া হবে না,
            // TLS proxy (https) এখনো সমর্থিত নয়। Dev VM এর
            // মতো বিশ্বস্ত network এ সচেতন opt-in লাগবে।
            if matches!(scheme, "http" | "socks5")
                && parts.username.is_some()
                && !is_loopback_host(&parts.host)
                && std::env::var("TD_ALLOW_INSECURE_PROXY_AUTH").as_deref() != Ok("1")
            {
                return Err(TelegramError::Config(
                    "credential সহ proxy loopback ছাড়া চলবে না (plaintext এ credential যেত); বিশ্বস্ত network হলে TD_ALLOW_INSECURE_PROXY_AUTH=1 দিন".into(),
                ));
            }
        }
        Ok(())
    }

    /// পরীক্ষার জন্য environment থেকে, TD_API_ID আর TD_API_HASH।
    /// আসল app এ config file থেকে আসবে।
    pub fn from_env(session_path: PathBuf) -> Result<Self> {
        let api_id = std::env::var("TD_API_ID")
            .ok()
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| TelegramError::Config("TD_API_ID নেই".into()))?;
        let api_hash = std::env::var("TD_API_HASH")
            .map_err(|_| TelegramError::Config("TD_API_HASH নেই".into()))?;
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
    /// Environment থেকে proxy: TD_PROXY_URL আগে, তারপর
    /// ALL_PROXY/all_proxy, শেষে HTTPS_PROXY/https_proxy।
    /// কিছু না থাকলে None, মানে সরাসরি connection, সাধারণ
    /// user এর PC তে যেমন হয়।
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

/// FLOOD_WAIT এলে পুরো সময় অপেক্ষা, কম নয়। grammers এর default
/// AutoSleep শুধু 60 second পর্যন্ত ঘুমায়, তার বেশি হলে error
/// ফেরত দেয়। PLAN এর নিয়ম পুরো সময় মানা, তাই নিজের policy:
/// code 420 হলে যত second বলা হয়েছে ততটাই অপেক্ষা করে আবার
/// চেষ্টা, সর্বোচ্চ কয়েকবার। IO error এ ছোট অপেক্ষা।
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
                // ঋণাত্মক বা absurd মান u64 এ ঘুরে অনন্ত ঘুম
                // হয়ে যেত। 6 ঘণ্টার বেশি হলে error ফেরত, queue
                // পরে আবার চেষ্টা করবে।
                let seconds = *seconds;
                if !(1..=6 * 3600).contains(&seconds) {
                    return ControlFlow::Break(());
                }
                ControlFlow::Continue(Duration::from_secs(seconds as u64))
            }
            // IO error এ request server এ পৌঁছেছে কিনা জানা
            // যায় না: send আবার চালালে duplicate message/journal
            // হতো। উপরের queue স্তর retry করবে, সেখানে
            // duplicate caption/journal dedupe হয়।
            InvocationError::Io(_) => ControlFlow::Break(()),
            _ => ControlFlow::Break(()),
        }
    }
}

/// সহজ গতি সীমা: পরের কাজ কখন শুরু হতে পারবে তার হিসাব।
/// Bytes এর জন্য সময় = bytes / গতি, message এর জন্য ন্যূনতম ফাঁক।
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

/// Bytes পাঠাতে কত সময় লাগা উচিত গতি সীমা অনুযায়ী।
fn transfer_duration(bytes: u64, bytes_per_sec: Option<u64>) -> Duration {
    match bytes_per_sec {
        Some(rate) if rate > 0 => Duration::from_secs_f64(bytes as f64 / rate as f64),
        _ => Duration::ZERO,
    }
}

/// Login এর অবস্থা, UI এই ধাপ ধরে এগোবে।
pub enum LoginState {
    Authorized {
        user_id: i64,
        name: String,
    },
    /// Phone এ code গেছে, code টা চাইতে হবে।
    NeedsCode {
        token: LoginToken,
    },
    /// 2FA password লাগবে, hint থাকলে দেখানো যাবে।
    NeedsPassword {
        token: PasswordToken,
        hint: Option<String>,
    },
}

/// Channel এর পরিচয়। bare_id config এ রাখা যাবে, PeerRef session
/// এর সাথে বাঁধা, নতুন login এ dialog থেকে আবার মেলাতে হবে।
#[derive(Clone, Debug)]
pub struct ChannelInfo {
    pub bare_id: i64,
    pub title: String,
    /// Public username থাকলে channel টা private নয়।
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

/// Admin অধিকারের ছাঁচ, PLAN এর account সাজানো অনুযায়ী।
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminPreset {
    /// Uploader: শুধু post, delete নয়, admin যোগ নয়।
    PostOnly,
    /// Recovery admin: প্রায় সব অধিকার আগেই দিয়ে রাখা।
    Full,
}

pub struct TelegramAdapter {
    /// Shutdown এ wrap এর আগে ফেলা হয়: Client session এর
    /// Arc ধরে রাখে, sqlite handle খোলা থাকলে Windows এ
    /// plaintext session/WAL মোছা sharing violation এ
    /// ব্যর্থ হতো, DPAPI মোড়ানো থাকলেও plaintext থেকে যেত।
    client: Option<Client>,
    pool_task: JoinHandle<()>,
    /// HTTP proxy র জন্য বসানো স্থানীয় tunnel, থাকলে।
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

/// Upload গতি সীমা আসলেই মানা reader: byte পড়ার হিসাব ধরে
/// পরের টুকরোর আগে অপেক্ষা। শুধু part শুরুর আগে ঘুমালে
/// 512MiB part পুরো গতিতে উঠে যেত।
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
        // Metered হয়ে গেলে চলমান upload ও থামবে, শুধু পরের
        // part নয়। Error পেলে queue retry তে যাবে, metered
        // কাটলে আবার উঠবে।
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

/// Session bundle: main sqlite + WAL একসাথে মোড়ানোর গঠন।
/// WAL বাদ গেলে শেষ transaction হারাত।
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

/// WAL পড়া: file না থাকলে খালি, কিন্তু অন্য error (permission,
/// sharing violation) খালি ধরা নয়। খালি ধরলে wrap এর পর
/// আসল WAL মুছে যেত আর শেষ transaction চুপচাপ হারাত;
/// error ফিরলে wrap হয় না, plaintext যেমন আছে থাকে।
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

/// Windows DPAPI (CryptProtectData, current user)। নতুন
/// dependency নয়, crypt32 সরাসরি, td-service এর advapi32
/// ধাঁচেই।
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

/// মোড়ানো session থাকলে খুলে plaintext বসানো (Windows)।
/// Plaintext ও থাকলে সেটাই জীবন্ত (crash এর পরের অবস্থা),
/// মোড়ানোটা পুরনো বলে ফেলা হয়।
#[cfg(windows)]
fn write_session_part(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = session_sidecar_path(path, ".tmp");
    // Plaintext session: অনুমানযোগ্য tmp নামে আগে থেকে বসানো
    // file/symlink বা উত্তরাধিকার পাওয়া ACL বিশ্বাস নয়।
    // পুরনো tmp মুছে protected DACL সহ CREATE_NEW, rename
    // এর পর আসল file ও ওই ACL ই পায়।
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
    // মোড়ানো copy থাকলে সেটাই authoritative: plaintext ও
    // থাকলে সেটা wrap/unwrap এর মাঝপথে crash এর অর্ধেক
    // জোড়া হতে পারে (main নতুন, WAL পুরনো)। মোড়ানো
    // জোড়াটা আবার পুরো বসিয়ে তবেই wrapped মোছা হয়,
    // crash হলে পরের বার আবার একই কাজ হবে।
    let protected = std::fs::read(&wrapped)?;
    let bundle = dpapi::unprotect(&protected)
        .ok_or_else(|| TelegramError::Config("session DPAPI দিয়ে খোলা যায়নি".into()))?;
    let (main, wal) = decode_session_bundle(&bundle)
        .ok_or_else(|| TelegramError::Config("মোড়ানো session নষ্ট".into()))?;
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

/// Session file DPAPI দিয়ে মুড়ে plaintext মোছা (Windows)।
/// ব্যর্থ হলে plaintext যেমন আছে থাকে, error ফেরে।
#[cfg(windows)]
fn wrap_session_file(session_path: &std::path::Path) -> Result<()> {
    if !session_path.exists() {
        return Ok(());
    }
    // Main+WAL একই মুহূর্তের জোড়া হতে হবে। Main পড়ার
    // মাঝে checkpoint হলে WAL ছোট/মোছা হয়ে যেত, পুরনো
    // main এর সাথে খালি WAL বাঁধলে checkpoint হওয়া
    // transaction হারাত। WAL আগে-পরে একই থাকলেই জোড়া
    // স্থির; বদলালে আবার পড়া, বারবার বদলালে wrap নয়
    // (plaintext যেমন আছে থাকবে, error ফেরে)।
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
    let (main, wal) =
        pair.ok_or_else(|| TelegramError::Config("session এখনো লেখা হচ্ছে, মোড়ানো যায়নি".into()))?;
    let bundle = encode_session_bundle(&main, &wal);
    let protected = dpapi::protect(&bundle)
        .ok_or_else(|| TelegramError::Config("session DPAPI দিয়ে মোড়ানো যায়নি".into()))?;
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
    // Rename এর পর wrapped file আবার sync, তারপরই plaintext
    // মোছা: crash এ মোড়ানো copy নষ্ট/অর্ধেক থাকলে session
    // হারাত।
    if let Ok(f) = std::fs::File::open(&wrapped) {
        let _ = f.sync_all();
    }
    std::fs::remove_file(session_path)?;
    // WAL এও auth key থাকতে পারে: মোছা ব্যর্থ হলে চুপচাপ
    // সফল বলা নয়, error ফেরে যাতে caller জানে plaintext
    // রয়ে গেছে। Wrapped copy authoritative, পরের connect
    // এ unwrap আবার বসিয়ে দেবে।
    for suffix in ["-wal", "-shm"] {
        let sidecar = session_sidecar_path(session_path, suffix);
        if sidecar.exists() {
            std::fs::remove_file(&sidecar)?;
        }
    }
    Ok(())
}

/// একটা file/folder এ protected DACL: শুধু SYSTEM আর চলমান user,
/// উত্তরাধিকার বন্ধ। Folder হলে ACE উত্তরাধিকারযোগ্য, যাতে
/// পরে তৈরি WAL/SHM ও একই আটকানো ACL পায়।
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
    let sid = crate::engine::current_user_sid_string()
        .ok_or_else(|| TelegramError::Config("session folder এর অধিকার আটকানো যায়নি".into()))?;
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
                "session folder এর অধিকার আটকানো যায়নি".into(),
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
                "session folder এর অধিকার আটকানো যায়নি (error {status})"
            )));
        }
    }
    Ok(())
}

/// Session এর parent আমাদের নিজের state folder কিনা।
/// ব্যবহারকারীর বেছে দেওয়া অন্য folder (home, Documents,
/// shared জায়গা) এর অধিকার বদলানো নয়: Windows ACL আর
/// Unix 0700 দুটোই শুধু নিজের folder এই বসবে।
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
    // শুধু নাম মিললেই নয়: অন্য জায়গার একই নামের folder
    // (যেমন /tmp/TeleStash) আমাদের নয়, তার অধিকার বদলানো
    // যাবে না। আসল state থাকে home/profile/local-app-data
    // এর ঠিক নিচে, অথবা TD_HOME দিয়ে স্পষ্ট বেছে দেওয়া।
    matches!(
        parent.file_name().and_then(|n| n.to_str()),
        Some(".telegram-drive") | Some("TeleStash")
    ) && parent
        .parent()
        .is_some_and(|grandparent| roots.iter().any(|root| root == grandparent))
}

/// Unix এ session plaintext এর অধিকার: নিজের state folder
/// 0700, session/WAL/SHM 0600। ব্যর্থ হলে error ফেরে,
/// চুপচাপ এগোনো নয়: Windows পথের মতোই fail-closed,
/// নইলে auth key অন্য local user এর পড়ার মতো থেকে যেত
/// আর কেউ জানতও না। Session file না থাকলে 0600 তে
/// আগেই বানানো হয়, যাতে sqlite default অধিকারে বানিয়ে
/// পরে আটকানোর মাঝের ফাঁকটা না থাকে; WAL sqlite মূল
/// file এর অধিকার ধরেই বানায়।
#[cfg(unix)]
fn restrict_session_permissions(session_path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let fail =
        |e: std::io::Error| TelegramError::Config(format!("session এর অধিকার আটকানো যায়নি: {e}"));
    if let Some(parent) = session_path.parent() {
        if is_own_state_folder(parent) {
            // Path ধরে chmod নয়: symlink বসানো থাকলে লক্ষ্যের
            // অধিকার বদলে যেত। Nofollow handle এই অধিকার।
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
        // Exists দেখে path ধরে chmod নয়: মাঝে symlink বসালে
        // লক্ষ্য বদলে যেত। Nofollow handle খুলে তাতেই 0600;
        // symlink হলে ELOOP, fail-closed। নেই এমন sidecar
        // শুধু বাদ।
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

/// Session plaintext থাকা অবস্থায় (চলমান/crash) অন্য local
/// user যেন পড়তে না পারে: state folder এ inheritable
/// protected DACL, session/WAL/SHM file এও সরাসরি। Folder
/// টা আমাদের state folder হলেই আটকানো হয়, ব্যবহারকারীর
/// বেছে দেওয়া অন্য folder এর ACL বদলানো নয়।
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
    /// Session খুলে Telegram এর সাথে যোগাযোগের গঠন তৈরি।
    /// এটা login নয়, শুধু connection এর প্রস্তুতি, আসল request
    /// গেলেই network এ যাবে।
    pub async fn connect(config: TelegramConfig) -> Result<Self> {
        config.validate()?;
        if let Some(parent) = config.session_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| TelegramError::Config(format!("session folder বানানো যায়নি: {e}")))?;
                // অধিকার আটকানো নিচে restrict_session_
                // permissions এ, error সহ: 0700 শুধু নিজের
                // state folder এ, ব্যবহারকারীর বেছে দেওয়া
                // অন্য folder (home/Documents/shared) এর
                // অধিকার বদলে অন্যদের বের করে দেওয়া নয়।
            }
        }
        #[cfg(windows)]
        unwrap_session_file(&config.session_path)?;
        // Plaintext session অন্য local user এর নাগালের বাইরে
        // রাখা, খোলার আগেই (crash এর পর পড়ে থাকা file সহ)
        // আর খোলার পরেও (নতুন তৈরি file/WAL সহ)। আটকাতে
        // না পারলে session খোলা নয়, fail-closed।
        #[cfg(windows)]
        restrict_session_acl(&config.session_path)?;
        #[cfg(unix)]
        restrict_session_permissions(&config.session_path)?;
        let session = Arc::new(
            SqliteSession::open(&config.session_path)
                .await
                .map_err(|e| TelegramError::Config(format!("session খোলা যায়নি: {e}")))?,
        );
        #[cfg(windows)]
        restrict_session_acl(&config.session_path)?;
        // খোলার পর নতুন তৈরি WAL/SHM সহ আবার আটকানো।
        #[cfg(unix)]
        restrict_session_permissions(&config.session_path)?;
        // Proxy: socks5 হলে grammers সরাসরি নেয়। http হলে
        // grammers বোঝে না, তাই স্থানীয় SOCKS5 tunnel বসিয়ে
        // সেটা HTTP CONNECT দিয়ে upstream proxy তে পাঠায়।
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
        // Updates এখন ব্যবহার হচ্ছে না, receiver ফেলে দিলে
        // update গুলো জমবে না।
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
            .expect("shutdown এর পর adapter আবার ব্যবহার নয়")
    }

    /// Connection বন্ধ করা। Session file থেকে যায়, পরেরবার
    /// login ছাড়াই ঢোকা যাবে যদি session বৈধ থাকে।
    pub async fn disconnect(mut self) {
        self.client().disconnect();
        drop(self.client.take());
        self.pool_task.abort();
        if let Some(task) = self.proxy_task {
            task.abort();
        }
    }

    /// App বন্ধের পথ: connection বন্ধ, pool task শেষ হওয়ার
    /// অপেক্ষা (sqlite handle ছাড়বে), তারপর Windows এ
    /// session file DPAPI মোড়ানো (H5)।
    pub async fn shutdown(&mut self) -> Result<()> {
        self.client().disconnect();
        self.pool_task.abort();
        // Task আটকে থাকলে shutdown অনির্দিষ্টকাল ঝুলবে না:
        // 10 second পর ছেড়ে দেওয়া, process এমনিতেই বন্ধ হচ্ছে।
        let pool_stopped =
            tokio::time::timeout(std::time::Duration::from_secs(10), &mut self.pool_task)
                .await
                .is_ok();
        if let Some(task) = &mut self.proxy_task {
            task.abort();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
        }
        if !pool_stopped {
            // Pool task এখনো জীবন্ত মানে sqlite handle খোলা,
            // session এ লেখা চলতে পারে। এই অবস্থায় wrap
            // করলে অর্ধেক/বদলাতে থাকা জোড়া মোড়ানো হতো আর
            // plaintext মুছে গেলে session ই হারাত। Wrap/delete
            // নয়: plaintext যেমন আছে থাকে (ACL আটকানো),
            // পরের connect এ আবার খুলবে, error ফেরে যাতে
            // caller জানে মোড়ানো হয়নি।
            return Err(TelegramError::Config(
                "session এখনো বন্ধ হয়নি, মোড়ানো ছাড়াই রাখা হলো".into(),
            ));
        }
        // Wrap এর আগে Client ফেলা: ওটা session এর Arc ধরে
        // রাখে, sqlite handle খোলা থাকলে Windows এ
        // plaintext session/WAL delete sharing violation এ
        // ব্যর্থ হয় (FILE_SHARE_DELETE নেই), .dpapi তৈরি
        // হলেও plaintext auth key disk এ থেকে যেত। Pool
        // task ওপরে await করে শেষ, তার session clone ও
        // ছাড়া পেয়েছে।
        drop(self.client.take());
        #[cfg(windows)]
        wrap_session_file(&self.config.session_path)?;
        Ok(())
    }

    // ---- Login ধাপ ----

    pub async fn is_authorized(&self) -> Result<bool> {
        Ok(self.client().is_authorized().await?)
    }

    /// ধাপ 1: phone নম্বরে code পাঠানো।
    pub async fn request_code(&self, phone: &str) -> Result<LoginState> {
        let token = self
            .client()
            .request_login_code(phone, &self.config.api_hash)
            .await?;
        Ok(LoginState::NeedsCode { token })
    }

    /// ধাপ 2: code বসানো। 2FA থাকলে NeedsPassword ফিরবে।
    pub async fn submit_code(&self, token: &LoginToken, code: &str) -> Result<LoginState> {
        match self.client().sign_in(token, code).await {
            Ok(user) => Ok(Self::authorized(user)),
            Err(SignInError::PasswordRequired(token)) => {
                let hint = token.hint().map(str::to_string);
                Ok(LoginState::NeedsPassword { token, hint })
            }
            Err(SignInError::InvalidCode) => Err(TelegramError::SignIn("code ভুল".into())),
            Err(SignInError::SignUpRequired) => Err(TelegramError::SignIn(
                "এই নম্বরে Telegram account নেই, আগে account বানাতে হবে".into(),
            )),
            Err(e) => Err(TelegramError::SignIn(e.to_string())),
        }
    }

    /// ধাপ 3: 2FA password। ধার করা &str, আলাদা Vec copy
    /// নয়: plain Vec drop এ password memory তে থেকে যেত।
    /// Caller এর Zeroizing copy ই একমাত্র আমাদের copy,
    /// drop এই মুছে যায়।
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

    /// নতুন private broadcast channel বানানো। Username বসানো
    /// হয় না, তাই channel private থাকে। grammers এর সহজ
    /// function এ channel বানানো নেই, raw TL function ব্যবহার
    /// হয়েছে, আসল account এ পরীক্ষা বাকি।
    pub async fn create_private_channel(&self, title: &str) -> Result<ChannelInfo> {
        let title = title.trim();
        if title.is_empty() || title.chars().count() > 128 {
            return Err(TelegramError::Config(
                "channel এর নাম 1 থেকে 128 অক্ষরের মধ্যে হতে হবে".into(),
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
        // Updates এ অন্য channel ও থাকতে পারে, নাম মেলা broadcast
        // টাই নতুন। নাম না মিললে প্রথম broadcast নয়, error।
        for chat in chats {
            if let tl::enums::Chat::Channel(_) = &chat {
                let channel = Channel::from_raw(self.client(), chat);
                if channel.kind() == Some(ChannelKind::Broadcast) && channel.title() == title {
                    let info = self.channel_info(channel).await?;
                    if info.username.is_some() {
                        return Err(TelegramError::Config(
                            "channel public হয়ে গেছে, private থাকার কথা ছিল".into(),
                        ));
                    }
                    return Ok(info);
                }
            }
        }
        Err(TelegramError::ChannelNotFound)
    }

    /// Channel এর ছবি বসানো, logo PNG upload করে raw TL
    /// channels.editPhoto দিয়ে। Change-info অধিকার লাগে।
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

    /// Channel পুরোপুরি মোছা, raw TL channels.deleteChannel
    /// দিয়ে। শুধু cleanup এ, owner অধিকার লাগে।
    pub async fn delete_channel(&self, channel: &ChannelInfo) -> Result<()> {
        self.client()
            .invoke(&tl::functions::channels::DeleteChannel {
                channel: channel.peer.into(),
            })
            .await?;
        Ok(())
    }

    /// Account এর broadcast channel গুলোর তালিকা, বেছে নেওয়ার
    /// জন্য। Private কিনা username না থাকা দিয়ে বোঝা যায়,
    /// তবে সেটা নিশ্চিত প্রমাণ নয়, UI তে সেভাবেই দেখাতে হবে।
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

    /// Config এ রাখা bare_id দিয়ে channel আবার খুঁজে বের করা,
    /// নতুন PC বা নতুন login এর পর।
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

    /// Channel এর admin তালিকা, creator সহ।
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

    /// Username দিয়ে একজনকে admin করা ছাঁচ অনুযায়ী। User কে
    /// আগে channel এ থাকতে হবে বা invite গ্রহণ করতে হবে,
    /// Telegram এর নিয়ম অনুযায়ী অধিকার বসালেই সদস্য হয় না
    /// সব ক্ষেত্রে, এটা পরীক্ষায় যাচাই করতে হবে।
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
            // Username error এ নয়: error diag log/report এ যায়,
            // sanitizer খালি username ঢাকে না।
            .ok_or_else(|| TelegramError::Config("ওই username পাওয়া যায়নি".into()))?;
        let user_ref = peer
            .to_ref()
            .await
            .map_err(|e| TelegramError::Config(e.to_string()))?
            .ok_or_else(|| TelegramError::Config("ওই username এর reference নেই".into()))?;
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
                // শুধু post। Edit থাকলে caption এর recovery
                // record বদলে দেওয়া যেত, pin ও দরকার নেই।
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

    // ---- Part ওঠানামা ----

    /// Encrypted part document হিসেবে তোলা, caption এ encrypted
    /// recovery record। নাম opaque, আসল নাম কখনো নয়।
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
        // শুরুর আগে ঘুম নয়, reader এই গতি মানবে: নইলে প্রথম
        // বড় part পুরো গতিতে উঠে যেত।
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

    /// Disk এর part file stream করে তোলা, RAM এ পুরোটা নয়,
    /// গতি সীমা reader এই মানা হয়।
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

    /// ছোট encrypted record পাঠানো, journal বা snapshot এর
    /// descriptor এর জন্য। Document নয়, সাধারণ message।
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

    /// Part নামিয়ে writer এ লেখা, টুকরো ধরে, পুরোটা RAM এ নয়।
    /// ফেরত দেয় মোট byte। Checksum যাচাই উপরের স্তরের কাজ।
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

    /// Channel history scan, পুরনো থেকে নতুন, caption সহ সব
    /// message এর ঠিকানা আর লেখা। Index rebuild এর ভিত্তি।
    /// File download হয় না, শুধু message পড়া হয়।
    pub async fn scan_captions(
        &self,
        channel: &ChannelInfo,
        limit: Option<usize>,
    ) -> Result<(Vec<(MessageRef, String)>, bool)> {
        // Bound: channel বন্যা (লক্ষ লক্ষ ভুয়া TD1./TDREC1:
        // message) scan কে RAM/সময়ে অনির্দিষ্ট করতে পারবে না।
        // নতুন থেকে পড়া হয় যাতে cap এ কাটলেও সবচেয়ে নতুন
        // descriptor/snapshot আগে আসে; শেষে পুরনো থেকে নতুন
        // ক্রমে ফেরত। কাটা পড়লে truncated=true, engine
        // index_incomplete ধরে লেখা বন্ধ রাখবে।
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

    /// আসল part message মোছা। Delete মানে প্রথমে tombstone,
    /// এটা শুধু grace period শেষে owner এর হাতে চলবে।
    pub async fn delete_messages(
        &self,
        channel: &ChannelInfo,
        message_ids: &[i64],
    ) -> Result<usize> {
        let ids: Vec<i32> = message_ids
            .iter()
            .map(|id| valid_message_id(*id))
            .collect::<Result<Vec<_>>>()?;
        // Telegram এক ডাকে সীমিত message মোছে, বড় purge
        // টুকরো করে পাঠাতে হয়, নইলে পুরোটাই ব্যর্থ হতো।
        let mut deleted = 0usize;
        for chunk in ids.chunks(100) {
            deleted += self.client().delete_messages(channel.peer, chunk).await?;
        }
        Ok(deleted)
    }

    // ---- গতি সীমা ----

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
// Engine sync trait ধরে চলে, adapter async। এই wrapper tokio
// runtime এ block_on করে দুটো জোড়া দেয়। UI thread আটকে থাকতে
// পারে লম্বা upload এ; আসল app এ upload worker thread
// দিয়েই চলে।

use std::collections::HashMap;

use crate::engine::{
    AdminPreset as EngineAdminPreset, AdminRef, ChannelRef, ChannelTransport, EngineError,
    LoginStep, ScannedMessage, RECORD_CAPTION_PREFIX,
};

pub struct GrammersTransport {
    runtime: tokio::runtime::Runtime,
    adapter: TelegramAdapter,
    channels: HashMap<i64, ChannelInfo>,
    login_token: Option<LoginToken>,
    password_token: Option<PasswordToken>,
}

impl GrammersTransport {
    pub fn connect(config: TelegramConfig) -> std::result::Result<Self, EngineError> {
        // এক thread ই যথেষ্ট, কাজগুলো একে একে block_on হয়।
        // Idle RAM আর CPU দুটোই কম থাকে।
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
            password_token: None,
        })
    }

    fn channel(&self, channel_id: i64) -> std::result::Result<ChannelInfo, EngineError> {
        self.channels
            .get(&channel_id)
            .cloned()
            .ok_or_else(|| EngineError::Transport("channel আগে বাছতে হবে".into()))
    }

    fn remember(&mut self, info: ChannelInfo) -> ChannelRef {
        let reference = ChannelRef {
            id: info.bare_id,
            title: info.title.clone(),
        };
        self.channels.insert(info.bare_id, info);
        reference
    }

    /// গতি সীমা byte/second এ। None বা 0 মানে সীমা নেই।
    pub fn set_rate_limits(
        &mut self,
        upload_bytes_per_sec: Option<u64>,
        download_bytes_per_sec: Option<u64>,
    ) {
        self.adapter.config.limits.upload_bytes_per_sec = upload_bytes_per_sec.filter(|v| *v > 0);
        self.adapter.config.limits.download_bytes_per_sec =
            download_bytes_per_sec.filter(|v| *v > 0);
    }

    /// সীমা ছাড়ালে None, পুরো scan ব্যর্থ নয়।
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
            LoginState::Authorized { name, .. } => LoginStep::Authorized { name },
            LoginState::NeedsCode { token } => {
                self.login_token = Some(token);
                LoginStep::NeedsCode
            }
            LoginState::NeedsPassword { token, hint } => {
                self.password_token = Some(token);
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
            .ok_or_else(|| EngineError::Transport("আগে phone নম্বর দিতে হবে".into()))?;
        // ভুল code এ token ফেলে দিলে আবার code চাইতে হতো।
        // ব্যর্থ হলে token ফিরিয়ে রেখে আবার চেষ্টা চলবে।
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
        let token = self
            .password_token
            .take()
            .ok_or_else(|| EngineError::Transport("2FA ধাপে নেই".into()))?;
        let state = map_err(
            self.runtime
                .block_on(self.adapter.submit_password(token, password)),
        )?;
        Ok(self.apply_state(state))
    }

    fn sign_out(&mut self) -> std::result::Result<(), EngineError> {
        let result = map_err(self.runtime.block_on(self.adapter.sign_out()));
        // পুরনো account এর channel reference আর login token
        // পরের account এ চলবে না।
        self.channels.clear();
        self.login_token = None;
        self.password_token = None;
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
        // Public channel বাছাইয়ের তালিকায় নয়: encrypted হলেও
        // part আর record সবার চোখে যাওয়া ঠিক নয়।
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
        // Sync writer কে async দিকে পৌঁছে দেওয়া ছোট সেতু:
        // chunk জমিয়ে লেখা, একবারে এক chunk ই RAM এ।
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
        // সব record document নামানো নয়: descriptor আর snapshot
        // শুধু নতুন কয়েকটা, journal সব কিন্তু মাপের সীমা সহ।
        // Channel এ অন্য কেউ বড় document দিলে সেটা RAM ভরবে
        // না, record টা বাদ যাবে আর engine সতর্কতা দেখাবে।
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
        // Descriptor ছোট (কয়েক KB), তাই অনেকগুলো রাখা যায়:
        // মাত্র 32টা রাখলে ভুয়া descriptor বন্যা বসিয়ে আসলটা
        // scan এর বাইরে ঠেলে unlock আটকানো যেত। শুধু
        // নতুনগুলো রাখলেও flood আসল পুরনোটা ঠেলে দিত,
        // তাই সবচেয়ে পুরনো 128 আর সবচেয়ে নতুন 128।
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
        // Per-record cap এর পাশাপাশি মোট budget: ভুয়া
        // journal/snapshot বন্যা বসালে প্রতিটা cap এর ভিতরে
        // থাকলেও মোট RAM অনির্দিষ্ট হতো। নতুন থেকে নামানো
        // হয় যাতে budget শেষ হলে পুরনোটাই বাদ পড়ে, আর
        // বাদ পড়া record document=None হয়ে engine কে
        // index_incomplete জানায় (চুপচাপ এগোনো নয়)।
        // অজানা TDREC ধরন নামানোই হয় না, engine ওগুলো
        // ব্যবহার করে না।
        // বাজেটে অন্তত দুটো পূর্ণ মাপের snapshot: checkpoint
        // সহ snapshot বড় হলে শুধু বাজেটের কারণে পুরনোটা
        // document=None হয়ে load আটকে যাবে না (engine ও
        // chosen এর চেয়ে পুরনো missing snapshot এ লেখা
        // বন্ধ করে না)।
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
                            // ব্যর্থ/বড় download ও budget খরচ
                            // ধরা হয়, নইলে অসংখ্য বড় ভুয়া
                            // record নামানোর চেষ্টাতেই সময় যেত।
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
        // Cap এ কাটা পড়া চুপচাপ নয়: engine জানবে scan
        // অসম্পূর্ণ, unlock ব্যর্থ হলে কারণটা আলাদা বলবে আর
        // snapshot rollback যাচাই এড়ানো যাবে না।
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

/// Proxy URL ভাঙা অংশ। Credential এখানে থাকে, বাইরে যায় না।
struct ProxyParts {
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
}

/// Percent-decode কঠোরভাবে: ভাঙা `%` escape বা decode এর পর
/// invalid UTF-8 হলে None। Lossy decode এ credential নীরবে
/// বদলে যেত, ভুল password দিয়ে auth ব্যর্থ হতো অজানা কারণে।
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

/// সব resolved ঠিকানা loopback হলেই কেবল true, একটাও
/// বাইরের হলে বা একটাও না থাকলে false।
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

/// Credential plaintext এ পাঠানো নিরাপদ কিনা: literal loopback
/// IP, অথবা localhost নাম যেটা resolve হয়ে সব ঠিকানাই
/// loopback। শুধু নাম দেখে বিশ্বাস নয়, hosts/DNS এ localhost
/// বাইরে বাঁধা থাকলে ধরা পড়বে। অন্য নাম resolve করা হয় না,
/// fail-closed: loopback এ resolve হওয়া অচেনা নামও বাতিল।
/// Resolve আর connect এর মাঝে বদলে যাওয়ার (rebinding) সরু
/// ফাঁক রয়ে যায়, literal IP দিলে সেটাও নেই।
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

/// CONNECT request line এ বসার আগে SOCKS5 থেকে আসা গন্তব্য
/// কঠোর যাচাই: bracket সহ IPv6, ঠিকঠাক IPv4, নয়তো নিয়মমাফিক
/// DNS নাম। `@`, `:`, `/`, `_`, ফাঁকা label, hyphen দিয়ে শুরু/
/// শেষ label, সব-সংখ্যার ভাঙা IPv4 (999.1.1.1) সব বাতিল,
/// নইলে upstream proxy authority অন্যভাবে পড়তে পারত।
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
            // Hex inet_aton রূপ (0x7f000001) DNS নাম নয়।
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
    // সব label সংখ্যা অথচ IPv4 নয়: inet_aton ধাঁচের অস্পষ্ট
    // রূপ, proxy ভিন্ন ঠিকানা বুঝতে পারে।
    !all_numeric
}

/// `scheme://[user[:pass]@]host:port` আকারের proxy URL parse।
/// Error এ পুরো URL দেওয়া হয় না, credential ফাঁস ঠেকাতে।
fn parse_proxy_url(url: &str) -> Result<ProxyParts> {
    let bad = || TelegramError::Config("proxy URL ঠিকমতো পড়া যায়নি".into());
    let (scheme, rest) = url.split_once("://").ok_or_else(bad)?;
    let rest = rest.split('/').next().unwrap_or("");
    let (authority, host_port) = match rest.rsplit_once('@') {
        Some((auth, hp)) => (Some(auth), hp),
        None => (None, rest),
    };
    let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']').ok_or_else(bad)?;
        // Bracket এর ভিতরে সত্যিকারের IPv6 ই থাকবে।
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
        // Bracket ছাড়া IPv6 (`http://::1:3128`) URL নিয়মে
        // অবৈধ আর অস্পষ্ট: port ছাড়া `http://::1` কে host
        // `:` port 1 বলে পড়া হতো। IPv6 হলে `[::1]:3128`
        // আকার লাগবে; বাকি host এ colon থাকবে না।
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

/// স্থানীয় SOCKS5 server, যেটা প্রতিটা connection HTTP CONNECT
/// দিয়ে upstream proxy তে পাঠায়। Grammers শুধু SOCKS5 বোঝে,
/// কিন্তু অনেক network এ (এই পরীক্ষার VM সহ) শুধু HTTP proxy
/// থাকে, সরাসরি TCP আটকে যায়। শুধু 127.0.0.1 এ শোনে, আর
/// প্রতিবার নতুন random password লাগে: loopback হলেও অন্য
/// local process/user যেন upstream credential দিয়ে tunnel
/// ব্যবহার করতে না পারে।
async fn spawn_connect_bridge(upstream: ProxyParts) -> Result<(String, JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let local_port = listener.local_addr()?.port();
    let mut secret = [0u8; 16];
    getrandom::fill(&mut secret)
        .map_err(|e| TelegramError::Config(format!("random source পাওয়া যায়নি: {e}")))?;
    let password: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let upstream = Arc::new(upstream);
    let expected = Arc::new(password.clone());
    let task = tokio::spawn(async move {
        // একসাথে সীমিত connection: local flood এ FD শেষ
        // করে bridge মেরে ফেলা যাবে না। Accept error এ
        // loop মরে না, ছোট বিরতি দিয়ে আবার শোনে।
        // Handshake আর প্রতিষ্ঠিত tunnel এর permit আলাদা:
        // password না জানা local connection 32টা tunnel
        // permit ধরে আসল grammers connection আটকাতে পারবে
        // না। Handshake নিজেও সীমিত, timeout সহ।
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

    // Handshake এ timeout, ঝুলে থাকা connection thread আটকাবে না।
    let handshake = tokio::time::timeout(Duration::from_secs(15), async {
        bridge_setup(&mut client, upstream, expected_password).await
    })
    .await;
    let tunnel = match handshake {
        Ok(Ok(tunnel)) => tunnel,
        _ => return Ok(()),
    };
    drop(handshake_permit);
    // Tunnel permit শুধু password যাচাই পেরোনোর পর।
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

/// CONNECT উত্তর header ঠিক terminator পর্যন্ত, এক byte করে:
/// বেশি পড়লেই সেটা tunnel এর data হারাত। CRLF ছাড়া শুধু LF
/// দেওয়া proxy ও আছে, সেখানে CRLF খুঁজতে গেলে tunnel byte
/// গিলে ফেলত। Terminator ছাড়া cap পেরোলে বা EOF এলে error,
/// বাকি header কে tunnel data বলে চালানো নয়।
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

    // SOCKS5 greeting: version, method count, methods।
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;
    // Username/password (RFC 1929) ছাড়া কোনো method নয়।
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
    // দৈর্ঘ্য মিলিয়ে সব byte তুলনা, আগেভাগে থামা নয়।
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

    // Request: version, command(connect=1), reserved, addr type।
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
            // Invalid UTF-8 lossy বদলে অন্য host বানানো নয়:
            // ফাঁকা রেখে নিচের যাচাইয়ে বাতিল হবে।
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
    // এই tunnel শুধু Telegram DC র জন্য, port 443 ছাড়া নয়।
    // স্থানীয় অন্য process এটা দিয়ে যেকোনো জায়গায় যাবে না।
    // Host কঠোর DNS/IP আকারে না হলে CONNECT request line এ
    // বসবে না: CRLF header injection ছাড়াও `@`/`:` জাতীয়
    // authority গোলমাল upstream proxy অন্যভাবে পড়তে পারত।
    if port != 443 || !valid_connect_host(&host) {
        client.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }

    // Upstream HTTP proxy তে CONNECT tunnel।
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
        assert_eq!(mode(&own), 0o755, "root এর বাইরের একই নামের folder বদলাবে না");
        assert_eq!(mode(&session), 0o600);
        assert_eq!(mode(&own.join("session.sqlite-wal")), 0o600);
        // Symlink session fail-closed, লক্ষ্যের অধিকার বদলায় না।
        let target = base.join("target.sqlite");
        std::fs::write(&target, b"x").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = own.join("link.sqlite");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(restrict_session_permissions(&link).is_err());
        assert_eq!(mode(&target), 0o644);
        // নেই এমন জায়গায় বানাতে না পারলে error, চুপচাপ নয়।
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
        // নেই: খালি।
        assert_eq!(
            read_session_wal(&dir.join("nope-wal")).unwrap(),
            Vec::<u8>::new()
        );
        // আছে: আসল byte।
        std::fs::write(dir.join("s-wal"), b"wal").unwrap();
        assert_eq!(read_session_wal(&dir.join("s-wal")).unwrap(), b"wal");
        // Directory পড়তে গেলে error, খালি WAL বলে চালানো নয়।
        assert!(read_session_wal(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shutdown_drops_client_before_session_wrap() {
        // Client session Arc ধরে রাখে; shutdown এ wrap এর
        // আগে ওটা না ফেললে Windows এ plaintext session/WAL
        // delete sharing violation এ আটকায়। Connect নিজে
        // network এ যায় না, pool task shutdown এ abort হয়।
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
            "wrap এর আগে client/session handle ছাড়তে হবে"
        );
        drop(adapter);
        drop(runtime);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn own_state_folder_only_for_permission_tightening() {
        // 0700/ACL শুধু নিজের state folder এ, ব্যবহারকারীর
        // অন্য folder এ নয়।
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
        // Bracket ছাড়া IPv6 বাতিল, bracket সহ ঠিকঠাক।
        assert!(parse_proxy_url("http://::1:3128").is_err());
        assert!(parse_proxy_url("http://::1").is_err());
        assert!(parse_proxy_url("socks5://2001:db8::1:1080").is_err());
        let v6 = parse_proxy_url("http://[::1]:3128").unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 3128);
        assert!(parse_proxy_url("http://[not-an-ip]:3128").is_err());
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
        // Invalid UTF-8 বা ভাঙা percent escape credential এ
        // lossy বদল নয়, পুরো URL বাতিল। ঠিক UTF-8 চলবে।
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
            assert!(valid_connect_host(good), "{good} চলার কথা");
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
            assert!(!valid_connect_host(bad), "{bad:?} বাতিল হওয়ার কথা");
        }
        assert!(is_loopback_host("127.0.0.2"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("localhost"));
        assert!(!is_loopback_host("192.168.1.1"));
        assert!(!is_loopback_host("proxy.example"));
        assert!(!is_loopback_host("localhost.evil.example"));
        // Resolve হয়ে একটা বাইরের ঠিকানা থাকলেই বাতিল।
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
        // Header আর tunnel data একই buffer এ: header এর পরের
        // byte একটাও পড়া যাবে না, CRLF আর LF দুই রূপেই।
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
        // Terminator ছাড়া EOF/cap: বাকিটা tunnel বলে চালানো নয়।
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
        // Credential সহ http proxy দূরের host এ plaintext:
        // reject। Loopback এ ঠিক আছে।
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
        assert!(result.is_err(), "metered হলে upload reader থামবে");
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
        // 60 second এর বেশি হলেও পুরো সময়, default AutoSleep
        // এখানে হাল ছেড়ে দিত।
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

            // No-auth শুধু দিলে ফিরিয়ে দেওয়া।
            let mut client = tokio::net::TcpStream::connect(("127.0.0.1", parts.port))
                .await
                .unwrap();
            client.write_all(&[5, 1, 0]).await.unwrap();
            let mut reply = [0u8; 2];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 0xff]);

            // ভুল password এ auth ব্যর্থ।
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

            // ঠিক password এ auth পাস; তারপর 443 নয় এমন port
            // আগের নিয়মেই আটকায় (upstream এ যাওয়ার আগেই)।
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
