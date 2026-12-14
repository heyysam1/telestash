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
//! api_id/api_hash code এ বসানো নেই, config থেকে আসে। Public
//! repository তে কোনো আসল credential যাবে না। Session file
//! SqliteSession এ থাকে, Windows এ DPAPI দিয়ে মোড়ানো জায়গায়
//! রাখা পরের ধাপের কাজ, এখন config এর path অনুযায়ী।
//!
//! অনিশ্চিত, আসল account দিয়ে ছোট পরীক্ষা ছাড়া বলা যাবে না:
//! channel বানানো raw TL function দিয়ে করা হয়েছে, grammers এর
//! সহজ function এ channel বানানো নেই। Admin অধিকার বসানোর
//! builder আছে, কিন্তু post-only admin সত্যিই delete আটকায় কিনা
//! আর flood আচরণ কেমন, তা পরীক্ষায় দেখতে হবে। BUILD.md তে
//! তালিকা আছে।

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

#[derive(Clone, Debug)]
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
            if !matches!(scheme, "socks5" | "http" | "https") {
                return Err(TelegramError::Config(format!(
                    "proxy scheme চলবে না: {scheme} (socks5 বা http লাগবে)"
                )));
            }
            parse_proxy_url(proxy)?;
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
            }) => ControlFlow::Continue(Duration::from_secs((*seconds) as u64)),
            InvocationError::Io(_) => ControlFlow::Continue(Duration::from_secs(2)),
            _ => ControlFlow::Break(()),
        }
    }
}

/// সহজ গতি সীমা: পরের কাজ কখন শুরু হতে পারবে তার হিসাব।
/// Bytes এর জন্য সময় = bytes / গতি, message এর জন্য ন্যূনতম ফাঁক।
struct RateLimiter {
    next_upload: tokio::time::Instant,
    next_download: tokio::time::Instant,
    next_message: tokio::time::Instant,
}

impl RateLimiter {
    fn new() -> Self {
        let now = tokio::time::Instant::now();
        Self {
            next_upload: now,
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
    client: Client,
    pool_task: JoinHandle<()>,
    /// HTTP proxy র জন্য বসানো স্থানীয় tunnel, থাকলে।
    proxy_task: Option<JoinHandle<()>>,
    config: TelegramConfig,
    limiter: Mutex<RateLimiter>,
}

impl TelegramAdapter {
    /// Session খুলে Telegram এর সাথে যোগাযোগের গঠন তৈরি।
    /// এটা login নয়, শুধু connection এর প্রস্তুতি, আসল request
    /// গেলেই network এ যাবে।
    pub async fn connect(config: TelegramConfig) -> Result<Self> {
        config.validate()?;
        let session = Arc::new(
            SqliteSession::open(&config.session_path)
                .await
                .map_err(|e| TelegramError::Config(format!("session খোলা যায়নি: {e}")))?,
        );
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
            client,
            pool_task,
            proxy_task,
            config,
            limiter: Mutex::new(RateLimiter::new()),
        })
    }

    /// Connection বন্ধ করা। Session file থেকে যায়, পরেরবার
    /// login ছাড়াই ঢোকা যাবে যদি session বৈধ থাকে।
    pub async fn disconnect(self) {
        self.client.disconnect();
        self.pool_task.abort();
        if let Some(task) = self.proxy_task {
            task.abort();
        }
    }

    // ---- Login ধাপ ----

    pub async fn is_authorized(&self) -> Result<bool> {
        Ok(self.client.is_authorized().await?)
    }

    /// ধাপ 1: phone নম্বরে code পাঠানো।
    pub async fn request_code(&self, phone: &str) -> Result<LoginState> {
        let token = self
            .client
            .request_login_code(phone, &self.config.api_hash)
            .await?;
        Ok(LoginState::NeedsCode { token })
    }

    /// ধাপ 2: code বসানো। 2FA থাকলে NeedsPassword ফিরবে।
    pub async fn submit_code(&self, token: &LoginToken, code: &str) -> Result<LoginState> {
        match self.client.sign_in(token, code).await {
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

    /// ধাপ 3: 2FA password। Password byte আকারে যায়, ব্যবহারের
    /// পর caller মুছে ফেলবে।
    pub async fn submit_password(
        &self,
        token: PasswordToken,
        password: Vec<u8>,
    ) -> Result<LoginState> {
        match self.client.check_password(token, password).await {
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
        self.client.sign_out().await?;
        Ok(())
    }

    // ---- Channel ----

    /// নতুন private broadcast channel বানানো। Username বসানো
    /// হয় না, তাই channel private থাকে। grammers এর সহজ
    /// function এ channel বানানো নেই, raw TL function ব্যবহার
    /// হয়েছে, আসল account এ পরীক্ষা বাকি।
    pub async fn create_private_channel(&self, title: &str) -> Result<ChannelInfo> {
        let updates = self
            .client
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
                let channel = Channel::from_raw(&self.client, chat);
                if channel.kind() == Some(ChannelKind::Broadcast) {
                    return self.channel_info(channel).await;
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
            .client
            .upload_stream(&mut stream, photo_png.len(), "logo.png".to_string())
            .await?;
        self.client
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
        self.client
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
        let mut dialogs = self.client.iter_dialogs();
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
            .client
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
            .client
            .resolve_username(username)
            .await?
            .ok_or_else(|| TelegramError::Config(format!("{username} পাওয়া যায়নি")))?;
        let user_ref = peer
            .to_ref()
            .await
            .map_err(|e| TelegramError::Config(e.to_string()))?
            .ok_or_else(|| TelegramError::Config(format!("{username} এর reference নেই")))?;
        self.set_admin(channel, user_ref, preset).await
    }

    pub async fn set_admin(
        &self,
        channel: &ChannelInfo,
        user: PeerRef,
        preset: AdminPreset,
    ) -> Result<()> {
        let builder = self.client.set_admin_rights(channel.peer, user);
        match preset {
            AdminPreset::PostOnly => {
                builder
                    .post_messages(true)
                    .edit_messages(true)
                    .delete_messages(false)
                    .add_admins(false)
                    .ban_users(false)
                    .invite_users(false)
                    .pin_messages(true)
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
        self.wait_upload(part_bytes.len() as u64).await;
        let mut stream = Cursor::new(part_bytes);
        let uploaded = self
            .client
            .upload_stream(&mut stream, part_bytes.len(), opaque_name.to_string())
            .await?;
        self.wait_message().await;
        let message = self
            .client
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
            .client
            .send_message(channel.peer, InputMessage::new().text(record).silent(true))
            .await?;
        Ok(MessageRef {
            channel_id: channel.bare_id,
            message_id: message.id() as i64,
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
        let messages = self
            .client
            .get_messages_by_id(channel.peer, &[message_id as i32])
            .await?;
        let message = messages
            .into_iter()
            .next()
            .flatten()
            .ok_or(TelegramError::MessageNotFound)?;
        let media = message.media().ok_or(TelegramError::NoDocument)?;
        let mut download = self.client.iter_download(&media);
        let mut total = 0u64;
        while let Some(chunk) = download.next().await? {
            self.wait_download(chunk.len() as u64).await;
            writer.write_all(&chunk).await?;
            total += chunk.len() as u64;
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
    ) -> Result<Vec<(MessageRef, String)>> {
        let mut iter = self.client.iter_messages(channel.peer).reverse(true);
        if let Some(limit) = limit {
            iter = iter.limit(limit);
        }
        let mut out = Vec::new();
        while let Some(message) = iter.next().await? {
            let text = message.text();
            if !text.is_empty() {
                out.push((
                    MessageRef {
                        channel_id: channel.bare_id,
                        message_id: message.id() as i64,
                    },
                    text.to_string(),
                ));
            }
        }
        Ok(out)
    }

    /// আসল part message মোছা। Delete মানে প্রথমে tombstone,
    /// এটা শুধু grace period শেষে owner এর হাতে চলবে।
    pub async fn delete_messages(
        &self,
        channel: &ChannelInfo,
        message_ids: &[i64],
    ) -> Result<usize> {
        let ids: Vec<i32> = message_ids.iter().map(|id| *id as i32).collect();
        Ok(self.client.delete_messages(channel.peer, &ids).await?)
    }

    // ---- গতি সীমা ----

    async fn wait_upload(&self, bytes: u64) {
        let wait = {
            let mut limiter = self.limiter.lock().await;
            let now = tokio::time::Instant::now();
            let start = limiter.next_upload.max(now);
            limiter.next_upload =
                start + transfer_duration(bytes, self.config.limits.upload_bytes_per_sec);
            start.duration_since(now)
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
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
// Engine sync trait ধরে চলে, adapter async। এই wrapper tokio
// runtime এ block_on করে দুটো জোড়া দেয়। UI thread আটকে থাকতে
// পারে লম্বা upload এ, সেটা পরে worker thread এ সরাতে হবে,
// BUILD.md তে লেখা আছে।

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
        let runtime = tokio::runtime::Builder::new_multi_thread()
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
        let state = map_err(
            self.runtime
                .block_on(self.adapter.submit_code(&token, code)),
        )?;
        Ok(self.apply_state(state))
    }

    fn submit_password(&mut self, password: &str) -> std::result::Result<LoginStep, EngineError> {
        let token = self
            .password_token
            .take()
            .ok_or_else(|| EngineError::Transport("2FA ধাপে নেই".into()))?;
        let state = map_err(
            self.runtime.block_on(
                self.adapter
                    .submit_password(token, password.as_bytes().to_vec()),
            ),
        )?;
        Ok(self.apply_state(state))
    }

    fn sign_out(&mut self) -> std::result::Result<(), EngineError> {
        map_err(self.runtime.block_on(self.adapter.sign_out()))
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
        Ok(infos.into_iter().map(|info| self.remember(info)).collect())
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
        let captions = map_err(
            self.runtime
                .block_on(self.adapter.scan_captions(&channel, None)),
        )?;
        let mut out = Vec::new();
        for (message, caption) in captions {
            // Record message এর document নামাতে হয়, part এর নয়।
            let document = if caption.starts_with(RECORD_CAPTION_PREFIX) {
                Some(self.download_part(channel_id, message.message_id)?)
            } else {
                None
            };
            out.push(ScannedMessage {
                message_id: message.message_id,
                caption,
                document,
            });
        }
        Ok(out)
    }

    fn self_user_id(&mut self) -> std::result::Result<Option<i64>, EngineError> {
        let me = self
            .runtime
            .block_on(self.adapter.client.get_me())
            .map_err(|e| EngineError::Transport(e.to_string()))?;
        Ok(Some(me.id().bare_id_unchecked()))
    }

    fn delete_messages(
        &mut self,
        channel_id: i64,
        message_ids: &[i64],
    ) -> std::result::Result<(), EngineError> {
        let channel = self.channel(channel_id)?;
        map_err(
            self.runtime
                .block_on(self.adapter.delete_messages(&channel, message_ids)),
        )?;
        Ok(())
    }
}

/// Proxy URL ভাঙা অংশ। Credential এখানে থাকে, বাইরে যায় না।
struct ProxyParts {
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(value) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(value);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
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
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .ok_or_else(bad)?;
        (host.to_string(), port)
    } else {
        let (host, port) = host_port.rsplit_once(':').ok_or_else(bad)?;
        (host.to_string(), port.parse().map_err(|_| bad())?)
    };
    if host.is_empty() {
        return Err(bad());
    }
    let (username, password) = match authority {
        Some(auth) => match auth.split_once(':') {
            Some((user, pass)) => (Some(percent_decode(user)), Some(percent_decode(pass))),
            None => (Some(percent_decode(auth)), None),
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
/// থাকে, সরাসরি TCP আটকে যায়। শুধু 127.0.0.1 এ শোনে।
async fn spawn_connect_bridge(upstream: ProxyParts) -> Result<(String, JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let local_port = listener.local_addr()?.port();
    let upstream = Arc::new(upstream);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let upstream = upstream.clone();
            tokio::spawn(async move {
                let _ = bridge_one(stream, &upstream).await;
            });
        }
    });
    Ok((format!("socks5://127.0.0.1:{local_port}"), task))
}

async fn bridge_one(
    mut client: tokio::net::TcpStream,
    upstream: &ProxyParts,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // SOCKS5 greeting: version, method count, methods।
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;
    // No-auth বেছে নেওয়া, স্থানীয় loopback বলে যথেষ্ট।
    client.write_all(&[5, 0]).await?;

    // Request: version, command(connect=1), reserved, addr type।
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 5 || req[1] != 1 {
        client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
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
            String::from_utf8_lossy(&name).into_owned()
        }
        4 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            format!("[{}]", std::net::Ipv6Addr::from(ip))
        }
        _ => {
            client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }
    };
    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);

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

    // Proxy র উত্তর header শেষ পর্যন্ত পড়া, বাড়তি byte থাকলে
    // সেটা tunnel এর data, ফেলে দেওয়া যাবে না।
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") && response.len() < 8192 {
        if tunnel.read(&mut byte).await? == 0 {
            break;
        }
        response.push(byte[0]);
    }
    let status_ok = response
        .split(|b| *b == b'\n')
        .next()
        .map(|line| line.windows(3).any(|w| w == b"200"))
        .unwrap_or(false);
    if !status_ok {
        client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }
    client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;

    // দুই দিকেই data চালাচালি, একদিক বন্ধ হলে শেষ।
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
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
