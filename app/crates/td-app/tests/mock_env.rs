//! Mock Telegram environment: আসল account ছাড়াই পুরো app
//! পরীক্ষা। নিয়ম: development phase এ dummy
//! environment বানিয়ে সেখানেই test, actual environment পরে।
//!
//! এই mock আসল Telegram এর আচরণের কাছাকাছি: account, login
//! code, 2FA, private channel, admin অধিকার (PostOnly delete
//! পারে না), FLOOD_WAIT, network কেটে যাওয়া, part নষ্ট/হারানো।
//! Mock শুধু test এ, app এ dummy data ঢোকে না।
//!
//! সৎ সীমা: এখানে পাস মানে আমাদের code ঠিক পথে চলে, আসল
//! Telegram সার্ভার একই আচরণ করবে তার প্রমাণ নয়। আসল account
//! দিয়ে যাচাই আলাদা করে করতে হয়।

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use td_app::engine::{
    AdminPreset, AdminRef, ChannelRef, ChannelTransport, Engine, EngineError, LoginStep, Result,
    ScannedMessage, Settings, SetupState, CHANNEL_LOGO_PNG, DEFAULT_CHANNEL_NAME,
    RECORD_CAPTION_PREFIX,
};
use td_core::index::ROOT_FOLDER_ID;
use td_core::queue::JobState;

const NOW: i64 = 1_700_000_000;
const PASSPHRASE: &str = "river lantern mango bridge cloud";

// ------------------------------------------------------------------
// Mock server
// ------------------------------------------------------------------

#[derive(Clone)]
struct Account {
    phone: String,
    username: String,
    name: String,
    code: String,
    code_expired: bool,
    password: Option<String>,
    user_id: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Rights {
    creator: bool,
    can_post: bool,
    can_delete: bool,
    can_add_admins: bool,
}

impl Rights {
    fn creator() -> Self {
        Self {
            creator: true,
            can_post: true,
            can_delete: true,
            can_add_admins: true,
        }
    }
    fn post_only() -> Self {
        Self {
            creator: false,
            can_post: true,
            can_delete: false,
            can_add_admins: false,
        }
    }
    fn full() -> Self {
        Self {
            creator: false,
            can_post: true,
            can_delete: true,
            can_add_admins: true,
        }
    }
}

struct MockChannel {
    id: i64,
    title: String,
    private: bool,
    photo: Option<Vec<u8>>,
    /// phone -> অধিকার
    admins: HashMap<String, Rights>,
}

struct MockMessage {
    channel_id: i64,
    id: i64,
    caption: String,
    bytes: Vec<u8>,
    deleted: bool,
}

struct MockServer {
    accounts: HashMap<String, Account>, // phone -> account
    channels: Vec<MockChannel>,
    messages: Vec<MockMessage>,
    next_channel: i64,
    next_message: i64,
    online: bool,
    /// পরের এতগুলো ডাকে FLOOD_WAIT আসবে।
    flood_remaining: usize,
    /// এতগুলো upload সফল হওয়ার পর network কেটে যাবে।
    uploads_before_cut: Option<usize>,
    upload_attempts: usize,
    /// পরের delete ব্যর্থ হবে (purge crash অনুকরণ)।
    fail_next_delete: bool,
}

impl MockServer {
    fn new() -> Rc<RefCell<Self>> {
        let mut accounts = HashMap::new();
        let mut add =
            |phone: &str, username: &str, name: &str, code: &str, pw: Option<&str>, id: i64| {
                accounts.insert(
                    phone.to_string(),
                    Account {
                        phone: phone.to_string(),
                        username: username.to_string(),
                        name: name.to_string(),
                        code: code.to_string(),
                        code_expired: false,
                        password: pw.map(|p| p.to_string()),
                        user_id: id,
                    },
                );
            };
        add(
            "+8801000000001",
            "owner",
            "Owner",
            "12345",
            Some("hunter2"),
            1,
        );
        add("+8801000000002", "uploader", "Uploader", "22222", None, 2);
        add("+8801000000003", "recovery", "Recovery", "33333", None, 3);
        add("+8801000000004", "stranger", "Stranger", "44444", None, 4);
        Rc::new(RefCell::new(Self {
            accounts,
            channels: Vec::new(),
            messages: Vec::new(),
            next_channel: 100,
            next_message: 0,
            online: true,
            flood_remaining: 0,
            uploads_before_cut: None,
            upload_attempts: 0,
            fail_next_delete: false,
        }))
    }

    fn gate(&mut self) -> Result<()> {
        if !self.online {
            return Err(EngineError::Transport("network নেই".into()));
        }
        if self.flood_remaining > 0 {
            self.flood_remaining -= 1;
            return Err(EngineError::Transport("FLOOD_WAIT_5".into()));
        }
        Ok(())
    }

    fn channel(&self, id: i64) -> Result<&MockChannel> {
        self.channels
            .iter()
            .find(|c| c.id == id)
            .ok_or_else(|| EngineError::Transport("channel নেই".into()))
    }

    fn rights(&self, channel_id: i64, phone: &str) -> Result<Rights> {
        self.channel(channel_id)?
            .admins
            .get(phone)
            .copied()
            .ok_or_else(|| EngineError::Transport("এই channel এ access নেই".into()))
    }

    fn post(&mut self, channel_id: i64, caption: String, bytes: Vec<u8>) -> i64 {
        self.next_message += 1;
        let id = self.next_message;
        self.messages.push(MockMessage {
            channel_id,
            id,
            caption,
            bytes,
            deleted: false,
        });
        id
    }

    fn part_message_count(&self, channel_id: i64) -> usize {
        self.messages
            .iter()
            .filter(|m| {
                m.channel_id == channel_id
                    && !m.deleted
                    && !m.caption.starts_with(RECORD_CAPTION_PREFIX)
            })
            .count()
    }

    fn record_message_count(&self, channel_id: i64, kind: &str) -> usize {
        self.messages
            .iter()
            .filter(|m| {
                m.channel_id == channel_id
                    && !m.deleted
                    && m.caption == format!("{RECORD_CAPTION_PREFIX}{kind}")
            })
            .count()
    }

    fn contains_plaintext(&self, needle: &[u8]) -> bool {
        self.messages.iter().any(|m| {
            m.bytes.windows(needle.len()).any(|w| w == needle)
                || m.caption
                    .as_bytes()
                    .windows(needle.len())
                    .any(|w| w == needle)
        })
    }
}

struct MockTransport {
    server: Rc<RefCell<MockServer>>,
    pending_phone: Option<String>,
    account_phone: Option<String>,
}

impl MockTransport {
    fn new(server: Rc<RefCell<MockServer>>) -> Self {
        Self {
            server,
            pending_phone: None,
            account_phone: None,
        }
    }

    fn require_account(&self) -> Result<String> {
        self.account_phone
            .clone()
            .ok_or_else(|| EngineError::Transport("login করা নেই".into()))
    }

    /// Mock-only: আসল Telegram এ message মোছা। Engine এ এখনো
    /// purge পথ নেই, অধিকার যাচাই এখানে হয়।
    fn delete_message(&mut self, channel_id: i64, message_id: i64) -> Result<()> {
        let phone = self.require_account()?;
        let mut server = self.server.borrow_mut();
        server.gate()?;
        if server.fail_next_delete {
            server.fail_next_delete = false;
            return Err(EngineError::Transport("delete ব্যর্থ (test)".into()));
        }
        let rights = server.rights(channel_id, &phone)?;
        if !rights.can_delete {
            return Err(EngineError::Transport("delete করার অধিকার নেই".into()));
        }
        let msg = server
            .messages
            .iter_mut()
            .find(|m| m.channel_id == channel_id && m.id == message_id && !m.deleted)
            .ok_or_else(|| EngineError::Transport("message নেই".into()))?;
        msg.deleted = true;
        Ok(())
    }
}

impl ChannelTransport for MockTransport {
    fn is_authorized(&mut self) -> Result<bool> {
        Ok(self.account_phone.is_some())
    }

    fn request_code(&mut self, phone: &str) -> Result<LoginStep> {
        let mut server = self.server.borrow_mut();
        server.gate()?;
        let account = server
            .accounts
            .get_mut(phone)
            .ok_or_else(|| EngineError::Transport("এই নম্বরে account নেই".into()))?;
        account.code_expired = false;
        self.pending_phone = Some(phone.to_string());
        Ok(LoginStep::NeedsCode)
    }

    fn submit_code(&mut self, code: &str) -> Result<LoginStep> {
        let phone = self
            .pending_phone
            .clone()
            .ok_or_else(|| EngineError::Transport("আগে code চাইতে হবে".into()))?;
        let mut server = self.server.borrow_mut();
        server.gate()?;
        let account = server.accounts.get(&phone).unwrap().clone();
        if account.code_expired {
            return Err(EngineError::Transport("code এর মেয়াদ শেষ".into()));
        }
        if code != account.code {
            return Err(EngineError::Transport("code ভুল".into()));
        }
        if account.password.is_some() {
            Ok(LoginStep::NeedsPassword {
                hint: Some("pet".into()),
            })
        } else {
            self.account_phone = Some(phone);
            Ok(LoginStep::Authorized { name: account.name })
        }
    }

    fn submit_password(&mut self, password: &str) -> Result<LoginStep> {
        let phone = self
            .pending_phone
            .clone()
            .ok_or_else(|| EngineError::Transport("আগে code চাইতে হবে".into()))?;
        let mut server = self.server.borrow_mut();
        server.gate()?;
        let account = server.accounts.get(&phone).unwrap().clone();
        if account.password.as_deref() != Some(password) {
            return Err(EngineError::Transport("password ভুল".into()));
        }
        self.account_phone = Some(phone);
        Ok(LoginStep::Authorized { name: account.name })
    }

    fn sign_out(&mut self) -> Result<()> {
        self.account_phone = None;
        self.pending_phone = None;
        Ok(())
    }

    fn create_private_channel(&mut self, title: &str) -> Result<ChannelRef> {
        let phone = self.require_account()?;
        let mut server = self.server.borrow_mut();
        server.gate()?;
        server.next_channel += 1;
        let id = server.next_channel;
        let mut admins = HashMap::new();
        admins.insert(phone, Rights::creator());
        server.channels.push(MockChannel {
            id,
            title: title.to_string(),
            private: true,
            photo: None,
            admins,
        });
        Ok(ChannelRef {
            id,
            title: title.to_string(),
        })
    }

    fn set_channel_photo(&mut self, channel_id: i64, photo_png: &[u8]) -> Result<()> {
        let phone = self.require_account()?;
        let mut server = self.server.borrow_mut();
        server.gate()?;
        let rights = server.rights(channel_id, &phone)?;
        if !rights.creator && !rights.can_add_admins {
            return Err(EngineError::Transport(
                "channel ছবি বদলানোর অধিকার নেই".into(),
            ));
        }
        let channel = server
            .channels
            .iter_mut()
            .find(|c| c.id == channel_id)
            .ok_or_else(|| EngineError::Transport("channel নেই".into()))?;
        channel.photo = Some(photo_png.to_vec());
        Ok(())
    }

    fn list_channels(&mut self) -> Result<Vec<ChannelRef>> {
        let phone = self.require_account()?;
        let server = self.server.borrow();
        Ok(server
            .channels
            .iter()
            .filter(|c| c.admins.contains_key(&phone))
            .map(|c| ChannelRef {
                id: c.id,
                title: c.title.clone(),
            })
            .collect())
    }

    fn upload_part(
        &mut self,
        channel_id: i64,
        _opaque_name: &str,
        bytes: &[u8],
        caption: &str,
    ) -> Result<i64> {
        let phone = self.require_account()?;
        let mut server = self.server.borrow_mut();
        server.upload_attempts += 1;
        server.gate()?;
        if let Some(left) = server.uploads_before_cut {
            if left == 0 {
                return Err(EngineError::Transport("network কেটে গেছে".into()));
            }
            server.uploads_before_cut = Some(left - 1);
        }
        if !server.rights(channel_id, &phone)?.can_post {
            return Err(EngineError::Transport("post করার অধিকার নেই".into()));
        }
        assert!(caption.len() <= 1024, "caption সীমা পেরিয়েছে");
        Ok(server.post(channel_id, caption.to_string(), bytes.to_vec()))
    }

    fn download_part(&mut self, channel_id: i64, message_id: i64) -> Result<Vec<u8>> {
        let phone = self.require_account()?;
        let mut server = self.server.borrow_mut();
        server.gate()?;
        server.rights(channel_id, &phone)?;
        server
            .messages
            .iter()
            .find(|m| m.channel_id == channel_id && m.id == message_id && !m.deleted)
            .map(|m| m.bytes.clone())
            .ok_or_else(|| EngineError::Transport("message নেই".into()))
    }

    fn upload_part_file(
        &mut self,
        channel_id: i64,
        name: &str,
        path: &std::path::Path,
        caption: &str,
    ) -> Result<i64> {
        let bytes = std::fs::read(path)?;
        self.upload_part(channel_id, name, &bytes, caption)
    }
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
    fn post_record(&mut self, channel_id: i64, kind: &str, bytes: &[u8]) -> Result<i64> {
        let phone = self.require_account()?;
        let mut server = self.server.borrow_mut();
        server.gate()?;
        if !server.rights(channel_id, &phone)?.can_post {
            return Err(EngineError::Transport("post করার অধিকার নেই".into()));
        }
        Ok(server.post(
            channel_id,
            format!("{RECORD_CAPTION_PREFIX}{kind}"),
            bytes.to_vec(),
        ))
    }

    fn scan_channel(&mut self, channel_id: i64) -> Result<Vec<ScannedMessage>> {
        let phone = self.require_account()?;
        let mut server = self.server.borrow_mut();
        server.gate()?;
        server.rights(channel_id, &phone)?;
        Ok(server
            .messages
            .iter()
            .filter(|m| m.channel_id == channel_id && !m.deleted)
            .map(|m| ScannedMessage {
                message_id: m.id,
                date_unix: 0,
                caption: m.caption.clone(),
                document: if m.caption.starts_with(RECORD_CAPTION_PREFIX) {
                    Some(m.bytes.clone())
                } else {
                    None
                },
            })
            .collect())
    }

    fn list_admins(&mut self, channel_id: i64) -> Result<Vec<AdminRef>> {
        let phone = self.require_account()?;
        let server = self.server.borrow();
        server.rights(channel_id, &phone)?;
        let channel = server.channel(channel_id)?;
        let mut admins: Vec<AdminRef> = channel
            .admins
            .iter()
            .map(|(phone, rights)| {
                let account = &server.accounts[phone];
                AdminRef {
                    user_id: account.user_id,
                    name: account.name.clone(),
                    username: Some(account.username.clone()),
                    creator: rights.creator,
                    can_post: rights.can_post,
                    can_delete: rights.can_delete,
                    can_add_admins: rights.can_add_admins,
                }
            })
            .collect();
        admins.sort_by_key(|a| a.user_id);
        Ok(admins)
    }

    fn add_admin(&mut self, channel_id: i64, username: &str, preset: AdminPreset) -> Result<()> {
        let phone = self.require_account()?;
        let mut server = self.server.borrow_mut();
        server.gate()?;
        if !server.rights(channel_id, &phone)?.can_add_admins {
            return Err(EngineError::Transport("admin যোগ করার অধিকার নেই".into()));
        }
        let target = server
            .accounts
            .values()
            .find(|a| a.username == username)
            .map(|a| a.phone.clone())
            .ok_or_else(|| EngineError::Transport("ওই username নেই".into()))?;
        let rights = match preset {
            AdminPreset::PostOnly => Rights::post_only(),
            AdminPreset::Full => Rights::full(),
        };
        server
            .channels
            .iter_mut()
            .find(|c| c.id == channel_id)
            .unwrap()
            .admins
            .insert(target, rights);
        Ok(())
    }

    fn self_user_id(&mut self) -> Result<Option<i64>> {
        let phone = self.require_account()?;
        Ok(self.server.borrow().accounts.get(&phone).map(|a| a.user_id))
    }

    fn delete_messages(&mut self, channel_id: i64, message_ids: &[i64]) -> Result<usize> {
        let mut deleted = 0usize;
        for id in message_ids {
            match self.delete_message(channel_id, *id) {
                Ok(()) => deleted += 1,
                // আগেই মোছা message আবার মোছা ক্ষতি নয়।
                Err(e) if e.to_string().contains("message নেই") => {}
                Err(e) => return Err(e),
            }
        }
        Ok(deleted)
    }
}

// ------------------------------------------------------------------
// সাহায্যকারী
// ------------------------------------------------------------------

fn login(
    server: &Rc<RefCell<MockServer>>,
    phone: &str,
    code: &str,
    pw: Option<&str>,
) -> Engine<MockTransport> {
    let mut engine =
        Engine::new(MockTransport::new(server.clone()), Settings::default()).with_test_params();
    engine.login_phone(phone).unwrap();
    engine.login_code(code).unwrap();
    if let Some(pw) = pw {
        engine.login_password(pw).unwrap();
    }
    assert_eq!(engine.state, SetupState::NeedsChannel);
    engine
}

fn setup_owner() -> (
    Rc<RefCell<MockServer>>,
    Engine<MockTransport>,
    Vec<String>,
    ChannelRef,
) {
    let server = MockServer::new();
    let mut engine = login(&server, "+8801000000001", "12345", Some("hunter2"));
    let channel = engine.create_channel("Tele Stash").unwrap();
    let codes = engine.set_passphrase(PASSPHRASE).unwrap();
    engine.confirm_codes_written(&codes[0]).unwrap();
    assert_eq!(engine.state, SetupState::Ready);
    (server, engine, codes, channel)
}

fn upload(engine: &mut Engine<MockTransport>, name: &str, data: &[u8]) {
    engine
        .enqueue_upload(ROOT_FOLDER_ID, name, data, NOW)
        .unwrap();
    assert_eq!(engine.run_queue(NOW).unwrap(), 1);
}

// ------------------------------------------------------------------
// Login ভুল পথ
// ------------------------------------------------------------------

#[test]
fn login_wrong_code_wrong_2fa_then_retry() {
    let server = MockServer::new();
    let mut engine =
        Engine::new(MockTransport::new(server.clone()), Settings::default()).with_test_params();
    // খালি আর অজানা নম্বর।
    assert!(engine.login_phone("  ").is_err());
    assert!(engine.login_phone("+8801999999999").is_err());
    assert_eq!(engine.state, SetupState::NeedsLogin);
    // Code ছাড়া ঢোকা নয়।
    engine.login_phone("+8801000000001").unwrap();
    assert!(engine.login_code("00000").is_err());
    assert_eq!(engine.state, SetupState::NeedsCode);
    // ঠিক code, তারপর ভুল 2FA, অবস্থা বদলায় না, আবার চেষ্টা চলে।
    engine.login_code("12345").unwrap();
    assert_eq!(engine.state, SetupState::NeedsPassword);
    assert!(engine.login_password("wrong").is_err());
    assert_eq!(engine.state, SetupState::NeedsPassword);
    engine.login_password("hunter2").unwrap();
    assert_eq!(engine.state, SetupState::NeedsChannel);
    assert_eq!(engine.account_name.as_deref(), Some("Owner"));
}

#[test]
fn login_code_expired_and_flood_wait() {
    let server = MockServer::new();
    let mut engine =
        Engine::new(MockTransport::new(server.clone()), Settings::default()).with_test_params();
    // FLOOD_WAIT এলে পরিষ্কার error, আবার চাইলে চলে।
    server.borrow_mut().flood_remaining = 1;
    let err = engine
        .login_phone("+8801000000002")
        .unwrap_err()
        .to_string();
    assert!(err.contains("FLOOD_WAIT"), "{err}");
    engine.login_phone("+8801000000002").unwrap();
    // মেয়াদ শেষ code চলবে না, নতুন code চাইলে চলবে।
    server
        .borrow_mut()
        .accounts
        .get_mut("+8801000000002")
        .unwrap()
        .code_expired = true;
    assert!(engine.login_code("22222").is_err());
    engine.login_phone("+8801000000002").unwrap();
    engine.login_code("22222").unwrap();
    // 2FA নেই বলে সোজা channel ধাপে।
    assert_eq!(engine.state, SetupState::NeedsChannel);
}

#[test]
fn login_offline_then_online() {
    let server = MockServer::new();
    server.borrow_mut().online = false;
    let mut engine =
        Engine::new(MockTransport::new(server.clone()), Settings::default()).with_test_params();
    assert!(engine.login_phone("+8801000000001").is_err());
    server.borrow_mut().online = true;
    engine.login_phone("+8801000000001").unwrap();
    assert_eq!(engine.state, SetupState::NeedsCode);
}

// ------------------------------------------------------------------
// Channel তৈরি, বাছা, গোপনীয়তা
// ------------------------------------------------------------------

#[test]
fn channel_private_and_only_admins_see_it() {
    let (server, mut owner, _codes, channel) = setup_owner();
    assert!(server.borrow().channel(channel.id).unwrap().private);
    // অন্য account তালিকায় দেখবে না, scan ও পারবে না।
    let mut stranger = login(&server, "+8801000000004", "44444", None);
    assert!(stranger.list_channels().unwrap().is_empty());
    assert!(stranger.choose_existing_channel(channel.clone()).is_err());
    // Owner নিজের তালিকায় দেখে।
    assert_eq!(owner.list_channels().unwrap().len(), 1);
}

#[test]
fn existing_channel_choose_from_list_second() {
    let (server, mut owner, _codes, first) = setup_owner();
    upload(&mut owner, "note.txt", b"hello");
    // আরেকটা খালি channel বানিয়ে রাখা, তালিকা থেকে প্রথমটা
    // (আসল drive) বেছে নেওয়া নতুন engine এ।
    owner.transport().create_private_channel("Empty").unwrap();
    let mut fresh = login(&server, "+8801000000001", "12345", Some("hunter2"));
    let list = fresh.list_channels().unwrap();
    assert_eq!(list.len(), 2);
    let idx = list.iter().position(|c| c.id == first.id).unwrap();
    assert!(fresh.choose_channel_at(idx).unwrap());
    fresh.unlock(PASSPHRASE).unwrap();
    assert_eq!(fresh.index.files.len(), 1);
    // খালি channel বাছলে নতুন vault ধাপ।
    let empty_idx = list.iter().position(|c| c.id != first.id).unwrap();
    let mut fresh2 = login(&server, "+8801000000001", "12345", Some("hunter2"));
    fresh2.list_channels().unwrap();
    assert!(!fresh2.choose_channel_at(empty_idx).unwrap());
    assert_eq!(
        fresh2.state,
        SetupState::NeedsPassphrase { existing: false }
    );
    assert!(fresh2.choose_channel_at(99).is_err());
}

// ------------------------------------------------------------------
// Admin অধিকার mock server এ কার্যকর
// ------------------------------------------------------------------

#[test]
fn admin_rights_enforced_postonly_cannot_delete_or_add() {
    let (server, mut owner, _codes, channel) = setup_owner();
    upload(&mut owner, "keep.bin", b"important-bytes");
    owner.add_admin("uploader", AdminPreset::PostOnly).unwrap();
    owner.add_admin("recovery", AdminPreset::Full).unwrap();
    let admins = owner.refresh_admins().unwrap();
    assert_eq!(admins.len(), 3);
    assert!(admins[0].creator);
    // অজানা username যোগ হয় না।
    assert!(owner.add_admin("nosuchuser", AdminPreset::Full).is_err());

    let part_id = server
        .borrow()
        .messages
        .iter()
        .find(|m| !m.caption.starts_with(RECORD_CAPTION_PREFIX))
        .unwrap()
        .id;

    // Uploader: post পারে, delete পারে না, admin যোগ পারে না।
    let mut uploader = login(&server, "+8801000000002", "22222", None);
    assert_eq!(uploader.list_channels().unwrap().len(), 1);
    uploader
        .transport()
        .upload_part(channel.id, "part-x", b"cipher", "caption")
        .unwrap();
    assert!(uploader
        .transport()
        .delete_message(channel.id, part_id)
        .is_err());
    assert!(uploader
        .transport()
        .add_admin(channel.id, "stranger", AdminPreset::Full)
        .is_err());
    // তবু file অক্ষত আছে।
    let file_id = *owner.index.files.keys().next().unwrap();
    assert_eq!(
        owner.download_file(file_id, NOW).unwrap(),
        b"important-bytes"
    );

    // Recovery admin: admin যোগ পারে, delete পারে।
    let recovery = login(&server, "+8801000000003", "33333", None);
    recovery
        .transport()
        .add_admin(channel.id, "stranger", AdminPreset::PostOnly)
        .unwrap();
    recovery
        .transport()
        .delete_message(channel.id, part_id)
        .unwrap();
    // Part মুছে গেলে owner এর download আটকায়, অর্ধেক file নয়।
    assert!(owner.download_file(file_id, NOW).is_err());
}

#[test]
fn recovery_admin_restores_drive_without_owner() {
    let (server, mut owner, codes, channel) = setup_owner();
    let data = b"restore me from recovery admin".to_vec();
    upload(&mut owner, "doc.txt", &data);
    owner.add_admin("recovery", AdminPreset::Full).unwrap();
    // Owner আর আসবে না। Recovery admin login করে channel বেছে
    // recovery code দিয়ে পুরো drive ফেরায়।
    let mut recovery = login(&server, "+8801000000003", "33333", None);
    assert!(recovery.choose_existing_channel(channel).unwrap());
    recovery.unlock_with_recovery_code(&codes[3]).unwrap();
    assert_eq!(recovery.index.files.len(), 1);
    let file_id = *recovery.index.files.keys().next().unwrap();
    assert_eq!(recovery.download_file(file_id, NOW).unwrap(), data);
}

// ------------------------------------------------------------------
// Upload মাঝপথে কাটা, flood, resume
// ------------------------------------------------------------------

#[test]
fn upload_network_cut_midway_then_resume_no_duplicates() {
    let (server, mut engine, _codes, channel) = setup_owner();
    // 200KB, test part 64KB, মোট 4 part।
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    engine
        .enqueue_upload(ROOT_FOLDER_ID, "big.bin", &data, NOW)
        .unwrap();
    // 2 part ওঠার পর network কেটে যাবে।
    server.borrow_mut().uploads_before_cut = Some(2);
    assert_eq!(engine.run_queue(NOW).unwrap(), 0);
    assert_eq!(engine.queue.jobs[0].state, JobState::WaitingRetry);
    assert_eq!(engine.index.files.len(), 0, "অর্ধেক file তালিকায় নয়");
    assert_eq!(server.borrow().part_message_count(channel.id), 2);
    // Retry র সময়ের আগে চলবে না।
    server.borrow_mut().uploads_before_cut = None;
    assert_eq!(engine.run_queue(NOW + 1).unwrap(), 0);
    // সময় হলে বাকি part উঠে শেষ হবে, আগের part আবার নয়।
    assert_eq!(engine.run_queue(NOW + 60).unwrap(), 1);
    assert_eq!(engine.index.files.len(), 1);
    assert_eq!(
        server.borrow().part_message_count(channel.id),
        4,
        "duplicate part ওঠেনি"
    );
    let file_id = *engine.index.files.keys().next().unwrap();
    assert_eq!(engine.download_file(file_id, NOW).unwrap(), data);
}

#[test]
fn upload_flood_wait_retries_until_success() {
    let (server, mut engine, _codes, _channel) = setup_owner();
    engine
        .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"flood-data", NOW)
        .unwrap();
    server.borrow_mut().flood_remaining = 2;
    // প্রথম চেষ্টা flood এ আটকায়, queue retry তে যায়।
    assert_eq!(engine.run_queue(NOW).unwrap(), 0);
    assert_eq!(engine.queue.jobs[0].state, JobState::WaitingRetry);
    assert!(engine.queue.jobs[0]
        .last_error
        .as_deref()
        .unwrap_or("")
        .contains("FLOOD_WAIT"));
    // দ্বিতীয় চেষ্টাও flood, তৃতীয়বার ওঠে।
    assert_eq!(engine.run_queue(NOW + 60).unwrap(), 0);
    assert_eq!(engine.run_queue(NOW + 600).unwrap(), 1);
    assert_eq!(engine.index.files.len(), 1);
}

#[test]
fn upload_offline_queue_waits_then_completes() {
    let (server, mut engine, _codes, _channel) = setup_owner();
    engine
        .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"offline-data", NOW)
        .unwrap();
    server.borrow_mut().online = false;
    assert_eq!(engine.run_queue(NOW).unwrap(), 0);
    assert_eq!(engine.index.files.len(), 0);
    server.borrow_mut().online = true;
    assert_eq!(engine.run_queue(NOW + 60).unwrap(), 1);
    let file_id = *engine.index.files.keys().next().unwrap();
    assert_eq!(engine.download_file(file_id, NOW).unwrap(), b"offline-data");
}

// ------------------------------------------------------------------
// Download নষ্ট part, হারানো part, offline
// ------------------------------------------------------------------

#[test]
fn download_corrupt_part_fails_then_recovers() {
    let (server, mut engine, _codes, _channel) = setup_owner();
    let data: Vec<u8> = (0..150_000u32).map(|i| (i % 239) as u8).collect();
    upload(&mut engine, "photo.jpg", &data);
    let file_id = *engine.index.files.keys().next().unwrap();
    // Channel এ একটা part এর byte বদলে দেওয়া।
    {
        let mut server = server.borrow_mut();
        let msg = server
            .messages
            .iter_mut()
            .find(|m| !m.caption.starts_with(RECORD_CAPTION_PREFIX))
            .unwrap();
        msg.bytes[10] ^= 0xFF;
    }
    assert!(engine.download_file(file_id, NOW).is_err());
    // Byte ফিরিয়ে দিলে আবার নামে, hash মেলে।
    {
        let mut server = server.borrow_mut();
        let msg = server
            .messages
            .iter_mut()
            .find(|m| !m.caption.starts_with(RECORD_CAPTION_PREFIX))
            .unwrap();
        msg.bytes[10] ^= 0xFF;
    }
    assert_eq!(engine.download_file(file_id, NOW).unwrap(), data);
}

#[test]
fn download_missing_part_and_offline_fail_cleanly() {
    let (server, mut engine, _codes, _channel) = setup_owner();
    upload(&mut engine, "a.bin", b"some-data-here");
    let file_id = *engine.index.files.keys().next().unwrap();
    // Offline এ পরিষ্কার error।
    server.borrow_mut().online = false;
    assert!(engine.download_file(file_id, NOW).is_err());
    server.borrow_mut().online = true;
    assert_eq!(
        engine.download_file(file_id, NOW).unwrap(),
        b"some-data-here"
    );
    // Part message মুছে গেলে download আটকায়।
    {
        let mut server = server.borrow_mut();
        let msg = server
            .messages
            .iter_mut()
            .find(|m| !m.caption.starts_with(RECORD_CAPTION_PREFIX))
            .unwrap();
        msg.deleted = true;
    }
    assert!(engine.download_file(file_id, NOW).is_err());
    // তালিকা তবু অক্ষত, অন্য কাজ চলে।
    upload(&mut engine, "b.bin", b"other");
    assert_eq!(engine.index.files.len(), 2);
}

// ------------------------------------------------------------------
// Duplicate, নাম দ্বন্দ্ব, rename, move
// ------------------------------------------------------------------

#[test]
fn duplicate_and_name_conflict_blocked() {
    let (_server, mut engine, _codes, _channel) = setup_owner();
    upload(&mut engine, "song.mp3", b"music-bytes");
    // একই content অন্য নামেও আটকায়।
    assert!(engine
        .enqueue_upload(ROOT_FOLDER_ID, "copy.mp3", b"music-bytes", NOW)
        .is_err());
    // একই নামে আলাদা content ও আটকায়, overwrite নয়।
    assert!(engine
        .enqueue_upload(ROOT_FOLDER_ID, "song.mp3", b"different", NOW)
        .is_err());
    assert_eq!(engine.index.files.len(), 1);
    // Queue তে থাকা অবস্থায়ও duplicate আটকায়।
    engine
        .enqueue_upload(ROOT_FOLDER_ID, "queued.bin", b"queued", NOW)
        .unwrap();
    assert!(engine
        .enqueue_upload(ROOT_FOLDER_ID, "queued2.bin", b"queued", NOW)
        .is_err());
    engine.run_queue(NOW).unwrap();
    assert_eq!(engine.index.files.len(), 2);
}

#[test]
fn rename_move_folder_and_file_survive_reload() {
    let (server, mut engine, _codes, channel) = setup_owner();
    let folder = engine.create_folder(ROOT_FOLDER_ID, "Photos", NOW).unwrap();
    upload(&mut engine, "old-name.jpg", b"jpeg");
    let file_id = *engine.index.files.keys().next().unwrap();
    engine.rename_file(file_id, "new-name.jpg", NOW).unwrap();
    engine.move_file(file_id, folder, NOW).unwrap();
    engine.rename_folder(folder, "Pictures", NOW).unwrap();
    assert!(engine.rename_file(file_id, "  ", NOW).is_err());
    // নতুন engine এ journal replay করে একই অবস্থা।
    let mut fresh = login(&server, "+8801000000001", "12345", Some("hunter2"));
    fresh.choose_existing_channel(channel).unwrap();
    fresh.unlock(PASSPHRASE).unwrap();
    let file = &fresh.index.files[&file_id];
    assert_eq!(file.name, "new-name.jpg");
    assert_eq!(file.folder, folder);
    assert_eq!(fresh.index.folders[&folder].name, "Pictures");
    assert_eq!(fresh.download_file(file_id, NOW).unwrap(), b"jpeg");
}

#[test]
fn rename_move_trash_dest_must_be_real_destination() {
    let (_server, mut engine, _codes, _channel) = setup_owner();
    let folder = engine.create_folder(ROOT_FOLDER_ID, "Dest", NOW).unwrap();
    let other = engine.create_folder(ROOT_FOLDER_ID, "Other", NOW).unwrap();
    upload(&mut engine, "src.txt", b"src");
    upload(&mut engine, "victim.txt", b"victim");
    let id_of = |engine: &Engine<MockTransport>, name: &str| {
        engine
            .index
            .files
            .values()
            .find(|f| f.name == name && !f.trashed)
            .unwrap()
            .id
    };
    let src = id_of(&engine, "src.txt");
    let victim = id_of(&engine, "victim.txt");
    // ভুল folder এর, বা নাম না মেলা file trash_dest দিলে
    // rename ব্যর্থ, সম্পর্কহীন file trash হয় না।
    assert!(engine
        .rename_move_file(src, folder, "victim.txt", Some(victim), NOW)
        .is_err());
    assert!(engine
        .rename_move_file(src, ROOT_FOLDER_ID, "renamed.txt", Some(victim), NOW)
        .is_err());
    assert!(!engine.index.files[&victim].trashed);
    assert_eq!(engine.index.files[&src].name, "src.txt");
    // Folder এর ক্ষেত্রেও একই: গন্তব্য parent এ না থাকা বা
    // নাম না মেলা folder trash হয় না।
    let nested = engine.create_folder(folder, "Nested", NOW).unwrap();
    assert!(engine
        .rename_move_folder(other, ROOT_FOLDER_ID, "Nested", Some(nested), NOW)
        .is_err());
    assert!(!engine.index.folders[&nested].trashed);
    assert!(engine
        .rename_move_folder(other, ROOT_FOLDER_ID, "Renamed", Some(folder), NOW)
        .is_err());
    assert!(!engine.index.folders[&other].trashed);
    assert!(!engine.index.folders[&folder].trashed);
    // সত্যিকারের গন্তব্য হলে replace ঠিকই হয়।
    engine
        .rename_move_file(src, ROOT_FOLDER_ID, "victim.txt", Some(victim), NOW)
        .unwrap();
    assert!(engine.index.files[&victim].trashed);
    assert_eq!(engine.index.files[&src].name, "victim.txt");
}

// ------------------------------------------------------------------
// Lock, passphrase বদল, recovery code
// ------------------------------------------------------------------

#[test]
fn lock_blocks_everything_wrong_passphrase_no_damage() {
    let (_server, mut engine, _codes, _channel) = setup_owner();
    upload(&mut engine, "a.bin", b"data");
    let file_id = *engine.index.files.keys().next().unwrap();
    engine.lock();
    assert_eq!(engine.state, SetupState::Locked);
    assert!(engine.reveal_passphrase().is_none());
    assert!(engine
        .enqueue_upload(ROOT_FOLDER_ID, "b.bin", b"x", NOW)
        .is_err());
    assert!(engine.download_file(file_id, NOW).is_err());
    assert!(engine.create_folder(ROOT_FOLDER_ID, "F", NOW).is_err());
    assert!(engine.trash_file(file_id, NOW).is_err());
    // ভুল passphrase এ data নষ্ট হয় না, ঠিকটায় সব ফেরে।
    assert!(engine.unlock("wrong wrong wrong wrong").is_err());
    assert_eq!(engine.state, SetupState::Locked);
    engine.unlock(PASSPHRASE).unwrap();
    assert_eq!(engine.download_file(file_id, NOW).unwrap(), b"data");
}

#[test]
fn change_passphrase_old_stops_new_works_codes_still_work() {
    let (server, mut engine, codes, channel) = setup_owner();
    upload(&mut engine, "a.bin", b"secret-data");
    // ভুল পুরনো passphrase এ বদল হয় না।
    assert!(engine
        .change_passphrase("wrong wrong wrong", "new river lantern mango cloud")
        .is_err());
    engine
        .change_passphrase(PASSPHRASE, "new river lantern mango cloud")
        .unwrap();
    assert_eq!(
        engine.reveal_passphrase(),
        Some("new river lantern mango cloud")
    );
    // নতুন PC: পুরনো passphrase চলবে না, নতুনটা চলবে।
    let mut fresh = login(&server, "+8801000000001", "12345", Some("hunter2"));
    fresh.choose_existing_channel(channel.clone()).unwrap();
    assert!(fresh.unlock(PASSPHRASE).is_err());
    fresh.unlock("new river lantern mango cloud").unwrap();
    let file_id = *fresh.index.files.keys().next().unwrap();
    assert_eq!(fresh.download_file(file_id, NOW).unwrap(), b"secret-data");
    // Recovery code আগের মতোই চলে।
    let mut fresh2 = login(&server, "+8801000000001", "12345", Some("hunter2"));
    fresh2.choose_existing_channel(channel).unwrap();
    fresh2.unlock_with_recovery_code(&codes[4]).unwrap();
    assert_eq!(fresh2.index.files.len(), 1);
}

#[test]
fn recovery_wrong_code_and_added_code() {
    let (server, mut engine, codes, channel) = setup_owner();
    upload(&mut engine, "a.bin", b"data");
    // নতুন code যোগ করা যায়, তালিকা বাড়ে।
    let added = engine.add_recovery_code().unwrap();
    assert_eq!(engine.recovery_status().len(), 7);
    engine.lock();
    // ভুল code খোলে না।
    assert!(engine
        .unlock_with_recovery_code("wrong-wrong-wrong-wrong-wrong")
        .is_err());
    assert_eq!(engine.state, SetupState::Locked);
    // যোগ করা code দিয়ে খোলে, Used হয়।
    engine.unlock_with_recovery_code(&added).unwrap();
    assert!(engine.recovery_status()[6]);
    // নতুন PC তেও Used চিহ্ন থাকে, একই code আবার নয়।
    let mut fresh = login(&server, "+8801000000001", "12345", Some("hunter2"));
    fresh.choose_existing_channel(channel).unwrap();
    assert!(fresh.unlock_with_recovery_code(&added).is_err());
    fresh.unlock_with_recovery_code(&codes[5]).unwrap();
    assert_eq!(fresh.index.files.len(), 1);
}

// ------------------------------------------------------------------
// Device নিয়ন্ত্রণ, queue নিয়ন্ত্রণ
// ------------------------------------------------------------------

#[test]
fn device_pause_readonly_block_revoke_cycle() {
    let (_server, mut engine, _codes, _channel) = setup_owner();
    upload(&mut engine, "a.bin", b"data");
    let file_id = *engine.index.files.keys().next().unwrap();
    engine.select_device_at(0).unwrap();
    // Pause: upload/download দুটোই আটকায়, resume এ ফেরে।
    engine.device_control("pause").unwrap();
    assert!(engine
        .enqueue_upload(ROOT_FOLDER_ID, "b.bin", b"x", NOW)
        .is_err());
    assert!(engine.download_file(file_id, NOW).is_err());
    // Paused device নিজের pause নিজে তুলতে পারবে না।
    assert!(engine.device_control("resume").is_err());
    // অন্য মালিক device resume করেছে ধরে সরাসরি বদল।
    let self_id = engine.device_id();
    assert!(engine.devices.resume(&self_id));
    assert!(engine.download_file(file_id, NOW).is_ok());
    // Read-only: download চলে, upload/rename/trash আটকায়।
    engine.device_control("read-only-on").unwrap();
    assert!(engine.download_file(file_id, NOW).is_ok());
    assert!(engine
        .enqueue_upload(ROOT_FOLDER_ID, "b.bin", b"x", NOW)
        .is_err());
    assert!(engine.rename_file(file_id, "z.bin", NOW).is_err());
    assert!(engine.trash_file(file_id, NOW).is_err());
    assert!(engine.device_control("read-only-off").is_err());
    engine.devices.devices.get_mut(&self_id).unwrap().read_only = false;
    // অজানা নিয়ন্ত্রণ error।
    assert!(engine.device_control("explode").is_err());
    // Revoke: সঙ্গে সঙ্গে lock, passphrase দিয়ে ফিরলে আবার চলে।
    engine.select_device_at(0).unwrap();
    engine.device_control("revoke").unwrap();
    assert!(!engine.is_unlocked());
    assert!(engine.download_file(file_id, NOW).is_err());
    engine.unlock(PASSPHRASE).unwrap();
    assert!(engine.download_file(file_id, NOW).is_ok());
    // Block: সঙ্গে সঙ্গে lock, passphrase দিলেও খোলে না। Unblock
    // অন্য device থেকে journal দিয়ে আসতে হবে, দুই device এর
    // test এ সেটা যাচাই হয়।
    engine.select_device_at(0).unwrap();
    engine.device_control("block").unwrap();
    assert!(!engine.is_unlocked());
    assert!(engine.download_file(file_id, NOW).is_err());
    assert!(
        engine.unlock(PASSPHRASE).is_err(),
        "blocked device passphrase দিলেও ঢুকবে না"
    );
}

#[test]
fn queue_pause_resume_and_recent_limit() {
    let (_server, mut engine, _codes, _channel) = setup_owner();
    for i in 0..5 {
        engine
            .enqueue_upload(
                ROOT_FOLDER_ID,
                &format!("file-{i}.bin"),
                format!("data-{i}").as_bytes(),
                NOW,
            )
            .unwrap();
    }
    engine.pause_queue();
    assert_eq!(engine.run_queue(NOW).unwrap(), 0);
    assert_eq!(engine.index.files.len(), 0);
    engine.resume_queue();
    assert_eq!(engine.run_queue(NOW).unwrap(), 5);
    assert_eq!(engine.index.files.len(), 5);
    // Recent সর্বোচ্চ তিনটা।
    assert_eq!(engine.recent_files(3).len(), 3);
    let stats = engine.stats(NOW);
    assert_eq!(stats.file_count, 5);
    assert!(stats.total_stored_bytes >= stats.total_file_bytes);
    assert!(stats.uploaded_this_month > 0);
}

// ------------------------------------------------------------------
// Snapshot নষ্ট, descriptor, log গোপনীয়তা, sign out
// ------------------------------------------------------------------

#[test]
fn corrupt_latest_snapshot_falls_back() {
    let (server, mut engine, _codes, channel) = setup_owner();
    upload(&mut engine, "first.bin", b"first-data");
    upload(&mut engine, "second.bin", b"second-data");
    // সবশেষ snapshot record নষ্ট করা।
    {
        let mut server = server.borrow_mut();
        let msg = server
            .messages
            .iter_mut()
            .rev()
            .find(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}snapshot"))
            .unwrap();
        for b in msg.bytes.iter_mut().take(32) {
            *b ^= 0xFF;
        }
    }
    // নতুন PC: আগের snapshot আর journal থেকে দুটো file ই ফেরে।
    let mut fresh = login(&server, "+8801000000001", "12345", Some("hunter2"));
    fresh.choose_existing_channel(channel).unwrap();
    fresh.unlock(PASSPHRASE).unwrap();
    assert_eq!(fresh.index.files.len(), 2);
}

#[test]
fn log_and_channel_have_no_secrets() {
    let (server, mut engine, codes, _channel) = setup_owner();
    upload(&mut engine, "secret-photo.jpg", b"top-secret-content");
    // Channel এ নাম, content, passphrase, code কিছুই plaintext নয়।
    let server_ref = server.borrow();
    assert!(!server_ref.contains_plaintext(b"secret-photo"));
    assert!(!server_ref.contains_plaintext(b"top-secret-content"));
    assert!(!server_ref.contains_plaintext(PASSPHRASE.as_bytes()));
    assert!(!server_ref.contains_plaintext(codes[0].as_bytes()));
    drop(server_ref);
    // Log এ passphrase বা recovery code নেই।
    let log_text = engine
        .log
        .iter()
        .map(|e| e.to_json_line())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!log_text.contains(PASSPHRASE));
    assert!(!log_text.contains(&codes[0]));
    assert!(log_text.contains("upload"));
}

#[test]
fn sign_out_then_login_again() {
    let (server, mut engine, _codes, channel) = setup_owner();
    upload(&mut engine, "a.bin", b"data");
    engine.log_out().unwrap();
    assert_eq!(engine.state, SetupState::NeedsLogin);
    assert!(engine.account_name.is_none());
    assert!(engine
        .enqueue_upload(ROOT_FOLDER_ID, "b.bin", b"x", NOW)
        .is_err());
    // আবার login করে channel বেছে unlock করলে file ফেরে।
    engine.login_phone("+8801000000001").unwrap();
    engine.login_code("12345").unwrap();
    engine.login_password("hunter2").unwrap();
    assert!(engine.choose_existing_channel(channel).unwrap());
    engine.unlock(PASSPHRASE).unwrap();
    assert_eq!(engine.index.files.len(), 1);
    let _ = server;
}

#[test]
fn empty_file_and_trash_restore_roundtrip() {
    let (_server, mut engine, _codes, _channel) = setup_owner();
    upload(&mut engine, "empty.bin", b"");
    let file_id = *engine.index.files.keys().next().unwrap();
    assert_eq!(
        engine.download_file(file_id, NOW).unwrap(),
        Vec::<u8>::new()
    );
    engine.trash_file(file_id, NOW).unwrap();
    assert_eq!(engine.stats(NOW).trash_count, 1);
    assert_eq!(engine.recent_files(3).len(), 0);
    engine.restore_file(file_id, NOW).unwrap();
    assert_eq!(engine.stats(NOW).trash_count, 0);
    assert_eq!(engine.recent_files(3).len(), 1);
}

// ------------------------------------------------------------------
// Trash purge, version, device sync, health/cache/auto-sync
// ------------------------------------------------------------------

fn second_device(server: &Rc<RefCell<MockServer>>, channel: &ChannelRef) -> Engine<MockTransport> {
    let mut engine = login(server, "+8801000000001", "12345", Some("hunter2"));
    assert!(engine.choose_existing_channel(channel.clone()).unwrap());
    engine.unlock(PASSPHRASE).unwrap();
    engine
}

fn select_device(engine: &mut Engine<MockTransport>, id: [u8; 16]) {
    let index = engine
        .devices
        .devices
        .keys()
        .position(|k| *k == id)
        .expect("device তালিকায় থাকার কথা");
    engine.select_device_at(index).unwrap();
}

#[test]
fn trash_purge_needs_grace_confirmation_and_owner() {
    let (server, mut engine, _codes, channel) = setup_owner();
    engine.add_admin("uploader", AdminPreset::PostOnly).unwrap();
    upload(&mut engine, "old.bin", b"old data");
    let file_id = *engine.index.files.keys().next().unwrap();
    engine.trash_file(file_id, NOW).unwrap();
    let parts = server.borrow().part_message_count(channel.id);
    assert!(parts > 0);
    // Grace period শেষ হয়নি: purge হবে না, part থাকবে।
    assert_eq!(engine.purge_trash(NOW + 29 * 86_400, true).unwrap(), 0);
    assert_eq!(server.borrow().part_message_count(channel.id), parts);
    // অনুমতি ছাড়া নয়।
    assert!(engine.purge_trash(NOW + 31 * 86_400, false).is_err());
    assert_eq!(server.borrow().part_message_count(channel.id), parts);
    // Uploader (PostOnly, owner নয়) purge পারবে না।
    let mut uploader = login(&server, "+8801000000002", "22222", None);
    assert!(uploader.choose_existing_channel(channel.clone()).unwrap());
    uploader.unlock(PASSPHRASE).unwrap();
    assert!(uploader.purge_trash(NOW + 31 * 86_400, true).is_err());
    assert_eq!(server.borrow().part_message_count(channel.id), parts);
    // Owner, grace শেষ, অনুমতি আছে: part সত্যিই মোছে।
    assert_eq!(engine.purge_trash(NOW + 31 * 86_400, true).unwrap(), 1);
    assert_eq!(server.borrow().part_message_count(channel.id), 0);
    assert!(engine.index.files.is_empty());
    // নতুন engine এও file ফিরে আসে না।
    let fresh = second_device(&server, &channel);
    assert!(fresh.index.files.is_empty());
}

#[test]
fn change_passphrase_removes_old_descriptor_copies() {
    let (server, mut engine, _codes, channel) = setup_owner();
    upload(&mut engine, "a.bin", b"secret-data");
    // বদলের আগে পুরনো descriptor/snapshot copy আছে।
    assert!(server.borrow().record_message_count(channel.id, "snapshot") >= 1);
    engine
        .change_passphrase(PASSPHRASE, "new river lantern mango cloud")
        .unwrap();
    // পুরনো মোড়ক থাকা copy আর channel এ নেই: একটা descriptor,
    // একটা snapshot (বর্তমান descriptor সহ)।
    assert_eq!(
        server
            .borrow()
            .record_message_count(channel.id, "descriptor"),
        1
    );
    assert_eq!(
        server.borrow().record_message_count(channel.id, "snapshot"),
        1
    );
    // নতুন PC তে পুরনো passphrase চলে না, নতুনটা চলে।
    let mut fresh = login(&server, "+8801000000001", "12345", Some("hunter2"));
    fresh.choose_existing_channel(channel).unwrap();
    assert!(fresh.unlock(PASSPHRASE).is_err());
    fresh.unlock("new river lantern mango cloud").unwrap();
    assert_eq!(fresh.index.files.len(), 1);
}

#[test]
fn purge_crash_after_intent_resumes_and_blocks_restore() {
    let (server, mut engine, _codes, channel) = setup_owner();
    upload(&mut engine, "old.bin", b"old data");
    let file_id = *engine.index.files.keys().next().unwrap();
    engine.trash_file(file_id, NOW).unwrap();
    let parts = server.borrow().part_message_count(channel.id);
    assert!(parts > 0);
    // Part মোছা ব্যর্থ: intent record গেছে, part রয়ে গেছে।
    server.borrow_mut().fail_next_delete = true;
    assert_eq!(engine.purge_trash(NOW + 31 * 86_400, true).unwrap(), 0);
    assert_eq!(server.borrow().part_message_count(channel.id), parts);
    // File তালিকায় নেই, restore হয় না।
    assert!(engine.index.files.is_empty());
    assert!(engine.restore_file(file_id, NOW + 31 * 86_400).is_err());
    // নতুন engine (crash এর পরের অবস্থা): file ফেরে না,
    // purge আবার চালালে বাকি part মুছে শেষ হয়।
    let mut fresh = second_device(&server, &channel);
    assert!(fresh.index.files.is_empty());
    assert_eq!(fresh.purge_trash(NOW + 31 * 86_400, true).unwrap(), 1);
    assert_eq!(server.borrow().part_message_count(channel.id), 0);
    let fresh2 = second_device(&server, &channel);
    assert!(fresh2.index.files.is_empty());
}

#[test]
fn purge_deletes_duplicate_parts_and_purged_file_stays_gone() {
    let (server, mut engine, _codes, channel) = setup_owner();
    upload(&mut engine, "old.bin", b"old data");
    let file_id = *engine.index.files.keys().next().unwrap();
    // একই part আবার ওঠা copy channel এ পড়ে আছে, index এর
    // ঠিকানায় নেই। Entry ধরে মুছলে এটা orphan থেকে যেত।
    let orphan = {
        let mut srv = server.borrow_mut();
        let part = srv
            .messages
            .iter()
            .find(|m| {
                m.channel_id == channel.id
                    && !m.deleted
                    && !m.caption.starts_with(RECORD_CAPTION_PREFIX)
            })
            .map(|m| (m.caption.clone(), m.bytes.clone()))
            .unwrap();
        srv.next_message += 1;
        let id = srv.next_message;
        srv.messages.push(MockMessage {
            channel_id: channel.id,
            id,
            caption: part.0.clone(),
            bytes: part.1.clone(),
            deleted: false,
        });
        part
    };
    // Local cache copy ও purge এ যাবে।
    let cache_dir = std::env::temp_dir().join(format!("td-purge-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache_dir);
    engine.cache_dir = Some(cache_dir.clone());
    let cached = engine.download_to_cache(file_id, NOW).unwrap();
    assert!(cached.exists());
    engine.trash_file(file_id, NOW).unwrap();
    assert_eq!(engine.purge_trash(NOW + 31 * 86_400, true).unwrap(), 1);
    assert_eq!(server.borrow().part_message_count(channel.id), 0);
    assert!(!cached.exists());
    let _ = std::fs::remove_dir_all(&cache_dir);
    // Orphan copy কোনোভাবে ফিরে এলেও (আবার upload/forward)
    // আর snapshot হারালেও purge হওয়া file তালিকায় ফিরবে না।
    {
        let mut srv = server.borrow_mut();
        srv.next_message += 1;
        let id = srv.next_message;
        srv.messages.push(MockMessage {
            channel_id: channel.id,
            id,
            caption: orphan.0,
            bytes: orphan.1,
            deleted: false,
        });
        for m in srv.messages.iter_mut() {
            if m.caption == format!("{RECORD_CAPTION_PREFIX}snapshot") {
                m.deleted = true;
            }
        }
    }
    let fresh = second_device(&server, &channel);
    assert!(fresh.index.files.is_empty(), "{:?}", fresh.index.files);
}

#[test]
fn version_replace_restore_and_history_survives_reload() {
    let (server, mut engine, _codes, channel) = setup_owner();
    upload(&mut engine, "doc.txt", b"version one");
    let file_id = *engine.index.files.keys().next().unwrap();
    // একই content আবার version নয়।
    assert!(engine
        .enqueue_replace_upload(file_id, b"version one", NOW)
        .is_err());
    engine
        .enqueue_replace_upload(file_id, b"version two is longer", NOW)
        .unwrap();
    assert_eq!(engine.run_queue(NOW).unwrap(), 1);
    assert_eq!(
        engine.download_file(file_id, NOW).unwrap(),
        b"version two is longer"
    );
    let rows = engine.version_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1, 1);
    // আগের version ফেরানো, বর্তমানটাও ইতিহাসে থাকে।
    engine.restore_version(file_id, 1, NOW).unwrap();
    assert_eq!(engine.download_file(file_id, NOW).unwrap(), b"version one");
    assert!(engine.version_rows().iter().any(|(_, rev, _)| *rev == 2));
    // নতুন device journal ইতিহাস থেকে version তালিকা পায়।
    let mut fresh = second_device(&server, &channel);
    assert_eq!(fresh.download_file(file_id, NOW).unwrap(), b"version one");
    let rev2 = fresh
        .version_rows()
        .into_iter()
        .find(|(_, rev, _)| *rev == 2)
        .expect("version 2 ইতিহাসে থাকার কথা");
    fresh.restore_version(file_id, rev2.1, NOW).unwrap();
    assert_eq!(
        fresh.download_file(file_id, NOW).unwrap(),
        b"version two is longer"
    );
}

#[test]
fn device_list_revoke_block_propagate_between_two_devices() {
    let (server, mut a, _codes, channel) = setup_owner();
    upload(&mut a, "shared.bin", b"shared");
    // দ্বিতীয় device একই account এ, journal দিয়ে নিজের খবর পাঠায়।
    let mut b = second_device(&server, &channel);
    let b_id = b.device_id();
    assert_ne!(a.device_id(), b_id);
    a.sync_from_channel().unwrap();
    assert_eq!(a.devices.devices.len(), 2, "A দ্বিতীয় device দেখবে");
    // A block করলে B sync করলেই lock, passphrase দিলেও খোলে না।
    select_device(&mut a, b_id);
    a.device_control("block").unwrap();
    assert!(b.sync_from_channel().is_err());
    assert!(!b.is_unlocked());
    assert!(b.unlock(PASSPHRASE).is_err());
    // A unblock করলে B passphrase দিয়ে ফিরতে পারে।
    select_device(&mut a, b_id);
    a.device_control("unblock").unwrap();
    b.unlock(PASSPHRASE).unwrap();
    assert!(b.is_unlocked());
    // Revoke: B sync এ lock, passphrase দিয়ে আবার সক্রিয়।
    a.sync_from_channel().unwrap();
    select_device(&mut a, b_id);
    a.device_control("revoke").unwrap();
    assert!(b.sync_from_channel().is_err());
    assert!(!b.is_unlocked());
    b.unlock(PASSPHRASE).unwrap();
    assert!(b.is_unlocked());
    // Read-only ছড়িয়ে যায়: B upload পারবে না, download পারবে।
    a.sync_from_channel().unwrap();
    select_device(&mut a, b_id);
    a.device_control("read-only-on").unwrap();
    b.sync_from_channel().unwrap();
    assert!(b
        .enqueue_upload(ROOT_FOLDER_ID, "nope.bin", b"x", NOW)
        .is_err());
    let file_id = *b.index.files.keys().next().unwrap();
    assert_eq!(b.download_file(file_id, NOW).unwrap(), b"shared");
}

#[test]
fn health_check_cache_and_auto_sync() {
    let (_server, mut engine, _codes, _channel) = setup_owner();
    engine.add_admin("recovery", AdminPreset::Full).unwrap();
    upload(&mut engine, "keep.bin", b"cache me please");
    let file_id = *engine.index.files.keys().next().unwrap();
    // Health check আসল পরীক্ষা: channel, admin, index, snapshot,
    // recovery code সব সারিতে।
    let (summary, rows) = engine.health_check(NOW);
    assert_eq!(summary, "All good", "{rows:?}");
    for label in [
        "Channel",
        "Admins",
        "Index",
        "Last backup snapshot",
        "Recovery codes",
    ] {
        assert!(
            rows.iter().any(|(l, _)| l == label),
            "{label} সারি নেই: {rows:?}"
        );
    }
    // Cache: নামানো, hash মিলিয়ে আবার ব্যবহার, নষ্ট হলে মেরামত,
    // সীমা আর মোছা।
    let dir = std::env::temp_dir().join(format!("td-cache-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    engine.cache_dir = Some(dir.clone());
    engine.settings.cache_limit_mb = 1;
    let path = engine.download_to_cache(file_id, NOW).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"cache me please");
    assert!(engine.cache_used_bytes() > 0);
    std::fs::write(&path, b"corrupt").unwrap();
    let path = engine.download_to_cache(file_id, NOW).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"cache me please");
    assert!(engine.clear_cache().unwrap() > 0);
    assert_eq!(engine.cache_used_bytes(), 0);
    // Auto sync: নতুন file ওঠে, বদলানো file নতুন version,
    // একই file আবার নয়, লুকানো বাদ, ভিতরের folder ও sync
    // হয় (F10) drive এ একই নামের folder বানিয়ে।
    let sync_dir = std::env::temp_dir().join(format!("td-sync-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sync_dir);
    std::fs::create_dir_all(sync_dir.join("inner").join("deep")).unwrap();
    std::fs::create_dir_all(sync_dir.join(".hidden-dir")).unwrap();
    std::fs::write(sync_dir.join("a.txt"), b"alpha").unwrap();
    std::fs::write(sync_dir.join("b.txt"), b"beta").unwrap();
    std::fs::write(sync_dir.join(".hidden"), b"no").unwrap();
    std::fs::write(sync_dir.join("inner").join("c.txt"), b"gamma").unwrap();
    std::fs::write(sync_dir.join("inner").join("deep").join("d.txt"), b"delta").unwrap();
    std::fs::write(sync_dir.join(".hidden-dir").join("e.txt"), b"no").unwrap();
    engine.settings.sync_folder = Some(sync_dir.to_string_lossy().to_string());
    engine.settings.sync_enabled = true;
    assert_eq!(engine.auto_sync_once(NOW).unwrap(), 4);
    engine.run_queue(NOW).unwrap();
    assert_eq!(engine.index.files.len(), 5);
    let inner_id = engine
        .index
        .folders
        .values()
        .find(|f| f.name == "inner")
        .unwrap()
        .id;
    let c_file = engine
        .index
        .files
        .values()
        .find(|f| f.name == "c.txt")
        .unwrap();
    assert_eq!(c_file.folder, inner_id);
    let c_id = c_file.id;
    assert_eq!(engine.download_file(c_id, NOW).unwrap(), b"gamma");
    assert!(engine.index.files.values().any(|f| f.name == "d.txt"));
    assert!(!engine.index.files.values().any(|f| f.name == "e.txt"));
    // দ্বিতীয় sync এ subfolder আবার বানানো বা file আবার ওঠা নয়।
    assert_eq!(engine.auto_sync_once(NOW).unwrap(), 0);
    assert_eq!(
        engine
            .index
            .folders
            .values()
            .filter(|f| f.name == "inner")
            .count(),
        1
    );
    // Subfolder এর file বদলালে সেটাও নতুন version হিসেবে ওঠে।
    std::fs::write(sync_dir.join("inner").join("c.txt"), b"gamma changed").unwrap();
    assert_eq!(engine.auto_sync_once(NOW).unwrap(), 1);
    engine.run_queue(NOW).unwrap();
    assert_eq!(engine.download_file(c_id, NOW).unwrap(), b"gamma changed");
    std::fs::write(sync_dir.join("a.txt"), b"alpha changed").unwrap();
    assert_eq!(engine.auto_sync_once(NOW).unwrap(), 1);
    engine.run_queue(NOW).unwrap();
    let a_id = engine
        .index
        .files
        .values()
        .find(|f| f.name == "a.txt")
        .unwrap()
        .id;
    assert_eq!(engine.download_file(a_id, NOW).unwrap(), b"alpha changed");
    // a.txt আর inner/c.txt, দুটোরই আগের version আছে।
    assert_eq!(engine.version_rows().len(), 2);
    // Settings এ sync folder টিকে থাকে।
    let decoded = Settings::decode(&engine.settings.encode());
    assert_eq!(decoded.sync_folder, engine.settings.sync_folder);
    assert!(decoded.sync_enabled);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&sync_dir);
}

// ------------------------------------------------------------------
// Channel logo আর default নাম
// ------------------------------------------------------------------

#[test]
fn new_channel_gets_default_name_and_logo() {
    let server = MockServer::new();
    let mut engine = login(&server, "+8801000000001", "12345", Some("hunter2"));
    let channel = engine.create_channel(DEFAULT_CHANNEL_NAME).unwrap();
    assert_eq!(channel.title, "Tele Stash Cloud");
    assert!(engine.channel_photo_error.is_none());
    let server = server.borrow();
    let stored = server.channels.iter().find(|c| c.id == channel.id).unwrap();
    assert_eq!(stored.title, "Tele Stash Cloud");
    assert_eq!(stored.photo.as_deref(), Some(CHANNEL_LOGO_PNG));
    assert!(CHANNEL_LOGO_PNG.starts_with(b"\x89PNG"));
}

#[test]
fn existing_channel_logo_only_when_user_says_yes() {
    let (server, _owner, _codes, channel) = setup_owner();
    // No পথ: existing বেছে logo না বসালে নিজের ছবিই থাকে।
    // setup_owner নতুন channel বানিয়েছিল বলে logo আছে, সেটা
    // সরিয়ে পুরনো ছবির অবস্থা বানানো হলো।
    server.borrow_mut().channels[0].photo = Some(b"old-photo".to_vec());
    let mut engine = login(&server, "+8801000000001", "12345", Some("hunter2"));
    let channels = engine.list_channels().unwrap();
    assert_eq!(channels.len(), 1);
    assert!(engine.choose_channel_at(0).unwrap());
    assert_eq!(
        server.borrow().channels[0].photo.as_deref(),
        Some(b"old-photo".as_slice())
    );
    // Yes পথ: apply করলেই logo বসে।
    engine.apply_channel_logo().unwrap();
    assert_eq!(
        server.borrow().channels[0].photo.as_deref(),
        Some(CHANNEL_LOGO_PNG)
    );
    assert_eq!(engine.channel.as_ref().unwrap().id, channel.id);
}
