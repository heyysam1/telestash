#![cfg_attr(windows, windows_subsystem = "windows")]

//! Tele Stash মূল app।
//!
//! UI (Slint, 440x640, dark/light, software renderer) engine এর
//! সাথে জোড়া: বোতাম engine এর আসল কাজে যায়, পর্দার সংখ্যা
//! engine এর আসল হিসাব থেকে আসে, dummy data নেই। api_id/api_hash
//! release build এ compile-time environment থেকে বসে (CI secret),
//! secret code বা repository তে থাকে না। Runtime environment বা
//! config file দিয়ে সেটা বদলানো যায়। কোনোটাই না থাকলে app
//! খোলে কিন্তু login এ পরিষ্কার error দেখায়, ভুয়া সাফল্য নয়।

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, TryLockError};

use slint::ComponentHandle;
use td_app::engine::{
    ensure_state_dir, format_bytes, now_unix, state_dir, sync_dir, AdminPreset, AdminRef,
    ChannelRef, ChannelTransport, Engine, EngineError, KeyringSessionStore, LoginStep, QueueStep,
    Result, ScannedMessage, Settings, SetupState, UnavailableTransport,
};
use td_app::telegram::{GrammersTransport, RateLimits, TelegramConfig};
use td_core::activity::ActivityFilter;
use td_core::devices::DeviceState;

slint::include_modules!();

enum AppTransport {
    Real(Box<GrammersTransport>),
    Unavailable(UnavailableTransport),
}

macro_rules! delegate {
    ($self:expr, $method:ident($($arg:expr),*)) => {
        match $self {
            AppTransport::Real(t) => t.$method($($arg),*),
            AppTransport::Unavailable(t) => t.$method($($arg),*),
        }
    };
}

impl ChannelTransport for AppTransport {
    fn is_authorized(&mut self) -> Result<bool> {
        delegate!(self, is_authorized())
    }
    fn request_code(&mut self, phone: &str) -> Result<LoginStep> {
        delegate!(self, request_code(phone))
    }
    fn submit_code(&mut self, code: &str) -> Result<LoginStep> {
        delegate!(self, submit_code(code))
    }
    fn submit_password(&mut self, password: &str) -> Result<LoginStep> {
        delegate!(self, submit_password(password))
    }
    fn sign_out(&mut self) -> Result<()> {
        delegate!(self, sign_out())
    }
    fn shutdown(&mut self) -> Result<()> {
        delegate!(self, shutdown())
    }
    fn create_private_channel(&mut self, title: &str) -> Result<ChannelRef> {
        delegate!(self, create_private_channel(title))
    }
    fn list_channels(&mut self) -> Result<Vec<ChannelRef>> {
        delegate!(self, list_channels())
    }
    fn set_channel_photo(&mut self, c: i64, photo_png: &[u8]) -> Result<()> {
        delegate!(self, set_channel_photo(c, photo_png))
    }
    fn delete_channel(&mut self, c: i64) -> Result<()> {
        delegate!(self, delete_channel(c))
    }
    fn upload_part(&mut self, c: i64, n: &str, b: &[u8], cap: &str) -> Result<i64> {
        delegate!(self, upload_part(c, n, b, cap))
    }
    fn upload_part_file(
        &mut self,
        c: i64,
        n: &str,
        path: &std::path::Path,
        cap: &str,
    ) -> Result<i64> {
        delegate!(self, upload_part_file(c, n, path, cap))
    }
    fn download_part_to_writer(
        &mut self,
        c: i64,
        m: i64,
        w: &mut dyn std::io::Write,
    ) -> Result<u64> {
        delegate!(self, download_part_to_writer(c, m, w))
    }
    fn download_part(&mut self, c: i64, m: i64) -> Result<Vec<u8>> {
        delegate!(self, download_part(c, m))
    }
    fn post_record(&mut self, c: i64, k: &str, b: &[u8]) -> Result<i64> {
        delegate!(self, post_record(c, k, b))
    }
    fn scan_channel(&mut self, c: i64) -> Result<Vec<ScannedMessage>> {
        delegate!(self, scan_channel(c))
    }
    fn list_admins(&mut self, c: i64) -> Result<Vec<AdminRef>> {
        delegate!(self, list_admins(c))
    }
    fn add_admin(&mut self, c: i64, u: &str, preset: AdminPreset) -> Result<()> {
        delegate!(self, add_admin(c, u, preset))
    }
    fn self_user_id(&mut self) -> Result<Option<i64>> {
        delegate!(self, self_user_id())
    }
    fn delete_messages(&mut self, c: i64, ids: &[i64]) -> Result<usize> {
        delegate!(self, delete_messages(c, ids))
    }
}

/// Release build এর Telegram app পরিচয়: compile করার সময়
/// environment থেকে বসে, CI তে GitHub secret থেকে আসে। মান
/// code, repository বা log এ কখনো লেখা হয় না। Secret ছাড়া
/// build হলে দুটোই None/খালি থাকে, তখন runtime environment
/// (TD_API_ID/TD_API_HASH) নয়তো state dir এর config.txt তে
/// api_id= আর api_hash= লাইন থেকে আসে। Runtime মান থাকলে
/// সেটাই জেতে, যাতে নিজের পরিচয় দিয়ে পরীক্ষা করা যায়।
const BUILT_IN_API_ID: Option<&str> = option_env!("TD_TELEGRAM_API_ID");
const BUILT_IN_API_HASH: Option<&str> = option_env!("TD_TELEGRAM_API_HASH");
/// Environment আর config.txt মেলানো: environment এ যা
/// আছে সেটাই থাকে, config শুধু ফাঁকা জায়গা পূরণ করে।
/// আংশিক config (শুধু একটা লাইন, বা ভুল/খালি মান) দিয়ে
/// environment এর ঠিক credential মুছে যাবে না।
fn merge_api_config(
    mut api_id: Option<i32>,
    mut api_hash: Option<String>,
    config_text: Option<&str>,
) -> (Option<i32>, Option<String>) {
    // খালি/শুধু whitespace/ভুল মান মানে মান নেই: config.txt
    // দিয়ে ফাঁকা পূরণ হবে, ভুল মান ধরে login আটকাবে না।
    api_id = api_id.filter(|id| *id > 0);
    api_hash = api_hash
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty());
    if api_id.is_none() || api_hash.is_none() {
        if let Some(text) = config_text {
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    match k.trim() {
                        "api_id" if api_id.is_none() => {
                            api_id = v.trim().parse().ok().filter(|id| *id > 0);
                        }
                        "api_hash" if api_hash.is_none() => {
                            let value = v.trim();
                            if !value.is_empty() {
                                api_hash = Some(value.to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    (api_id, api_hash)
}

/// Environment এর কাঁচা মান থেকে config ঠিক করা। Env মান
/// খালি, whitespace, বা ভুল হলে সেটা নেই ধরে config.txt
/// পড়া হয়: আগে env hash খালি string থাকলেই config পড়া
/// হতো না, ঠিক config থাকলেও app API config নেই বলত।
/// তারপরও ফাঁক থাকলে compile-time বসানো পরিচয় পূরণ করে:
/// সাধারণ user এর কাছে config.txt থাকে না, release build এর
/// পরিচয় দিয়েই login হয়। বসানো মান খালি/ভুল হলে (secret
/// ছাড়া build) সেটা নেই ধরেই এগোয়।
fn resolve_api_config(
    env_id: Option<String>,
    env_hash: Option<String>,
    built_in: (Option<&str>, Option<&str>),
    read_config: impl FnOnce() -> Option<String>,
) -> (Option<i32>, Option<String>) {
    let env_id = env_id
        .and_then(|v| v.trim().parse::<i32>().ok())
        .filter(|id| *id > 0);
    let env_hash = env_hash
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty());
    let config_text = if env_id.is_none() || env_hash.is_none() {
        read_config()
    } else {
        None
    };
    let (api_id, api_hash) = merge_api_config(env_id, env_hash, config_text.as_deref());
    let api_id = api_id.or_else(|| {
        built_in
            .0
            .and_then(|v| v.trim().parse::<i32>().ok())
            .filter(|id| *id > 0)
    });
    let api_hash = api_hash.or_else(|| {
        built_in
            .1
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
    });
    (api_id, api_hash)
}

fn load_transport(dir: &std::path::Path) -> AppTransport {
    let (api_id, api_hash) = resolve_api_config(
        std::env::var("TD_API_ID").ok(),
        std::env::var("TD_API_HASH").ok(),
        (BUILT_IN_API_ID, BUILT_IN_API_HASH),
        || std::fs::read_to_string(dir.join("config.txt")).ok(),
    );
    let (Some(api_id), Some(api_hash)) = (api_id, api_hash) else {
        return AppTransport::Unavailable(UnavailableTransport {
            reason: "API config নেই: config.txt তে api_id আর api_hash বসাতে হবে".into(),
        });
    };
    let config = TelegramConfig {
        api_id,
        api_hash,
        session_path: dir.join("session.sqlite"),
        limits: RateLimits::default(),
        proxy_url: TelegramConfig::proxy_from_env(),
    };
    match GrammersTransport::connect(config) {
        Ok(transport) => AppTransport::Real(Box::new(transport)),
        Err(e) => AppTransport::Unavailable(UnavailableTransport {
            reason: e.to_string(),
        }),
    }
}

impl AppTransport {
    fn set_rate_limits(
        &mut self,
        upload_bytes_per_sec: Option<u64>,
        download_bytes_per_sec: Option<u64>,
    ) {
        if let AppTransport::Real(t) = self {
            t.set_rate_limits(upload_bytes_per_sec, download_bytes_per_sec);
        }
    }
}

/// Autostart toggle আসল registry তে: HKCU Run, এই user এর জন্য।
/// Installer এর per-machine (HKLM) entry থাকলে HKCU তে আরেকটা
/// বসানো হয় না, নইলে logon এ app দুবার উঠত। Off করলে দুটোই
/// সরানোর চেষ্টা হয়; HKLM টা admin ছাড়া সরতে না পারলেও
/// `--autostart` দিয়ে ওঠা app settings দেখে নিজে বন্ধ হয়ে
/// যায়, তাই toggle টা তবু সত্যি থাকে।
fn set_autostart(enabled: bool) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let windir = std::env::var_os("WINDIR")
            .or_else(|| std::env::var_os("SystemRoot"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let reg = windir.join("System32").join("reg.exe");
        let run_key = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        if enabled {
            let machine_entry = std::process::Command::new(&reg)
                .args([
                    "query",
                    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "TeleStash",
                ])
                .creation_flags(0x0800_0000)
                .output()
                .map(|out| out.status.success())
                .unwrap_or(false);
            if !machine_entry {
                if let Ok(exe) = std::env::current_exe() {
                    let _ = std::process::Command::new(&reg)
                        .args([
                            "add",
                            run_key,
                            "/v",
                            "TeleStash",
                            "/t",
                            "REG_SZ",
                            "/d",
                            &format!("\"{}\" --autostart", exe.to_string_lossy()),
                            "/f",
                        ])
                        .creation_flags(0x0800_0000)
                        .output();
                }
            }
        } else {
            for key in [
                run_key,
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            ] {
                let _ = std::process::Command::new(&reg)
                    .args(["delete", key, "/v", "TeleStash", "/f"])
                    .creation_flags(0x0800_0000)
                    .output();
            }
        }
    }
    #[cfg(not(windows))]
    let _ = enabled;
}

type AppEngine = Engine<AppTransport>;

/// Engine mutex poison হলে GUI callback panic করে পুরো app
/// ভাঙবে না: আগের কাজ মাঝপথে panic করলেও guard ফিরিয়ে
/// আনা হয়, poison মুছে যায়, আর কারণটা last_error এ ওঠে
/// যাতে user জানতে পারে একটা কাজ অর্ধেক অবস্থায় ভেঙেছে।
fn lock_recover<T>(mutex: &Mutex<T>) -> (MutexGuard<'_, T>, bool) {
    match mutex.lock() {
        Ok(guard) => (guard, false),
        Err(poisoned) => {
            mutex.clear_poison();
            (poisoned.into_inner(), true)
        }
    }
}

fn note_poisoned_engine(engine: &mut AppEngine) {
    engine.last_error = Some("আগের একটা কাজ মাঝপথে ভেঙেছে, অবস্থা যাচাই করে আবার চেষ্টা করুন".into());
}

fn lock_engine(engine: &Mutex<AppEngine>) -> MutexGuard<'_, AppEngine> {
    let (mut guard, poisoned) = lock_recover(engine);
    if poisoned {
        note_poisoned_engine(&mut guard);
    }
    guard
}

/// Refresh এর try_lock: ব্যস্ত থাকলে বাদ, কিন্তু poison
/// থাকলে refresh চিরদিন বন্ধ থাকবে না, guard ফিরিয়ে আনে।
fn try_lock_engine(engine: &Mutex<AppEngine>) -> Option<MutexGuard<'_, AppEngine>> {
    match engine.try_lock() {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(poisoned)) => {
            engine.clear_poison();
            let mut guard = poisoned.into_inner();
            note_poisoned_engine(&mut guard);
            Some(guard)
        }
        Err(TryLockError::WouldBlock) => None,
    }
}
type MountBackendShared = Arc<RwLock<td_app::mount_backend::MountBackend<AppTransport>>>;
#[cfg(unix)]
enum FolderMountState {
    Live(td_mount::fuse::FolderMount, std::path::PathBuf),
    /// Unmount ব্যর্থ: mount এখনো থাকতে পারে, handle নেই।
    /// খালি slot ধরে "removed" বলা বা ওপর দিয়ে আবার mount
    /// করা যাবে না, আগে mountpoint যাচাই হবে।
    Unknown(std::path::PathBuf),
}
#[cfg(unix)]
type FolderMountSlot = Arc<Mutex<Option<FolderMountState>>>;
#[cfg(not(unix))]
type FolderMountSlot = Arc<Mutex<Option<()>>>;

#[cfg(unix)]
fn mountpoint_still_mounted(path: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // Stale FUSE mount এ stat error স্বাভাবিক: জানা না গেলে
    // mount আছে ধরেই এগোনো, "removed" ভান নয়।
    let (Ok(meta), Some(parent)) = (std::fs::metadata(path), path.parent()) else {
        return true;
    };
    std::fs::metadata(parent)
        .map(|parent_meta| parent_meta.dev() != meta.dev())
        .unwrap_or(false)
}

/// Drive যোগ/সরানো: Windows এ আসল service, Mac/Linux এ
/// ~/TeleStash folder mount। সফল হলেই settings বদলায়;
/// ব্যর্থ হলে আগের অবস্থাই থাকে, error status এ। Engine lock
/// mount/unmount এর সময় ধরা থাকে না: FUSE ডাক backend হয়ে
/// engine চাইতে পারে, lock ধরে থাকলে deadlock হতো।
#[cfg(unix)]
fn try_unmount_path(path: &std::path::Path) -> bool {
    // Bare নাম নয়: PATH এ বসানো ভুয়া helper চলবে না,
    // শুধু নির্দিষ্ট system জায়গার আসলটা।
    for (cmd, args) in [
        ("/usr/bin/fusermount3", vec!["-u"]),
        ("/bin/fusermount3", vec!["-u"]),
        ("/usr/bin/fusermount", vec!["-u"]),
        ("/bin/fusermount", vec!["-u"]),
        ("/sbin/umount", vec![]),
        ("/usr/sbin/umount", vec![]),
        ("/bin/umount", vec![]),
        ("/usr/bin/umount", vec![]),
    ] {
        let ok = std::process::Command::new(cmd)
            .args(&args)
            .arg(path)
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if ok {
            return true;
        }
    }
    !mountpoint_still_mounted(path)
}

fn apply_drive_present(
    engine: &Arc<Mutex<AppEngine>>,
    present: bool,
    mount_backend: &MountBackendShared,
    folder_mount: &FolderMountSlot,
) -> String {
    #[cfg(windows)]
    {
        let _ = (mount_backend, folder_mount);
        // Service/icon/state IO engine lock ধরে নয়: ওগুলো
        // ধীর হতে পারে, ততক্ষণ UI আর mount আটকে থাকত।
        // একসাথে দুটো drive বদল যাতে গুলিয়ে না যায়,
        // তার জন্য আলাদা lock, engine lock শুধু settings
        // পড়া/লেখার মুহূর্তে।
        static DRIVE_PRESENT_LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
        let _serial = DRIVE_PRESENT_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (letter, lock_gen) = {
            let engine = lock_engine(engine.as_ref());
            if !engine.is_unlocked() {
                return "Locked: unlock first".into();
            }
            (engine.settings.drive_letter, engine.lock_generation)
        };
        let mut svc = td_app::install::SystemServiceControl;
        let mut icon = td_app::install::SystemDriveIconControl;
        let mut store = td_app::install::SystemDriveStateStore;
        let result = if present {
            td_app::install::add_drive(&mut svc, &mut icon, &mut store, letter)
        } else {
            td_app::install::remove_drive(&mut svc, &mut icon, &mut store, letter)
        };
        match result {
            Ok(outcome) => {
                {
                    let engine = lock_engine(engine.as_ref());
                    if !engine.is_unlocked() || engine.lock_generation != lock_gen {
                        drop(engine);
                        // IO চলার মাঝে lock হয়েছে: ফলাফল
                        // commit নয়, drive আগের অবস্থায় ফেরত।
                        if present {
                            let _ = td_app::install::remove_drive(
                                &mut svc, &mut icon, &mut store, letter,
                            );
                        } else {
                            let _ =
                                td_app::install::add_drive(&mut svc, &mut icon, &mut store, letter);
                        }
                        return "Locked: drive change cancelled".into();
                    }
                }
                lock_engine(engine.as_ref()).settings.drive_enabled = present;
                match outcome.warning {
                    Some(warning) => format!(
                        "{} Logo could not be updated: {warning}",
                        if present {
                            "Drive added."
                        } else {
                            "Drive removed."
                        }
                    ),
                    None => {
                        if present {
                            "Drive added".into()
                        } else {
                            "Drive removed".into()
                        }
                    }
                }
            }
            Err(e) => e,
        }
    }
    #[cfg(unix)]
    {
        let lock_gen = {
            let engine = lock_engine(engine.as_ref());
            if !engine.is_unlocked() {
                return "Locked: unlock first".into();
            }
            engine.lock_generation
        };
        let still_unlocked = |engine: &Arc<Mutex<AppEngine>>| {
            let engine = lock_engine(engine.as_ref());
            engine.is_unlocked() && engine.lock_generation == lock_gen
        };
        if present {
            {
                // Slot lock ধরে engine lock নয়: FUSE thread
                // backend ধরে engine চায়, উল্টো ক্রমে দুটো
                // lock একে অপরের অপেক্ষায় আটকাতে পারত।
                enum SlotState {
                    Live,
                    Unknown(std::path::PathBuf),
                    Empty,
                }
                let state = {
                    let slot = folder_mount.lock().unwrap_or_else(|e| e.into_inner());
                    match &*slot {
                        Some(FolderMountState::Live(_, _)) => SlotState::Live,
                        Some(FolderMountState::Unknown(mountpoint)) => {
                            SlotState::Unknown(mountpoint.clone())
                        }
                        None => SlotState::Empty,
                    }
                };
                match state {
                    SlotState::Live => {
                        lock_engine(engine.as_ref()).settings.drive_enabled = true;
                        return "Drive added".into();
                    }
                    SlotState::Unknown(mountpoint) => {
                        if mountpoint_still_mounted(&mountpoint) {
                            lock_engine(engine.as_ref()).settings.drive_enabled = true;
                            return format!("Drive added: {}", mountpoint.display());
                        }
                        *folder_mount.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    }
                    SlotState::Empty => {}
                }
            }
            let mountpoint = td_app::mount_backend::folder_mountpoint();
            match td_app::mount_backend::mount_folder(mount_backend, &mountpoint) {
                Ok(session) => {
                    if !still_unlocked(engine) {
                        let _ = session.umount_and_join();
                        return "Locked: drive change cancelled".into();
                    }
                    *folder_mount.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(FolderMountState::Live(session, mountpoint.clone()));
                    lock_engine(engine.as_ref()).settings.drive_enabled = true;
                    format!("Drive added: {}", mountpoint.display())
                }
                Err(e) => e,
            }
        } else {
            let state = folder_mount
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            match state {
                Some(FolderMountState::Live(session, mountpoint)) => {
                    if let Err(e) = session.umount_and_join() {
                        *folder_mount.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(FolderMountState::Unknown(mountpoint));
                        return format!("Drive folder unmount হয়নি: {e}");
                    }
                }
                Some(FolderMountState::Unknown(mountpoint))
                    if mountpoint_still_mounted(&mountpoint) && !try_unmount_path(&mountpoint) =>
                {
                    *folder_mount.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(FolderMountState::Unknown(mountpoint));
                    return "Drive folder এখনো mount আছে, unmount হয়নি".into();
                }
                Some(FolderMountState::Unknown(_)) => {}
                None => {}
            }
            if !still_unlocked(engine) {
                // মাঝপথে lock: drive ফিরিয়ে আনা হয় (locked
                // notice দেখাবে), settings বদলায় না।
                let mountpoint = td_app::mount_backend::folder_mountpoint();
                if let Ok(session) = td_app::mount_backend::mount_folder(mount_backend, &mountpoint)
                {
                    *folder_mount.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(FolderMountState::Live(session, mountpoint));
                }
                return "Locked: drive change cancelled".into();
            }
            lock_engine(engine.as_ref()).settings.drive_enabled = false;
            "Drive removed".into()
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (engine, present, mount_backend, folder_mount);
        "Drive is not supported on this system".into()
    }
}

/// Settings থেকে letter বদল। UI action `drive-letter-X` বা
/// submit `drive-letter` দিয়ে আসে। সফল হলেই settings এর
/// letter বদলায়; ব্যর্থ হলে পুরনোটাই থাকে। Service থামানো/
/// চালানো আর registry IO engine lock ধরে নয়: পুরনো মান
/// lock এর ভিতরে পড়ে, IO বাইরে, ফলাফল আবার lock এর
/// ভিতরে বসে, নইলে service restart এর পুরো সময় UI আর
/// mount আটকে থাকত।
fn apply_letter_change(engine: &Arc<Mutex<AppEngine>>, input: &str) -> String {
    let new = match td_app::install::parse_drive_letter_input(input) {
        Ok(letter) => letter,
        Err(e) => return e,
    };
    let (old, drive_enabled, lock_gen) = {
        let engine = lock_engine(engine.as_ref());
        if !engine.is_unlocked() {
            return "Locked: unlock first".into();
        }
        (
            engine.settings.drive_letter,
            engine.settings.drive_enabled,
            engine.lock_generation,
        )
    };
    let mut svc = td_app::install::SystemServiceControl;
    let mut icon = td_app::install::SystemDriveIconControl;
    let mut store = td_app::install::SystemDriveStateStore;
    let probe = td_app::install::SystemLetterProbe;
    match td_app::install::change_drive_letter(
        &mut svc,
        &mut icon,
        &mut store,
        &probe,
        old,
        new,
        drive_enabled,
    ) {
        Ok(outcome) => {
            {
                let engine = lock_engine(engine.as_ref());
                if !engine.is_unlocked() || engine.lock_generation != lock_gen {
                    drop(engine);
                    let _ = td_app::install::change_drive_letter(
                        &mut svc,
                        &mut icon,
                        &mut store,
                        &probe,
                        outcome.letter,
                        old,
                        drive_enabled,
                    );
                    return "Locked: drive letter change cancelled".into();
                }
            }
            lock_engine(engine.as_ref()).settings.drive_letter = outcome.letter;
            match outcome.warning {
                Some(warning) => format!(
                    "Drive moved to {}:. Logo could not be updated: {warning}",
                    outcome.letter
                ),
                None => format!("Drive letter changed to {}:", outcome.letter),
            }
        }
        Err(e) => e,
    }
}

/// Avatar circle এর initials: নামের প্রথম দুই শব্দের প্রথম
/// অক্ষর, এক শব্দ হলে প্রথম দুই অক্ষর। নাম না থাকলে "?"
/// যাতে circle ফাঁকা না থাকে।
fn account_initials(name: Option<&str>) -> String {
    let words: Vec<&str> = name
        .unwrap_or("")
        .split_whitespace()
        .filter(|w| w.chars().any(|c| c.is_alphanumeric()))
        .collect();
    let mut initials = String::new();
    if words.len() >= 2 {
        for word in &words[..2] {
            if let Some(c) = word.chars().find(|c| c.is_alphanumeric()) {
                initials.extend(c.to_uppercase());
            }
        }
    } else if let Some(word) = words.first() {
        for c in word.chars().filter(|c| c.is_alphanumeric()).take(2) {
            initials.extend(c.to_uppercase());
        }
    }
    if initials.is_empty() {
        "?".to_string()
    } else {
        initials
    }
}

/// Last sync শুধু "Synced" বললে কত পুরনো বোঝা যায় না।
/// আসল শেষ সফল channel sync থেকে বয়স দেখানো হয়।
fn last_sync_text(last_sync_unix: Option<i64>, now_unix: i64) -> String {
    let Some(last_sync_unix) = last_sync_unix else {
        return "Never".to_string();
    };
    let age = now_unix.saturating_sub(last_sync_unix).max(0);
    if age < 60 {
        "Just now".to_string()
    } else if age < 60 * 60 {
        format!("{} min ago", age / 60)
    } else if age < 24 * 60 * 60 {
        format!("{} h ago", age / (60 * 60))
    } else {
        let days = age / (24 * 60 * 60);
        if days == 1 {
            "1 day ago".to_string()
        } else {
            format!("{days} days ago")
        }
    }
}

/// Lock অবস্থায় পর্দায় থাকা সংবেদনশীল লেখা মোছা। Engine
/// lock না পেলেও চলবে: timeout callback এ try_lock ব্যর্থ
/// হলে পুরনো passphrase/codes/নাম পর্দায় থেকে যেত।
fn blank_sensitive(window: &MainWindow) {
    window.set_passphrase_text("Not set".into());
    window.set_codes_text("".into());
    window.set_codes_status("Codes are locked".into());
    window.set_activity_text("No files yet".into());
    window.set_done_text("Nothing done yet".into());
    window.set_queue_text("Nothing uploading".into());
    window.set_channel_text("No channel selected".into());
    window.set_account_name("Not signed in".into());
    window.set_account_initials("?".into());
    window.set_devices(slint::ModelRc::new(
        slint::VecModel::<slint::SharedString>::from(Vec::new()),
    ));
    window.set_devices_count("0".into());
    window.set_device_detail("".into());
    window.set_admins_text("No admins loaded yet".into());
    window.set_heat_levels(slint::ModelRc::new(
        slint::VecModel::<i32>::from(Vec::new()),
    ));
    window.set_heat_totals("0 B up \u{b7} 0 B down".into());
    window.set_heat_busiest("\u{2014}".into());
    window.set_heat_selected("No day selected".into());
    window.set_trash_items(slint::ModelRc::new(
        slint::VecModel::<slint::SharedString>::from(Vec::new()),
    ));
    window.set_version_items(slint::ModelRc::new(
        slint::VecModel::<slint::SharedString>::from(Vec::new()),
    ));
    window.set_sync_text("No folder chosen".into());
    window.set_sync_input("".into());
    window.set_lock_input("".into());
    window.set_setup_input("".into());
    window.set_codes_input("".into());
    window.set_reset_input("".into());
    window.set_change_old_input("".into());
    window.set_change_new_input("".into());
    window.set_admin_input("".into());
    window.set_report_input("".into());
    window.set_channels(slint::ModelRc::new(
        slint::VecModel::<slint::SharedString>::from(Vec::new()),
    ));
}

fn refresh(window: &MainWindow, engine: &AppEngine, status: &str) {
    let now = now_unix();
    let stats = engine.stats(now);
    window.set_storage_text(format_bytes(stats.total_stored_bytes).into());
    window.set_uploaded_text(format_bytes(stats.uploaded_this_month).into());
    window.set_downloaded_text(format_bytes(stats.downloaded_this_month).into());
    window.set_folders_text(stats.folder_count.to_string().into());
    window.set_files_text(stats.file_count.to_string().into());
    window.set_trash_text(format_bytes(stats.trash_bytes).into());
    window.set_last_sync_text(last_sync_text(stats.last_sync_unix, now).into());
    let active = engine.active_job();
    window.set_uploading(active.is_some());
    if let Some((name, percent)) = &active {
        window.set_activity_text(format!("{name} — {percent}%").into());
        window.set_progress(*percent as f32 / 100.0);
        window.set_queue_text(engine.queue_summary().into());
    } else {
        let recent = engine.recent_files(3);
        window.set_activity_text(
            if recent.is_empty() {
                "No files yet".to_string()
            } else {
                recent.join("\n")
            }
            .into(),
        );
        window.set_progress(0.0);
        window.set_queue_text(
            if engine.queue.jobs.is_empty() {
                "Nothing uploading".to_string()
            } else {
                engine.queue_summary()
            }
            .into(),
        );
    }
    let done = engine.queue.recently_done(5);
    window.set_done_text(
        if done.is_empty() {
            "Nothing done yet".to_string()
        } else {
            done.iter()
                .map(|j| j.name.clone())
                .collect::<Vec<_>>()
                .join("\n")
        }
        .into(),
    );
    window.set_channel_text(
        engine
            .channel
            .as_ref()
            .map(|c| c.title.clone())
            .unwrap_or_else(|| "No channel selected".to_string())
            .into(),
    );
    window.set_drive_on(engine.settings.drive_enabled && engine.is_unlocked());
    window.set_drive_present(engine.settings.drive_enabled);
    window.set_account_name(
        engine
            .account_name
            .clone()
            .unwrap_or_else(|| "Not signed in".to_string())
            .into(),
    );
    window.set_account_initials(account_initials(engine.account_name.as_deref()).into());
    window.set_needs_passphrase_reset(engine.needs_passphrase_reset());
    window.set_passphrase_text(
        engine
            .reveal_passphrase()
            .unwrap_or("Not set")
            .to_string()
            .into(),
    );
    let codes = engine.pending_codes();
    if !codes.is_empty() {
        window.set_codes_text(
            codes
                .iter()
                .enumerate()
                .map(|(i, c)| format!("{}. {c}", i + 1))
                .collect::<Vec<_>>()
                .join("\n")
                .into(),
        );
        window.set_codes_status("Write these on paper".into());
    } else {
        let status_list = engine.recovery_status();
        if status_list.is_empty() {
            window.set_codes_text("".into());
            window.set_codes_status("Codes are locked".into());
        } else {
            window.set_codes_text(
                status_list
                    .iter()
                    .enumerate()
                    .map(|(i, used)| {
                        format!(
                            "{}. ••••• ••••• ••••• ••••• •••••{}",
                            i + 1,
                            if *used { "  Used" } else { "" }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
                    .into(),
            );
            window.set_codes_status(
                format!("{} codes left", status_list.iter().filter(|u| !**u).count()).into(),
            );
        }
    }
    window.set_channels(slint::ModelRc::new(slint::VecModel::from(
        engine
            .available_channels
            .iter()
            .map(|c| slint::SharedString::from(c.title.as_str()))
            .collect::<Vec<_>>(),
    )));
    window.set_devices(slint::ModelRc::new(slint::VecModel::from(
        engine
            .device_rows()
            .iter()
            .map(|d| slint::SharedString::from(d.as_str()))
            .collect::<Vec<_>>(),
    )));
    window.set_devices_count(engine.devices.devices.len().to_string().into());
    window.set_device_detail(engine.selected_device_text().into());
    window.set_journal_gap(engine.journal_gap_pending());
    window.set_anchor_repair(engine.known_head_repair_pending());
    let selected = engine
        .selected_device
        .and_then(|id| engine.devices.devices.get(&id));
    window.set_device_read_only(selected.map(|d| d.read_only).unwrap_or(false));
    window.set_device_paused(
        selected
            .map(|d| d.state == DeviceState::Paused)
            .unwrap_or(false),
    );
    let (total_up, total_down, month, last_active, up_limit, down_limit, monthly_limit) =
        engine.selected_device_stats();
    window.set_device_total_up(total_up.into());
    window.set_device_total_down(total_down.into());
    window.set_device_month(month.into());
    window.set_device_last_active(last_active.into());
    window.set_device_upload_limit(up_limit.into());
    window.set_device_download_limit(down_limit.into());
    window.set_device_monthly_limit(monthly_limit.into());
    window.set_admins_text(
        if engine.admins.is_empty() {
            "No admins loaded yet".to_string()
        } else {
            engine
                .admins
                .iter()
                .map(|a| {
                    format!(
                        "{} ({}){} — post {} · delete {} · add admins {}",
                        a.name,
                        a.username.as_deref().unwrap_or("no username"),
                        if a.creator { " · creator" } else { "" },
                        if a.can_post { "yes" } else { "no" },
                        if a.can_delete { "yes" } else { "no" },
                        if a.can_add_admins { "yes" } else { "no" },
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
        .into(),
    );
    let (month, levels, totals, busiest, selected_day, selected_num) = engine.heatmap(now);
    window.set_heat_month(month.into());
    window.set_heat_levels(slint::ModelRc::new(slint::VecModel::from(levels)));
    window.set_heat_totals(totals.into());
    window.set_heat_busiest(busiest.into());
    window.set_heat_selected(selected_day.into());
    window.set_heat_selected_day(selected_num);
    window.set_heat_filter(match engine.activity_filter {
        ActivityFilter::All => 0,
        ActivityFilter::Uploads => 1,
        ActivityFilter::Downloads => 2,
    });
    let status_owned;
    let status =
        if status.is_empty() && (engine.session_error.is_some() || engine.last_error.is_some()) {
            status_owned = [&engine.session_error, &engine.last_error]
                .into_iter()
                .filter_map(|e| e.as_deref())
                .collect::<Vec<_>>()
                .join("; ");
            &status_owned
        } else if engine.session_error.is_some() || engine.last_error.is_some() {
            // সফল বার্তা session/refresh ব্যর্থতা ঢেকে দেবে না।
            let extra = [&engine.session_error, &engine.last_error]
                .into_iter()
                .filter_map(|e| e.as_deref())
                .collect::<Vec<_>>()
                .join("; ");
            status_owned = format!("{status} ({extra})");
            &status_owned
        } else {
            status
        };
    window.set_status_text(status.into());
    window.set_dark_mode(engine.settings.dark);
    window.set_drive_letter_text(format!("{}:", engine.settings.drive_letter).into());
    window.set_autostart(engine.settings.autostart);
    window.set_cache_text(
        format!(
            "{} / {} MB",
            format_bytes(engine.cache_used_bytes()),
            engine.settings.cache_limit_mb
        )
        .into(),
    );
    window.set_trash_items(slint::ModelRc::new(slint::VecModel::from(
        engine
            .trash_rows(now)
            .iter()
            .map(|(_, name, days)| {
                slint::SharedString::from(format!("{name} · {days} days left").as_str())
            })
            .collect::<Vec<_>>(),
    )));
    window.set_version_items(slint::ModelRc::new(slint::VecModel::from(
        engine
            .version_rows()
            .iter()
            .map(|(_, _, label)| slint::SharedString::from(label.as_str()))
            .collect::<Vec<_>>(),
    )));
    window.set_sync_text(
        engine
            .settings
            .sync_folder
            .clone()
            .unwrap_or_else(|| "No folder chosen".to_string())
            .into(),
    );
    window.set_sync_enabled(engine.settings.sync_enabled);
    if let Some(folder) = &engine.settings.sync_folder {
        window.set_sync_input(folder.clone().into());
    }
    window.set_speed_text(
        match engine.settings.upload_limit_kib_per_sec {
            None => "No limit".to_string(),
            Some(kib_per_sec) => format!("{kib_per_sec} KB/s"),
        }
        .into(),
    );
    window.set_lock_text(
        if engine.settings.lock_timeout_min == 0 {
            "Never".to_string()
        } else {
            format!("{} min", engine.settings.lock_timeout_min)
        }
        .into(),
    );
    // Setup ধাপ অনুযায়ী একই ঘরের লেখা।
    let (heading, sub, label, placeholder, button, hint, secret) = match &engine.state {
        SetupState::NeedsLogin => (
            "Welcome",
            "Sign in with your Telegram account.",
            "PHONE NUMBER",
            "Phone number",
            "Continue",
            "We will send a code to Telegram.",
            false,
        ),
        SetupState::NeedsCode => (
            "Enter the code",
            "Telegram sent a code to your account.",
            "CODE",
            "Login code",
            "Continue",
            "Check your Telegram app.",
            false,
        ),
        SetupState::NeedsPassword => (
            "Two-step verification",
            "Your account has a password.",
            "PASSWORD",
            "Telegram password",
            "Continue",
            "",
            true,
        ),
        SetupState::NeedsPassphrase { existing: true } => (
            "Unlock your drive",
            "Enter the passphrase for this channel.",
            "PASSPHRASE",
            "Passphrase",
            "Unlock",
            "Wrong passphrase will not harm your data.",
            true,
        ),
        SetupState::NeedsPassphrase { existing: false } => (
            "Set a passphrase",
            "Files are encrypted with a key only this passphrase opens.",
            "PASSPHRASE",
            "Five to seven words",
            "Create drive",
            "You will also get recovery codes to write on paper.",
            true,
        ),
        _ => ("Welcome", "", "", "", "Continue", "", false),
    };
    window.set_setup_heading(heading.into());
    window.set_setup_subheading(sub.into());
    window.set_setup_field_label(label.into());
    window.set_setup_placeholder(placeholder.into());
    window.set_setup_button(button.into());
    window.set_setup_hint(if status.is_empty() { hint } else { status }.into());
    window.set_setup_secret(secret);
    if !engine.is_unlocked() && engine.state != SetupState::ShowingRecoveryCodes {
        blank_sensitive(window);
    }
}

fn page_for_state(state: &SetupState) -> &'static str {
    match state {
        SetupState::NeedsLogin | SetupState::NeedsCode | SetupState::NeedsPassword => "setup-login",
        SetupState::NeedsChannel => "setup-channel",
        SetupState::NeedsPassphrase { .. } => "setup-login",
        SetupState::ShowingRecoveryCodes => "setup-codes",
        SetupState::Locked => "lock",
        SetupState::Ready => "main",
    }
}

/// Tray থেকে Settings: শুধু unlock (Ready) অবস্থায় settings
/// পাতা, নইলে state অনুযায়ী lock/setup পাতা। Locked অবস্থায়
/// সরাসরি settings খুললে lock timeout বন্ধ, sync folder,
/// drive letter, remove drive জাতীয় বদল passphrase ছাড়াই
/// করা যেত, lock টাই অর্থহীন হয়ে যেত।
fn tray_settings_page(state: &SetupState) -> &'static str {
    if *state == SetupState::Ready {
        "settings"
    } else {
        page_for_state(state)
    }
}

/// Settings/main পাতার যেসব action unlock ছাড়া চলবে না।
/// পাতা আটকানোই যথেষ্ট নয়, action handler নিজেও যাচাই
/// করে: কোনো পথে পাতা খুলে গেলেও বদল হবে না।
/// `download-codes` setup এর code দেখানোর ধাপেও থাকে,
/// সেটা আলাদা করে ছাড় পায়।
fn action_requires_unlock(action: &str) -> bool {
    matches!(
        action,
        "drive-on"
            | "drive-off"
            | "remove-drive"
            | "add-drive"
            | "remove-drive-ask"
            | "sync-now"
            | "sync-on"
            | "sync-off"
            | "theme-dark"
            | "theme-light"
            | "autostart-on"
            | "autostart-off"
            | "cycle-lock-timeout"
            | "cycle-upload-speed"
            | "clear-cache"
            | "add-code"
            | "log-out"
            | "switch-account"
            | "view-log"
            | "health-check"
            | "repair-journal-gap"
            | "device-reset-identity"
            | "refresh-admins"
    ) || action.starts_with("drive-letter-")
        || action.starts_with("device-")
        || action.starts_with("trash-")
        || action.starts_with("version-")
}

/// Submit ধরনের মধ্যে যেগুলো unlock ছাড়া চলবে না।
fn submit_requires_unlock(kind: &str) -> bool {
    matches!(
        kind,
        "sync-folder" | "drive-letter" | "change-passphrase" | "add-admin-post" | "add-admin-full"
    )
}

/// Upload পেছনের thread এ ধাপে ধাপে। প্রতিটা ধাপের পর lock ছেড়ে
/// UI কে refresh এর সুযোগ দেয়, তাই window আটকায় না।
/// একটা প্রস্তুত part পাঠানো আর ফলাফল বসানো। পাঠানোর সময়
/// engine lock ধরা থাকে না, শুধু transport lock; commit এর
/// সময় আবার engine lock, সেখানে session/drive পরিচয়
/// মিললেই কেবল ঠিকানা বসে। ফেরত: আরও কাজ বাকি কিনা।
fn upload_and_commit(
    engine: &Arc<Mutex<AppEngine>>,
    dir: &std::path::Path,
    upload: td_app::engine::PreparedUpload,
) -> bool {
    let transport = lock_engine(engine.as_ref()).transport_handle();
    let result = {
        let mut transport = transport.lock().unwrap_or_else(|e| e.into_inner());
        transport.upload_part_file(
            upload.channel_id,
            &upload.opaque_name,
            &upload.path,
            &upload.caption,
        )
    };
    let mut engine = lock_engine(engine.as_ref());
    match engine.commit_upload(&upload, result, now_unix()) {
        Ok(more) => {
            let _ = engine.save_local_state(dir);
            more
        }
        Err(_) => false,
    }
}

/// Upload worker এর একটাই thread, কিন্তু flush এর wake
/// হারানো যাবে না: worker শেষ ধাপে থাকা অবস্থায় flush
/// এলে শুধু "আগেই চলছে" বলে ফিরলে job টা পরের মিনিটের
/// tick পর্যন্ত বসে থাকত। তাই চলা অবস্থায় wake এলে
/// চিহ্ন থাকে, worker থামার আগে চিহ্ন দেখে আরেক পাক
/// ঘুরে queue আবার দেখে।
#[derive(Default)]
struct UploadWorkerGate {
    state: Mutex<(bool, bool)>, // (running, wake_pending)
}

impl UploadWorkerGate {
    fn new() -> Self {
        Self::default()
    }

    /// Worker শুরু করা যাবে কিনা। আগেই চললে wake চিহ্ন
    /// রেখে false, চলমান worker ই থামার আগে আবার দেখবে।
    fn try_start(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.0 {
            state.1 = true;
            false
        } else {
            state.0 = true;
            state.1 = false;
            true
        }
    }

    /// কাজ শেষ: wake চিহ্ন থাকলে true, worker আরেক পাক
    /// ঘুরবে (running থাকে)। না থাকলে running ছেড়ে false।
    fn finish(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.1 {
            state.1 = false;
            true
        } else {
            state.0 = false;
            false
        }
    }

    /// Revoke/lock এ worker একেবারে থামবে, জমা wake নয়।
    fn abort(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *state = (false, false);
    }
}

/// Upload ধাপে panic হলে worker thread মরে, কিন্তু gate
/// running অবস্থায় আটকে থাকলে আর কখনো upload শুরু হতো
/// না। Panic unwind এ guard gate ছেড়ে দেয় আর কারণটা
/// last_error এ তোলে; স্বাভাবিক শেষে কিছু করে না, তাই
/// flush wake হারানোর পথও খোলে না।
struct UploadWorkerPanicGuard {
    gate: Arc<UploadWorkerGate>,
    engine: Arc<Mutex<AppEngine>>,
}

impl Drop for UploadWorkerPanicGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.gate.abort();
            lock_engine(self.engine.as_ref()).last_error =
                Some("upload মাঝপথে ভেঙেছে, আবার চেষ্টা করা হবে".into());
        }
    }
}

/// হাতে sync এর thread panic করলেও sync_running চিরদিন
/// true আটকে থাকবে না, পরের Sync now আবার চলবে।
struct SyncRunningPanicGuard(Arc<AtomicBool>);

impl Drop for SyncRunningPanicGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.store(false, Ordering::SeqCst);
        }
    }
}

/// Background channel sync ব্যর্থ হলে কারণটা last_error এ:
/// চুপচাপ গিলে ফেললে revoke/block এর খবর পুরনো থেকে যেত
/// আর user জানতই না sync হচ্ছে না। Prefix আলাদা, যাতে
/// auto-sync সফল হলেই এই error মুছে না যায়।
fn note_channel_sync_error<T: ChannelTransport>(
    engine: &mut Engine<T>,
    error: &dyn std::fmt::Display,
) {
    engine.last_error = Some(format!("channel sync এ সমস্যা: {error}"));
}

/// সফল channel sync এর পর আগের channel sync error আর
/// থাকে না, নইলে সেরে গেলেও UI তে ভুল সতর্কতা ঝুলত।
fn clear_channel_sync_error<T: ChannelTransport>(engine: &mut Engine<T>) {
    if engine
        .last_error
        .as_deref()
        .is_some_and(|error| error.starts_with("channel sync এ সমস্যা:"))
    {
        engine.last_error = None;
    }
}

fn spawn_upload_worker(
    engine: &Arc<Mutex<AppEngine>>,
    dir: &std::path::Path,
    weak: slint::Weak<MainWindow>,
    running: &Arc<UploadWorkerGate>,
) {
    if !running.try_start() {
        return;
    }
    let engine = engine.clone();
    let dir = dir.to_path_buf();
    let running = running.clone();
    std::thread::spawn(move || {
        let _panic_guard = UploadWorkerPanicGuard {
            gate: running.clone(),
            engine: engine.clone(),
        };
        // Worker শুরুর আগে অন্য device এর বদল আর auto sync folder
        // দেখে নেওয়া। Block/revoke হয়ে থাকলে sync lock করে দেবে।
        // Channel scan (network) engine lock ধরে নয়: scan
        // চলার সময় UI আর Explorer আটকাবে না। Metered
        // connection এ sync scan ও নয়, শুধু upload থামানো
        // যথেষ্ট নয়।
        let mut sync_ok = true;
        let scan = {
            let mut engine = lock_engine(engine.as_ref());
            if engine.is_unlocked() && !engine.queue.metered_pause {
                match engine.begin_channel_sync() {
                    Ok(scan) => Some(scan),
                    Err(e) => {
                        note_channel_sync_error(&mut engine, &e);
                        sync_ok = false;
                        None
                    }
                }
            } else {
                None
            }
        };
        if let Some(scan) = scan {
            let scanned = scan.scan();
            let engine_arc = engine.clone();
            let mut engine = lock_engine(engine.as_ref());
            match scanned {
                Ok(messages) => match engine.finish_channel_sync(&scan, messages) {
                    Ok(_) => clear_channel_sync_error(&mut engine),
                    Err(e) => {
                        note_channel_sync_error(&mut engine, &e);
                        sync_ok = false;
                    }
                },
                Err(e) => {
                    note_channel_sync_error(&mut engine, &e);
                    sync_ok = false;
                }
            }
            if !engine.is_unlocked() {
                // Remote revoke/block: staged plaintext
                // পড়ে থাকবে না।
                drop(engine);
                if let Some(message) = cleanup_failure(&dir, Ok(()), clear_plaintext(&dir)) {
                    lock_engine(engine_arc.as_ref()).last_error = Some(message);
                }
                running.abort();
                return;
            }
            let should_sync = sync_ok && engine.is_unlocked() && !engine.queue.metered_pause;
            drop(engine);
            if should_sync {
                // Hash/encrypt engine lock ছেড়ে, UI আটকাবে না।
                let _ = AppEngine::auto_sync_once_shared(&engine_arc, now_unix());
            }
            let _ = lock_engine(engine_arc.as_ref()).save_local_state(&dir);
        }
        if !sync_ok {
            // Channel sync ব্যর্থ: অন্য device এর revoke/block
            // অজানা থাকা অবস্থায় upload নয়। এই পাক থামে,
            // timer এক মিনিটের মধ্যে আবার worker তুলবে, তখন
            // sync আবার চেষ্টা হবে। Error UI তে দেখানো হয়।
            let weak2 = weak.clone();
            let engine2 = engine.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(window) = weak2.upgrade() {
                    if let Some(engine) = try_lock_engine(engine2.as_ref()) {
                        refresh(&window, &engine, "");
                    }
                }
            });
            running.abort();
            return;
        }
        loop {
            // Part পাঠানোর সময় engine lock ধরা থাকে না: বড়
            // part এর সময় UI আর Explorer আটকাবে না। শুধু
            // transport lock ধরা থাকে, transport দরকার এমন
            // কাজ তখন অপেক্ষা করবে।
            let more = {
                let prepared = {
                    let mut engine = lock_engine(engine.as_ref());
                    // প্রতি ধাপে save নয় (L4): save এর
                    // fsync/hash engine lock ধরে UI আটকাত।
                    // Commit আর idle এ save হয়, মাঝের
                    // অবস্থা crash এ queue/pending থেকে ফেরে।
                    engine.prepare_queue_step(now_unix()).ok()
                };
                match prepared {
                    Some(QueueStep::Idle) => {
                        let _ = lock_engine(engine.as_ref()).save_local_state(&dir);
                        false
                    }
                    Some(QueueStep::Snapshot(prepared)) => {
                        // Snapshot post engine lock ছাড়া (L4)।
                        let result = prepared.execute();
                        let mut engine = lock_engine(engine.as_ref());
                        if let Err(e) = engine.commit_snapshot(&prepared, result, now_unix()) {
                            engine.last_error = Some(format!("snapshot ওঠেনি: {e}"));
                        }
                        let _ = engine.save_local_state(&dir);
                        true
                    }
                    Some(QueueStep::Progressed) => true,
                    // Spool hash ও engine lock এর বাইরে: বড়
                    // part পড়ার সময় UI/mount আটকাবে না।
                    Some(QueueStep::CheckSpool(check)) => {
                        let verified = check.verify();
                        let step = {
                            let mut engine = lock_engine(engine.as_ref());
                            engine.finish_prepare(*check, verified, now_unix()).ok()
                        };
                        match step {
                            Some(QueueStep::Upload(upload)) => {
                                upload_and_commit(&engine, &dir, upload)
                            }
                            Some(QueueStep::Progressed) => true,
                            _ => false,
                        }
                    }
                    Some(QueueStep::Upload(upload)) => upload_and_commit(&engine, &dir, upload),
                    None => false,
                }
            };
            let weak2 = weak.clone();
            let engine2 = engine.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(window) = weak2.upgrade() {
                    if let Some(engine) = try_lock_engine(engine2.as_ref()) {
                        refresh(&window, &engine, "");
                    }
                }
            });
            if !more {
                // শেষ ধাপের মাঝে flush wake এসে থাকলে আরেক
                // পাক: নতুন job টা tick এর অপেক্ষায় থাকবে না।
                if running.finish() {
                    continue;
                }
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(30));
        }
    });
}

/// হাতে Sync now: channel scan (network) engine lock ধরে
/// নয়, UI thread এও নয়। Begin lock এর ভিতরে, scan বাইরে,
/// finish আবার lock এর ভিতরে (session বদলে গেলে পুরনো
/// scan বাতিল)। শেষে status সহ refresh আর upload worker।
fn spawn_manual_sync(
    engine: &Arc<Mutex<AppEngine>>,
    dir: &std::path::Path,
    weak: slint::Weak<MainWindow>,
    worker_running: &Arc<UploadWorkerGate>,
    sync_running: &Arc<AtomicBool>,
) -> bool {
    if sync_running.swap(true, Ordering::SeqCst) {
        return false;
    }
    let engine = engine.clone();
    let dir = dir.to_path_buf();
    let worker_running = worker_running.clone();
    let sync_running = sync_running.clone();
    std::thread::spawn(move || {
        let _panic_guard = SyncRunningPanicGuard(sync_running.clone());
        let status = {
            let scan = {
                let engine = lock_engine(engine.as_ref());
                engine.begin_channel_sync()
            };
            match scan {
                Err(e) => e.to_string(),
                Ok(scan) => match scan.scan() {
                    Err(e) => e.to_string(),
                    Ok(messages) => {
                        let engine_arc = engine.clone();
                        let mut engine = lock_engine(engine.as_ref());
                        match engine.finish_channel_sync(&scan, messages) {
                            Err(e) => {
                                let _ = engine.save_local_state(&dir);
                                e.to_string()
                            }
                            Ok(_) => {
                                // হাতে sync সফল: আগের background
                                // channel sync সতর্কতা আর থাকে না।
                                clear_channel_sync_error(&mut engine);
                                drop(engine);
                                match AppEngine::auto_sync_once_shared(&engine_arc, now_unix()) {
                                    Ok(queued) => {
                                        let mut engine = lock_engine(engine_arc.as_ref());
                                        let _ = engine.save_local_state(&dir);
                                        // Partial auto-sync error সফল
                                        // বার্তার নিচে চাপা পড়বে না।
                                        match engine
                                            .last_error
                                            .as_deref()
                                            .filter(|error| error.starts_with("sync এ সমস্যা:"))
                                        {
                                            Some(error) => format!(
                                                "Sync দেখা হয়েছে, {queued} file উঠবে। {error}"
                                            ),
                                            None => {
                                                format!("Sync দেখা হয়েছে, {queued} file উঠবে")
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        let _ =
                                            lock_engine(engine_arc.as_ref()).save_local_state(&dir);
                                        e.to_string()
                                    }
                                }
                            }
                        }
                    }
                },
            }
        };
        sync_running.store(false, Ordering::SeqCst);
        if lock_engine(engine.as_ref()).is_unlocked() {
            spawn_upload_worker(&engine, &dir, weak.clone(), &worker_running);
        }
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(window) = weak.upgrade() {
                if let Some(engine) = try_lock_engine(engine.as_ref()) {
                    refresh(&window, &engine, &status);
                }
            }
        });
    });
    true
}

/// Lock/quit/startup এ plaintext মোছা: mount staging,
/// download এর অস্থায়ী plaintext spool, আর activity.log
/// (নামসহ log, শুধু দেখার জন্য বানানো হয়)। Crash এ
/// download মাঝপথে মরলে spool plaintext পড়ে থাকত।
fn clear_plaintext(dir: &std::path::Path) -> std::io::Result<()> {
    // ব্যর্থতা ফেরত যায়: lock এর পর plaintext পড়ে
    // থাকলে caller জানাবে, নীরব সফল নয়। সব চেষ্টা হয়।
    let mut first_error: Option<std::io::Error> = None;
    let mut note = |result: std::io::Result<()>| {
        if let Err(e) = result {
            if e.kind() != std::io::ErrorKind::NotFound && first_error.is_none() {
                first_error = Some(e);
            }
        }
    };
    note(sweep_staging(&dir.join("mount-staging")));
    note(sweep_download_spool(&dir.join("pending-spool")));
    note(std::fs::remove_file(dir.join("activity.log")));
    // আগের version state folder এ recovery code plaintext
    // রেখে যেত, সেটা আর পড়ে থাকবে না। এখন download যায়
    // user এর Downloads folder এ, নিজের হাতে মোছার জন্য।
    note(std::fs::remove_file(dir.join("recovery-codes.txt")));
    // মোছা টেকসই: power loss এ plaintext entry ফিরে
    // আসা চলবে না।
    note(sync_dir(dir));
    match first_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Cleanup ব্যর্থতা এক জায়গায়: diagnostic log এ ওঠে আর
/// caller এর দেখানোর মতো বার্তা ফেরে। দুটো পথের
/// (staged, plaintext sweep) যেকোনো একটা ব্যর্থ হলেই।
fn cleanup_failure(
    dir: &std::path::Path,
    staged: std::io::Result<()>,
    plain: std::io::Result<()>,
) -> Option<String> {
    let errors: Vec<String> = [staged, plain]
        .into_iter()
        .filter_map(|r| r.err().map(|e| e.to_string()))
        .collect();
    if errors.is_empty() {
        return None;
    }
    let message = format!("lock এর পর কিছু plaintext মোছা যায়নি: {}", errors.join("; "));
    td_app::diag::log_event(dir, now_unix(), "plaintext-cleanup-failed", &message);
    Some(message)
}

/// Lock/quit/logout এর আগে dirty staged সম্পাদনা
/// upload queue তে তোলা, নইলে clear_staged সেগুলো
/// ফেলে দিত। Engine unlocked থাকা অবস্থায় ডাকতে
/// হবে, engine mutex ধরে নয় (flush নিজে engine lock
/// নেয়)। ব্যর্থ হলে error ফেরে, caller lock/quit
/// থামাবে: সম্পাদনা ফেলে lock করা নীরব data loss।
fn flush_staged_before_lock(
    dir: &std::path::Path,
    mount_backend: &MountBackendShared,
) -> std::result::Result<u64, String> {
    let result = mount_backend
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .flush_dirty_staged();
    match result {
        Ok((_, generation)) => Ok(generation),
        Err(e) => {
            let message = format!("সম্পাদনা সংরক্ষণ করা যায়নি: {e}");
            td_app::diag::log_event(dir, now_unix(), "staged-flush-failed", &message);
            Err(message)
        }
    }
}

/// Recovery code download: লুকানো state folder এ নয়, user
/// এর Downloads folder এ, যাতে নিজে দেখে print করে মুছে
/// ফেলতে পারে। আগের file থাকলে গায়ে লেখা নয়, নতুন নাম।
/// Unix এ শুধু মালিকের পড়ার অধিকার।
fn save_recovery_codes(codes: &[String]) -> std::io::Result<PathBuf> {
    let home = if cfg!(windows) {
        std::env::var_os("USERPROFILE")
    } else {
        std::env::var_os("HOME")
    }
    .filter(|value| !value.is_empty())
    .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "home folder পাওয়া যায়নি"))?;
    let downloads = PathBuf::from(home).join("Downloads");
    save_recovery_codes_to(codes, &downloads)
}

/// আসল লেখা, folder আলাদা করে দেওয়া যায় যাতে test এ
/// আসল Downloads ছোঁয়া না লাগে। File বানানো
/// create_private_file দিয়ে: Windows এ protected DACL
/// (SYSTEM + চলমান user), Unix এ 0600, দুটোতেই
/// create_new। আগে Windows এ Downloads এর উত্তরাধিকার
/// ACL ই থাকত, shared/redirected folder এ অন্য user
/// code পড়তে পারত।
fn save_recovery_codes_to(
    codes: &[String],
    downloads: &std::path::Path,
) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(downloads)?;
    for attempt in 1..=99 {
        let name = if attempt == 1 {
            "recovery-codes.txt".to_string()
        } else {
            format!("recovery-codes-{attempt}.txt")
        };
        let path = downloads.join(name);
        match td_app::engine::create_private_file(&path) {
            Ok(mut file) => {
                use std::io::Write;
                // File এর ভিতরেও সতর্কতা: পরে যে পাবে সে যেন
                // বোঝে এটা কী। Code গুলো তার নিচে।
                let body = zeroize::Zeroizing::new(format!(
                    "Tele Stash recovery codes. Anyone with this file can open the drive.\nPrint or copy to paper, then delete this file. Downloads may sync to cloud storage, so do not leave it there.\n\n{}\n",
                    codes.join("\n")
                ));
                let written = file
                    .write_all(body.as_bytes())
                    .and_then(|()| file.sync_all());
                if let Err(e) = written {
                    // অর্ধেক code সহ plaintext পড়ে থাকবে না।
                    drop(file);
                    let _ = std::fs::remove_file(&path);
                    return Err(e);
                }
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "Downloads এ একই নামের অনেক file আছে",
    ))
}

/// Mount staging এর পড়ে থাকা stage-* plaintext মোছা।
fn sweep_staging(dir: &std::path::Path) -> std::io::Result<()> {
    let mut first_error: Option<std::io::Error> = None;
    let mut note = |result: std::io::Result<()>| {
        if let Err(e) = result {
            if e.kind() != std::io::ErrorKind::NotFound && first_error.is_none() {
                first_error = Some(e);
            }
        }
    };
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(entry) => {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if name.starts_with("stage-") {
                            note(std::fs::remove_file(entry.path()));
                        }
                    }
                    Err(e) => note(Err(e)),
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => note(Err(e)),
    }
    note(sync_dir(dir));
    match first_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Download spool এর পড়ে থাকা download-* file মোছা। Upload
/// resume এর part spool subfolder এ থাকে, সেগুলো ছোঁয়া হয়
/// না, শুধু উপরের স্তরের download অস্থায়ী file।
fn sweep_download_spool(dir: &std::path::Path) -> std::io::Result<()> {
    let mut first_error: Option<std::io::Error> = None;
    let mut note = |result: std::io::Result<()>| {
        if let Err(e) = result {
            if e.kind() != std::io::ErrorKind::NotFound && first_error.is_none() {
                first_error = Some(e);
            }
        }
    };
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(entry) => {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if name.starts_with("download-")
                            && entry.file_type().map(|t| t.is_file()).unwrap_or(false)
                        {
                            note(std::fs::remove_file(entry.path()));
                        }
                    }
                    Err(e) => note(Err(e)),
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => note(Err(e)),
    }
    note(sync_dir(dir));
    match first_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn main() -> std::result::Result<(), slint::PlatformError> {
    // Installer original user হিসেবে ডাকে: নিজের SID টা
    // দেওয়া file এ লিখে বেরিয়ে যাওয়া, যাতে elevated
    // installer drive owner আগেই pin করতে পারে আর অন্য
    // local user প্রথম app চালিয়ে owner দখল করতে না পারে।
    // File create_new: আগে থেকে বসানো file/symlink এ লেখা নয়।
    if let Some(path) = std::env::args().find_map(|a| {
        a.strip_prefix("--write-user-sid=")
            .map(std::path::PathBuf::from)
    }) {
        #[cfg(windows)]
        {
            use std::io::Write;
            let Some(sid) = td_app::engine::current_user_sid_string() else {
                std::process::exit(1);
            };
            let written = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .and_then(|mut file| {
                    file.write_all(sid.as_bytes())?;
                    file.sync_all()
                });
            if written.is_err() {
                std::process::exit(1);
            }
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            std::process::exit(1);
        }
    }
    // Uninstaller original user হিসেবে ডাকে: per-user HKCU
    // icon/label (backup ফিরিয়ে) আর autostart entry মোছা,
    // তারপর বেরিয়ে যাওয়া। Elevated uninstaller এর HKCU
    // অন্য admin এর হতে পারত বলে installer নিজে ছোঁয় না।
    if std::env::args().any(|a| a == "--uninstall-cleanup" || a.starts_with("--uninstall-cleanup="))
    {
        #[cfg(windows)]
        {
            use td_app::install::DriveIconControl;
            // Installer letter টা পাঠায়, তবু সব letter যাচাই:
            // আগের letter বদলের icon পড়ে থাকলে সেটাও যাবে।
            // clear শুধু আমাদের icon/label ছোঁয়।
            let mut icon = td_app::install::SystemDriveIconControl;
            for letter in 'A'..='Z' {
                let _ = icon.clear_drive_icon(letter);
            }
            set_autostart(false);
        }
        return Ok(());
    }
    // Uninstall এ cache/state মোছাও original user হিসেবে
    // app নিজে করে (installer জিজ্ঞেস করে হ্যাঁ পেলে ডাকে)।
    // Elevated uninstaller user এর folder মুছলে junction
    // swap race এ admin অধিকারে অন্য folder মোছা যেত।
    // Path argument এ আসে না: নিজের profile থেকেই বানানো,
    // TD_HOME ও মানা হয় না।
    for (flag, cache_only) in [
        ("--uninstall-delete-cache", true),
        ("--uninstall-delete-state", false),
    ] {
        if std::env::args().any(|a| a == flag) {
            let profile = std::env::var_os("USERPROFILE")
                .or_else(|| std::env::var_os("HOME"))
                .map(std::path::PathBuf::from)
                .filter(|p| p.is_absolute() && !p.as_os_str().is_empty());
            match profile {
                Some(profile) => {
                    let state = profile.join(".telegram-drive");
                    // App চলা অবস্থায় state মোছা নয়:
                    // singleton lock ধরা থাকলে থামা।
                    let _lock = if state.is_dir() {
                        match td_app::singleton::acquire_instance_lock(&state) {
                            Ok(Some(lock)) => Some(lock),
                            Ok(None) => {
                                eprintln!("Tele Stash চলছে, আগে বন্ধ করুন।");
                                std::process::exit(1);
                            }
                            Err(e) => {
                                eprintln!("Tele Stash instance lock নেওয়া যায়নি: {e}");
                                std::process::exit(1);
                            }
                        }
                    } else {
                        None
                    };
                    if let Err(e) = td_app::install::uninstall_delete_state(&state, cache_only) {
                        eprintln!("Tele Stash uninstall delete: {e}");
                        std::process::exit(1);
                    }
                }
                None => std::process::exit(1),
            }
            return Ok(());
        }
    }
    if std::env::var_os("SLINT_BACKEND").is_none() {
        std::env::set_var("SLINT_BACKEND", "winit-software");
    }
    let dir = state_dir();
    if let Err(e) = ensure_state_dir(&dir) {
        eprintln!("Tele Stash state folder ব্যবহার করা যাচ্ছে না: {e}");
        std::process::exit(1);
    }
    // একটাই instance: দ্বিতীয়টা একই state/queue/staging
    // নিয়ে টানাটানি করত, আর তার startup sweep প্রথমটার
    // staged সম্পাদনা মুছে দিত। Lock process শেষ হলেই
    // OS ছেড়ে দেয়, guard টা main শেষ পর্যন্ত থাকে।
    let _instance_lock = match td_app::singleton::acquire_instance_lock(&dir) {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            td_app::diag::log_event(&dir, now_unix(), "second-instance", "already running");
            eprintln!("Tele Stash ইতিমধ্যে চলছে।");
            return Ok(());
        }
        Err(e) => {
            eprintln!("Tele Stash instance lock নেওয়া যায়নি: {e}");
            std::process::exit(1);
        }
    };
    td_app::diag::log_event(&dir, now_unix(), "app-start", env!("CARGO_PKG_VERSION"));
    // Logon এ Run entry দিয়ে উঠলে (--autostart) settings এ
    // autostart বন্ধ থাকলে চুপচাপ বন্ধ হয়ে যাওয়া। Installer
    // এর HKLM entry admin ছাড়া সরানো যায় না, এই পথেই toggle
    // টা তবু কাজ করে। হাতে খুললে flag থাকে না, সবসময় খুলবে।
    if std::env::args().any(|a| a == "--autostart") {
        let (settings, settings_error) = Settings::load_reported(&dir.join("settings.txt"));
        if let Some(error) = settings_error {
            td_app::diag::log_event(&dir, now_unix(), "settings-load", &error);
        }
        if !settings.autostart {
            return Ok(());
        }
    }
    let transport = load_transport(&dir);
    let mut engine = Engine::new(transport, Settings::default())
        .with_session_store(Box::new(KeyringSessionStore));
    engine.cache_dir = Some(dir.join("cache"));
    engine.spool_dir = Some(dir.join("pending-spool"));
    engine.load_local_state(&dir);
    // Crash/kill এর পর plaintext cache আর mount staging পড়ে
    // থাকলে শুরুতেই মোছা: lock/quit এর পরিষ্কার crash এ
    // চলেনি। Staging সম্পাদনা তখন এমনিতেই queue তে যায়নি।
    let mut startup_errors: Vec<String> = engine.last_error.take().into_iter().collect();
    if let Err(e) = engine.clear_cache() {
        startup_errors.push(format!("আগের cache মোছা যায়নি: {e}"));
    }
    if let Some(message) = cleanup_failure(&dir, Ok(()), clear_plaintext(&dir)) {
        startup_errors.push(message);
    }
    if !startup_errors.is_empty() {
        engine.last_error = Some(startup_errors.join("; "));
    }
    // Drive letter/enabled এর আসল জায়গা registry, service
    // ওখান থেকেই mount করে। Settings তার সাথে মিলিয়ে নেওয়া,
    // যাতে পর্দায় যেটা দেখায় সেটাই Explorer এ থাকে।
    {
        use td_app::install::DriveStateStore;
        let mut store = td_app::install::SystemDriveStateStore;
        let mut changed = false;
        if let Some(letter) = store.read_letter() {
            if letter != engine.settings.drive_letter {
                engine.settings.drive_letter = letter;
                changed = true;
            }
        }
        if let Some(enabled) = store.read_enabled() {
            if enabled != engine.settings.drive_enabled {
                engine.settings.drive_enabled = enabled;
                changed = true;
            }
        }
        if changed {
            let _ = engine.save_local_state(&dir);
        }
    }
    // Metered connection হলে upload শুরুতেই থামা থাকবে।
    if td_app::install::connection_is_metered() == Some(true) {
        engine.queue.metered_pause = true;
    }
    let (upload_limit, download_limit) = engine.effective_rate_limits_bytes_per_sec();
    engine
        .transport()
        .set_rate_limits(upload_limit, download_limit);
    let mut status = String::new();
    // Session থাকলে login ধাপ বাদ, আগের channel থাকলে সেটাই বেছে
    // passphrase ধাপে যাওয়া। Network না থাকলে error লেখা থাকবে।
    match engine.check_authorized() {
        Ok(true) => {
            if let Ok(text) = std::fs::read_to_string(dir.join("channel.txt")) {
                if let Some(id) = text
                    .lines()
                    .next()
                    .and_then(|l| l.trim().parse::<i64>().ok())
                {
                    match engine.list_channels() {
                        Ok(channels) => {
                            if let Some(channel) = channels.into_iter().find(|c| c.id == id) {
                                match engine.choose_existing_channel(channel) {
                                    Ok(true) => {
                                        // Keyring session থাকলে passphrase
                                        // ছাড়াই খুলবে, না থাকলে passphrase ধাপ।
                                        if let Err(e) = engine.restore_session() {
                                            status = e.to_string();
                                        }
                                    }
                                    Ok(false) => {}
                                    Err(e) => status = e.to_string(),
                                }
                            }
                        }
                        Err(e) => status = e.to_string(),
                    }
                }
            }
        }
        Ok(false) => {}
        Err(e) => status = e.to_string(),
    }
    if status.is_empty() && engine.queue.metered_pause {
        status = "Metered connection: uploads paused".into();
    }
    // Explorer icon/label per-user HKCU তে app নিজেই বসায়
    // (installer admin হিসেবে চললে HKCU তার নিজের হতো)।
    #[cfg(windows)]
    {
        use td_app::install::DriveIconControl;
        let (letter, enabled) = {
            let engine = &engine;
            (engine.settings.drive_letter, engine.settings.drive_enabled)
        };
        if enabled {
            let _ = td_app::install::SystemDriveIconControl.set_drive_icon(letter);
        }
    }
    #[cfg(unix)]
    let drive_enabled = engine.settings.drive_enabled;
    let engine = Arc::new(Mutex::new(engine));
    // Windows: service pipe দিয়ে file চায়। Mac/Linux: একই
    // backend ~/TeleStash folder এ mount হয়। Lock থাকলে
    // backend নিজেই notice file দেখায়, তাই mount সবসময়
    // থাকা নিরাপদ, app বন্ধ হলে folder unmount হয়ে যায়।
    #[cfg(windows)]
    let mount_backend: MountBackendShared =
        td_app::mount_backend::spawn_pipe_server(engine.clone(), dir.join("mount-staging"));
    #[cfg(unix)]
    let mount_backend: MountBackendShared = Arc::new(RwLock::new(
        td_app::mount_backend::MountBackend::new(engine.clone(), dir.join("mount-staging")),
    ));
    let folder_mount: FolderMountSlot = Arc::new(Mutex::new(None));
    #[cfg(unix)]
    if drive_enabled {
        let mountpoint = td_app::mount_backend::folder_mountpoint();
        match td_app::mount_backend::mount_folder(&mount_backend, &mountpoint) {
            Ok(session) => {
                *folder_mount.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(FolderMountState::Live(session, mountpoint.clone()));
                // Fallback নামে mount হলে (~/TeleStash ব্যস্ত)
                // কোথায় drive উঠল status এ বলা, নইলে
                // ব্যবহারকারী আসল folder এই খুঁজবেন।
                if mountpoint
                    .file_name()
                    .is_some_and(|name| name != "TeleStash")
                    && status.is_empty()
                {
                    status = format!("Drive folder: {}", mountpoint.display());
                }
            }
            Err(e) => {
                status = if status.is_empty() {
                    e
                } else {
                    format!("{status} {e}")
                };
            }
        }
    }
    let worker_running = Arc::new(UploadWorkerGate::new());
    let sync_running = Arc::new(AtomicBool::new(false));
    let window = MainWindow::new()?;
    window.set_page(page_for_state(&lock_engine(engine.as_ref()).state).into());
    refresh(&window, &lock_engine(engine.as_ref()), &status);
    // অর্ধেক upload থাকলে unlock অবস্থায় নিজে থেকে আবার চলবে।
    if lock_engine(engine.as_ref()).is_unlocked() {
        spawn_upload_worker(&engine, &dir, window.as_weak(), &worker_running);
    }
    // Mount flush এ job queue তে গেলেই upload worker জাগবে,
    // মিনিটের tick পর্যন্ত file বসে থাকবে না।
    {
        let engine = engine.clone();
        let dir = dir.clone();
        let weak = window.as_weak();
        let worker = worker_running.clone();
        mount_backend
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .set_flush_wake(Arc::new(move || {
                spawn_upload_worker(&engine, &dir, weak.clone(), &worker);
            }));
    }
    // পেছনের হিসাব: lock timeout আর মাঝে মাঝে sync। প্রতি
    // মিনিটে একবার দেখা, sync পাঁচ মিনিট পরপর। Lock হলে
    // pipe backend নিজেই ReadOnly হয়ে যায়।
    let last_activity = Arc::new(AtomicI64::new(now_unix()));
    {
        let engine = engine.clone();
        let dir = dir.clone();
        let weak = window.as_weak();
        let worker = worker_running.clone();
        let last_activity = last_activity.clone();
        let mount_backend = mount_backend.clone();
        let timeout_lock_running = Arc::new(AtomicBool::new(false));
        std::thread::spawn(move || {
            let mut tick = 0u64;
            loop {
                std::thread::sleep(std::time::Duration::from_secs(60));
                tick += 1;
                // Metered যাচাই lock এর বাইরে, COM ডাক ধীর
                // হলেও UI আটকাবে না। জানা না গেলে আগের অবস্থা।
                let metered = td_app::install::connection_is_metered();
                let mut locked_now = false;
                let mut timeout_due = false;
                let mut queued = false;
                let mut metered_msg: Option<&str> = None;
                let mut sync_scan = None;
                let mut sync_failed = false;
                {
                    let mut engine = lock_engine(engine.as_ref());
                    if let Some(metered) = metered {
                        if metered != engine.queue.metered_pause {
                            engine.queue.metered_pause = metered;
                            metered_msg = Some(if metered {
                                "Metered connection: uploads paused"
                            } else {
                                "Connection is no longer metered: uploads resumed"
                            });
                            if !metered && engine.is_unlocked() {
                                queued = true;
                            }
                        }
                    }
                    // Worker transient error এ থেমে গেলে বা retry
                    // সময় এলে timer ই আবার চালাবে, ব্যবহারকারীর
                    // ছোঁয়ার অপেক্ষা নয়।
                    if engine.is_unlocked()
                        && engine.queue.has_unfinished_work()
                        && !engine.queue.paused_all
                        && !engine.queue.metered_pause
                    {
                        queued = true;
                    }
                    if engine.is_unlocked() {
                        // Device speed limit sync এর পর বদলাতে
                        // পারে, প্রতি tick এ transport এ বসানো।
                        let (upload_limit, download_limit) =
                            engine.effective_rate_limits_bytes_per_sec();
                        engine
                            .transport()
                            .set_rate_limits(upload_limit, download_limit);
                        let timeout = engine.settings.lock_timeout_min;
                        if timeout > 0
                            && now_unix()
                                - last_activity
                                    .load(Ordering::SeqCst)
                                    .max(engine.mount_activity_unix)
                                >= (timeout as i64).saturating_mul(60)
                        {
                            // আসল lock engine mutex ছেড়ে নিচে:
                            // তার আগে staged সম্পাদনা queue তে
                            // তুলতে হয়, flush নিজে lock নেয়।
                            timeout_due = true;
                        } else if tick % 5 == 0 && !engine.queue.metered_pause {
                            // শুধু প্রস্তুতি lock এর ভিতরে, আসল
                            // channel scan (network) lock ছেড়ে
                            // নিচে: scan চলার সময় UI/mount
                            // আটকাবে না।
                            match engine.begin_channel_sync() {
                                Ok(scan) => sync_scan = Some(scan),
                                Err(e) => {
                                    note_channel_sync_error(&mut engine, &e);
                                    sync_failed = true;
                                }
                            }
                        }
                    }
                }
                if timeout_due && !timeout_lock_running.swap(true, Ordering::SeqCst) {
                    // Flush ধীর হলে timer thread আটকে metered/
                    // sync সব থামবে না: আলাদা thread এ lock।
                    let engine2 = engine.clone();
                    let dir2 = dir.clone();
                    let weak2 = weak.clone();
                    let mount2 = mount_backend.clone();
                    let running = timeout_lock_running.clone();
                    let activity2 = last_activity.clone();
                    std::thread::spawn(move || {
                        struct RunningGuard(Arc<AtomicBool>);
                        impl Drop for RunningGuard {
                            fn drop(&mut self) {
                                self.0.store(false, Ordering::SeqCst);
                            }
                        }
                        let _guard = RunningGuard(running.clone());
                        // Flush নিজে mount activity stamp করে,
                        // recheck আগের মান দিয়েই হবে।
                        let pre_mount_activity = lock_engine(engine2.as_ref()).mount_activity_unix;
                        let mut gate_generation = 0u64;
                        let locked = match flush_staged_before_lock(&dir2, &mount2) {
                            Ok(generation) => {
                                gate_generation = generation;
                                let mut engine = lock_engine(engine2.as_ref());
                                let timeout = engine.settings.lock_timeout_min;
                                let still_due = timeout > 0
                                    && now_unix()
                                        - activity2.load(Ordering::SeqCst).max(pre_mount_activity)
                                        >= (timeout as i64).saturating_mul(60);
                                if engine.is_unlocked() && still_due {
                                    engine.lock();
                                    let _ = engine.save_local_state(&dir2);
                                    true
                                } else {
                                    false
                                }
                            }
                            Err(message) => {
                                lock_engine(engine2.as_ref()).last_error = Some(message);
                                false
                            }
                        };
                        if !locked {
                            mount2
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .reopen_write_gate(gate_generation);
                        }
                        if locked {
                            let staged = mount2
                                .write()
                                .unwrap_or_else(|e| e.into_inner())
                                .clear_staged();
                            if let Some(message) =
                                cleanup_failure(&dir2, staged, clear_plaintext(&dir2))
                            {
                                lock_engine(engine2.as_ref()).last_error = Some(message);
                            }
                            let engine3 = engine2.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(window) = weak2.upgrade() {
                                    window.set_page("lock".into());
                                    blank_sensitive(&window);
                                    if let Some(engine) = try_lock_engine(engine3.as_ref()) {
                                        refresh(&window, &engine, "");
                                    }
                                }
                            });
                        }
                    });
                }
                if let Some(scan) = sync_scan {
                    let scanned = scan.scan();
                    let engine_arc = engine.clone();
                    let mut engine = lock_engine(engine.as_ref());
                    let was_unlocked = engine.is_unlocked();
                    let mut channel_sync_ok = true;
                    match scanned {
                        Ok(messages) => match engine.finish_channel_sync(&scan, messages) {
                            Ok(_) => clear_channel_sync_error(&mut engine),
                            Err(e) => {
                                note_channel_sync_error(&mut engine, &e);
                                channel_sync_ok = false;
                            }
                        },
                        Err(e) => {
                            note_channel_sync_error(&mut engine, &e);
                            channel_sync_ok = false;
                        }
                    }
                    if was_unlocked && !engine.is_unlocked() {
                        // Remote revoke/block ও manual lock এর
                        // মতোই cleanup + lock page। Scan এর
                        // মাঝে নিজে lock করে থাকলে was_unlocked
                        // মিথ্যা, দ্বিতীয় cleanup নয়।
                        locked_now = true;
                    }
                    // Channel sync ব্যর্থ হলে auto-sync enqueue ও
                    // নয়: revoke/block অজানা অবস্থায় নতুন কাজ
                    // সারিতে তোলা হবে না, পরের tick এ আবার চেষ্টা।
                    let should_sync =
                        channel_sync_ok && engine.is_unlocked() && !engine.queue.metered_pause;
                    drop(engine);
                    if should_sync {
                        // আগের queued (unfinished work) মুছে নয়:
                        // auto-sync কিছু না তুললেও worker উঠবে।
                        queued = AppEngine::auto_sync_once_shared(&engine_arc, now_unix())
                            .map(|n| n > 0)
                            .unwrap_or(false)
                            || queued;
                    }
                    let mut engine = lock_engine(engine_arc.as_ref());
                    let _ = engine.save_local_state(&dir);
                    // Background auto-sync এর partial/hard error
                    // queue খালি থাকলেও UI তে উঠবে; শুধু
                    // last_error এ রেখে চুপ থাকা নয়।
                    sync_failed = engine.last_error.as_deref().is_some_and(|error| {
                        error.starts_with("sync এ সমস্যা:")
                            || error.starts_with("channel sync এ সমস্যা:")
                    });
                }
                if sync_failed && !locked_now {
                    let weak2 = weak.clone();
                    let engine2 = engine.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(window) = weak2.upgrade() {
                            if let Some(engine) = try_lock_engine(engine2.as_ref()) {
                                refresh(&window, &engine, "");
                            }
                        }
                    });
                }
                if locked_now {
                    // Engine lock ছাড়া অবস্থায় staged plaintext
                    // মোছা, backend এর map সহ।
                    let staged = mount_backend
                        .write()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear_staged();
                    if let Some(message) = cleanup_failure(&dir, staged, clear_plaintext(&dir)) {
                        lock_engine(engine.as_ref()).last_error = Some(message);
                    }
                    let weak2 = weak.clone();
                    let engine2 = engine.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(window) = weak2.upgrade() {
                            // Engine lock অন্য thread ধরে থাকলেও
                            // lock পাতা আর সংবেদনশীল লেখা মোছা
                            // হবেই, নইলে stale unlocked UI থেকে যেত।
                            window.set_page("lock".into());
                            blank_sensitive(&window);
                            if let Some(engine) = try_lock_engine(engine2.as_ref()) {
                                refresh(&window, &engine, "");
                            }
                        }
                    });
                }
                if let Some(msg) = metered_msg {
                    let weak2 = weak.clone();
                    let engine2 = engine.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(window) = weak2.upgrade() {
                            if let Some(engine) = try_lock_engine(engine2.as_ref()) {
                                refresh(&window, &engine, msg);
                            }
                        }
                    });
                }
                if queued {
                    spawn_upload_worker(&engine, &dir, weak.clone(), &worker);
                }
            }
        });
    }

    let weak = window.as_weak();
    let eng = engine.clone();
    let dir2 = dir.clone();
    let worker = worker_running.clone();
    let mut purge_armed = false;
    let mut logo_pending_existing: Option<bool> = None;
    let activity = last_activity.clone();
    let mount_backend_action = mount_backend.clone();
    let folder_mount_action = folder_mount.clone();
    let sync_running_action = sync_running.clone();
    let net_action_running = Arc::new(AtomicBool::new(false));
    window.on_action(move |action| {
        activity.store(now_unix(), Ordering::SeqCst);
        let Some(window) = weak.upgrade() else { return };
        // Locked/setup অবস্থায় settings/main action নয়:
        // পাতা যেভাবেই খুলুক, বদল unlock ছাড়া হবে না।
        // Download codes setup এর code ধাপে ছাড় পায়।
        if action_requires_unlock(action.as_str())
            || (action.as_str() == "download-codes"
                && lock_engine(eng.as_ref()).state == SetupState::Locked)
        {
            let engine = lock_engine(eng.as_ref());
            if !engine.is_unlocked()
                && !(action.as_str() == "download-codes"
                    && engine.state == SetupState::ShowingRecoveryCodes)
            {
                window.set_page(page_for_state(&engine.state).into());
                refresh(&window, &engine, "");
                return;
            }
        }
        // Drive যোগ/সরানো engine lock ছাড়া: folder mount/unmount
        // এর সময় FUSE ডাক engine চাইতে পারে।
        if matches!(
            action.as_str(),
            "drive-on" | "drive-off" | "remove-drive" | "add-drive"
        ) {
            let present = matches!(action.as_str(), "drive-on" | "add-drive");
            let status = apply_drive_present(
                &eng,
                present,
                &mount_backend_action,
                &folder_mount_action,
            );
            let mut engine = lock_engine(eng.as_ref());
            let _ = engine.save_local_state(&dir2);
            refresh(&window, &engine, &status);
            return;
        }
        // Letter বদলের service/registry IO engine lock ধরে
        // নয় (apply_letter_change নিজে lock ছেড়ে করে)।
        if let Some(letter) = action.as_str().strip_prefix("drive-letter-") {
            let status = apply_letter_change(&eng, letter);
            let mut engine = lock_engine(eng.as_ref());
            let _ = engine.save_local_state(&dir2);
            refresh(&window, &engine, &status);
            return;
        }
        // হাতে sync পেছনের thread এ: channel scan engine lock
        // বা UI thread ধরে নয়।
        if action.as_str() == "sync-now" {
            let started = spawn_manual_sync(
                &eng,
                &dir2,
                window.as_weak(),
                &worker,
                &sync_running_action,
            );
            let engine = lock_engine(eng.as_ref());
            refresh(
                &window,
                &engine,
                if started {
                    "Sync চলছে..."
                } else {
                    "Sync আগেই চলছে"
                },
            );
            return;
        }
        // Health check আর admin refresh network কাজ: GUI
        // thread বা engine lock ধরে নয়, পেছনের thread এ।
        // Shared রূপ network এর সময় engine lock ছেড়ে থাকে,
        // ফলাফল event loop এ ফিরে পর্দায় বসে।
        if matches!(action.as_str(), "health-check" | "refresh-admins") {
            if net_action_running.swap(true, Ordering::SeqCst) {
                let engine = lock_engine(eng.as_ref());
                refresh(&window, &engine, "আগের যাচাই এখনো চলছে");
                return;
            }
            let health = action.as_str() == "health-check";
            let eng2 = eng.clone();
            let dir3 = dir2.clone();
            let weak2 = window.as_weak();
            let gate = net_action_running.clone();
            std::thread::spawn(move || {
                // Panic হলেও gate ছাড়বে, নইলে health/refresh
                // restart ছাড়া চিরকাল আটকে থাকত।
                struct GateGuard(Arc<AtomicBool>);
                impl Drop for GateGuard {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::SeqCst);
                    }
                }
                let _gate_guard = GateGuard(gate.clone());
                let (status, health_text) = if health {
                    let (summary, rows) =
                        td_app::engine::Engine::health_check_shared(&eng2, now_unix());
                    (
                        summary,
                        Some(
                            rows.iter()
                                .map(|(label, value)| format!("{label}: {value}"))
                                .collect::<Vec<_>>()
                                .join("\n"),
                        ),
                    )
                } else {
                    match td_app::engine::Engine::refresh_admins_shared(&eng2) {
                        Ok(admins) => (format!("{} admin", admins.len()), None),
                        Err(e) => (e.to_string(), None),
                    }
                };
                {
                    let mut engine = lock_engine(eng2.as_ref());
                    let _ = engine.save_local_state(&dir3);
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(window) = weak2.upgrade() {
                        if let Some(text) = health_text {
                            window.set_health_text(text.into());
                        }
                        if let Some(engine) = try_lock_engine(eng2.as_ref()) {
                            refresh(&window, &engine, &status);
                        }
                    }
                });
            });
            let engine = lock_engine(eng.as_ref());
            refresh(
                &window,
                &engine,
                if health {
                    "Health check চলছে..."
                } else {
                    "Admin তালিকা আনা হচ্ছে..."
                },
            );
            return;
        }
        // Lock/logout এর আগে staged সম্পাদনা queue তে:
        // engine mutex ধরার আগেই, flush নিজে lock নেয়।
        // ব্যর্থ হলে lock/logout থামে, সম্পাদনা ফেলা নয়।
        if matches!(action.as_str(), "lock" | "log-out" | "switch-account") {
            if let Err(message) = flush_staged_before_lock(&dir2, &mount_backend_action) {
                let engine = lock_engine(eng.as_ref());
                refresh(&window, &engine, &message);
                return;
            }
        }
        let mut engine = lock_engine(eng.as_ref());
        let was_unlocked = engine.is_unlocked();
        let mut status = String::new();
        let result: std::result::Result<(), EngineError> = (|| {
            match action.as_str() {
                "create-channel" => {
                    engine.create_channel(td_app::engine::DEFAULT_CHANNEL_NAME)?;
                    window.set_page("setup-login".into());
                }
                "existing-channel" => {
                    // আসল তালিকা দেখানো হবে, ব্যবহারকারী বেছে নেবে।
                    // প্রথমটা নিজে থেকে বাছা নয়।
                    let channels = engine.list_channels()?;
                    if channels.is_empty() {
                        return Err(EngineError::State(
                            "কোনো channel পাওয়া যায়নি, আগে নতুন বানান".into(),
                        ));
                    }
                    status = format!("{} channel পাওয়া গেছে, একটা বাছুন", channels.len());
                }
                a if a.starts_with("choose-channel-") => {
                    let index: usize = a
                        .trim_start_matches("choose-channel-")
                        .parse()
                        .map_err(|_| EngineError::State("channel বাছা যায়নি".into()))?;
                    let existing = engine.choose_channel_at(index)?;
                    // Existing channel এ logo বসাবেন কিনা আগে
                    // জিজ্ঞেস করা হয়, উত্তর এলে এগোনো হবে।
                    logo_pending_existing = Some(existing);
                    window.set_show_logo_prompt(true);
                }
                "logo-yes" | "logo-no" => {
                    if action.as_str() == "logo-yes" {
                        if let Err(e) = engine.apply_channel_logo() {
                            status = format!("Logo could not be set: {e}");
                        }
                    }
                    window.set_show_logo_prompt(false);
                    if logo_pending_existing.take() == Some(true) {
                        let _ = engine.restore_session();
                    }
                    window.set_page(page_for_state(&engine.state).into());
                }
                a if a.starts_with("device-select-") => {
                    let index: usize = a
                        .trim_start_matches("device-select-")
                        .parse()
                        .map_err(|_| EngineError::State("device বাছা যায়নি".into()))?;
                    engine.select_device_at(index)?;
                    window.set_page("device".into());
                }
                "device-reset-identity" => {
                    engine.reset_device_identity(now_unix())?;
                    status = "এই device এর নতুন পরিচয় বসেছে".into();
                }
                a if a.starts_with("device-limit-") => {
                    engine.cycle_selected_device_limit(
                        a.trim_start_matches("device-limit-"),
                        now_unix(),
                    )?;
                    status = "Device limit বসানো হয়েছে".into();
                }
                a if a.starts_with("device-") => {
                    engine.device_control(a.trim_start_matches("device-"))?;
                    status = "Device নিয়ন্ত্রণ বসানো হয়েছে".into();
                }
                "heat-prev" => engine.activity_month_offset = (engine.activity_month_offset - 1).max(-1200),
                "heat-next" => engine.activity_month_offset = (engine.activity_month_offset + 1).min(0),
                "heat-filter-0" => engine.activity_filter = ActivityFilter::All,
                "heat-filter-1" => engine.activity_filter = ActivityFilter::Uploads,
                "heat-filter-2" => engine.activity_filter = ActivityFilter::Downloads,
                a if a.starts_with("heat-day-") => {
                    engine.activity_selected_day = a.trim_start_matches("heat-day-").parse().ok();
                }
                "lock" => {
                    engine.lock();
                    window.set_page("lock".into());
                }
                "pause-queue" => engine.pause_queue(),
                "resume-queue" => {
                    engine.resume_queue();
                    if engine.queue.metered_pause {
                        status =
                            "Metered connection: uploads stay paused until it ends".into();
                    }
                    // আসল চালানো পেছনের thread এ, নিচে spawn হবে।
                }
                "remove-drive-ask" => window.set_show_remove_warning(true),
                "theme-dark" => engine.settings.dark = true,
                "theme-light" => engine.settings.dark = false,
                "autostart-on" => {
                    engine.settings.autostart = true;
                    set_autostart(true);
                }
                "autostart-off" => {
                    engine.settings.autostart = false;
                    set_autostart(false);
                }
                a if a.starts_with("trash-restore-") => {
                    let index: usize = a
                        .trim_start_matches("trash-restore-")
                        .parse()
                        .map_err(|_| EngineError::State("trash বাছা যায়নি".into()))?;
                    let rows = engine.trash_rows(now_unix());
                    let (file_id, _, _) = rows
                        .get(index)
                        .ok_or_else(|| EngineError::State("trash এ file নেই".into()))?;
                    engine.restore_file(*file_id, now_unix())?;
                    status = "File ফিরিয়ে আনা হয়েছে".into();
                }
                "trash-purge" => {
                    if !purge_armed {
                        purge_armed = true;
                        status =
                            "নিশ্চিত হলে আবার চাপুন। 30 দিন পেরোনো file চিরদিনের জন্য মুছবে, শুধু channel owner পারবে।"
                                .into();
                    } else {
                        purge_armed = false;
                        let count = engine.purge_trash(now_unix(), true)?;
                        status = format!("{count} file চিরদিনের জন্য মোছা হয়েছে");
                    }
                }
                a if a.starts_with("version-restore-") => {
                    let index: usize = a
                        .trim_start_matches("version-restore-")
                        .parse()
                        .map_err(|_| EngineError::State("version বাছা যায়নি".into()))?;
                    let rows = engine.version_rows();
                    let (file_id, revision, _) = rows
                        .get(index)
                        .ok_or_else(|| EngineError::State("version নেই".into()))?;
                    engine.restore_version(*file_id, *revision, now_unix())?;
                    status = "আগের version ফিরিয়ে আনা হয়েছে".into();
                }
                "cycle-lock-timeout" => {
                    engine.settings.lock_timeout_min = match engine.settings.lock_timeout_min {
                        0 => 5,
                        5 => 15,
                        15 => 30,
                        30 => 60,
                        _ => 0,
                    };
                }
                "cycle-upload-speed" => {
                    engine.settings.upload_limit_kib_per_sec =
                        match engine.settings.upload_limit_kib_per_sec {
                        None => Some(256),
                        Some(256) => Some(512),
                        Some(512) => Some(1024),
                        Some(1024) => Some(2048),
                        _ => None,
                    };
                }
                "clear-cache" => {
                    let freed = engine.clear_cache()?;
                    status = format!("Cache মোছা হয়েছে: {}", format_bytes(freed));
                }
                "sync-on" => engine.settings.sync_enabled = true,
                "sync-off" => engine.settings.sync_enabled = false,
                "repair-journal-gap" => {
                    engine.accept_journal_gap_and_repair(now_unix())?;
                    status = "তালিকা repair হয়েছে, লেখা আবার চলবে".into();
                }
                "add-code" => {
                    let code = engine.add_recovery_code()?;
                    status = format!("New code: {code}");
                }
                "download-codes" => {
                    let codes = engine.pending_codes().to_vec();
                    if codes.is_empty() {
                        return Err(EngineError::State(
                            "code আর দেখানো যায় না, শুধু setup এর সময় একবার".into(),
                        ));
                    }
                    let path = save_recovery_codes(&codes)?;
                    status = format!(
                        "Saved: {} — print or copy it to paper, then delete the file. Downloads may sync to cloud storage. Anyone with this file can open the drive.",
                        path.display()
                    );
                }
                "copy-problem-report" => {
                    let (path, copied) = td_app::diag::save_report(
                        &dir2,
                        env!("CARGO_PKG_VERSION"),
                        std::env::consts::OS,
                    )?;
                    status = if copied {
                        "Problem report copied. Paste it where you report the bug.".into()
                    } else {
                        format!("Problem report saved: {}", path.display())
                    };
                }
                "view-log" => {
                    let path = dir2.join("activity.log");
                    let text = engine
                        .log
                        .iter()
                        .map(|e| e.to_json_line())
                        .collect::<Vec<_>>()
                        .join("\n");
                    std::fs::write(&path, text)?;
                    open_external(&path);
                }
                "log-out" | "switch-account" => {
                    // Remote sign-out ব্যর্থ হলেও engine স্থানীয়ভাবে
                    // lock হয়ে NeedsLogin: login page এই যাবে,
                    // error status এ দেখাবে।
                    let result = engine.log_out();
                    window.set_page("setup-login".into());
                    result?;
                }
                _ => {}
            }
            Ok(())
        })();
        match &result {
            Ok(()) => td_app::diag::log_event(&dir2, now_unix(), "action-ok", action.as_str()),
            Err(e) => {
                td_app::diag::log_event(
                    &dir2,
                    now_unix(),
                    "action-error",
                    &format!("{}: {e}", action.as_str()),
                );
                status = e.to_string();
            }
        }
        let locked_now = was_unlocked
            && !engine.is_unlocked()
            && matches!(engine.state, td_app::engine::SetupState::Locked);
        if locked_now {
            window.set_page("lock".into());
        }
        // Logout/switch-account এ state Locked নয়, NeedsLogin:
        // তবু plaintext cleanup একইভাবে লাগবে। Unlock থেকে
        // locked হওয়ার যেকোনো পথেই gate খুলবে।
        let cleanup_now = action.as_str() == "lock"
            || locked_now
            || (was_unlocked && !engine.is_unlocked());
        let _ = engine.save_local_state(&dir2);
        refresh(&window, &engine, &status);
        drop(engine);
        if cleanup_now {
            let staged = mount_backend_action
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .clear_staged();
            if let Some(message) = cleanup_failure(&dir2, staged, clear_plaintext(&dir2)) {
                let mut engine = lock_engine(eng.as_ref());
                engine.last_error = Some(message);
                refresh(&window, &engine, &status);
            }
        }
        if matches!(action.as_str(), "resume-queue" | "sync-on") {
            spawn_upload_worker(&eng, &dir2, window.as_weak(), &worker);
        }
    });

    let weak = window.as_weak();
    let eng = engine.clone();
    let dir2 = dir.clone();
    let worker = worker_running.clone();
    let activity = last_activity.clone();
    window.on_submit(move |kind, value| {
        // Submit ও activity: unlock এর পরপরই timeout tick
        // যেন আবার lock না করে।
        activity.store(now_unix(), Ordering::SeqCst);
        let Some(window) = weak.upgrade() else { return };
        // Passphrase/code এর copy ব্যবহারের পর মুছে যাবে।
        // UI এর নিজের SharedString copy Slint এর হাতে, সেটা
        // input খালি করে দেওয়া হয় সফল হলে।
        let value = zeroize::Zeroizing::new(value.to_string());
        // Settings submit unlock ছাড়া নয় (action gate এর
        // একই নিয়ম, submit পথেও)।
        if submit_requires_unlock(kind.as_str()) {
            let engine = lock_engine(eng.as_ref());
            if !engine.is_unlocked() {
                window.set_page(page_for_state(&engine.state).into());
                refresh(&window, &engine, "");
                return;
            }
        }
        // Letter বদলের service/registry IO engine lock ধরে
        // নয় (apply_letter_change নিজে lock ছেড়ে করে)।
        if kind.as_str() == "drive-letter" {
            let status = apply_letter_change(&eng, value.as_str());
            drop(value);
            let mut engine = lock_engine(eng.as_ref());
            let _ = engine.save_local_state(&dir2);
            refresh(&window, &engine, &status);
            return;
        }
        let mut engine = lock_engine(eng.as_ref());
        let mut status = String::new();
        let result: std::result::Result<(), EngineError> = (|| {
            match kind.as_str() {
                "setup" => match engine.state.clone() {
                    SetupState::NeedsLogin => {
                        engine.login_phone(value.as_str())?;
                    }
                    SetupState::NeedsCode => {
                        engine.login_code(value.as_str())?;
                    }
                    SetupState::NeedsPassword => {
                        engine.login_password(value.as_str())?;
                    }
                    SetupState::NeedsPassphrase { existing: true } => {
                        engine.unlock(value.as_str())?;
                    }
                    SetupState::NeedsPassphrase { existing: false } => {
                        engine.set_passphrase(value.as_str())?;
                    }
                    _ => {}
                },
                "confirm-codes" => engine.confirm_codes_written(value.as_str())?,
                "add-admin-post" => {
                    engine.add_admin(value.as_str(), AdminPreset::PostOnly)?;
                    status = "Post-only admin যোগ হয়েছে".into();
                }
                "add-admin-full" => {
                    engine.add_admin(value.as_str(), AdminPreset::Full)?;
                    status = "Full admin যোগ হয়েছে".into();
                }
                "report-problem" => {
                    if value.trim().is_empty() {
                        return Err(EngineError::State("আগে লিখুন কী সমস্যা হয়েছে".into()));
                    }
                    let (path, copied, url) = td_app::diag::save_report_with_description(
                        &dir2,
                        env!("CARGO_PKG_VERSION"),
                        std::env::consts::OS,
                        value.as_str(),
                    )?;
                    let opened = open_external(&PathBuf::from(url));
                    status = match (opened, copied) {
                        (true, true) => {
                            "Report page opened. The full report is also copied.".into()
                        }
                        (true, false) => {
                            format!("Report page opened. Full report saved: {}", path.display())
                        }
                        (false, true) => "Could not open the browser. The report is copied, paste it to the developer.".into(),
                        (false, false) => {
                            format!("Could not open the browser. Report saved: {}", path.display())
                        }
                    };
                }
                "sync-folder" => {
                    if !engine.is_unlocked() {
                        return Err(EngineError::State("আগে unlock করুন".into()));
                    }
                    let folder = value.trim().to_string();
                    if folder.is_empty() || !std::path::Path::new(&folder).is_dir() {
                        return Err(EngineError::State(
                            "ওই folder পাওয়া যায়নি, ঠিক path দিন".into(),
                        ));
                    }
                    engine.settings.sync_folder = Some(folder);
                    engine.settings.sync_enabled = true;
                    status = "Auto sync folder বসানো হয়েছে".into();
                }
                "unlock" => engine.unlock(value.as_str())?,
                "repair-anchor" => {
                    engine.repair_known_head_anchor(value.as_str())?;
                    status = "Safety record repaired and unlocked".into();
                }
                "unlock-recovery" => {
                    engine.unlock_with_recovery_code(value.as_str())?;
                    status = "Unlocked with a recovery code. Set a new passphrase below.".into();
                }
                "reset-passphrase" => {
                    engine.reset_passphrase_after_recovery(value.as_str())?;
                    status = "নতুন passphrase বসেছে".into();
                }
                "change-passphrase" => {
                    let (old, new) = value
                        .split_once('\n')
                        .ok_or_else(|| EngineError::State("দুটো passphrase ই দিন".into()))?;
                    engine.change_passphrase(old, new)?;
                    status = "Passphrase বদলে গেছে".into();
                }
                _ => {}
            }
            Ok(())
        })();
        drop(value);
        match result {
            Ok(()) => {
                window.set_lock_input("".into());
                window.set_setup_input("".into());
                window.set_codes_input("".into());
                window.set_reset_input("".into());
                window.set_change_old_input("".into());
                window.set_change_new_input("".into());
                window.set_admin_input("".into());
                if kind.as_str() == "report-problem" {
                    window.set_report_input("".into());
                }
                if !matches!(
                    kind.as_str(),
                    "sync-folder" | "drive-letter" | "report-problem" | "change-passphrase" | "add-admin-post" | "add-admin-full"
                ) {
                    window.set_page(page_for_state(&engine.state).into());
                }
            }
            Err(e) => {
                td_app::diag::log_event(
                    &dir2,
                    now_unix(),
                    "submit-error",
                    &format!("{}: {e}", kind.as_str()),
                );
                status = e.to_string();
            }
        }
        let _ = engine.save_local_state(&dir2);
        refresh(&window, &engine, &status);
        let unlocked = engine.is_unlocked();
        drop(engine);
        if unlocked {
            spawn_upload_worker(&eng, &dir2, window.as_weak(), &worker);
        }
    });

    // Tray: menu থেকে window, drive, pause, settings, lock, quit।
    let tray = TrayIcon::new()?;
    {
        let weak = window.as_weak();
        tray.on_open_app(move || {
            if let Some(window) = weak.upgrade() {
                let _ = window.show();
            }
        });
    }
    {
        let eng = engine.clone();
        let dir2 = dir.clone();
        let weak = window.as_weak();
        let mount_backend = mount_backend.clone();
        let folder_mount = folder_mount.clone();
        tray.on_toggle_drive(move || {
            // Locked অবস্থায় tray দিয়ে drive চালু/বন্ধ নয়,
            // lock পাতা দেখানো হবে।
            if !lock_engine(eng.as_ref()).is_unlocked() {
                if let Some(window) = weak.upgrade() {
                    let engine = lock_engine(eng.as_ref());
                    window.set_page(page_for_state(&engine.state).into());
                    refresh(&window, &engine, "");
                    drop(engine);
                    let _ = window.show();
                }
                return;
            }
            // Tray toggle ও আসল drive চালু/বন্ধ করে, শুধু
            // settings এর পতাকা নয়। Mount/unmount engine lock
            // ছাড়া, FUSE ডাকের deadlock এড়াতে।
            let present = !lock_engine(eng.as_ref()).settings.drive_enabled;
            let status = apply_drive_present(&eng, present, &mount_backend, &folder_mount);
            let mut engine = lock_engine(eng.as_ref());
            let _ = engine.save_local_state(&dir2);
            if let Some(window) = weak.upgrade() {
                refresh(&window, &engine, &status);
            }
        });
    }
    {
        let eng = engine.clone();
        tray.on_pause_uploads(move || {
            lock_engine(eng.as_ref()).pause_queue();
        });
    }
    {
        let eng = engine.clone();
        let weak = window.as_weak();
        tray.on_open_settings(move || {
            if let Some(window) = weak.upgrade() {
                // Locked অবস্থায় settings নয়, lock পাতা:
                // tray দিয়ে lock bypass হবে না।
                let engine = lock_engine(eng.as_ref());
                window.set_page(tray_settings_page(&engine.state).into());
                refresh(&window, &engine, "");
                drop(engine);
                let _ = window.show();
            }
        });
    }
    {
        let eng = engine.clone();
        let dir2 = dir.clone();
        let weak = window.as_weak();
        let mount_backend = mount_backend.clone();
        tray.on_lock_drive(move || {
            // সম্পাদনা queue তে না উঠলে lock নয়।
            if let Err(message) = flush_staged_before_lock(&dir2, &mount_backend) {
                let mut engine = lock_engine(eng.as_ref());
                engine.last_error = Some(message.clone());
                if let Some(window) = weak.upgrade() {
                    refresh(&window, &engine, &message);
                    let _ = window.show();
                }
                return;
            }
            {
                let mut engine = lock_engine(eng.as_ref());
                engine.lock();
                let _ = engine.save_local_state(&dir2);
                if let Some(window) = weak.upgrade() {
                    window.set_page("lock".into());
                    refresh(&window, &engine, "");
                    let _ = window.show();
                }
            }
            let staged = mount_backend
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .clear_staged();
            if let Some(message) = cleanup_failure(&dir2, staged, clear_plaintext(&dir2)) {
                let mut engine = lock_engine(eng.as_ref());
                engine.last_error = Some(message);
                if let Some(window) = weak.upgrade() {
                    window.set_page("lock".into());
                    refresh(&window, &engine, "");
                    let _ = window.show();
                }
            }
        });
    }
    {
        let eng = engine.clone();
        let dir2 = dir.clone();
        let weak = window.as_weak();
        let mount_backend = mount_backend.clone();
        #[cfg(unix)]
        let folder_mount = folder_mount.clone();
        tray.on_quit_app(move || {
            // সম্পাদনা queue তে না উঠলে quit নয়, window
            // দেখিয়ে কারণ জানানো হয়। Flush এর পরের
            // save_local_state queue হিসাবও রাখে।
            if let Err(message) = flush_staged_before_lock(&dir2, &mount_backend) {
                let mut engine = lock_engine(eng.as_ref());
                engine.last_error = Some(message.clone());
                if let Some(window) = weak.upgrade() {
                    refresh(&window, &engine, &message);
                    let _ = window.show();
                }
                return;
            }
            let mut engine = lock_engine(eng.as_ref());
            if let Err(e) = engine.save_local_state(&dir2) {
                td_app::diag::log_event(&dir2, now_unix(), "state-save-failed", &e.to_string());
            }
            // Plaintext cache আর খোলা session file রেখে
            // বন্ধ নয়: cache মোছা, session DPAPI মোড়ানো
            // (Windows) shutdown এ (H5)।
            if let Err(e) = engine.clear_cache() {
                td_app::diag::log_event(&dir2, now_unix(), "cache-clear-failed", &e.to_string());
            }
            // Shutdown ব্যর্থ হলে session মোড়ানো হয়নি
            // (Windows DPAPI): পর্দা বন্ধ হচ্ছে বলে চুপ
            // নয়, diagnostic log এ কারণ থাকে যাতে পরের
            // start/report এ বোঝা যায়।
            if let Err(e) = engine.transport().shutdown() {
                td_app::diag::log_event(
                    &dir2,
                    now_unix(),
                    "session-shutdown-failed",
                    &e.to_string(),
                );
            }
            drop(engine);
            let staged = mount_backend
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .clear_staged();
            // বন্ধ হওয়ার পথে পর্দা নেই: ব্যর্থতা diagnostic
            // log এ থাকে, পরের start এ sweep আবার চেষ্টা করে।
            let _ = cleanup_failure(&dir2, staged, clear_plaintext(&dir2));
            // Folder unmount করে বন্ধ: mount ঝুলে থাকলে Finder
            // মরা folder দেখাত।
            #[cfg(unix)]
            if let Some(FolderMountState::Live(session, _)) = folder_mount
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                if let Err(e) = session.umount_and_join() {
                    eprintln!("Drive folder unmount হয়নি: {e}");
                }
            }
            let _ = slint::quit_event_loop();
        });
    }
    // Window বন্ধ করলে tray তে থাকে, quit tray থেকেই।
    window
        .window()
        .on_close_requested(|| slint::CloseRequestResponse::HideWindow);
    window.show()?;
    tray.show()?;
    slint::run_event_loop()
}

fn open_external(path: &PathBuf) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // cmd /C start নয়: URL এর & কে cmd separator ধরত।
        let windir = std::env::var_os("WINDIR")
            .or_else(|| std::env::var_os("SystemRoot"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        return std::process::Command::new(windir.join("System32").join("rundll32.exe"))
            .args(["url.dll,FileProtocolHandler", &path.to_string_lossy()])
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .spawn()
            .is_ok();
    }
    #[cfg(target_os = "macos")]
    return std::process::Command::new("/usr/bin/open")
        .arg(path)
        .spawn()
        .is_ok();
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    return std::process::Command::new("/usr/bin/xdg-open")
        .arg(path)
        .spawn()
        .is_ok();
}

#[cfg(test)]
mod tests {
    use super::{
        action_requires_unlock, cleanup_failure, clear_channel_sync_error, clear_plaintext,
        last_sync_text, lock_recover, merge_api_config, note_channel_sync_error,
        resolve_api_config, save_recovery_codes_to, submit_requires_unlock, tray_settings_page,
        AppTransport, ChannelTransport, Engine, SetupState, SyncRunningPanicGuard,
        UploadWorkerGate,
    };
    use td_app::engine::UnavailableTransport;

    #[test]
    fn channel_sync_error_surfaces_and_clears() {
        let mut engine = Engine::new(
            UnavailableTransport {
                reason: "test".into(),
            },
            super::Settings::default(),
        );
        note_channel_sync_error(&mut engine, &"network নেই");
        assert_eq!(
            engine.last_error.as_deref(),
            Some("channel sync এ সমস্যা: network নেই")
        );
        // অন্য error সফল sync এ মোছে না, শুধু channel sync এরটা।
        engine.last_error = Some("অন্য সমস্যা".into());
        clear_channel_sync_error(&mut engine);
        assert_eq!(engine.last_error.as_deref(), Some("অন্য সমস্যা"));
        note_channel_sync_error(&mut engine, &"আবার");
        clear_channel_sync_error(&mut engine);
        assert_eq!(engine.last_error, None);
    }

    #[test]
    fn tray_settings_does_not_bypass_lock() {
        // Locked/setup অবস্থায় tray Settings lock/setup
        // পাতায় যাবে, settings এ নয়। Ready তেই settings।
        assert_eq!(tray_settings_page(&SetupState::Locked), "lock");
        assert_eq!(tray_settings_page(&SetupState::NeedsLogin), "setup-login");
        assert_eq!(
            tray_settings_page(&SetupState::ShowingRecoveryCodes),
            "setup-codes"
        );
        assert_eq!(tray_settings_page(&SetupState::Ready), "settings");
        // Settings বদলের action/submit unlock চায়, setup
        // আর lock পাতার কাজ চায় না।
        for action in [
            "cycle-lock-timeout",
            "sync-on",
            "remove-drive",
            "drive-letter-X",
            "autostart-off",
            "add-code",
            "log-out",
        ] {
            assert!(action_requires_unlock(action), "{action}");
        }
        for action in ["create-channel", "existing-channel", "lock", "pause-queue"] {
            assert!(!action_requires_unlock(action), "{action}");
        }
        assert!(submit_requires_unlock("sync-folder"));
        assert!(submit_requires_unlock("change-passphrase"));
        assert!(!submit_requires_unlock("unlock"));
        assert!(!submit_requires_unlock("setup"));
    }

    #[test]
    fn recovery_export_warns_and_never_overwrites() {
        // I2: file এর ভিতরে সতর্কতা, আগের file থাকলে
        // নতুন নাম, Unix এ 0600।
        let dir =
            std::env::temp_dir().join(format!("td-recovery-export-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("recovery-codes.txt"), b"old").unwrap();
        let codes = vec!["alpha-beta-gamma-delta-epsilon".to_string()];
        let path = save_recovery_codes_to(&codes, &dir).unwrap();
        assert_eq!(
            path.file_name().unwrap().to_string_lossy(),
            "recovery-codes-2.txt"
        );
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.starts_with("Tele Stash recovery codes."));
        assert!(body.contains("Anyone with this file can open the drive."));
        assert!(body.contains("alpha-beta-gamma-delta-epsilon"));
        assert_eq!(
            std::fs::read_to_string(dir.join("recovery-codes.txt")).unwrap(),
            "old"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plaintext_cleanup_failure_surfaces() {
        // Lock cleanup ব্যর্থ হলে নীরব নয়: error ফেরে আর
        // cleanup_failure দেখানোর বার্তা বানায়। activity.log
        // এর জায়গায় folder থাকলে remove_file ব্যর্থ হয়।
        let dir = std::env::temp_dir().join(format!("td-cleanup-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("mount-staging")).unwrap();
        std::fs::write(dir.join("mount-staging").join("stage-x"), b"plain").unwrap();
        std::fs::create_dir_all(dir.join("activity.log")).unwrap();
        let result = clear_plaintext(&dir);
        assert!(result.is_err(), "cleanup failure must surface");
        // বাকিগুলো তবু মোছা হয়েছে।
        assert!(!dir.join("mount-staging").join("stage-x").exists());
        let message = cleanup_failure(&dir, Ok(()), result).unwrap();
        assert!(message.contains("plaintext"), "{message}");
        assert!(cleanup_failure(&dir, Ok(()), Ok(())).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn sync_dir_failure_surfaces() {
        // Directory sync ব্যর্থতা atomic write এর durability
        // ভাঙে, তাই error ফেরত যাবে, চুপচাপ Ok নয়।
        let missing =
            std::env::temp_dir().join(format!("td-sync-dir-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&missing);
        assert!(super::sync_dir(&missing).is_err());
        assert!(super::sync_dir(std::path::Path::new("")).is_ok());
        assert!(super::sync_dir(&std::env::temp_dir()).is_ok());
    }

    #[test]
    fn last_sync_text_shows_age_not_just_synced() {
        assert_eq!(last_sync_text(None, 1_000), "Never");
        assert_eq!(last_sync_text(Some(1_000), 1_000), "Just now");
        assert_eq!(last_sync_text(Some(1_000), 1_000 + 5 * 60), "5 min ago");
        assert_eq!(last_sync_text(Some(1_000), 1_000 + 3 * 60 * 60), "3 h ago");
        assert_eq!(
            last_sync_text(Some(1_000), 1_000 + 24 * 60 * 60),
            "1 day ago"
        );
        assert_eq!(
            last_sync_text(Some(1_000), 1_000 + 4 * 24 * 60 * 60),
            "4 days ago"
        );
    }

    #[test]
    fn app_transport_delegates_channel_photo_and_delete() {
        // Delegate না থাকলে trait default এর "এই transport এ
        // নেই" error আসত, আসল app এ channel logo/delete
        // সবসময় fail করত। Unavailable এর নিজের reason
        // ফিরলেই বোঝা যায় ডাকটা ভিতরের transport এ গেছে।
        let mut transport = AppTransport::Unavailable(UnavailableTransport {
            reason: "config নেই".into(),
        });
        let photo_err = transport.set_channel_photo(1, b"png").unwrap_err();
        assert!(photo_err.to_string().contains("config নেই"), "{photo_err}");
        let delete_err = transport.delete_channel(1).unwrap_err();
        assert!(
            delete_err.to_string().contains("config নেই"),
            "{delete_err}"
        );
    }

    #[test]
    fn partial_config_does_not_discard_env_credentials() {
        // Environment এ id, config এ শুধু hash।
        let (id, hash) = merge_api_config(Some(42), None, Some("api_hash=filehash\n"));
        assert_eq!(id, Some(42));
        assert_eq!(hash.as_deref(), Some("filehash"));
        // Environment এ hash, config এ ভুল id আর অন্য hash:
        // hash environment এরটাই থাকবে, ভুল id ফাঁকা থাকবে।
        let (id, hash) = merge_api_config(
            None,
            Some("envhash".into()),
            Some("api_id=notanumber\napi_hash=filehash\n"),
        );
        assert_eq!(id, None);
        assert_eq!(hash.as_deref(), Some("envhash"));
        // খালি config মান environment এরটা মুছবে না, আর
        // দুটোই environment এ থাকলে config পড়াই হয় না।
        let (id, hash) = merge_api_config(Some(7), Some("envhash".into()), Some("api_hash=\n"));
        assert_eq!(id, Some(7));
        assert_eq!(hash.as_deref(), Some("envhash"));
        // কিছুই না থাকলে config থেকেই দুটো।
        let (id, hash) = merge_api_config(None, None, Some("api_id=9\napi_hash=h\n"));
        assert_eq!(id, Some(9));
        assert_eq!(hash.as_deref(), Some("h"));
    }

    #[test]
    fn empty_or_invalid_env_falls_back_to_config_file() {
        let config = || Some("api_id=9\napi_hash=filehash\n".to_string());
        // Env hash খালি: config.txt পড়া হবেই, আগের bug এ
        // খালি string থাকলেই config পড়া হতো না।
        let (id, hash) =
            resolve_api_config(Some("42".into()), Some(String::new()), (None, None), config);
        assert_eq!(id, Some(42));
        assert_eq!(hash.as_deref(), Some("filehash"));
        // Env hash শুধু whitespace, id ও whitespace ঘেরা।
        let (id, hash) = resolve_api_config(
            Some(" 42 ".into()),
            Some("   ".into()),
            (None, None),
            config,
        );
        assert_eq!(id, Some(42));
        assert_eq!(hash.as_deref(), Some("filehash"));
        // Env id ভুল/ঋণাত্মক: config থেকে id, env hash থাকে।
        let (id, hash) = resolve_api_config(
            Some("notanumber".into()),
            Some("envhash".into()),
            (None, None),
            config,
        );
        assert_eq!(id, Some(9));
        assert_eq!(hash.as_deref(), Some("envhash"));
        let (id, hash) = resolve_api_config(
            Some("-3".into()),
            Some(" envhash ".into()),
            (None, None),
            config,
        );
        assert_eq!(id, Some(9));
        assert_eq!(hash.as_deref(), Some("envhash"));
        // দুটোই env এ ঠিক থাকলে config পড়া হয় না।
        let (id, hash) = resolve_api_config(
            Some("42".into()),
            Some("envhash".into()),
            (None, None),
            || panic!("config পড়ার কথা নয়"),
        );
        assert_eq!(id, Some(42));
        assert_eq!(hash.as_deref(), Some("envhash"));
    }

    #[test]
    fn built_in_api_identity_fills_gaps_but_runtime_wins() {
        let built_in = (Some("123"), Some("builtinhash"));
        // কিছুই নেই: release build এর পরিচয়ই login এর ভরসা।
        let (id, hash) = resolve_api_config(None, None, built_in, || None);
        assert_eq!(id, Some(123));
        assert_eq!(hash.as_deref(), Some("builtinhash"));
        // Runtime env থাকলে সেটাই জেতে, config ও built-in নয়।
        let (id, hash) =
            resolve_api_config(Some("42".into()), Some("envhash".into()), built_in, || {
                panic!("config পড়ার কথা নয়")
            });
        assert_eq!(id, Some(42));
        assert_eq!(hash.as_deref(), Some("envhash"));
        // Config থাকলে built-in এর আগে config।
        let (id, hash) = resolve_api_config(None, None, built_in, || {
            Some("api_id=9\napi_hash=filehash\n".to_string())
        });
        assert_eq!(id, Some(9));
        assert_eq!(hash.as_deref(), Some("filehash"));
        // আংশিক runtime: ফাঁকটা built-in পূরণ করে।
        let (id, hash) = resolve_api_config(Some("42".into()), None, built_in, || None);
        assert_eq!(id, Some(42));
        assert_eq!(hash.as_deref(), Some("builtinhash"));
        // Secret ছাড়া build: খালি/ভুল built-in মানে পরিচয় নেই,
        // ভুয়া মান দিয়ে login চেষ্টা হবে না।
        let (id, hash) = resolve_api_config(None, None, (Some(""), Some("  ")), || None);
        assert_eq!(id, None);
        assert_eq!(hash, None);
        let (id, hash) = resolve_api_config(None, None, (Some("notanumber"), None), || None);
        assert_eq!(id, None);
        assert_eq!(hash, None);
    }

    #[test]
    fn upload_worker_gate_keeps_flush_wake() {
        let gate = UploadWorkerGate::new();
        assert!(gate.try_start());
        // চলা অবস্থায় flush wake: নতুন thread নয়, চিহ্ন থাকে।
        assert!(!gate.try_start());
        // থামার মুহূর্তে চিহ্ন দেখে আরেক পাক, তারপর থামে।
        assert!(gate.finish());
        assert!(!gate.finish());
        // থামার পর wake আবার শুরু করতে পারে।
        assert!(gate.try_start());
        gate.abort();
        assert!(gate.try_start());
        assert!(!gate.finish());
    }

    #[test]
    fn poisoned_mutex_recovers_instead_of_panicking() {
        // GUI callback এর lock().unwrap() poison এ পুরো app
        // ভাঙত। এখন guard ফেরে, poison মুছে যায়, পরের
        // lock স্বাভাবিক।
        let mutex = std::sync::Arc::new(std::sync::Mutex::new(vec![1]));
        let poisoner = mutex.clone();
        let joined = std::thread::spawn(move || {
            let mut guard = poisoner.lock().unwrap();
            guard.push(2);
            panic!("মাঝপথে ভাঙা কাজ");
        })
        .join();
        assert!(joined.is_err());
        let (guard, poisoned) = lock_recover(&mutex);
        assert!(poisoned);
        assert_eq!(*guard, vec![1, 2]);
        drop(guard);
        let (guard, poisoned) = lock_recover(&mutex);
        assert!(!poisoned);
        assert_eq!(*guard, vec![1, 2]);
    }

    #[test]
    fn sync_running_guard_releases_gate_on_panic() {
        // Upload/sync ধাপে panic এর পর gate আটকে থাকলে
        // পরের চেষ্টা আর কখনো শুরু হতো না।
        let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let in_thread = running.clone();
        let joined = std::thread::spawn(move || {
            let _guard = SyncRunningPanicGuard(in_thread);
            panic!("sync ধাপে ভাঙন");
        })
        .join();
        assert!(joined.is_err());
        assert!(!running.load(std::sync::atomic::Ordering::SeqCst));
    }
}
