#![cfg_attr(windows, windows_subsystem = "windows")]

//! Tele Stash মূল app।
//!
//! UI (Slint, 440x640, dark/light, software renderer) engine এর
//! সাথে জোড়া: বোতাম engine এর আসল কাজে যায়, পর্দার সংখ্যা
//! engine এর আসল হিসাব থেকে আসে, dummy data নেই। api_id/api_hash
//! config file বা environment থেকে, code এ বসানো নেই। Config না
//! থাকলে app খোলে কিন্তু login এ পরিষ্কার error দেখায়, ভুয়া
//! সাফল্য নয়।

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use slint::ComponentHandle;
use td_app::engine::{
    format_bytes, now_unix, state_dir, AdminPreset, AdminRef, ChannelRef, ChannelTransport, Engine,
    EngineError, KeyringSessionStore, LoginStep, Result, ScannedMessage, Settings, SetupState,
    UnavailableTransport,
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
    fn create_private_channel(&mut self, title: &str) -> Result<ChannelRef> {
        delegate!(self, create_private_channel(title))
    }
    fn list_channels(&mut self) -> Result<Vec<ChannelRef>> {
        delegate!(self, list_channels())
    }
    fn upload_part(&mut self, c: i64, n: &str, b: &[u8], cap: &str) -> Result<i64> {
        delegate!(self, upload_part(c, n, b, cap))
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
    fn delete_messages(&mut self, c: i64, ids: &[i64]) -> Result<()> {
        delegate!(self, delete_messages(c, ids))
    }
}

/// Config: TD_API_ID/TD_API_HASH environment, নয়তো state dir এর
/// config.txt তে api_id= আর api_hash= লাইন। Public build এ কোনো
/// আসল credential থাকে না।
fn load_transport(dir: &std::path::Path) -> AppTransport {
    let mut api_id = std::env::var("TD_API_ID").ok().and_then(|v| v.parse().ok());
    let mut api_hash = std::env::var("TD_API_HASH").ok();
    if api_id.is_none() || api_hash.is_none() {
        if let Ok(text) = std::fs::read_to_string(dir.join("config.txt")) {
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    match k.trim() {
                        "api_id" => api_id = v.trim().parse().ok(),
                        "api_hash" => api_hash = Some(v.trim().to_string()),
                        _ => {}
                    }
                }
            }
        }
    }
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

type AppEngine = Engine<AppTransport>;

fn refresh(window: &MainWindow, engine: &AppEngine, status: &str) {
    let now = now_unix();
    let stats = engine.stats(now);
    window.set_storage_text(format_bytes(stats.total_stored_bytes).into());
    window.set_uploaded_text(format_bytes(stats.uploaded_this_month).into());
    window.set_downloaded_text(format_bytes(stats.downloaded_this_month).into());
    window.set_folders_text(stats.folder_count.to_string().into());
    window.set_files_text(stats.file_count.to_string().into());
    window.set_trash_text(format_bytes(stats.trash_bytes).into());
    window.set_last_sync_text(
        stats
            .last_sync_unix
            .map(|_| "Synced".to_string())
            .unwrap_or_else(|| "Never".to_string())
            .into(),
    );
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
    let selected = engine
        .selected_device
        .and_then(|id| engine.devices.devices.get(&id));
    window.set_device_read_only(selected.map(|d| d.read_only).unwrap_or(false));
    window.set_device_paused(
        selected
            .map(|d| d.state == DeviceState::Paused)
            .unwrap_or(false),
    );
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
    let (month, levels, totals, busiest, selected_day) = engine.heatmap(now);
    window.set_heat_month(month.into());
    window.set_heat_levels(slint::ModelRc::new(slint::VecModel::from(levels)));
    window.set_heat_totals(totals.into());
    window.set_heat_busiest(busiest.into());
    window.set_heat_selected(selected_day.into());
    window.set_heat_filter(match engine.activity_filter {
        ActivityFilter::All => 0,
        ActivityFilter::Uploads => 1,
        ActivityFilter::Downloads => 2,
    });
    let status = if status.is_empty() {
        engine.session_error.as_deref().unwrap_or("")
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

/// Upload পেছনের thread এ ধাপে ধাপে। প্রতিটা ধাপের পর lock ছেড়ে
/// UI কে refresh এর সুযোগ দেয়, তাই window আটকায় না।
fn spawn_upload_worker(
    engine: &Arc<Mutex<AppEngine>>,
    dir: &std::path::Path,
    weak: slint::Weak<MainWindow>,
    running: &Arc<AtomicBool>,
) {
    if running.swap(true, Ordering::SeqCst) {
        return;
    }
    let engine = engine.clone();
    let dir = dir.to_path_buf();
    let running = running.clone();
    std::thread::spawn(move || {
        // Worker শুরুর আগে অন্য device এর বদল আর auto sync folder
        // দেখে নেওয়া। Block/revoke হয়ে থাকলে sync lock করে দেবে।
        {
            let mut engine = engine.lock().unwrap();
            if engine.is_unlocked() {
                let _ = engine.sync_from_channel();
                if engine.is_unlocked() {
                    let _ = engine.auto_sync_once(now_unix());
                }
                let _ = engine.save_local_state(&dir);
            }
        }
        loop {
            let more = {
                let mut engine = engine.lock().unwrap();
                match engine.run_queue_step(now_unix()) {
                    Ok(more) => {
                        let _ = engine.save_local_state(&dir);
                        more
                    }
                    Err(_) => false,
                }
            };
            let weak2 = weak.clone();
            let engine2 = engine.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(window) = weak2.upgrade() {
                    if let Ok(engine) = engine2.try_lock() {
                        refresh(&window, &engine, "");
                    }
                }
            });
            if !more {
                running.store(false, Ordering::SeqCst);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(30));
        }
    });
}

fn main() -> std::result::Result<(), slint::PlatformError> {
    if std::env::var_os("SLINT_BACKEND").is_none() {
        std::env::set_var("SLINT_BACKEND", "winit-software");
    }
    let dir = state_dir();
    let _ = std::fs::create_dir_all(&dir);
    let transport = load_transport(&dir);
    let mut engine = Engine::new(transport, Settings::default())
        .with_session_store(Box::new(KeyringSessionStore));
    engine.cache_dir = Some(dir.join("cache"));
    engine.load_local_state(&dir);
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
    let engine = Arc::new(Mutex::new(engine));
    let worker_running = Arc::new(AtomicBool::new(false));
    let window = MainWindow::new()?;
    window.set_page(page_for_state(&engine.lock().unwrap().state).into());
    refresh(&window, &engine.lock().unwrap(), &status);
    // অর্ধেক upload থাকলে unlock অবস্থায় নিজে থেকে আবার চলবে।
    if engine.lock().unwrap().is_unlocked() {
        spawn_upload_worker(&engine, &dir, window.as_weak(), &worker_running);
    }

    let weak = window.as_weak();
    let eng = engine.clone();
    let dir2 = dir.clone();
    let worker = worker_running.clone();
    let mut purge_armed = false;
    let mut logo_pending_existing: Option<bool> = None;
    window.on_action(move |action| {
        let Some(window) = weak.upgrade() else { return };
        let mut engine = eng.lock().unwrap();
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
                a if a.starts_with("device-") => {
                    engine.device_control(a.trim_start_matches("device-"))?;
                    status = "Device নিয়ন্ত্রণ বসানো হয়েছে".into();
                }
                "refresh-admins" => {
                    let admins = engine.refresh_admins()?;
                    status = format!("{} admin", admins.len());
                }
                "heat-prev" => engine.activity_month_offset -= 1,
                "heat-next" => engine.activity_month_offset += 1,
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
                    // আসল চালানো পেছনের thread এ, নিচে spawn হবে।
                }
                "drive-on" => engine.settings.drive_enabled = true,
                "drive-off" => engine.settings.drive_enabled = false,
                "remove-drive-ask" => window.set_show_remove_warning(true),
                "remove-drive" => {
                    // Warning popup UI তে দেখানো হয়েছে, হ্যাঁ এখানে
                    // এসেছে। Service বন্ধ, drive সরে যাবে, app থাকবে।
                    // Explorer এর logo icon ও সাথে সরে যাবে।
                    let mut svc = td_app::install::SystemServiceControl;
                    let mut icon = td_app::install::SystemDriveIconControl;
                    match td_app::install::remove_drive(
                        &mut svc,
                        &mut icon,
                        engine.settings.drive_letter,
                    ) {
                        Ok(()) => {}
                        Err(e) => status = e,
                    }
                    engine.settings.drive_enabled = false;
                    if status.is_empty() {
                        status = "Drive removed".into();
                    }
                }
                "add-drive" => {
                    // Service চালু, Explorer এ logo icon ও ফিরবে।
                    let mut svc = td_app::install::SystemServiceControl;
                    let mut icon = td_app::install::SystemDriveIconControl;
                    match td_app::install::add_drive(
                        &mut svc,
                        &mut icon,
                        engine.settings.drive_letter,
                    ) {
                        Ok(()) => status = "Drive added".into(),
                        Err(e) => status = e,
                    }
                    engine.settings.drive_enabled = true;
                }
                "theme-dark" => engine.settings.dark = true,
                "theme-light" => engine.settings.dark = false,
                "autostart-on" => engine.settings.autostart = true,
                "autostart-off" => engine.settings.autostart = false,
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
                "health-check" => {
                    let (summary, rows) = engine.health_check(now_unix());
                    window.set_health_text(
                        rows.iter()
                            .map(|(label, value)| format!("{label}: {value}"))
                            .collect::<Vec<_>>()
                            .join("\n")
                            .into(),
                    );
                    status = summary;
                }
                "clear-cache" => {
                    let freed = engine.clear_cache()?;
                    status = format!("Cache মোছা হয়েছে: {}", format_bytes(freed));
                }
                "sync-on" => engine.settings.sync_enabled = true,
                "sync-off" => engine.settings.sync_enabled = false,
                "sync-now" => {
                    engine.sync_from_channel()?;
                    let queued = engine.auto_sync_once(now_unix())?;
                    status = format!("Sync দেখা হয়েছে, {queued} file উঠবে");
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
                    std::fs::write(dir2.join("recovery-codes.txt"), codes.join("\n"))?;
                    status = "Saved to recovery-codes.txt — keep it on paper too".into();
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
                    engine.log_out()?;
                    window.set_page("setup-login".into());
                }
                _ => {}
            }
            Ok(())
        })();
        if let Err(e) = result {
            status = e.to_string();
        }
        let _ = engine.save_local_state(&dir2);
        refresh(&window, &engine, &status);
        drop(engine);
        if matches!(action.as_str(), "resume-queue" | "sync-now" | "sync-on") {
            spawn_upload_worker(&eng, &dir2, window.as_weak(), &worker);
        }
    });

    let weak = window.as_weak();
    let eng = engine.clone();
    let dir2 = dir.clone();
    let worker = worker_running.clone();
    window.on_submit(move |kind, value| {
        let Some(window) = weak.upgrade() else { return };
        let mut engine = eng.lock().unwrap();
        let mut status = String::new();
        let result: std::result::Result<(), EngineError> = (|| {
            match kind.as_str() {
                "setup" => match engine.state.clone() {
                    SetupState::NeedsLogin => {
                        engine.login_phone(&value)?;
                    }
                    SetupState::NeedsCode => {
                        engine.login_code(&value)?;
                    }
                    SetupState::NeedsPassword => {
                        engine.login_password(&value)?;
                    }
                    SetupState::NeedsPassphrase { existing: true } => {
                        engine.unlock(&value)?;
                    }
                    SetupState::NeedsPassphrase { existing: false } => {
                        engine.set_passphrase(&value)?;
                    }
                    _ => {}
                },
                "confirm-codes" => engine.confirm_codes_written(&value)?,
                "add-admin-post" => {
                    engine.add_admin(&value, AdminPreset::PostOnly)?;
                    status = "Post-only admin যোগ হয়েছে".into();
                }
                "add-admin-full" => {
                    engine.add_admin(&value, AdminPreset::Full)?;
                    status = "Full admin যোগ হয়েছে".into();
                }
                "sync-folder" => {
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
                "unlock" => engine.unlock(&value)?,
                "unlock-recovery" => engine.unlock_with_recovery_code(&value)?,
                _ => {}
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                window.set_input_text("".into());
                if kind.as_str() != "sync-folder" {
                    window.set_page(page_for_state(&engine.state).into());
                }
            }
            Err(e) => status = e.to_string(),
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
        tray.on_toggle_drive(move || {
            let mut engine = eng.lock().unwrap();
            engine.settings.drive_enabled = !engine.settings.drive_enabled;
            let _ = engine.save_local_state(&dir2);
            if let Some(window) = weak.upgrade() {
                refresh(&window, &engine, "");
            }
        });
    }
    {
        let eng = engine.clone();
        tray.on_pause_uploads(move || {
            eng.lock().unwrap().pause_queue();
        });
    }
    {
        let weak = window.as_weak();
        tray.on_open_settings(move || {
            if let Some(window) = weak.upgrade() {
                window.set_page("settings".into());
                let _ = window.show();
            }
        });
    }
    {
        let eng = engine.clone();
        let dir2 = dir.clone();
        let weak = window.as_weak();
        tray.on_lock_drive(move || {
            let mut engine = eng.lock().unwrap();
            engine.lock();
            let _ = engine.save_local_state(&dir2);
            if let Some(window) = weak.upgrade() {
                window.set_page("lock".into());
                refresh(&window, &engine, "");
                let _ = window.show();
            }
        });
    }
    {
        let eng = engine.clone();
        let dir2 = dir.clone();
        tray.on_quit_app(move || {
            let engine = eng.lock().unwrap();
            let _ = engine.save_local_state(&dir2);
            drop(engine);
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

fn open_external(path: &PathBuf) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", &path.to_string_lossy()])
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .spawn();
    }
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(path).spawn();
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(path).spawn();
}
