//! Drive যোগ করা, সরানো আর uninstall এর সিদ্ধান্ত।
//!
//! নিয়ম: Settings এ Remove drive, চাপলে warning popup,
//! কী হারাবেন আর নিশ্চিত কিনা, হ্যাঁ বা না। এর বেশি লেখা নয়,
//! ফিরিয়ে আনার কথা popup এ নয়। হ্যাঁ হলে service বন্ধ, drive
//! সরে যাবে, app থাকবে। Uninstall এ drive আর service দুটোই
//! সরে যাবে, cache মোছার আগে জিজ্ঞেস করা হবে।

/// Warning popup এর লেখা। বদলালে নিয়মটা মনে রাখতে হবে:
/// শুধু কী হারাবেন আর নিশ্চিত কিনা।
pub const REMOVE_DRIVE_WARNING: &str = "Remove Tele Stash from this PC?\n\nThe T: drive will disappear from File Explorer and the drive service will stop.\n\nAre you sure?";

pub const SERVICE_NAME: &str = "TeleStashService";

/// Explorer এ drive এর icon: registry তে drive letter এর নিচে
/// DefaultIcon এ .ico file এর path দিলে Explorer ওই icon
/// দেখায়, C: drive এর উপর Windows icon যেভাবে দেখায়।
/// Microsoft এর নথি: "Assign a Custom Icon and Label to a
/// Drive Letter"। Installer install এর সময় বসায়, app drive
/// add করলে ফিরিয়ে আনে, remove/uninstall এ সরিয়ে দেয়।
pub const DRIVE_ICONS_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons";

/// App folder এ থাকা logo file, installer ওখানেই রাখে।
pub const DRIVE_ICON_FILE: &str = "TeleStash.ico";

/// Drive letter এর icon registry key, যেমন ...\DriveIcons\T
pub fn drive_icon_key(letter: char) -> String {
    format!("{DRIVE_ICONS_KEY}\\{}", letter.to_ascii_uppercase())
}

/// Icon বসানো/সরানোর মুখ। আসল Windows এ reg.exe, test এ
/// নকল, যাতে add/remove এর সাথে icon ওঠানামা যাচাই হয়।
pub trait DriveIconControl {
    fn set_drive_icon(&mut self, letter: char) -> Result<(), String>;
    fn clear_drive_icon(&mut self, letter: char) -> Result<(), String>;
}

/// Windows registry দিয়ে icon নিয়ন্ত্রণ। HKLM এ লিখতে admin
/// লাগে; না পারলে পরিষ্কার error, drive এর কাজ আটকায় না।
pub struct SystemDriveIconControl;

impl DriveIconControl for SystemDriveIconControl {
    fn set_drive_icon(&mut self, letter: char) -> Result<(), String> {
        let icon = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join(DRIVE_ICON_FILE)))
            .ok_or("app folder পাওয়া যায়নি")?;
        let key = drive_icon_key(letter);
        run_reg(&[
            "add",
            &format!("{key}\\DefaultIcon"),
            "/ve",
            "/t",
            "REG_SZ",
            "/d",
            &icon.to_string_lossy(),
            "/f",
        ])?;
        run_reg(&[
            "add",
            &format!("{key}\\DefaultLabel"),
            "/ve",
            "/t",
            "REG_SZ",
            "/d",
            "Tele Stash",
            "/f",
        ])?;
        refresh_explorer_icons();
        Ok(())
    }

    fn clear_drive_icon(&mut self, letter: char) -> Result<(), String> {
        let key = drive_icon_key(letter);
        // শুধু আমাদের icon থাকলেই সরাব, অন্য কারো বসানো
        // icon থাকলে ছোঁব না।
        let current =
            run_reg(&["query", &format!("{key}\\DefaultIcon"), "/ve"]).unwrap_or_default();
        if !current.contains(DRIVE_ICON_FILE) {
            return Ok(());
        }
        run_reg(&["delete", &key, "/f"])?;
        refresh_explorer_icons();
        Ok(())
    }
}

#[cfg(windows)]
fn run_reg(args: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new("reg.exe")
        .args(args)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "drive icon registry তে লেখা যায়নি: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

#[cfg(not(windows))]
fn run_reg(_args: &[&str]) -> Result<String, String> {
    Err("drive icon শুধু Windows এ আছে".into())
}

/// Explorer কে icon cache নতুন করে দেখতে বলা, যাতে বদলটা
/// সঙ্গে সঙ্গে দেখা যায়। ব্যর্থ হলে চুপ, icon তবু বসে থাকে,
/// Explorer আবার খুললে দেখা যাবে।
#[cfg(windows)]
fn refresh_explorer_icons() {
    use std::os::windows::process::CommandExt;
    // ie4uinit.exe lives in SysWOW64, not System32, so a bare
    // name fails with "file not found". Full path, hidden, no
    // wait, and every failure is silent: the icon is already set.
    let windir = std::env::var_os("WINDIR")
        .or_else(|| std::env::var_os("SystemRoot"))
        .map(std::path::PathBuf::from);
    if let Some(exe) = windir.map(|d| d.join("SysWOW64").join("ie4uinit.exe")) {
        if exe.exists() {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let _ = std::process::Command::new(exe)
                .arg("-show")
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        }
    }
}

#[cfg(not(windows))]
fn refresh_explorer_icons() {}

/// Drive সরানো: service বন্ধ, সাথে Explorer থেকে logo icon ও
/// সরে যাবে। Icon সরাতে ব্যর্থ হলে drive সরানো আটকাবে না,
/// error টা ফেরত যাবে যাতে status এ দেখানো যায়।
pub fn remove_drive(
    service: &mut impl ServiceControl,
    icon: &mut impl DriveIconControl,
    letter: char,
) -> Result<(), String> {
    service.stop_service()?;
    icon.clear_drive_icon(letter)
}

/// Drive ফিরিয়ে আনা: service চালু, logo icon ও ফিরবে।
pub fn add_drive(
    service: &mut impl ServiceControl,
    icon: &mut impl DriveIconControl,
    letter: char,
) -> Result<(), String> {
    service.start_service()?;
    icon.set_drive_icon(letter)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriveAction {
    /// Warning দেখাও, এখনো কিছু সরিও না।
    ShowWarning,
    /// ব্যবহারকারী না বলেছেন, কিছু বদলাবে না।
    Cancelled,
    /// Service বন্ধ করো, drive সরাও, app থাকবে।
    RemoveDrive,
    /// Service চালু করো, drive ফিরিয়ে আনো।
    AddDrive,
}

/// Remove drive এর সিদ্ধান্ত। `confirmed` None মানে এখনো জিজ্ঞেস
/// করা হয়নি, আগে warning। Some(false) মানে না, Some(true) হ্যাঁ।
pub fn remove_drive_decision(confirmed: Option<bool>) -> DriveAction {
    match confirmed {
        None => DriveAction::ShowWarning,
        Some(false) => DriveAction::Cancelled,
        Some(true) => DriveAction::RemoveDrive,
    }
}

/// Service চালানো/থামানোর মুখ। আসল Windows এ sc.exe, test এ
/// নকল, যাতে সিদ্ধান্তটা mock environment এ যাচাই হয়।
pub trait ServiceControl {
    fn stop_service(&mut self) -> Result<(), String>;
    fn start_service(&mut self) -> Result<(), String>;
}

/// Windows service নিয়ন্ত্রণ। অন্য system এ পরিষ্কার error,
/// ভুয়া সাফল্য নয়।
pub struct SystemServiceControl;

impl ServiceControl for SystemServiceControl {
    fn stop_service(&mut self) -> Result<(), String> {
        run_sc(&["stop", SERVICE_NAME])
    }
    fn start_service(&mut self) -> Result<(), String> {
        run_sc(&["start", SERVICE_NAME])
    }
}

#[cfg(windows)]
fn run_sc(args: &[&str]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new("sc.exe")
        .args(args)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "service {} করা যায়নি: {}",
            args[0],
            String::from_utf8_lossy(&out.stdout).trim()
        ))
    }
}

#[cfg(not(windows))]
fn run_sc(_args: &[&str]) -> Result<(), String> {
    Err("drive service শুধু Windows এ আছে".into())
}

/// Uninstall এ কী কী পরিষ্কার হবে তার তালিকা। Installer এই
/// তালিকা ধরে কাজ করবে, test এ যাচাই হয় কিছু আটকে থাকে না।
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UninstallPlan {
    /// Service বন্ধ করে মুছে ফেলা।
    pub stop_and_delete_service: bool,
    /// T: drive সরানো।
    pub remove_drive: bool,
    /// Explorer এর drive logo icon registry থেকে সরানো।
    pub remove_drive_icon: bool,
    /// App আর service এর file মোছা।
    pub remove_program_files: bool,
    /// Cache মোছার আগে ব্যবহারকারীকে জিজ্ঞেস করা। নিজে থেকে নয়।
    pub ask_before_clearing_cache: bool,
    /// Channel এর data কখনো মোছা হবে না, ওটা ব্যবহারকারীর।
    pub touch_channel_data: bool,
}

pub fn uninstall_plan() -> UninstallPlan {
    UninstallPlan {
        stop_and_delete_service: true,
        remove_drive: true,
        remove_drive_icon: true,
        remove_program_files: true,
        ask_before_clearing_cache: true,
        touch_channel_data: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MockService {
        stopped: bool,
        started: bool,
    }
    impl ServiceControl for MockService {
        fn stop_service(&mut self) -> Result<(), String> {
            self.stopped = true;
            Ok(())
        }
        fn start_service(&mut self) -> Result<(), String> {
            self.started = true;
            Ok(())
        }
    }

    #[test]
    fn remove_drive_asks_first_then_yes_or_no() {
        assert_eq!(remove_drive_decision(None), DriveAction::ShowWarning);
        assert_eq!(remove_drive_decision(Some(false)), DriveAction::Cancelled);
        assert_eq!(remove_drive_decision(Some(true)), DriveAction::RemoveDrive);
    }

    #[test]
    fn warning_says_what_is_lost_and_asks_only() {
        assert!(REMOVE_DRIVE_WARNING.contains("disappear"));
        assert!(REMOVE_DRIVE_WARNING.contains("Are you sure?"));
        // ফিরিয়ে আনার কথা popup এ নয়, নিয়ম।
        let lower = REMOVE_DRIVE_WARNING.to_lowercase();
        assert!(!lower.contains("bring back"));
        assert!(!lower.contains("add it again"));
        assert!(!lower.contains("restore"));
    }

    #[test]
    fn yes_stops_service_no_does_nothing() {
        let mut svc = MockService::default();
        if remove_drive_decision(Some(false)) == DriveAction::RemoveDrive {
            svc.stop_service().unwrap();
        }
        assert!(!svc.stopped, "না বললে service থামবে না");
        if remove_drive_decision(Some(true)) == DriveAction::RemoveDrive {
            svc.stop_service().unwrap();
        }
        assert!(svc.stopped, "হ্যাঁ বললে service থামবে");
        svc.start_service().unwrap();
        assert!(svc.started, "settings থেকে আবার যোগ করা যায়");
    }

    #[derive(Default)]
    struct MockIcon {
        set_for: Option<char>,
        cleared_for: Option<char>,
        fail: bool,
    }
    impl DriveIconControl for MockIcon {
        fn set_drive_icon(&mut self, letter: char) -> Result<(), String> {
            if self.fail {
                return Err("registry লেখা যায়নি".into());
            }
            self.set_for = Some(letter);
            Ok(())
        }
        fn clear_drive_icon(&mut self, letter: char) -> Result<(), String> {
            if self.fail {
                return Err("registry লেখা যায়নি".into());
            }
            self.cleared_for = Some(letter);
            Ok(())
        }
    }

    #[test]
    fn drive_icon_key_uses_letter_without_colon() {
        assert_eq!(
            drive_icon_key('T'),
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\T"
        );
        assert_eq!(drive_icon_key('t'), drive_icon_key('T'));
    }

    #[test]
    fn add_drive_brings_icon_remove_drive_clears_it() {
        let mut svc = MockService::default();
        let mut icon = MockIcon::default();
        add_drive(&mut svc, &mut icon, 'T').unwrap();
        assert!(svc.started);
        assert_eq!(icon.set_for, Some('T'), "add করলে logo icon ফিরবে");
        remove_drive(&mut svc, &mut icon, 'T').unwrap();
        assert!(svc.stopped);
        assert_eq!(icon.cleared_for, Some('T'), "remove করলে icon সরবে");
    }

    #[test]
    fn icon_failure_does_not_block_drive_but_is_reported() {
        let mut svc = MockService::default();
        let mut icon = MockIcon {
            fail: true,
            ..Default::default()
        };
        let err = add_drive(&mut svc, &mut icon, 'T').unwrap_err();
        assert!(svc.started, "icon ব্যর্থ হলেও drive চালু হবে");
        assert!(err.contains("registry"));
    }

    #[test]
    fn uninstall_leaves_nothing_and_asks_about_cache() {
        let plan = uninstall_plan();
        assert!(plan.stop_and_delete_service);
        assert!(plan.remove_drive);
        assert!(plan.remove_drive_icon, "uninstall এ icon ও সরবে");
        assert!(plan.remove_program_files);
        assert!(plan.ask_before_clearing_cache);
        assert!(!plan.touch_channel_data, "channel এর data ছোঁয়া যাবে না");
    }
}
