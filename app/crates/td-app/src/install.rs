//! Drive যোগ করা, সরানো আর uninstall এর সিদ্ধান্ত।
//!
//! নিয়ম: Settings এ Remove drive, চাপলে warning popup,
//! কী হারাবেন আর নিশ্চিত কিনা, হ্যাঁ বা না। এর বেশি লেখা নয়,
//! ফিরিয়ে আনার কথা popup এ নয়। হ্যাঁ হলে service বন্ধ, drive
//! সরে যাবে, app থাকবে। Uninstall এ drive আর service দুটোই
//! সরে যাবে, cache মোছার আগে জিজ্ঞেস করা হবে।

/// Warning popup এর লেখা। বদলালে নিয়মটা মনে রাখতে হবে:
/// শুধু কী হারাবেন আর নিশ্চিত কিনা।
pub const REMOVE_DRIVE_WARNING: &str = "Remove Telegram Drive from this PC?\n\nThe T: drive will disappear from File Explorer and the drive service will stop.\n\nAre you sure?";

pub const SERVICE_NAME: &str = "TelegramDriveService";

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
    let out = std::process::Command::new("sc.exe")
        .args(args)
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

    #[test]
    fn uninstall_leaves_nothing_and_asks_about_cache() {
        let plan = uninstall_plan();
        assert!(plan.stop_and_delete_service);
        assert!(plan.remove_drive);
        assert!(plan.remove_program_files);
        assert!(plan.ask_before_clearing_cache);
        assert!(!plan.touch_channel_data, "channel এর data ছোঁয়া যাবে না");
    }
}
