//! Drive যোগ করা, সরানো, letter বদল আর uninstall এর সিদ্ধান্ত।
//!
//! নিয়ম: Settings এ Remove drive, চাপলে warning popup,
//! কী হারাবেন আর নিশ্চিত কিনা, হ্যাঁ বা না। এর বেশি লেখা নয়,
//! ফিরিয়ে আনার কথা popup এ নয়। হ্যাঁ হলে service বন্ধ, drive
//! সরে যাবে, app থাকবে। Uninstall এ drive আর service দুটোই
//! সরে যাবে, cache মোছার আগে জিজ্ঞেস করা হবে।
//!
//! Drive letter আর drive চালু/বন্ধ অবস্থার আসল জায়গা
//! HKLM\SOFTWARE\TeleStash registry key (DriveLetter,
//! DriveEnabled)। কারণ: settings file থাকে ব্যবহারকারীর
//! profile এ, কিন্তু service চলে LocalSystem হিসেবে, কোন
//! ব্যবহারকারীর profile পড়বে তা সে জানে না। Installer ওই
//! key তে local Users কে modify অধিকার দেয়, তাই
//! admin ছাড়াই app letter বদলাতে পারে; service প্রতিবার
//! start এ registry থেকে letter পড়ে mount করে। Letter
//! বদল মানে: যাচাই, service বন্ধ, registry তে নতুন letter,
//! service চালু, Explorer icon/label নতুন letter এ, পুরনো
//! থেকে সরানো। মাঝপথে ব্যর্থ হলে পুরনো letter ফিরিয়ে
//! service আবার চালু করা হয়, পুরনো অবস্থা নষ্ট হয় না।

/// Warning popup এর লেখা, আসল drive letter দিয়ে: letter
/// বদলানো থাকলে hardcoded T: ভুল drive এর কথা বলত।
/// বদলালে নিয়মটা মনে রাখতে হবে: শুধু কী হারাবেন আর
/// নিশ্চিত কিনা।
pub fn remove_drive_warning(letter: char) -> String {
    format!(
        "Remove Tele Stash from this PC?\n\nThe {}: drive will disappear from File Explorer and the drive service will stop.\n\nAre you sure?",
        letter.to_ascii_uppercase()
    )
}

fn valid_letter(letter: char) -> Result<char, String> {
    // A/B floppy, C system drive: never mount there. The HKLM
    // key is Users-modify, so this also guards planted values.
    if letter.is_ascii_alphabetic() && letter.to_ascii_uppercase() >= 'D' {
        Ok(letter.to_ascii_uppercase())
    } else {
        Err(format!("'{letter}' is not a drive letter"))
    }
}

/// Settings থেকে আসা লেখা ("X", "x:", " X ") থেকে letter।
/// একটার বেশি অক্ষর বা অক্ষর নয় এমন কিছু হলে পরিষ্কার error।
pub fn parse_drive_letter_input(input: &str) -> Result<char, String> {
    // বাইরের ফাঁক চলবে (Settings এর লেখা), কিন্তু আকার ঠিক
    // "X" বা "X:": "X::" service/installer এর কঠোর পড়ায়
    // বাতিল হতো, এখানে পেরিয়ে গেলে letter অমিল হতো।
    let trimmed = input.trim();
    let bytes = trimmed.as_bytes();
    let valid = (bytes.len() == 1 || (bytes.len() == 2 && bytes[1] == b':'))
        && bytes[0].is_ascii_alphabetic();
    if valid {
        valid_letter(bytes[0] as char)
    } else {
        Err(format!("'{input}' is not a drive letter"))
    }
}

/// `%VAR%` আকারের env var খুলে দেওয়া, Windows
/// ExpandEnvironmentStrings এর মতো: অজানা নাম যেমন আছে
/// তেমনই থাকে।
fn expand_env_vars(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                match std::env::var(name) {
                    Ok(expanded) => out.push_str(&expanded),
                    Err(_) => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Registry value ধরনসহ: backup/restore এ ধরন আর কাঁচা
/// মান দুটোই ফিরতে হবে। REG_EXPAND_SZ খুলে REG_SZ করে
/// ফেরালে `%SystemRoot%\\...` জাতীয় মান আক্ষরিক লেখা হয়ে
/// যেত, env বদলালে path ও ভুল হতো।
#[derive(Clone, Debug, PartialEq, Eq)]
struct RegValue {
    /// "REG_SZ" বা "REG_EXPAND_SZ"।
    kind: &'static str,
    /// যেমন আছে তেমন মান, env var খোলা ছাড়া।
    raw: String,
}

impl RegValue {
    /// পড়ার জন্য মান: REG_EXPAND_SZ হলে env var খুলে।
    fn expanded(&self) -> String {
        if self.kind == "REG_EXPAND_SZ" {
            expand_env_vars(&self.raw)
        } else {
            self.raw.clone()
        }
    }
}

/// reg query output থেকে value বের করা। Line এর আকার:
/// `    DriveLetter    REG_SZ    X`
/// REG_EXPAND_SZ ও চলবে: শুধু REG_SZ খুঁজলে ওই ধরনের মান
/// (যেমন icon path `%SystemRoot%\\...`) পড়াই হতো না,
/// backup ছাড়াই overwritten হয়ে হারাত।
fn parse_reg_value(output: &str) -> Option<RegValue> {
    for line in output.lines() {
        // নাম, ধরন, তারপর value (value তে ফাঁক থাকতে পারে)।
        let mut parts = line.trim_start().splitn(2, char::is_whitespace);
        let _name = parts.next();
        let Some(rest) = parts.next() else { continue };
        let mut parts = rest.trim_start().splitn(2, char::is_whitespace);
        let Some(kind) = parts.next() else { continue };
        let kind = match kind {
            "REG_SZ" => "REG_SZ",
            "REG_EXPAND_SZ" => "REG_EXPAND_SZ",
            _ => continue,
        };
        let Some(value) = parts.next() else { continue };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        return Some(RegValue {
            kind,
            raw: value.to_string(),
        });
    }
    None
}

fn parse_reg_default(output: &str) -> Option<String> {
    parse_reg_value(output).map(|value| value.expanded())
}

pub const SERVICE_NAME: &str = "TeleStashService";

/// Service যে registry key থেকে letter আর চালু/বন্ধ পড়ে।
/// Installer বানায়, local Users modify পায়।
pub const DRIVE_STATE_KEY: &str = r"HKLM\SOFTWARE\TeleStash";
pub const DRIVE_LETTER_VALUE: &str = "DriveLetter";
pub const DRIVE_ENABLED_VALUE: &str = "DriveEnabled";

/// Explorer এ drive এর icon: registry তে drive letter এর নিচে
/// DefaultIcon এ .ico file এর path দিলে Explorer ওই icon
/// দেখায়, C: drive এর উপর Windows icon যেভাবে দেখায়।
/// Microsoft এর নথি: "Assign a Custom Icon and Label to a
/// Drive Letter"। Installer install এর সময় বসায়, app drive
/// add করলে ফিরিয়ে আনে, remove/uninstall এ সরিয়ে দেয়।
/// Per-user key (HKCU): Explorer এটাও পড়ে, আর admin বা
/// local Users কে HKLM DriveIcons এ modify দিতে হয়
/// না, নইলে যেকোনো signed-in user সব drive এর icon/label
/// বদলে বা মুছে দিতে পারত।
pub const DRIVE_ICONS_KEY: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons";

/// App folder এ থাকা logo file, installer ওখানেই রাখে।
pub const DRIVE_ICON_FILE: &str = "TeleStash.ico";

/// Drive letter এর icon registry key, যেমন ...\DriveIcons\T
pub fn drive_icon_key(letter: char) -> String {
    format!("{DRIVE_ICONS_KEY}\\{}", letter.to_ascii_uppercase())
}

/// Drive এর letter/enabled অবস্থা যেখানে service পড়তে পারে।
pub trait DriveStateStore {
    fn read_letter(&mut self) -> Option<char>;
    fn write_letter(&mut self, letter: char) -> Result<(), String>;
    fn read_enabled(&mut self) -> Option<bool>;
    fn write_enabled(&mut self, enabled: bool) -> Result<(), String>;
}

/// আসল অবস্থা registry তে, reg.exe দিয়ে।
pub struct SystemDriveStateStore;

impl DriveStateStore for SystemDriveStateStore {
    fn read_letter(&mut self) -> Option<char> {
        let out = run_reg(&["query", DRIVE_STATE_KEY, "/v", DRIVE_LETTER_VALUE]).ok()?;
        let value = parse_reg_default(&out)?;
        // "XY" জাতীয় নষ্ট মান থেকে প্রথম অক্ষর ধরে নিলে app আর
        // service আলাদা letter ভাবত (service কঠোরভাবে পড়ে)।
        parse_drive_letter_input(&value).ok()
    }
    fn write_letter(&mut self, letter: char) -> Result<(), String> {
        let letter = valid_letter(letter)?;
        run_reg(&[
            "add",
            DRIVE_STATE_KEY,
            "/v",
            DRIVE_LETTER_VALUE,
            "/t",
            "REG_SZ",
            "/d",
            &letter.to_string(),
            "/f",
        ])
        .map(|_| ())
        .map_err(|e| {
            format!(
                "drive letter registry তে লেখা যায়নি ({e})। \
                 Tele Stash update/reinstall করলে এই অধিকারটা বসে যাবে।"
            )
        })
    }
    fn read_enabled(&mut self) -> Option<bool> {
        let out = run_reg(&["query", DRIVE_STATE_KEY, "/v", DRIVE_ENABLED_VALUE]).ok()?;
        match parse_reg_default(&out)?.as_str() {
            "1" | "true" => Some(true),
            "0" | "false" => Some(false),
            _ => None,
        }
    }
    fn write_enabled(&mut self, enabled: bool) -> Result<(), String> {
        run_reg(&[
            "add",
            DRIVE_STATE_KEY,
            "/v",
            DRIVE_ENABLED_VALUE,
            "/t",
            "REG_SZ",
            "/d",
            if enabled { "1" } else { "0" },
            "/f",
        ])
        .map(|_| ())
        .map_err(|e| {
            format!(
                "drive অবস্থা registry তে লেখা যায়নি ({e})। \
                 Tele Stash update/reinstall করলে এই অধিকারটা বসে যাবে।"
            )
        })
    }
}

/// Letter টা এখন অন্য কিছু ব্যবহার করছে কিনা।
pub trait LetterProbe {
    fn letter_in_use(&self, letter: char) -> bool;
}

pub struct SystemLetterProbe;

impl LetterProbe for SystemLetterProbe {
    #[cfg(windows)]
    fn letter_in_use(&self, letter: char) -> bool {
        use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};
        let Ok(letter) = valid_letter(letter) else {
            return true;
        };
        let bit = 1u32 << (letter as u32 - 'A' as u32);
        // GetLogicalDrives চলমান drive গুলো দেখে, QueryDosDevice
        // সংযোগ ছিন্ন network drive এর সংরক্ষিত letter ও ধরে।
        if unsafe { GetLogicalDrives() } & bit != 0 {
            return true;
        }
        let name: Vec<u16> = format!("{letter}:").encode_utf16().chain([0]).collect();
        let mut target = [0u16; 260];
        unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), target.len() as u32) != 0 }
    }
    #[cfg(not(windows))]
    fn letter_in_use(&self, _letter: char) -> bool {
        false
    }
}

/// Icon বসানো/সরানোর মুখ। আসল Windows এ reg.exe, test এ
/// নকল, যাতে add/remove এর সাথে icon ওঠানামা যাচাই হয়।
pub trait DriveIconControl {
    fn set_drive_icon(&mut self, letter: char) -> Result<(), String>;
    fn clear_drive_icon(&mut self, letter: char) -> Result<(), String>;
}

/// Windows registry দিয়ে icon নিয়ন্ত্রণ, per-user HKCU
/// তে app নিজে (installer elevated বলে HKCU ছোঁয় না)।
pub struct SystemDriveIconControl;

/// ধরনসহ মান, backup/restore এর জন্য: ফেরানোর সময় আসল
/// ধরন (REG_EXPAND_SZ সহ) আর কাঁচা মানই বসবে।
fn reg_value_typed(key: &str, name: Option<&str>) -> Option<RegValue> {
    let out = match name {
        Some(name) => run_reg(&["query", key, "/v", name]).ok()?,
        None => run_reg(&["query", key, "/ve"]).ok()?,
    };
    parse_reg_value(&out)
}

impl DriveIconControl for SystemDriveIconControl {
    fn set_drive_icon(&mut self, letter: char) -> Result<(), String> {
        let letter = valid_letter(letter)?;
        let icon = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join(DRIVE_ICON_FILE)))
            .ok_or("app folder পাওয়া যায়নি")?;
        if !icon.exists() {
            return Err(format!("{} পাওয়া যায়নি", icon.display()));
        }
        let key = drive_icon_key(letter);
        // আগের custom icon/label থাকলে backup রেখে দেওয়া,
        // remove এর সময় ফিরিয়ে দেওয়া হবে। চুপচাপ হারাবে না।
        // Backup একবারই লেখা হয়, আসলটাই থাকবে।
        for (sub, backup, ours) in [
            ("DefaultIcon", "TeleStashBackupIcon", DRIVE_ICON_FILE),
            ("DefaultLabel", "TeleStashBackupLabel", "Tele Stash"),
        ] {
            if reg_value_typed(&key, Some(backup)).is_some() {
                continue;
            }
            if let Some(existing) = reg_value_typed(&format!("{key}\\{sub}"), None) {
                let expanded = existing.expanded();
                let is_ours = if sub == "DefaultIcon" {
                    expanded.contains(ours)
                } else {
                    expanded == ours
                };
                if !is_ours {
                    // Backup আসল ধরনেই: REG_EXPAND_SZ খুলে
                    // REG_SZ রাখলে restore এ env var আক্ষরিক
                    // লেখা হয়ে যেত।
                    let _ = run_reg(&[
                        "add",
                        &key,
                        "/v",
                        backup,
                        "/t",
                        existing.kind,
                        "/d",
                        &existing.raw,
                        "/f",
                    ]);
                }
            }
        }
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
        let letter = valid_letter(letter)?;
        let key = drive_icon_key(letter);
        let current_icon = reg_value_typed(&format!("{key}\\DefaultIcon"), None);
        let current_label = reg_value_typed(&format!("{key}\\DefaultLabel"), None);
        let icon_ours = current_icon
            .as_ref()
            .is_some_and(|v| v.expanded().contains(&format!("\\{DRIVE_ICON_FILE}")));
        let label_ours = current_label
            .as_ref()
            .is_some_and(|v| v.expanded() == "Tele Stash");
        // আমাদের কিছুই না থাকলে অন্য কারো icon/label ছোঁব না,
        // কিন্তু আমাদের backup value পড়ে থাকলে সেগুলো যাবে।
        if !icon_ours && !label_ours {
            let _ = run_reg(&["delete", &key, "/v", "TeleStashBackupIcon", "/f"]);
            let _ = run_reg(&["delete", &key, "/v", "TeleStashBackupLabel", "/f"]);
            return Ok(());
        }
        // ফিরিয়ে দেওয়ার মান: আমাদেরটা থাকলে backup, ব্যবহারকারী
        // পরে নিজেরটা বসিয়ে থাকলে সেটাই থাকবে। ধরনসহ:
        // backup REG_EXPAND_SZ হলে ফেরতও ওই ধরনেই, কাঁচা
        // মানসহ, খুলে REG_SZ নয়।
        let restore_icon = if icon_ours {
            reg_value_typed(&key, Some("TeleStashBackupIcon"))
        } else {
            current_icon
        };
        let restore_label = if label_ours {
            reg_value_typed(&key, Some("TeleStashBackupLabel"))
        } else {
            current_label
        };
        // পুরো key মোছা নয়: অন্য program/ব্যবহারকারীর বসানো
        // অন্য value/subkey থাকলে সেগুলো থাকবে। শুধু আমাদের
        // DefaultIcon/DefaultLabel আর backup value সরবে।
        let _ = run_reg(&["delete", &format!("{key}\\DefaultIcon"), "/f"]);
        let _ = run_reg(&["delete", &format!("{key}\\DefaultLabel"), "/f"]);
        let _ = run_reg(&["delete", &key, "/v", "TeleStashBackupIcon", "/f"]);
        let _ = run_reg(&["delete", &key, "/v", "TeleStashBackupLabel", "/f"]);
        if let Some(icon) = restore_icon {
            let _ = run_reg(&[
                "add",
                &format!("{key}\\DefaultIcon"),
                "/ve",
                "/t",
                icon.kind,
                "/d",
                &icon.raw,
                "/f",
            ]);
        }
        if let Some(label) = restore_label {
            let _ = run_reg(&[
                "add",
                &format!("{key}\\DefaultLabel"),
                "/ve",
                "/t",
                label.kind,
                "/d",
                &label.raw,
                "/f",
            ]);
        }
        refresh_explorer_icons();
        Ok(())
    }
}

#[cfg(windows)]
fn system32_exe(name: &str) -> std::path::PathBuf {
    // Bare নাম PATH ধরে অন্য folder এর ভুয়া exe চলতে পারত।
    let windir = std::env::var_os("WINDIR")
        .or_else(|| std::env::var_os("SystemRoot"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    windir.join("System32").join(name)
}

#[cfg(windows)]
fn run_reg(args: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new(system32_exe("reg.exe"))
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

/// Drive যোগ/সরানোর ফল। Err মানে service এর কাজ হয়নি,
/// অবস্থা আগেরটাই। Ok এর সাথে warning মানে drive ঠিকমতো
/// যোগ/সরেছে, শুধু Explorer icon এ সমস্যা।
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriveToggle {
    pub warning: Option<String>,
}

/// Drive সরানো: আগে registry তে বন্ধ লেখা (নইলে reboot এ
/// auto-start service drive ফিরিয়ে আনত), তারপর service
/// বন্ধ, শেষে Explorer থেকে logo icon সরানো।
pub fn remove_drive(
    service: &mut impl ServiceControl,
    icon: &mut impl DriveIconControl,
    store: &mut impl DriveStateStore,
    letter: char,
) -> Result<DriveToggle, String> {
    let letter = valid_letter(letter)?;
    let previous = store.read_enabled();
    store.write_enabled(false)?;
    if let Err(e) = service.stop_service() {
        let _ = store.write_enabled(previous.unwrap_or(true));
        return Err(e);
    }
    Ok(DriveToggle {
        warning: icon.clear_drive_icon(letter).err(),
    })
}

/// Drive ফিরিয়ে আনা: registry তে চালু লেখা, service চালু,
/// logo icon ও ফিরবে।
pub fn add_drive(
    service: &mut impl ServiceControl,
    icon: &mut impl DriveIconControl,
    store: &mut impl DriveStateStore,
    letter: char,
) -> Result<DriveToggle, String> {
    let letter = valid_letter(letter)?;
    let previous = store.read_enabled();
    store.write_enabled(true)?;
    if let Err(e) = service.start_service() {
        let _ = store.write_enabled(previous.unwrap_or(false));
        return Err(e);
    }
    Ok(DriveToggle {
        warning: icon.set_drive_icon(letter).err(),
    })
}

/// Letter বদলের ফল। Err মানে পুরনো letter ই আছে (rollback
/// সহ)। Ok এর warning মানে drive নতুন letter এ উঠেছে,
/// শুধু icon/label এ সমস্যা।
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LetterChange {
    pub letter: char,
    pub warning: Option<String>,
}

/// Drive letter বদল। `drive_present` মানে service এখন
/// drive ধরে রেখেছে; বন্ধ থাকলে শুধু registry বদলায়,
/// পরের add এ নতুন letter এ উঠবে।
pub fn change_drive_letter(
    service: &mut impl ServiceControl,
    icon: &mut impl DriveIconControl,
    store: &mut impl DriveStateStore,
    probe: &impl LetterProbe,
    old: char,
    new: char,
    drive_present: bool,
) -> Result<LetterChange, String> {
    let old = valid_letter(old)?;
    let new = valid_letter(new)?;
    if new == old {
        return Ok(LetterChange {
            letter: old,
            warning: None,
        });
    }
    // কিছু বদলানোর আগেই যাচাই: letter ব্যস্ত হলে পুরনো
    // অবস্থা হুবহু থাকবে।
    if probe.letter_in_use(new) {
        return Err(format!(
            "{new}: is already in use by another drive. Pick a free letter."
        ));
    }
    if !drive_present {
        store.write_letter(new)?;
        if store.read_letter() != Some(new) {
            return Err(format!(
                "Drive letter {new}: could not be recorded. It is still {old}:."
            ));
        }
        return Ok(LetterChange {
            letter: new,
            warning: icon.clear_drive_icon(old).err(),
        });
    }
    service.stop_service()?;
    if let Err(e) = store.write_letter(new) {
        // Registry বদলায়নি, পুরনো letter এই আবার চালু।
        return Err(match service.start_service() {
            Ok(()) => e,
            Err(restart) => format!("{e} (drive আবার চালুও করা যায়নি: {restart})"),
        });
    }
    if let Err(e) = service.start_service() {
        // নতুন letter এ mount হয়নি (মাঝখানে অন্য কিছু letter
        // টা নিয়ে নিতে পারে): পুরনো letter ফিরিয়ে চালু।
        // Rollback লেখা সফল কিনা যাচাই ছাড়া "back on old"
        // বলা যাবে না: registry নতুন letter এ থাকলে service
        // আবার নতুন letter এই উঠবে বা ব্যর্থ হবে।
        let rollback = store.write_letter(old).and_then(|()| {
            if store.read_letter() == Some(old) {
                Ok(())
            } else {
                Err(format!("registry still does not show {old}:"))
            }
        });
        return Err(match (rollback, service.start_service()) {
            (Ok(()), Ok(())) => format!(
                "Drive could not move to {new}: ({e}). It is back on {old}:."
            ),
            (Err(rollback), Ok(())) => format!(
                "Drive could not move to {new}: ({e}), and restoring {old}: failed ({rollback})."
            ),
            (Ok(()), Err(restart)) => format!(
                "Drive could not move to {new}: ({e}), and restarting on {old}: also failed ({restart})."
            ),
            (Err(rollback), Err(restart)) => format!(
                "Drive could not move to {new}: ({e}), restoring {old}: failed ({rollback}), and restarting also failed ({restart})."
            ),
        });
    }
    if store.read_letter() != Some(new) {
        return Err(format!(
            "Drive started, but the recorded letter is not {new}:. Check Settings before restarting."
        ));
    }
    // Drive নতুন letter এ উঠেছে। Icon/label ও সরবে; ব্যর্থ
    // হলে warning, drive ফেরত নেওয়া হবে না।
    let mut warnings = Vec::new();
    if let Err(e) = icon.set_drive_icon(new) {
        warnings.push(e);
    }
    if let Err(e) = icon.clear_drive_icon(old) {
        warnings.push(e);
    }
    Ok(LetterChange {
        letter: new,
        warning: if warnings.is_empty() {
            None
        } else {
            Some(warnings.join("; "))
        },
    })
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
/// দুটোই idempotent: চলমান service start বা বন্ধ service
/// stop চাইলে সেটা সাফল্যই।
pub trait ServiceControl {
    fn stop_service(&mut self) -> Result<(), String>;
    fn start_service(&mut self) -> Result<(), String>;
}

/// Windows service নিয়ন্ত্রণ। Installer service এর DACL এ
/// Authenticated Users কে start/stop অধিকার দেয়, তাই admin
/// ছাড়াই এটা চলে। অন্য system এ পরিষ্কার error, ভুয়া
/// সাফল্য নয়।
pub struct SystemServiceControl;

impl ServiceControl for SystemServiceControl {
    fn stop_service(&mut self) -> Result<(), String> {
        match service_state()?.as_deref() {
            Some("STOPPED") => return Ok(()),
            Some(_) => {}
            None => return Err("drive service install করা নেই".into()),
        }
        if let Err(e) = run_sc(&["stop", SERVICE_NAME]) {
            // অনুরোধ ব্যর্থ হলেও service বন্ধের পথে থাকতে পারে।
            match service_state()?.as_deref() {
                Some("STOPPED") => return Ok(()),
                Some("STOP_PENDING") => {}
                _ => return Err(e),
            }
        }
        wait_service_state("STOPPED", None)
    }
    fn start_service(&mut self) -> Result<(), String> {
        match service_state()?.as_deref() {
            Some("RUNNING") => return Ok(()),
            Some(_) => {}
            None => return Err("drive service install করা নেই".into()),
        }
        if let Err(e) = run_sc(&["start", SERVICE_NAME]) {
            match service_state()?.as_deref() {
                Some("RUNNING") => return Ok(()),
                Some("START_PENDING") => {}
                // Mount ব্যর্থ হলে service সঙ্গে সঙ্গে STOPPED হয়ে
                // যায়; সেটাই আসল error, অপেক্ষা করে লাভ নেই।
                _ => return Err(e),
            }
        }
        wait_service_state("RUNNING", Some("STOPPED"))
    }
}

/// Service এর অবস্থা, যেমন RUNNING। Service না থাকলে None।
#[cfg(windows)]
fn service_state() -> Result<Option<String>, String> {
    // sc.exe output parse নয়: Windows এর ভাষা বদলালে লেখা
    // বদলে যায়। SCM API থেকে সরাসরি state code।
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_QUERY_STATUS, SERVICE_STATUS,
    };
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return Err("service manager খোলা যায়নি".into());
        }
        let name = wide(SERVICE_NAME);
        let service = OpenServiceW(manager, name.as_ptr(), SERVICE_QUERY_STATUS);
        if service.is_null() {
            CloseServiceHandle(manager);
            return Ok(None);
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let ok = QueryServiceStatus(service, &mut status);
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        if ok == 0 {
            return Err("service অবস্থা পড়া যায়নি".into());
        }
        Ok(Some(
            match status.dwCurrentState {
                1 => "STOPPED",
                2 => "START_PENDING",
                3 => "STOP_PENDING",
                4 => "RUNNING",
                5 => "CONTINUE_PENDING",
                6 => "PAUSE_PENDING",
                7 => "PAUSED",
                _ => "UNKNOWN",
            }
            .to_string(),
        ))
    }
}

#[cfg(not(windows))]
fn service_state() -> Result<Option<String>, String> {
    Err("drive service শুধু Windows এ আছে".into())
}

/// sc stop/start শুধু অনুরোধ পৌঁছানো বোঝায়, শেষ হওয়া নয়।
/// অবস্থা না মেলা পর্যন্ত অপেক্ষা, সর্বোচ্চ 30 second।
/// `fail_state` এ পৌঁছালে সঙ্গে সঙ্গে error (start এর পর
/// STOPPED মানে mount ব্যর্থ)।
#[cfg(windows)]
fn wait_service_state(want: &str, fail_state: Option<&str>) -> Result<(), String> {
    for _ in 0..120 {
        match service_state()?.as_deref() {
            Some(state) if state == want => return Ok(()),
            Some(state) if Some(state) == fail_state => {
                return Err(format!(
                    "drive service {state} হয়ে গেছে, drive mount হয়নি। \
                     WinFsp install আছে কিনা আর letter ফাঁকা কিনা দেখুন।"
                ));
            }
            None => return Err("drive service install করা নেই".into()),
            _ => {}
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Err(format!("service {want} অবস্থায় পৌঁছায়নি"))
}

#[cfg(not(windows))]
fn wait_service_state(_want: &str, _fail_state: Option<&str>) -> Result<(), String> {
    Err("drive service শুধু Windows এ আছে".into())
}

#[cfg(windows)]
fn run_sc(args: &[&str]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new(system32_exe("sc.exe"))
        .args(args)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        let detail = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        Err(format!("service {} করা যায়নি: {}", args[0], detail.trim()))
    }
}

#[cfg(not(windows))]
fn run_sc(_args: &[&str]) -> Result<(), String> {
    Err("drive service শুধু Windows এ আছে".into())
}

/// Metered connection যাচাই। NLM_CONNECTION_COST এর মান:
/// UNKNOWN=0, UNRESTRICTED=1, FIXED=2, VARIABLE=4, আর উপরের
/// bit এ OVERDATALIMIT/ROAMING জাতীয় flag।
pub fn cost_is_metered(cost: u32) -> bool {
    const UNKNOWN: u32 = 0;
    const UNRESTRICTED: u32 = 0x1;
    const OVER_DATA_LIMIT: u32 = 0x1_0000;
    const ROAMING: u32 = 0x4_0000;
    if cost == UNKNOWN {
        return false;
    }
    cost & UNRESTRICTED == 0 || cost & (OVER_DATA_LIMIT | ROAMING) != 0
}

/// এখনকার internet connection metered কিনা। None মানে জানা
/// যায়নি (Windows নয়, cost unknown, বা যাচাই আটকে গেছে),
/// তখন আগের অবস্থাই রাখা উচিত।
///
/// Windows এ classic desktop পথ INetworkCostManager::GetCost
/// (netlistmgr.h, Windows 8 থেকে desktop app এর জন্য);
/// WinRT NetworkInformation এর একই তথ্য এখান থেকে আসে।
/// Chromium ও background update আটকাতে এটাই ব্যবহার করে।
/// নতুন dependency ছাড়া সরাসরি COM ডাক, তাই GUID আর
/// vtable হাতে লেখা: GetCost IUnknown এর পরের প্রথম method।
/// শেষ জানা metered অবস্থা, lock ছাড়া পড়া যায়। Upload চলা
/// অবস্থায় engine এর lock worker এর হাতে থাকে, queue র
/// metered_pause বসানোর আগেই চলমান part টা থামাতে upload
/// reader এই পতাকাটা দেখে: নইলে metered হওয়ার পরও পুরো
/// 512MiB part উঠে যেত।
static METERED_NOW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn metered_now() -> bool {
    METERED_NOW.load(std::sync::atomic::Ordering::SeqCst)
}

pub fn set_metered_now(metered: bool) {
    METERED_NOW.store(metered, std::sync::atomic::Ordering::SeqCst);
}

/// Metered যাচাইয়ের thread একটাই চলবে, কিন্তু NLM ডাক
/// চিরদিন আটকে গেলে যাচাইও চিরদিন বন্ধ থাকবে না: পুরনো
/// probe নির্দিষ্ট সময় পেরিয়ে গেলে নতুন probe তার জায়গা
/// নেয়, আর প্রতিবার আটকালে অপেক্ষা দ্বিগুণ হয় (সর্বোচ্চ
/// এক ঘণ্টা), যাতে আটকানো thread জমতে না থাকে। পুরনো
/// probe পরে শেষ হলেও নতুনটার জায়গা মুছতে পারে না,
/// generation মিললেই কেবল finish হয়।
#[cfg(any(windows, test))]
struct MeteredProbeGate {
    state: std::sync::Mutex<MeteredProbeState>,
}

#[cfg(any(windows, test))]
#[derive(Default)]
struct MeteredProbeState {
    generation: u64,
    started: Option<std::time::Instant>,
    abandoned: u32,
}

#[cfg(any(windows, test))]
impl MeteredProbeGate {
    const fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(MeteredProbeState {
                generation: 0,
                started: None,
                abandoned: 0,
            }),
        }
    }

    fn stale_after(abandoned: u32) -> std::time::Duration {
        std::time::Duration::from_secs((60u64 << abandoned.min(6)).min(3600))
    }

    fn try_acquire(&self, now: std::time::Instant) -> Option<u64> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(started) = state.started {
            if now.duration_since(started) < Self::stale_after(state.abandoned) {
                return None;
            }
            state.abandoned = state.abandoned.saturating_add(1);
        }
        state.generation = state.generation.wrapping_add(1).max(1);
        state.started = Some(now);
        Some(state.generation)
    }

    fn finish(&self, token: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.generation == token {
            state.started = None;
            state.abandoned = 0;
        }
    }
}

#[cfg(windows)]
static METERED_PROBE_GATE: MeteredProbeGate = MeteredProbeGate::new();

pub fn connection_is_metered() -> Option<bool> {
    let result = connection_is_metered_inner();
    if let Some(metered) = result {
        set_metered_now(metered);
    }
    result
}

fn connection_is_metered_inner() -> Option<bool> {
    #[cfg(windows)]
    {
        // আগের যাচাই চললে আরেকটা thread জমাব না; তবে সেটা
        // আটকে গেলে gate নির্দিষ্ট সময় পর নতুন যাচাই ছাড়ে,
        // নইলে metered pause চিরদিনের জন্য বন্ধ হয়ে যেত।
        let token = METERED_PROBE_GATE.try_acquire(std::time::Instant::now())?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = windows_connection_cost().map(cost_is_metered);
            METERED_PROBE_GATE.finish(token);
            let _ = tx.send(result);
        });
        // NLM পুরনো Windows এ আটকে যাওয়ার ইতিহাস আছে; UI বা
        // queue কখনো তার জন্য অপেক্ষা করবে না। Timeout এ gate
        // ছাড়া হয় না, worker তখনো চলছে; gate এর stale
        // নিয়মই পরে আবার চেষ্টার পথ খোলে।
        rx.recv_timeout(std::time::Duration::from_secs(3))
            .ok()
            .flatten()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
fn windows_connection_cost() -> Option<u32> {
    use std::ffi::c_void;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }
    // CLSID_NetworkListManager আর IID_INetworkCostManager
    // (netlistmgr.idl)।
    const CLSID_NETWORK_LIST_MANAGER: Guid = Guid {
        data1: 0xDCB0_0C01,
        data2: 0x570F,
        data3: 0x4A9B,
        data4: [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B],
    };
    const IID_NETWORK_COST_MANAGER: Guid = Guid {
        data1: 0xDCB0_0008,
        data2: 0x570F,
        data3: 0x4A9B,
        data4: [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B],
    };

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(reserved: *mut c_void, co_init: u32) -> i32;
        fn CoCreateInstance(
            clsid: *const Guid,
            outer: *mut c_void,
            cls_context: u32,
            iid: *const Guid,
            object: *mut *mut c_void,
        ) -> i32;
        fn CoUninitialize();
    }

    unsafe {
        // COINIT_MULTITHREADED = 0। এই thread টা শুধু এই
        // যাচাইয়ের জন্য, তাই apartment বদলের ঝামেলা নেই।
        let hr = CoInitializeEx(std::ptr::null_mut(), 0);
        if hr < 0 {
            return None;
        }
        let mut manager: *mut c_void = std::ptr::null_mut();
        // CLSCTX_ALL = 0x17, Chromium এর মতোই।
        let hr = CoCreateInstance(
            &CLSID_NETWORK_LIST_MANAGER,
            std::ptr::null_mut(),
            0x17,
            &IID_NETWORK_COST_MANAGER,
            &mut manager,
        );
        if hr < 0 || manager.is_null() {
            CoUninitialize();
            return None;
        }
        // vtable: QueryInterface, AddRef, Release, GetCost, ...
        let vtable = *(manager as *const *const usize);
        let release: unsafe extern "system" fn(*mut c_void) -> u32 =
            std::mem::transmute(*vtable.add(2));
        let get_cost: unsafe extern "system" fn(*mut c_void, *mut u32, *mut c_void) -> i32 =
            std::mem::transmute(*vtable.add(3));
        let mut cost: u32 = 0;
        // destIPAddr NULL মানে machine এর internet connection।
        let hr = get_cost(manager, &mut cost, std::ptr::null_mut());
        release(manager);
        CoUninitialize();
        if hr < 0 || cost == 0 {
            None
        } else {
            Some(cost)
        }
    }
}

/// Uninstall এ কী কী পরিষ্কার হবে তার তালিকা। Installer এই
/// তালিকা ধরে কাজ করবে, test এ যাচাই হয় কিছু আটকে থাকে না।
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UninstallPlan {
    /// Service বন্ধ করে মুছে ফেলা।
    pub stop_and_delete_service: bool,
    /// Drive সরানো।
    pub remove_drive: bool,
    /// Explorer এর drive logo icon registry থেকে সরানো।
    pub remove_drive_icon: bool,
    /// HKLM\SOFTWARE\TeleStash letter/enabled key সরানো।
    pub remove_drive_state_registry: bool,
    /// Start with Windows Run entry সরানো।
    pub remove_autostart_entry: bool,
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
        remove_drive_state_registry: true,
        remove_autostart_entry: true,
        remove_program_files: true,
        ask_before_clearing_cache: true,
        touch_channel_data: false,
    }
}

/// Uninstall এ state/cache মোছা original user হিসেবে app
/// নিজে করে, elevated uninstaller নয়। Elevated প্রক্রিয়া
/// user এর folder মুছতে গেলে junction বদলে দেওয়ার race
/// (check এর পর swap) দিয়ে admin অধিকারে অন্য folder
/// মোছানো যেত। User হিসেবে চললে race জিতলেও মোছা যাবে
/// শুধু যা ওই user নিজেই মুছতে পারে।
///
/// এখানে path বাইরে থেকে আসে না: caller profile থেকে
/// `.telegram-drive` বানায়, আর এই function নাম আর marker
/// file যাচাই করে তবেই মোছে। Symlink/junction কখনো
/// অনুসরণ হয় না, link টাই সরে, target অক্ষত থাকে।
pub fn uninstall_delete_state(state_dir: &std::path::Path, cache_only: bool) -> Result<(), String> {
    if state_dir.file_name().and_then(|n| n.to_str()) != Some(".telegram-drive") {
        return Err("state folder এর নাম মেলেনি, মোছা হয়নি".into());
    }
    let meta =
        std::fs::symlink_metadata(state_dir).map_err(|e| format!("state folder পড়া যায়নি: {e}"))?;
    if is_link_or_reparse(&meta) || !meta.is_dir() {
        return Err("state folder আসল folder নয়, মোছা হয়নি".into());
    }
    // Marker আসল file হতে হবে: symlink/reparse marker
    // দিয়ে অন্য folder কে Tele Stash এর বলে চালানো যাবে না।
    let has_marker = ["settings.txt", "channel.txt", "device-id.txt"]
        .iter()
        .any(|name| {
            std::fs::symlink_metadata(state_dir.join(name))
                .map(|meta| meta.is_file() && !is_link_or_reparse(&meta))
                .unwrap_or(false)
        });
    if !has_marker {
        return Err("state folder এ Tele Stash এর চিহ্ন নেই, মোছা হয়নি".into());
    }
    let target = if cache_only {
        state_dir.join("cache")
    } else {
        state_dir.to_path_buf()
    };
    match std::fs::symlink_metadata(&target) {
        Ok(meta) if is_link_or_reparse(&meta) => {
            return Err("মোছার folder টা link, মোছা হয়নি".into());
        }
        Ok(meta) if !meta.is_dir() => {
            return Err("মোছার জায়গাটা folder নয়, মোছা হয়নি".into());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("মোছার folder পড়া যায়নি: {e}")),
    }
    remove_tree_no_follow(&target).map_err(|e| format!("মোছা শেষ হয়নি: {e}"))
}

fn is_link_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        meta.file_type().is_symlink() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Recursive delete, link/reparse point এ নামে না।
fn remove_tree_no_follow(path: &std::path::Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if is_link_or_reparse(&meta) || !meta.is_dir() {
        // Junction RemoveDir দিয়ে, symlink file DeleteFile
        // দিয়ে সরে; একটা ব্যর্থ হলে অন্যটা। Read-only file
        // Windows এ মোছা যায় না, attribute তুলে আবার চেষ্টা।
        let removed = std::fs::remove_dir(path).or_else(|_| std::fs::remove_file(path));
        if removed.is_err() && !is_link_or_reparse(&meta) {
            let mut perms = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(path, perms);
            return std::fs::remove_dir(path).or_else(|_| std::fs::remove_file(path));
        }
        return removed;
    }
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        remove_tree_no_follow(&entry.path())?;
    }
    std::fs::remove_dir(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MockService {
        running: bool,
        fail_start: bool,
        fail_stop: bool,
        starts: usize,
        stops: usize,
    }
    impl ServiceControl for MockService {
        fn stop_service(&mut self) -> Result<(), String> {
            self.stops += 1;
            if self.fail_stop {
                return Err("stop ব্যর্থ".into());
            }
            self.running = false;
            Ok(())
        }
        fn start_service(&mut self) -> Result<(), String> {
            self.starts += 1;
            if self.fail_start {
                return Err("mount ব্যর্থ".into());
            }
            self.running = true;
            Ok(())
        }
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

    #[derive(Default)]
    struct MockStore {
        letter: Option<char>,
        enabled: Option<bool>,
        fail_write_letter: bool,
        fail_second_write_letter: bool,
        write_letter_calls: usize,
    }
    impl DriveStateStore for MockStore {
        fn read_letter(&mut self) -> Option<char> {
            self.letter
        }
        fn write_letter(&mut self, letter: char) -> Result<(), String> {
            self.write_letter_calls += 1;
            if self.fail_write_letter
                || (self.fail_second_write_letter && self.write_letter_calls == 2)
            {
                return Err("letter লেখা যায়নি".into());
            }
            self.letter = Some(letter);
            Ok(())
        }
        fn read_enabled(&mut self) -> Option<bool> {
            self.enabled
        }
        fn write_enabled(&mut self, enabled: bool) -> Result<(), String> {
            self.enabled = Some(enabled);
            Ok(())
        }
    }

    struct MockProbe(Vec<char>);
    impl LetterProbe for MockProbe {
        fn letter_in_use(&self, letter: char) -> bool {
            self.0.contains(&letter)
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
        let warning = remove_drive_warning('x');
        assert!(warning.contains("disappear"));
        assert!(warning.contains("Are you sure?"));
        // ফিরিয়ে আনার কথা popup এ নয়, নিয়ম।
        let lower = warning.to_lowercase();
        assert!(!lower.contains("bring back"));
        assert!(!lower.contains("add it again"));
        assert!(!lower.contains("restore"));
        assert!(remove_drive_warning('x').contains("X: drive"));
    }

    #[test]
    fn reg_value_parsing_including_expand_sz() {
        let out =
            "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\TeleStash\r\n    DriveLetter    REG_SZ    X\r\n";
        assert_eq!(parse_reg_default(out).as_deref(), Some("X"));
        // REG_EXPAND_SZ: env var খুলে আসল path, নইলে icon
        // backup/restore ভুল path এ যেত বা পড়াই হতো না।
        std::env::set_var("TD_TEST_ICON_DIR", r"C:\Icons");
        let out = "    (Default)    REG_EXPAND_SZ    %TD_TEST_ICON_DIR%\\my icon.ico\r\n";
        assert_eq!(
            parse_reg_default(out).as_deref(),
            Some(r"C:\Icons\my icon.ico")
        );
        // Backup/restore এর জন্য ধরন আর কাঁচা মান অক্ষত:
        // ফেরত লেখার সময় REG_EXPAND_SZ ই বসবে, খোলা
        // path REG_SZ হয়ে নয়।
        let typed = parse_reg_value(out).unwrap();
        assert_eq!(typed.kind, "REG_EXPAND_SZ");
        assert_eq!(typed.raw, r"%TD_TEST_ICON_DIR%\my icon.ico");
        assert_eq!(typed.expanded(), r"C:\Icons\my icon.ico");
        std::env::remove_var("TD_TEST_ICON_DIR");
        // অজানা var যেমন আছে তেমন, অন্য ধরন বাদ।
        let out = "    (Default)    REG_EXPAND_SZ    %TD_NO_SUCH_VAR%\\x.ico";
        assert_eq!(
            parse_reg_default(out).as_deref(),
            Some(r"%TD_NO_SUCH_VAR%\x.ico")
        );
        assert_eq!(
            parse_reg_default("    DriveLetter    REG_DWORD    0x1"),
            None
        );
        // REG_SZ তে %..% খোলা হয় না, ওটা আক্ষরিক মান।
        assert_eq!(
            parse_reg_default("    (Default)    REG_SZ    %PATH%\\x.ico").as_deref(),
            Some(r"%PATH%\x.ico")
        );
    }

    #[test]
    fn drive_icon_key_uses_letter_without_colon() {
        assert_eq!(
            drive_icon_key('T'),
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\T"
        );
        assert_eq!(drive_icon_key('t'), drive_icon_key('T'));
    }

    #[test]
    fn add_drive_brings_icon_remove_drive_clears_it() {
        let mut svc = MockService::default();
        let mut icon = MockIcon::default();
        let mut store = MockStore::default();
        let out = add_drive(&mut svc, &mut icon, &mut store, 'T').unwrap();
        assert!(svc.running);
        assert_eq!(store.enabled, Some(true), "reboot এর পরও drive থাকবে");
        assert_eq!(icon.set_for, Some('T'), "add করলে logo icon ফিরবে");
        assert_eq!(out.warning, None);
        let out = remove_drive(&mut svc, &mut icon, &mut store, 'T').unwrap();
        assert!(!svc.running);
        assert_eq!(store.enabled, Some(false), "reboot এ drive ফিরবে না");
        assert_eq!(icon.cleared_for, Some('T'), "remove করলে icon সরবে");
        assert_eq!(out.warning, None);
    }

    #[test]
    fn icon_failure_does_not_block_drive_but_is_reported() {
        let mut svc = MockService::default();
        let mut icon = MockIcon {
            fail: true,
            ..Default::default()
        };
        let mut store = MockStore::default();
        let out = add_drive(&mut svc, &mut icon, &mut store, 'T').unwrap();
        assert!(svc.running, "icon ব্যর্থ হলেও drive চালু হবে");
        assert!(out.warning.unwrap().contains("registry"));
    }

    #[test]
    fn failed_start_rolls_enabled_back() {
        let mut svc = MockService {
            fail_start: true,
            ..Default::default()
        };
        let mut icon = MockIcon::default();
        let mut store = MockStore {
            enabled: Some(false),
            ..Default::default()
        };
        assert!(add_drive(&mut svc, &mut icon, &mut store, 'T').is_err());
        assert_eq!(store.enabled, Some(false));
        assert_eq!(icon.set_for, None);
    }

    #[test]
    fn letter_change_moves_service_registry_and_icon() {
        let mut svc = MockService {
            running: true,
            ..Default::default()
        };
        let mut icon = MockIcon::default();
        let mut store = MockStore {
            letter: Some('T'),
            enabled: Some(true),
            ..Default::default()
        };
        let out = change_drive_letter(
            &mut svc,
            &mut icon,
            &mut store,
            &MockProbe(vec!['C', 'T']),
            'T',
            'x',
            true,
        )
        .unwrap();
        assert_eq!(out.letter, 'X');
        assert_eq!(out.warning, None);
        assert!(svc.running, "নতুন letter এ service চলবে");
        assert_eq!(store.letter, Some('X'));
        assert_eq!(icon.set_for, Some('X'), "icon নতুন letter এ");
        assert_eq!(icon.cleared_for, Some('T'), "পুরনো icon সরবে");
    }

    #[test]
    fn letter_change_to_busy_or_invalid_letter_changes_nothing() {
        let mut svc = MockService {
            running: true,
            ..Default::default()
        };
        let mut icon = MockIcon::default();
        let mut store = MockStore {
            letter: Some('T'),
            ..Default::default()
        };
        let err = change_drive_letter(
            &mut svc,
            &mut icon,
            &mut store,
            &MockProbe(vec!['D']),
            'T',
            'D',
            true,
        )
        .unwrap_err();
        assert!(err.contains("already in use"));
        assert!(svc.running && svc.stops == 0, "service ছোঁয়া হয়নি");
        assert_eq!(store.letter, Some('T'));
        assert_eq!(icon.set_for, None);
        assert!(change_drive_letter(
            &mut svc,
            &mut icon,
            &mut store,
            &MockProbe(vec![]),
            'T',
            '7',
            true,
        )
        .is_err());
        assert_eq!(store.letter, Some('T'));
    }

    #[test]
    fn letter_change_mount_failure_rolls_back_to_old_letter() {
        // প্রথম start (নতুন letter) ব্যর্থ, rollback start সফল:
        // fail_start একবারের জন্য বসাতে ছোট wrapper।
        struct FailFirstStart(MockService);
        impl ServiceControl for FailFirstStart {
            fn stop_service(&mut self) -> Result<(), String> {
                self.0.stop_service()
            }
            fn start_service(&mut self) -> Result<(), String> {
                if self.0.starts == 0 {
                    self.0.starts += 1;
                    return Err("mount ব্যর্থ".into());
                }
                self.0.start_service()
            }
        }
        let mut svc = FailFirstStart(MockService {
            running: true,
            ..Default::default()
        });
        let mut icon = MockIcon::default();
        let mut store = MockStore {
            letter: Some('T'),
            ..Default::default()
        };
        let err = change_drive_letter(
            &mut svc,
            &mut icon,
            &mut store,
            &MockProbe(vec![]),
            'T',
            'X',
            true,
        )
        .unwrap_err();
        assert!(err.contains("back on T:"), "{err}");
        assert!(svc.0.running, "পুরনো letter এ drive ফিরেছে");
        assert_eq!(store.letter, Some('T'));
        assert_eq!(icon.set_for, None, "icon সরেনি");
    }

    #[test]
    fn letter_change_rollback_write_failure_is_reported() {
        struct FailFirstStart(MockService);
        impl ServiceControl for FailFirstStart {
            fn stop_service(&mut self) -> Result<(), String> {
                self.0.stop_service()
            }
            fn start_service(&mut self) -> Result<(), String> {
                if self.0.starts == 0 {
                    self.0.starts += 1;
                    return Err("mount ব্যর্থ".into());
                }
                self.0.start_service()
            }
        }
        let mut svc = FailFirstStart(MockService {
            running: true,
            ..Default::default()
        });
        let mut icon = MockIcon::default();
        let mut store = MockStore {
            letter: Some('T'),
            fail_second_write_letter: true,
            ..Default::default()
        };
        let err = change_drive_letter(
            &mut svc,
            &mut icon,
            &mut store,
            &MockProbe(vec![]),
            'T',
            'X',
            true,
        )
        .unwrap_err();
        assert!(err.contains("restoring T: failed"), "{err}");
        assert!(!err.contains("back on T:"), "{err}");
        assert_eq!(store.letter, Some('X'));
    }

    #[test]
    fn letter_change_registry_failure_restarts_old_letter() {
        let mut svc = MockService {
            running: true,
            ..Default::default()
        };
        let mut icon = MockIcon::default();
        let mut store = MockStore {
            letter: Some('T'),
            fail_write_letter: true,
            ..Default::default()
        };
        assert!(change_drive_letter(
            &mut svc,
            &mut icon,
            &mut store,
            &MockProbe(vec![]),
            'T',
            'X',
            true,
        )
        .is_err());
        assert!(svc.running, "পুরনো letter এ আবার চালু");
        assert_eq!(store.letter, Some('T'));
    }

    #[test]
    fn letter_change_while_drive_off_only_records_it() {
        let mut svc = MockService::default();
        let mut icon = MockIcon::default();
        let mut store = MockStore {
            letter: Some('T'),
            enabled: Some(false),
            ..Default::default()
        };
        let out = change_drive_letter(
            &mut svc,
            &mut icon,
            &mut store,
            &MockProbe(vec![]),
            'T',
            'X',
            false,
        )
        .unwrap();
        assert_eq!(out.letter, 'X');
        assert_eq!(store.letter, Some('X'));
        assert_eq!(svc.starts, 0, "বন্ধ drive চালু হবে না");
        assert_eq!(icon.set_for, None, "drive না থাকলে icon নয়");
        assert_eq!(icon.cleared_for, Some('T'));
    }

    #[test]
    fn letter_input_parsing() {
        assert_eq!(parse_drive_letter_input("x"), Ok('X'));
        assert_eq!(parse_drive_letter_input(" X: "), Ok('X'));
        assert!(parse_drive_letter_input("XY").is_err());
        assert!(parse_drive_letter_input("X::").is_err());
        assert!(parse_drive_letter_input("7").is_err());
        assert!(parse_drive_letter_input("C").is_err());
        assert!(parse_drive_letter_input("c:").is_err());
        assert!(parse_drive_letter_input("").is_err());
    }

    #[test]
    fn metered_cost_flags() {
        assert!(!cost_is_metered(0), "unknown মানে metered নয়");
        assert!(!cost_is_metered(0x1), "unrestricted");
        assert!(cost_is_metered(0x2), "fixed");
        assert!(cost_is_metered(0x4), "variable");
        assert!(cost_is_metered(0x1 | 0x4_0000), "roaming");
        assert!(cost_is_metered(0x2 | 0x1_0000), "over data limit");
    }

    #[test]
    fn metered_probe_gate_recovers_from_a_hung_probe() {
        use std::time::{Duration, Instant};
        let gate = MeteredProbeGate::new();
        let t0 = Instant::now();
        let first = gate.try_acquire(t0).expect("first probe");
        // চলমান probe থাকলে দ্বিতীয়টা নয়।
        assert!(gate.try_acquire(t0 + Duration::from_secs(3)).is_none());
        assert!(gate.try_acquire(t0 + Duration::from_secs(59)).is_none());
        // আটকে থাকা probe stale হলে নতুনটা জায়গা নেয়।
        let second = gate
            .try_acquire(t0 + Duration::from_secs(60))
            .expect("stale probe replaced");
        assert_ne!(first, second);
        // পুরনো probe দেরিতে শেষ হলেও নতুনটাকে মোছে না।
        gate.finish(first);
        assert!(gate.try_acquire(t0 + Duration::from_secs(61)).is_none());
        // দ্বিতীয়টাও আটকালে অপেক্ষা দ্বিগুণ: 120s এর আগে নয়।
        assert!(gate.try_acquire(t0 + Duration::from_secs(179)).is_none());
        let third = gate
            .try_acquire(t0 + Duration::from_secs(180))
            .expect("backoff elapsed");
        // স্বাভাবিক শেষে gate আবার সঙ্গে সঙ্গে খোলে।
        gate.finish(third);
        assert!(gate.try_acquire(t0 + Duration::from_secs(180)).is_some());
    }

    #[test]
    fn uninstall_leaves_nothing_and_asks_about_cache() {
        let plan = uninstall_plan();
        assert!(plan.stop_and_delete_service);
        assert!(plan.remove_drive);
        assert!(plan.remove_drive_icon, "uninstall এ icon ও সরবে");
        assert!(plan.remove_drive_state_registry);
        assert!(plan.remove_autostart_entry);
        assert!(plan.remove_program_files);
        assert!(plan.ask_before_clearing_cache);
        assert!(!plan.touch_channel_data, "channel এর data ছোঁয়া যাবে না");
    }

    #[test]
    fn uninstall_delete_only_own_marked_state_and_never_follows_links() {
        let base =
            std::env::temp_dir().join(format!("td-uninstall-delete-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let state = base.join(".telegram-drive");
        let outside = base.join("outside");
        std::fs::create_dir_all(state.join("cache")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(state.join("settings.txt"), "x").unwrap();
        std::fs::write(state.join("cache").join("f.bin"), "x").unwrap();
        std::fs::write(outside.join("keep.txt"), "keep").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, state.join("cache").join("link")).unwrap();

        // ভুল নামের folder কখনো মোছা নয়।
        assert!(uninstall_delete_state(&outside, false).is_err());
        assert!(outside.join("keep.txt").exists());

        // Cache মোছা: link এর target অক্ষত।
        uninstall_delete_state(&state, true).unwrap();
        assert!(!state.join("cache").exists());
        assert!(outside.join("keep.txt").exists(), "link target ছোঁয়া হয়নি");
        assert!(
            state.join("settings.txt").exists(),
            "cache-only তে state থাকে"
        );

        // পুরো state মোছা।
        uninstall_delete_state(&state, false).unwrap();
        assert!(!state.exists());
        assert!(outside.join("keep.txt").exists());

        // Marker ছাড়া একই নামের folder মোছা নয়।
        std::fs::create_dir_all(&state).unwrap();
        assert!(uninstall_delete_state(&state, false).is_err());
        assert!(state.exists());

        // শুধু symlinked marker থাকলেও মোছা নয়।
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.join("keep.txt"), state.join("settings.txt"))
                .unwrap();
            assert!(uninstall_delete_state(&state, false).is_err());
            assert!(state.exists());
            assert!(outside.join("keep.txt").exists());
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
