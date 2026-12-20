//! HKLM\SOFTWARE\TeleStash registry key (DriveLetter,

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

pub fn parse_drive_letter_input(input: &str) -> Result<char, String> {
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

/// The DriveEnabled registry value. The app writes only
/// "0"/"1", but every reader (this app, the service, the
/// installer) accepts the same set, case-insensitively, so a
/// hand-edited "FALSE" means off everywhere instead of on in
/// one reader and unknown in another. Anything else is
/// unknown, not a guess.
pub fn parse_drive_enabled(value: &str) -> Option<bool> {
    let value = value.trim();
    if value == "1" || value.eq_ignore_ascii_case("true") {
        Some(true)
    } else if value == "0" || value.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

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

#[derive(Clone, Debug, PartialEq, Eq)]
struct RegValue {
    kind: &'static str,
    raw: String,
}

impl RegValue {
    fn expanded(&self) -> String {
        if self.kind == "REG_EXPAND_SZ" {
            expand_env_vars(&self.raw)
        } else {
            self.raw.clone()
        }
    }
}

/// `    DriveLetter    REG_SZ    X`
fn parse_reg_value(output: &str) -> Option<RegValue> {
    for line in output.lines() {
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

pub const DRIVE_STATE_KEY: &str = r"HKLM\SOFTWARE\TeleStash";
pub const DRIVE_LETTER_VALUE: &str = "DriveLetter";
pub const DRIVE_ENABLED_VALUE: &str = "DriveEnabled";
pub const AUTOSTART_CHOICE_VALUE: &str = "AutostartChoice";

/// The installer's "Start with Windows" task choice, left
/// in the drive-state key for the app's first launch after
/// Setup. The task itself only adds or removes the machine
/// Run entry; the app's own autostart setting (default on,
/// and the --autostart gate) never heard about an unticked
/// box, so Settings showed Start with Windows on while
/// nothing started it, and a per-user Run entry from an
/// earlier app toggle survived an unticked reinstall.
/// Reading the choice consumes it: a later toggle in
/// Settings must not be overridden by a stale marker on
/// every launch. None when Setup left no choice (or the
/// value is not the "0"/"1" Setup writes).
pub fn take_autostart_choice() -> Option<bool> {
    let out = run_reg(&["query", DRIVE_STATE_KEY, "/v", AUTOSTART_CHOICE_VALUE]).ok()?;
    let choice = parse_drive_enabled(&parse_reg_default(&out)?)?;
    let _ = run_reg(&[
        "delete",
        DRIVE_STATE_KEY,
        "/v",
        AUTOSTART_CHOICE_VALUE,
        "/f",
    ]);
    Some(choice)
}

/// Explorer drive icon/label: under the drive letter key,
/// DefaultIcon holds the .ico path and DefaultLabel the
/// label, the way Windows shows its own icon on the C: drive.
/// Microsoft: "Assign a Custom Icon and Label to a Drive
/// Letter". The app sets it when the drive is added and
/// removes it on remove/uninstall. Per-user key (HKCU), the
/// one Explorer actually reads: the similarly named
/// HKCU\...\Explorer\DriveIcons key is not read by
/// Explorer, so nothing is written there any more (see
/// OLD_DRIVE_ICONS_KEY for cleaning up entries older builds
/// left there). Per-user also means no admin and no modify
/// grant for local Users over every drive's icon/label.
pub const DRIVE_ICONS_KEY: &str = r"HKCU\Software\Classes\Applications\Explorer.exe\Drives";

/// Where older builds wrongly wrote the icon/label. Explorer
/// does not read this key, so entries there are orphans: they
/// are only cleaned up when they are ours (see
/// cleanup_orphan_old_drive_icon), never written again.
const OLD_DRIVE_ICONS_KEY: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons";

/// The Explorer drive icon: a disk with the Tele Stash logo
/// small in the corner, like the Windows logo on the C: drive.
/// Separate from TeleStash.ico, the full logo the app,
/// shortcuts and uninstaller use.
pub const DRIVE_ICON_FILE: &str = "TeleStashDrive.ico";

/// Older builds pointed the drive icon at the full logo.
/// Entries naming it are still ours to clean up or replace.
const OLD_DRIVE_ICON_FILE: &str = "TeleStash.ico";

/// The exact icon paths this app writes: the installed
/// drive icon and full logo next to the exe, and the
/// composite icon under LOCALAPPDATA. Matching by file
/// name alone treated any user icon that happened to be
/// called TeleStash.ico in some other folder as ours, so
/// it was overwritten without a backup and later
/// "cleaned up" as if we had written it.
fn our_icon_paths() -> Vec<String> {
    let mut paths = Vec::new();
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.to_path_buf()))
    {
        paths.push(dir.join(DRIVE_ICON_FILE).to_string_lossy().into_owned());
        paths.push(dir.join(OLD_DRIVE_ICON_FILE).to_string_lossy().into_owned());
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let local = std::path::PathBuf::from(local);
        if local.is_absolute() {
            paths.push(
                local
                    .join("TeleStash")
                    .join(DRIVE_ICON_FILE)
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    paths
}

fn icon_path_matches(expanded: &str, candidates: &[String]) -> bool {
    let value = expanded.trim().trim_matches('"');
    // Icon values may carry a ",<index>" suffix.
    let value = match value.rsplit_once(',') {
        Some((path, index))
            if !index.is_empty()
                && index
                    .trim_start_matches('-')
                    .bytes()
                    .all(|b| b.is_ascii_digit()) =>
        {
            path
        }
        _ => value,
    };
    candidates
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(value))
}

fn icon_path_is_ours(expanded: &str) -> bool {
    icon_path_matches(expanded, &our_icon_paths())
}

pub fn drive_icon_key(letter: char) -> String {
    format!("{DRIVE_ICONS_KEY}\\{}", letter.to_ascii_uppercase())
}

fn old_drive_icon_key(letter: char) -> String {
    format!("{OLD_DRIVE_ICONS_KEY}\\{}", letter.to_ascii_uppercase())
}

pub trait DriveStateStore {
    fn read_letter(&mut self) -> Option<char>;
    fn write_letter(&mut self, letter: char) -> Result<(), String>;
    fn read_enabled(&mut self) -> Option<bool>;
    fn write_enabled(&mut self, enabled: bool) -> Result<(), String>;
}

pub struct SystemDriveStateStore;

impl DriveStateStore for SystemDriveStateStore {
    fn read_letter(&mut self) -> Option<char> {
        let out = run_reg(&["query", DRIVE_STATE_KEY, "/v", DRIVE_LETTER_VALUE]).ok()?;
        let value = parse_reg_default(&out)?;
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
                "Could not write the drive letter to the registry ({e}). \
                 Updating or reinstalling Tele Stash will set this permission."
            )
        })
    }
    fn read_enabled(&mut self) -> Option<bool> {
        let out = run_reg(&["query", DRIVE_STATE_KEY, "/v", DRIVE_ENABLED_VALUE]).ok()?;
        parse_drive_enabled(&parse_reg_default(&out)?)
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
                "Could not write the drive state to the registry ({e}). \
                 Updating or reinstalling Tele Stash will set this permission."
            )
        })
    }
}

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

pub trait DriveIconControl {
    fn set_drive_icon(&mut self, letter: char) -> Result<(), String>;
    fn clear_drive_icon(&mut self, letter: char) -> Result<(), String>;
}

pub struct SystemDriveIconControl;

fn reg_value_typed(key: &str, name: Option<&str>) -> Option<RegValue> {
    let out = match name {
        Some(name) => run_reg(&["query", key, "/v", name]).ok()?,
        None => run_reg(&["query", key, "/ve"]).ok()?,
    };
    parse_reg_value(&out)
}

/// A default value that exists but does not parse (empty,
/// or a type other than REG_SZ/REG_EXPAND_SZ) is still the
/// user's value: reg query succeeds for it, while a truly
/// absent value fails the query.
fn reg_default_exists(key: &str) -> bool {
    run_reg(&["query", key, "/ve"]).is_ok()
}

fn delete_reg_value_if_present(key: &str, name: &str) -> Result<(), String> {
    // reg.exe delete fails when the value is absent, and
    // absent is already the wanted state; only a delete
    // that was really attempted may report failure.
    if reg_value_typed(key, Some(name)).is_some() {
        run_reg(&["delete", key, "/v", name, "/f"])?;
    }
    Ok(())
}

/// Remove our icon/label at one letter key and restore
/// whatever the user had before, from the backup values
/// set_drive_icon wrote. Registry failures are returned,
/// never swallowed: ignoring them reported success while
/// our icon stayed, or while the user's backed-up icon
/// was deleted without being restored. Backups are
/// deleted only after the restore writes succeed, so a
/// failed restore can be retried instead of losing the
/// user's icon for good.
fn clear_drive_icon_at(key: &str) -> Result<bool, String> {
    let current_icon = reg_value_typed(&format!("{key}\\DefaultIcon"), None);
    let current_label = reg_value_typed(&format!("{key}\\DefaultLabel"), None);
    let icon_ours = current_icon
        .as_ref()
        .is_some_and(|v| icon_path_is_ours(&v.expanded()));
    let label_ours = current_label
        .as_ref()
        .is_some_and(|v| v.expanded() == "Tele Stash");
    // A backup with no current value is the retry state
    // after a partial failure: our value was deleted, the
    // restore write failed, backups kept. Restore it now
    // instead of deleting the backup as stale. A backup
    // next to a present user value is stale and dropped.
    let restore_icon = if icon_ours
        || (current_icon.is_none() && !reg_default_exists(&format!("{key}\\DefaultIcon")))
    {
        reg_value_typed(key, Some("TeleStashBackupIcon"))
    } else {
        None
    };
    let restore_label = if label_ours
        || (current_label.is_none() && !reg_default_exists(&format!("{key}\\DefaultLabel")))
    {
        reg_value_typed(key, Some("TeleStashBackupLabel"))
    } else {
        None
    };
    if !icon_ours && !label_ours && restore_icon.is_none() && restore_label.is_none() {
        delete_reg_value_if_present(key, "TeleStashBackupIcon")?;
        delete_reg_value_if_present(key, "TeleStashBackupLabel")?;
        return Ok(false);
    }
    // Only our own subkeys are deleted; a user icon or
    // label sitting next to our other half stays untouched
    // instead of being deleted and rewritten (a rewrite
    // failure would have lost it).
    if icon_ours && current_icon.is_some() {
        run_reg(&["delete", &format!("{key}\\DefaultIcon"), "/f"])?;
    }
    if label_ours && current_label.is_some() {
        run_reg(&["delete", &format!("{key}\\DefaultLabel"), "/f"])?;
    }
    if let Some(icon) = restore_icon {
        run_reg(&[
            "add",
            &format!("{key}\\DefaultIcon"),
            "/ve",
            "/t",
            icon.kind,
            "/d",
            &icon.raw,
            "/f",
        ])?;
    }
    if let Some(label) = restore_label {
        run_reg(&[
            "add",
            &format!("{key}\\DefaultLabel"),
            "/ve",
            "/t",
            label.kind,
            "/d",
            &label.raw,
            "/f",
        ])?;
    }
    delete_reg_value_if_present(key, "TeleStashBackupIcon")?;
    delete_reg_value_if_present(key, "TeleStashBackupLabel")?;
    Ok(true)
}

fn cleanup_orphan_old_drive_icon(letter: char) -> Result<bool, String> {
    clear_drive_icon_at(&old_drive_icon_key(letter))
}

impl DriveIconControl for SystemDriveIconControl {
    fn set_drive_icon(&mut self, letter: char) -> Result<(), String> {
        let letter = valid_letter(letter)?;
        let installed = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join(DRIVE_ICON_FILE)))
            .ok_or("App folder not found")?;
        // Prefer the composite built from Windows' own disk
        // icon; the installed .ico is the fallback.
        let icon = composite_drive_icon_path().unwrap_or(installed);
        if !icon.exists() {
            return Err(format!("{} not found", icon.display()));
        }
        let orphan_changed = cleanup_orphan_old_drive_icon(letter)?;
        let key = drive_icon_key(letter);
        let icon_path = icon.to_string_lossy().into_owned();
        let icon_correct = reg_value_typed(&format!("{key}\\DefaultIcon"), None)
            .is_some_and(|v| v.expanded().eq_ignore_ascii_case(&icon_path));
        let label_correct = reg_value_typed(&format!("{key}\\DefaultLabel"), None)
            .is_some_and(|v| v.expanded() == "Tele Stash");
        if icon_correct && label_correct {
            if orphan_changed {
                refresh_explorer_icons();
            }
            return Ok(());
        }
        for (sub, backup, ours, correct) in [
            (
                "DefaultIcon",
                "TeleStashBackupIcon",
                DRIVE_ICON_FILE,
                icon_correct,
            ),
            (
                "DefaultLabel",
                "TeleStashBackupLabel",
                "Tele Stash",
                label_correct,
            ),
        ] {
            if correct || reg_value_typed(&key, Some(backup)).is_some() {
                continue;
            }
            if let Some(existing) = reg_value_typed(&format!("{key}\\{sub}"), None) {
                let expanded = existing.expanded();
                let is_ours = if sub == "DefaultIcon" {
                    icon_path_is_ours(&expanded)
                } else {
                    expanded == ours
                };
                if !is_ours {
                    // The backup is the only copy of the
                    // user's own icon/label once ours
                    // overwrites it below, so a failed
                    // backup write must stop here instead
                    // of overwriting anyway.
                    run_reg(&[
                        "add",
                        &key,
                        "/v",
                        backup,
                        "/t",
                        existing.kind,
                        "/d",
                        &existing.raw,
                        "/f",
                    ])?;
                }
            }
        }
        if !icon_correct {
            run_reg(&[
                "add",
                &format!("{key}\\DefaultIcon"),
                "/ve",
                "/t",
                "REG_SZ",
                "/d",
                &icon_path,
                "/f",
            ])?;
        }
        if !label_correct {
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
        }
        refresh_explorer_icons();
        Ok(())
    }

    fn clear_drive_icon(&mut self, letter: char) -> Result<(), String> {
        let letter = valid_letter(letter)?;
        // Both keys are attempted even when the first
        // fails, and the failure is reported: callers turn
        // it into a warning instead of believing the icon
        // is gone when the registry refused.
        let changed = clear_drive_icon_at(&drive_icon_key(letter));
        let orphan_changed = cleanup_orphan_old_drive_icon(letter);
        if matches!(changed, Ok(true)) || matches!(orphan_changed, Ok(true)) {
            refresh_explorer_icons();
        }
        match (changed, orphan_changed) {
            (Ok(_), Ok(_)) => Ok(()),
            (Err(e), Ok(_)) | (Ok(_), Err(e)) => Err(e),
            (Err(first), Err(second)) => Err(format!("{first}; {second}")),
        }
    }
}

#[cfg(windows)]
fn system32_exe(name: &str) -> std::path::PathBuf {
    let windir = std::env::var_os("WINDIR")
        .or_else(|| std::env::var_os("SystemRoot"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    windir.join("System32").join(name)
}

/// reg.exe writes in the console output code page, not
/// UTF-8: decoding its stdout as UTF-8 mangled every
/// non-ASCII registry value (a drive icon path under a
/// non-ASCII user name), and the mangled text was then
/// backed up and "restored" over the user's real value.
/// Decode with the console code page instead.
#[cfg(windows)]
fn decode_reg_output(bytes: &[u8]) -> String {
    const CP_UTF8: u32 = 65_001;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleOutputCP() -> u32;
        fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            multi_byte: *const u8,
            multi_byte_len: i32,
            wide: *mut u16,
            wide_len: i32,
        ) -> i32;
    }
    unsafe {
        let codepage = GetConsoleOutputCP();
        if codepage == 0 || codepage == CP_UTF8 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let needed = MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            std::ptr::null_mut(),
            0,
        );
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; needed as usize];
        let written = MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            wide.as_mut_ptr(),
            needed,
        );
        if written <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        wide.truncate(written as usize);
        String::from_utf16_lossy(&wide)
    }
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
        Ok(decode_reg_output(&out.stdout))
    } else {
        Err(format!(
            "Could not write to the registry: {}",
            decode_reg_output(&out.stderr).trim()
        ))
    }
}

#[cfg(not(windows))]
fn run_reg(_args: &[&str]) -> Result<String, String> {
    Err("The drive icon is only available on Windows".into())
}

#[cfg(windows)]
fn refresh_explorer_icons() {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNF_IDLIST};
    // Tell Explorer the drive icon/label association changed,
    // so it re-reads it now instead of at next logon. Only
    // called after an actual registry change.
    unsafe {
        SHChangeNotify(
            SHCNE_ASSOCCHANGED as i32,
            SHCNF_IDLIST,
            std::ptr::null(),
            std::ptr::null(),
        );
    }
    // Fallback for the icon cache itself:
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriveToggle {
    pub warning: Option<String>,
}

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

/// First free letter, preferring T: then outward (U:-Z:, then
/// S: down to D:). The installer mirrors this order on a fresh
/// install when T: is already taken.
pub fn first_free_drive_letter(probe: &impl LetterProbe) -> Option<char> {
    ('T'..='Z')
        .chain(('D'..='S').rev())
        .find(|letter| !probe.letter_in_use(*letter))
}

pub fn add_drive(
    service: &mut impl ServiceControl,
    icon: &mut impl DriveIconControl,
    store: &mut impl DriveStateStore,
    probe: &impl LetterProbe,
    letter: char,
) -> Result<DriveToggle, String> {
    let letter = valid_letter(letter)?;
    let previous = store.read_enabled();
    // Probe before enabling/starting: mounting over another
    // drive's letter only fails inside the service. Skipped
    // when already enabled, where the letter in use is our
    // own drive and adding again must stay idempotent.
    if previous != Some(true) && probe.letter_in_use(letter) {
        return Err(match first_free_drive_letter(probe) {
            Some(free) => format!(
                "{letter}: is already in use by another drive. {free}: is free; change the letter in Settings."
            ),
            None => format!(
                "{letter}: is already in use by another drive, and no other letter is free."
            ),
        });
    }
    store.write_enabled(true)?;
    if let Err(e) = service.start_service() {
        let _ = store.write_enabled(previous.unwrap_or(false));
        return Err(e);
    }
    Ok(DriveToggle {
        warning: icon.set_drive_icon(letter).err(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LetterChange {
    pub letter: char,
    pub warning: Option<String>,
}

/// Move the drive letter. `cycle_service` says the
/// service must be stopped first because it is running
/// (or should be, when the drive is enabled);
/// `restart_service` says it must be started again on
/// the new letter because the drive is enabled. The two
/// differ when the service is running while the drive is
/// disabled in Settings: deciding from the enabled flag
/// alone recorded the new letter while the running
/// service kept the old letter mounted. Now that case
/// stops the service, records the letter, and leaves it
/// stopped, matching the disabled choice.
#[allow(clippy::too_many_arguments)]
pub fn change_drive_letter(
    service: &mut impl ServiceControl,
    icon: &mut impl DriveIconControl,
    store: &mut impl DriveStateStore,
    probe: &impl LetterProbe,
    old: char,
    new: char,
    cycle_service: bool,
    restart_service: bool,
) -> Result<LetterChange, String> {
    let old = valid_letter(old)?;
    let new = valid_letter(new)?;
    if new == old {
        return Ok(LetterChange {
            letter: old,
            warning: None,
        });
    }
    if probe.letter_in_use(new) {
        return Err(format!(
            "{new}: is already in use by another drive. Pick a free letter."
        ));
    }
    if !cycle_service {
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
        if !restart_service {
            // The drive is disabled, so the stopped
            // service is the wanted state; nothing to
            // restart on the old letter.
            return Err(e);
        }
        return Err(match service.start_service() {
            Ok(()) => e,
            Err(restart) => format!("{e} (the drive could not be restarted either: {restart})"),
        });
    }
    if !restart_service {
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
    if let Err(e) = service.start_service() {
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
    ShowWarning,
    Cancelled,
    RemoveDrive,
    AddDrive,
}

pub fn remove_drive_decision(confirmed: Option<bool>) -> DriveAction {
    match confirmed {
        None => DriveAction::ShowWarning,
        Some(false) => DriveAction::Cancelled,
        Some(true) => DriveAction::RemoveDrive,
    }
}

pub trait ServiceControl {
    fn stop_service(&mut self) -> Result<(), String>;
    fn start_service(&mut self) -> Result<(), String>;
}

pub struct SystemServiceControl;

/// Whether the drive service is actually running now,
/// as opposed to the enabled flag in Settings saying it
/// should be. The two can disagree (service started by
/// hand or at boot while the drive is disabled, or
/// crashed while enabled), and letter changes must
/// follow the real state.
pub fn service_running() -> bool {
    matches!(service_state(), Ok(Some(state)) if state == "RUNNING")
}

impl ServiceControl for SystemServiceControl {
    fn stop_service(&mut self) -> Result<(), String> {
        match service_state()?.as_deref() {
            Some("STOPPED") => return Ok(()),
            Some(_) => {}
            None => return Err("The drive service is not installed".into()),
        }
        if let Err(e) = run_sc(&["stop", SERVICE_NAME]) {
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
            None => return Err("The drive service is not installed".into()),
        }
        if let Err(e) = run_sc(&["start", SERVICE_NAME]) {
            match service_state()?.as_deref() {
                Some("RUNNING") => return Ok(()),
                Some("START_PENDING") => {}
                _ => return Err(e),
            }
        }
        wait_service_state("RUNNING", Some("STOPPED"))
    }
}

#[cfg(windows)]
fn service_state() -> Result<Option<String>, String> {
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
            return Err("Could not open the service manager".into());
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
            return Err("Could not read the service state".into());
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
    Err("The drive service is only available on Windows".into())
}

#[cfg(windows)]
fn wait_service_state(want: &str, fail_state: Option<&str>) -> Result<(), String> {
    for _ in 0..120 {
        match service_state()?.as_deref() {
            Some(state) if state == want => return Ok(()),
            Some(state) if Some(state) == fail_state => {
                return Err(format!(
                    "The drive service became {state} and the drive did not mount. \
                     Check that WinFsp is installed and the letter is free."
                ));
            }
            None => return Err("The drive service is not installed".into()),
            _ => {}
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Err(format!("The service did not reach the {want} state"))
}

#[cfg(not(windows))]
fn wait_service_state(_want: &str, _fail_state: Option<&str>) -> Result<(), String> {
    Err("The drive service is only available on Windows".into())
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
        Err(format!(
            "Could not {} the service: {}",
            args[0],
            detail.trim()
        ))
    }
}

#[cfg(not(windows))]
fn run_sc(_args: &[&str]) -> Result<(), String> {
    Err("The drive service is only available on Windows".into())
}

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

static METERED_NOW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn metered_now() -> bool {
    METERED_NOW.load(std::sync::atomic::Ordering::SeqCst)
}

pub fn set_metered_now(metered: bool) {
    METERED_NOW.store(metered, std::sync::atomic::Ordering::SeqCst);
}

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
        let token = METERED_PROBE_GATE.try_acquire(std::time::Instant::now())?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = windows_connection_cost().map(cost_is_metered);
            METERED_PROBE_GATE.finish(token);
            let _ = tx.send(result);
        });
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
    // INetworkCostManager (netlistmgr.idl).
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
        let hr = CoInitializeEx(std::ptr::null_mut(), 0);
        if hr < 0 {
            return None;
        }
        let mut manager: *mut c_void = std::ptr::null_mut();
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UninstallPlan {
    pub stop_and_delete_service: bool,
    pub remove_drive: bool,
    pub remove_drive_icon: bool,
    pub remove_drive_state_registry: bool,
    pub remove_autostart_entry: bool,
    pub remove_program_files: bool,
    pub ask_before_clearing_cache: bool,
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

pub fn uninstall_delete_state(state_dir: &std::path::Path, cache_only: bool) -> Result<(), String> {
    if state_dir.file_name().and_then(|n| n.to_str()) != Some(".telegram-drive") {
        return Err("The state folder name does not match; nothing was deleted".into());
    }
    let meta = std::fs::symlink_metadata(state_dir)
        .map_err(|e| format!("Could not read the state folder: {e}"))?;
    if is_link_or_reparse(&meta) || !meta.is_dir() {
        return Err("The state folder is not a real folder; nothing was deleted".into());
    }
    let has_marker = ["settings.txt", "channel.txt", "device-id.txt"]
        .iter()
        .any(|name| {
            std::fs::symlink_metadata(state_dir.join(name))
                .map(|meta| meta.is_file() && !is_link_or_reparse(&meta))
                .unwrap_or(false)
        });
    if !has_marker {
        return Err("The state folder has no Tele Stash marker; nothing was deleted".into());
    }
    let target = if cache_only {
        state_dir.join("cache")
    } else {
        state_dir.to_path_buf()
    };
    match std::fs::symlink_metadata(&target) {
        Ok(meta) if is_link_or_reparse(&meta) => {
            return Err("The folder to delete is a link; nothing was deleted".into());
        }
        Ok(meta) if !meta.is_dir() => {
            return Err("The place to delete is not a folder; nothing was deleted".into());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("Could not read the folder to delete: {e}")),
    }
    remove_tree_no_follow(&target).map_err(|e| format!("Deletion did not finish: {e}"))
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

fn remove_tree_no_follow(path: &std::path::Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if is_link_or_reparse(&meta) || !meta.is_dir() {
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

/// Build the drive icon from Windows' own disk icon
/// (imageres.dll, resource 35, the plain local-disk icon)
/// with the Tele Stash logo small at the top-left, above the disk,
/// the way the C: drive carries the Windows logo. The disk
/// stays exactly the one Windows shows; nothing of
/// Microsoft's is shipped in the installer. Returns None on
/// any failure, and the caller falls back to the installed
/// TeleStashDrive.ico.
#[cfg(windows)]
fn composite_drive_icon_path() -> Option<std::path::PathBuf> {
    let logo_ico = std::env::current_exe()
        .ok()?
        .parent()?
        .join(OLD_DRIVE_ICON_FILE);
    let local = std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    if !local.is_absolute() {
        return None;
    }
    let dir = local.join("TeleStash");
    std::fs::create_dir_all(&dir).ok()?;
    let mut entries = Vec::new();
    for size in [256, 128, 64, 48, 32, 24, 16] {
        let bgra = render_composite_bgra(size, &logo_ico)?;
        if bgra.iter().skip(3).step_by(4).all(|alpha| *alpha == 0) {
            return None;
        }
        entries.push((size, bgra));
    }
    let path = dir.join(DRIVE_ICON_FILE);
    std::fs::write(&path, ico_bytes(&entries)).ok()?;
    Some(path)
}

#[cfg(not(windows))]
fn composite_drive_icon_path() -> Option<std::path::PathBuf> {
    None
}

/// Recover BGRA pixels with real alpha from the same drawing
/// made on black and on white backgrounds: where the drawing
/// is transparent the two differ by 255, where opaque they
/// agree. DrawIconEx onto a DIB section does not preserve
/// alpha by itself, so this is how the corners stay clear.
#[cfg(any(windows, test))]
fn recover_alpha(black: &[u8], white: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; black.len()];
    for i in (0..black.len()).step_by(4) {
        let diff = (0..3)
            .map(|c| white[i + c].saturating_sub(black[i + c]) as u32)
            .sum::<u32>()
            / 3;
        let alpha = 255u32.saturating_sub(diff);
        if alpha == 0 {
            continue;
        }
        for c in 0..3 {
            out[i + c] = ((black[i + c] as u32 * 255) / alpha).min(255) as u8;
        }
        out[i + 3] = alpha as u8;
    }
    out
}

/// Pack square BGRA images into an .ico with BMP entries.
#[cfg(any(windows, test))]
fn ico_bytes(entries: &[(i32, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // icon
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * entries.len();
    let mut bodies = Vec::new();
    for (size, bgra) in entries {
        let size = *size as usize;
        let mask_row = size.div_ceil(32) * 4;
        let body_len = 40 + size * size * 4 + mask_row * size;
        out.push(if size >= 256 { 0 } else { size as u8 });
        out.push(if size >= 256 { 0 } else { size as u8 });
        out.push(0); // palette
        out.push(0); // reserved
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bits
        out.extend_from_slice(&(body_len as u32).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += body_len;

        let mut body = Vec::with_capacity(body_len);
        body.extend_from_slice(&40u32.to_le_bytes());
        body.extend_from_slice(&(size as i32).to_le_bytes());
        body.extend_from_slice(&((size * 2) as i32).to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&32u16.to_le_bytes());
        body.extend_from_slice(&[0u8; 24]); // compression..important colours
        for y in (0..size).rev() {
            body.extend_from_slice(&bgra[y * size * 4..(y + 1) * size * 4]);
        }
        for y in (0..size).rev() {
            let mut row = vec![0u8; mask_row];
            for x in 0..size {
                if bgra[(y * size + x) * 4 + 3] == 0 {
                    row[x / 8] |= 0x80 >> (x % 8);
                }
            }
            body.extend_from_slice(&row);
        }
        bodies.push(body);
    }
    for body in bodies {
        out.extend_from_slice(&body);
    }
    out
}

#[cfg(windows)]
fn render_composite_bgra(size: i32, logo_ico: &std::path::Path) -> Option<Vec<u8>> {
    use windows_sys::Win32::Graphics::Gdi::{
        CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GdiFlush, SelectObject,
        BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DestroyIcon, DrawIconEx, PrivateExtractIconsW, DI_NORMAL, HICON,
    };

    fn wide(path: &std::path::Path) -> Vec<u16> {
        path.to_string_lossy().encode_utf16().chain([0]).collect()
    }
    unsafe fn extract(path: &std::path::Path, index: i32, size: i32) -> Option<HICON> {
        let mut icon: HICON = std::ptr::null_mut();
        let got = PrivateExtractIconsW(
            wide(path).as_ptr(),
            index,
            size,
            size,
            &mut icon,
            std::ptr::null_mut(),
            1,
            0,
        );
        (got == 1 && !icon.is_null()).then_some(icon)
    }

    let badge = (size * 36 / 100).max(6);
    // Resource 35 in imageres.dll is the plain local-disk
    // icon; a negative index names the resource id.
    // Windows 11 keeps the pictures in SystemResources as a
    // .mun file; System32 usually redirects, but try the
    // .mun directly if the first extract comes back empty.
    let disk = unsafe {
        match extract(&system32_exe("imageres.dll"), -35, size) {
            Some(icon) => icon,
            None => extract(
                &system32_exe("..\\SystemResources\\imageres.dll.mun"),
                -35,
                size,
            )?,
        }
    };
    let logo = unsafe { extract(logo_ico, 0, badge) };
    let logo = match logo {
        Some(logo) => logo,
        None => {
            unsafe { DestroyIcon(disk) };
            return None;
        }
    };

    let draw = |bg: u8| -> Option<Vec<u8>> {
        unsafe {
            let dc = CreateCompatibleDC(std::ptr::null_mut());
            if dc.is_null() {
                return None;
            }
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: size,
                biHeight: -size,
                biPlanes: 1,
                biBitCount: 32,
                ..std::mem::zeroed()
            };
            let mut bits: *mut std::ffi::c_void = std::ptr::null_mut();
            let bitmap = CreateDIBSection(
                dc,
                &info,
                DIB_RGB_COLORS,
                &mut bits,
                std::ptr::null_mut(),
                0,
            );
            if bitmap.is_null() || bits.is_null() {
                DeleteDC(dc);
                return None;
            }
            let old = SelectObject(dc, bitmap);
            if old.is_null() {
                DeleteObject(bitmap);
                DeleteDC(dc);
                return None;
            }
            let len = (size * size * 4) as usize;
            std::ptr::write_bytes(bits as *mut u8, bg, len);
            let drew_disk = DrawIconEx(
                dc,
                0,
                0,
                disk,
                size,
                size,
                0,
                std::ptr::null_mut(),
                DI_NORMAL,
            );
            // Top-left, above the disk with a slight overlap,
            // where the Windows logo sits on the C: drive.
            let drew_logo = DrawIconEx(
                dc,
                size * 6 / 100,
                size * 4 / 100,
                logo,
                badge,
                badge,
                0,
                std::ptr::null_mut(),
                DI_NORMAL,
            );
            if drew_disk == 0 || drew_logo == 0 {
                SelectObject(dc, old);
                DeleteObject(bitmap);
                DeleteDC(dc);
                return None;
            }
            GdiFlush();
            let pixels = std::slice::from_raw_parts(bits as *const u8, len).to_vec();
            SelectObject(dc, old);
            DeleteObject(bitmap);
            DeleteDC(dc);
            Some(pixels)
        }
    };

    let result = match (draw(0), draw(255)) {
        (Some(black), Some(white)) => Some(recover_alpha(&black, &white)),
        _ => None,
    };
    unsafe {
        DestroyIcon(disk);
        DestroyIcon(logo);
    }
    result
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
                return Err("stop failed".into());
            }
            self.running = false;
            Ok(())
        }
        fn start_service(&mut self) -> Result<(), String> {
            self.starts += 1;
            if self.fail_start {
                return Err("mount failed".into());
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
                return Err("Could not write to the registry".into());
            }
            self.set_for = Some(letter);
            Ok(())
        }
        fn clear_drive_icon(&mut self, letter: char) -> Result<(), String> {
            if self.fail {
                return Err("Could not write to the registry".into());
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
                return Err("Could not write the letter".into());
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
        std::env::set_var("TD_TEST_ICON_DIR", r"C:\Icons");
        let out = "    (Default)    REG_EXPAND_SZ    %TD_TEST_ICON_DIR%\\my icon.ico\r\n";
        assert_eq!(
            parse_reg_default(out).as_deref(),
            Some(r"C:\Icons\my icon.ico")
        );
        let typed = parse_reg_value(out).unwrap();
        assert_eq!(typed.kind, "REG_EXPAND_SZ");
        assert_eq!(typed.raw, r"%TD_TEST_ICON_DIR%\my icon.ico");
        assert_eq!(typed.expanded(), r"C:\Icons\my icon.ico");
        std::env::remove_var("TD_TEST_ICON_DIR");
        let out = "    (Default)    REG_EXPAND_SZ    %TD_NO_SUCH_VAR%\\x.ico";
        assert_eq!(
            parse_reg_default(out).as_deref(),
            Some(r"%TD_NO_SUCH_VAR%\x.ico")
        );
        assert_eq!(
            parse_reg_default("    DriveLetter    REG_DWORD    0x1"),
            None
        );
        assert_eq!(
            parse_reg_default("    (Default)    REG_SZ    %PATH%\\x.ico").as_deref(),
            Some(r"%PATH%\x.ico")
        );
    }

    #[test]
    fn drive_icon_key_uses_letter_without_colon() {
        assert_eq!(
            drive_icon_key('T'),
            r"HKCU\Software\Classes\Applications\Explorer.exe\Drives\T"
        );
        // Orphan cleanup still targets the old, unread key.
        assert_eq!(
            old_drive_icon_key('T'),
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\T"
        );
        assert_eq!(drive_icon_key('t'), drive_icon_key('T'));
    }

    #[test]
    fn recover_alpha_restores_transparency_and_colour() {
        // Opaque red pixel: same on black and white.
        // Transparent pixel: black on black, white on white.
        // Half-transparent black: 0 on black, 128 on white.
        let black = [0, 0, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let white = [0, 0, 255, 0, 255, 255, 255, 0, 128, 128, 128, 0];
        let out = recover_alpha(&black, &white);
        assert_eq!(&out[0..4], &[0, 0, 255, 255]);
        assert_eq!(&out[4..8], &[0, 0, 0, 0]);
        assert_eq!(out[11], 127);
    }

    #[test]
    fn ico_bytes_packs_bmp_entries_with_mask() {
        let mut bgra = vec![0u8; 16 * 16 * 4];
        bgra[3] = 255; // top-left opaque
        let ico = ico_bytes(&[(16, bgra), (256, vec![0u8; 256 * 256 * 4])]);
        assert_eq!(&ico[0..6], &[0, 0, 1, 0, 2, 0]);
        assert_eq!(ico[6], 16);
        assert_eq!(ico[6 + 16], 0); // 256 wraps to 0
        let body_len = u32::from_le_bytes(ico[14..18].try_into().unwrap()) as usize;
        assert_eq!(body_len, 40 + 16 * 16 * 4 + 4 * 16);
        let offset = u32::from_le_bytes(ico[18..22].try_into().unwrap()) as usize;
        assert_eq!(offset, 6 + 32);
        // Last mask row (bottom-up last = top row) marks the
        // transparent pixels, not the opaque top-left one.
        let mask = &ico[offset + 40 + 16 * 16 * 4 + 4 * 15..offset + body_len];
        assert_eq!(mask[0], 0b0111_1111);
    }

    #[test]
    fn drive_icon_path_recognizes_only_our_exact_paths() {
        let ours = vec![
            r"C:\Program Files\Tele Stash\TeleStashDrive.ico".to_string(),
            // Older builds used the full logo as the drive icon.
            r"C:\Program Files\Tele Stash\TeleStash.ico".to_string(),
            r"C:\Users\A\AppData\Local\TeleStash\TeleStashDrive.ico".to_string(),
        ];
        assert!(icon_path_matches(
            r"C:\Program Files\Tele Stash\TeleStashDrive.ico",
            &ours
        ));
        assert!(icon_path_matches(
            r"c:\program files\tele stash\telestash.ico",
            &ours
        ));
        assert!(icon_path_matches(
            r"C:\Users\A\AppData\Local\TeleStash\TeleStashDrive.ico,0",
            &ours
        ));
        // A user icon with our file name in their own
        // folder is theirs: it must be backed up before
        // overwriting and restored afterwards, never
        // treated as ours and deleted.
        assert!(!icon_path_matches(r"C:\Icons\TeleStash.ico", &ours));
        assert!(!icon_path_matches(
            r"C:\Users\A\Pictures\TeleStashDrive.ico",
            &ours
        ));
        assert!(!icon_path_matches(
            r"C:\Windows\System32\imageres.dll,-30",
            &ours
        ));
        assert!(!icon_path_matches(r"C:\Icons\MyTeleStashDrive.ico", &ours));
    }

    #[test]
    fn add_drive_brings_icon_remove_drive_clears_it() {
        let mut svc = MockService::default();
        let mut icon = MockIcon::default();
        let mut store = MockStore::default();
        let out = add_drive(&mut svc, &mut icon, &mut store, &MockProbe(vec![]), 'T').unwrap();
        assert!(svc.running);
        assert_eq!(
            store.enabled,
            Some(true),
            "The drive must remain after reboot"
        );
        assert_eq!(
            icon.set_for,
            Some('T'),
            "Adding must bring back the logo icon"
        );
        assert_eq!(out.warning, None);
        let out = remove_drive(&mut svc, &mut icon, &mut store, 'T').unwrap();
        assert!(!svc.running);
        assert_eq!(
            store.enabled,
            Some(false),
            "The drive must not come back on reboot"
        );
        assert_eq!(icon.cleared_for, Some('T'), "Removing must remove the icon");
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
        let out = add_drive(&mut svc, &mut icon, &mut store, &MockProbe(vec![]), 'T').unwrap();
        assert!(svc.running, "The drive must start even if the icon fails");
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
        assert!(add_drive(&mut svc, &mut icon, &mut store, &MockProbe(vec![]), 'T').is_err());
        assert_eq!(store.enabled, Some(false));
        assert_eq!(icon.set_for, None);
    }

    #[test]
    fn add_drive_probes_letter_before_enabling() {
        let mut svc = MockService::default();
        let mut icon = MockIcon::default();
        let mut store = MockStore {
            enabled: Some(false),
            ..Default::default()
        };
        let err =
            add_drive(&mut svc, &mut icon, &mut store, &MockProbe(vec!['T']), 'T').unwrap_err();
        assert!(err.contains("already in use"), "{err}");
        assert!(err.contains("U: is free"), "{err}");
        assert_eq!(svc.starts, 0, "service must not start on a taken letter");
        assert_eq!(store.enabled, Some(false), "must stay disabled");
        assert_eq!(icon.set_for, None);
    }

    #[test]
    fn add_drive_when_already_enabled_skips_own_letter_probe() {
        let mut svc = MockService {
            running: true,
            ..Default::default()
        };
        let mut icon = MockIcon::default();
        let mut store = MockStore {
            enabled: Some(true),
            ..Default::default()
        };
        // T: in use here is our own running drive.
        add_drive(&mut svc, &mut icon, &mut store, &MockProbe(vec!['T']), 'T').unwrap();
        assert!(svc.running);
        assert_eq!(store.enabled, Some(true));
    }

    #[test]
    fn first_free_letter_prefers_t_then_outward() {
        assert_eq!(first_free_drive_letter(&MockProbe(vec![])), Some('T'));
        assert_eq!(
            first_free_drive_letter(&MockProbe(vec!['T', 'U', 'V'])),
            Some('W')
        );
        assert_eq!(
            first_free_drive_letter(&MockProbe(('T'..='Z').collect())),
            Some('S')
        );
        assert_eq!(
            first_free_drive_letter(&MockProbe(('D'..='Z').collect())),
            None
        );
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
            true,
        )
        .unwrap();
        assert_eq!(out.letter, 'X');
        assert_eq!(out.warning, None);
        assert!(svc.running, "The service must run on the new letter");
        assert_eq!(store.letter, Some('X'));
        assert_eq!(icon.set_for, Some('X'), "Icon on the new letter");
        assert_eq!(icon.cleared_for, Some('T'), "The old icon must be removed");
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
            true,
        )
        .unwrap_err();
        assert!(err.contains("already in use"));
        assert!(
            svc.running && svc.stops == 0,
            "The service must not be touched"
        );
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
            true,
        )
        .is_err());
        assert_eq!(store.letter, Some('T'));
    }

    #[test]
    fn letter_change_mount_failure_rolls_back_to_old_letter() {
        struct FailFirstStart(MockService);
        impl ServiceControl for FailFirstStart {
            fn stop_service(&mut self) -> Result<(), String> {
                self.0.stop_service()
            }
            fn start_service(&mut self) -> Result<(), String> {
                if self.0.starts == 0 {
                    self.0.starts += 1;
                    return Err("mount failed".into());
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
            true,
        )
        .unwrap_err();
        assert!(err.contains("back on T:"), "{err}");
        assert!(svc.0.running, "The drive returned on the old letter");
        assert_eq!(store.letter, Some('T'));
        assert_eq!(icon.set_for, None, "The icon was not removed");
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
                    return Err("mount failed".into());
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
            true,
        )
        .is_err());
        assert!(svc.running, "Restarted on the old letter");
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
            false,
        )
        .unwrap();
        assert_eq!(out.letter, 'X');
        assert_eq!(store.letter, Some('X'));
        assert_eq!(svc.starts, 0, "A disabled drive must not start");
        assert_eq!(icon.set_for, None, "No icon when there is no drive");
        assert_eq!(icon.cleared_for, Some('T'));
    }

    #[test]
    fn letter_change_running_but_disabled_stops_and_stays_off() {
        // The service is running (started at boot or by
        // hand) while Settings says the drive is disabled.
        // Recording the letter alone would leave the old
        // letter mounted; the service must stop, and must
        // not restart, because disabled is the choice.
        let mut svc = MockService {
            running: true,
            ..Default::default()
        };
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
            true,
            false,
        )
        .unwrap();
        assert_eq!(out.letter, 'X');
        assert_eq!(store.letter, Some('X'));
        assert_eq!(svc.stops, 1, "The running service must stop");
        assert!(!svc.running, "A disabled drive must stay off");
        assert_eq!(svc.starts, 0);
        assert_eq!(icon.set_for, None, "No icon when there is no drive");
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
    fn drive_enabled_parsing_matches_service_and_installer() {
        for on in ["1", "true", "TRUE", "True", " true "] {
            assert_eq!(parse_drive_enabled(on), Some(true), "{on:?}");
        }
        for off in ["0", "false", "FALSE", "False", " false "] {
            assert_eq!(parse_drive_enabled(off), Some(false), "{off:?}");
        }
        for unknown in ["", "yes", "2", "enabled"] {
            assert_eq!(parse_drive_enabled(unknown), None, "{unknown:?}");
        }
    }

    #[test]
    fn metered_cost_flags() {
        assert!(!cost_is_metered(0), "Unknown does not mean metered");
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
        assert!(gate.try_acquire(t0 + Duration::from_secs(3)).is_none());
        assert!(gate.try_acquire(t0 + Duration::from_secs(59)).is_none());
        let second = gate
            .try_acquire(t0 + Duration::from_secs(60))
            .expect("stale probe replaced");
        assert_ne!(first, second);
        gate.finish(first);
        assert!(gate.try_acquire(t0 + Duration::from_secs(61)).is_none());
        assert!(gate.try_acquire(t0 + Duration::from_secs(179)).is_none());
        let third = gate
            .try_acquire(t0 + Duration::from_secs(180))
            .expect("backoff elapsed");
        gate.finish(third);
        assert!(gate.try_acquire(t0 + Duration::from_secs(180)).is_some());
    }

    #[test]
    fn uninstall_leaves_nothing_and_asks_about_cache() {
        let plan = uninstall_plan();
        assert!(plan.stop_and_delete_service);
        assert!(plan.remove_drive);
        assert!(plan.remove_drive_icon, "Uninstall must remove the icon too");
        assert!(plan.remove_drive_state_registry);
        assert!(plan.remove_autostart_entry);
        assert!(plan.remove_program_files);
        assert!(plan.ask_before_clearing_cache);
        assert!(!plan.touch_channel_data, "Channel data must not be touched");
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

        assert!(uninstall_delete_state(&outside, false).is_err());
        assert!(outside.join("keep.txt").exists());

        uninstall_delete_state(&state, true).unwrap();
        assert!(!state.join("cache").exists());
        assert!(
            outside.join("keep.txt").exists(),
            "The link target was not touched"
        );
        assert!(
            state.join("settings.txt").exists(),
            "State remains in cache-only mode"
        );

        uninstall_delete_state(&state, false).unwrap();
        assert!(!state.exists());
        assert!(outside.join("keep.txt").exists());

        std::fs::create_dir_all(&state).unwrap();
        assert!(uninstall_delete_state(&state, false).is_err());
        assert!(state.exists());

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
