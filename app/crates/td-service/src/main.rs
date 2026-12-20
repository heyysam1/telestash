#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg_attr(not(windows), allow(dead_code))]
fn parse_drive_letter(text: &str) -> Option<String> {
    let bytes = text.trim().as_bytes();
    let valid = !bytes.is_empty()
        && (bytes.len() == 1 || (bytes.len() == 2 && bytes[1] == b':'))
        && bytes[0].is_ascii_alphabetic()
        // HKLM key is Users-modify: a planted "C" must never
        // mount over the system drive. A/B are floppy letters.
        && bytes[0].to_ascii_uppercase() >= b'D';
    if valid {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

/// The DriveEnabled registry value: the same accepted set as
/// the app and the installer ("0"/"1"/"true"/"false",
/// case-insensitive), so a hand-edited "FALSE" is off here
/// too. Missing or unrecognized keeps the historical default
/// of enabled; the installer repairs such values to "1" on
/// install, and the app treats them as unknown.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_drive_enabled(value: Option<&str>) -> bool {
    match value.map(str::trim) {
        Some("0") => false,
        Some(value) if value.eq_ignore_ascii_case("false") => false,
        _ => true,
    }
}

#[cfg(any(windows, test))]
const RRF_RT_REG_SZ: u32 = 0x0000_0002;
#[cfg(any(windows, test))]
const RRF_RT_REG_EXPAND_SZ: u32 = 0x0000_0004;

#[cfg(windows)]
mod registry {
    use std::ffi::c_void;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(
            key: *mut c_void,
            sub_key: *const u16,
            value: *const u16,
            flags: u32,
            value_type: *mut u32,
            data: *mut c_void,
            data_len: *mut u32,
        ) -> i32;
        fn RegCreateKeyExW(
            key: *mut c_void,
            sub_key: *const u16,
            reserved: u32,
            class: *const u16,
            options: u32,
            sam: u32,
            security: *const c_void,
            result: *mut *mut c_void,
            disposition: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            key: *mut c_void,
            value_name: *const u16,
            reserved: u32,
            value_type: u32,
            data: *const u8,
            data_len: u32,
        ) -> i32;
        fn RegCloseKey(key: *mut c_void) -> i32;
        fn RegOpenKeyExW(
            key: *mut c_void,
            sub_key: *const u16,
            options: u32,
            sam: u32,
            result: *mut *mut c_void,
        ) -> i32;
        fn RegQueryValueExW(
            key: *mut c_void,
            value_name: *const u16,
            reserved: *mut u32,
            value_type: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> i32;
    }

    const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn read_string(value_name: &str) -> Option<String> {
        read_string_from(r"SOFTWARE\TeleStash", value_name)
    }

    fn read_string_from(subkey: &str, value_name: &str) -> Option<String> {
        let sub_key = wide(subkey);
        let value = wide(value_name);
        let mut buf = [0u16; 256];
        let mut len = (buf.len() * 2) as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE as *mut c_void,
                sub_key.as_ptr(),
                value.as_ptr(),
                super::RRF_RT_REG_SZ | super::RRF_RT_REG_EXPAND_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut c_void,
                &mut len,
            )
        };
        if status != 0 {
            return None;
        }
        let units = (len as usize / 2).min(buf.len());
        // Strict: these values are ASCII (drive letter,
        // SID). A lossy decode could turn a planted
        // non-ASCII value into a different string that
        // then parses; invalid UTF-16 is simply absent,
        // and the owner-pin presence check still fails
        // closed for a present-but-unreadable pin.
        let text = String::from_utf16(&buf[..units]).ok()?;
        let text = text.trim_end_matches('\0').trim().to_string();
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    }

    pub fn drive_letter() -> Option<String> {
        super::parse_drive_letter(&read_string("DriveLetter")?)
    }

    pub fn drive_enabled() -> bool {
        super::parse_drive_enabled(read_string("DriveEnabled").as_deref())
    }

    fn value_present(subkey: &str, value_name: &str) -> bool {
        let sub_key = wide(subkey);
        let value = wide(value_name);
        unsafe {
            let mut key: *mut c_void = std::ptr::null_mut();
            // KEY_QUERY_VALUE = 0x0001
            let status = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE as *mut c_void,
                sub_key.as_ptr(),
                0,
                0x0001,
                &mut key,
            );
            if status != 0 || key.is_null() {
                return false;
            }
            let mut data_len: u32 = 0;
            let status = RegQueryValueExW(
                key,
                value.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut data_len,
            );
            RegCloseKey(key);
            status == 0
        }
    }

    pub fn owner_pin() -> td_mount::ipc::OwnerPin {
        let raw = read_string_from(r"SOFTWARE\TeleStashService", "OwnerSid");
        let present = raw.is_some() || value_present(r"SOFTWARE\TeleStashService", "OwnerSid");
        td_mount::ipc::OwnerPin::from_stored(raw.as_deref(), present)
    }

    pub fn write_owner_sid(sid: &str) -> bool {
        if td_mount::ipc::pipe_name_for_sid(sid).is_none() {
            return false;
        }
        match owner_pin() {
            td_mount::ipc::OwnerPin::Pinned(existing) => return existing == sid,
            td_mount::ipc::OwnerPin::Invalid => return false,
            td_mount::ipc::OwnerPin::Unpinned => {}
        }
        let sub_key = wide(r"SOFTWARE\TeleStashService");
        let value_name = wide("OwnerSid");
        let data: Vec<u16> = sid.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let mut key: *mut c_void = std::ptr::null_mut();
            // KEY_SET_VALUE = 0x0002
            let status = RegCreateKeyExW(
                HKEY_LOCAL_MACHINE as *mut c_void,
                sub_key.as_ptr(),
                0,
                std::ptr::null(),
                0,
                0x0002,
                std::ptr::null(),
                &mut key,
                std::ptr::null_mut(),
            );
            if status != 0 || key.is_null() {
                return false;
            }
            // REG_SZ = 1
            let status = RegSetValueExW(
                key,
                value_name.as_ptr(),
                0,
                1,
                data.as_ptr() as *const u8,
                (data.len() * 2) as u32,
            );
            RegCloseKey(key);
            status == 0 && owner_pin().pinned_sid() == Some(sid)
        }
    }
}

#[cfg(windows)]
mod win_service {
    use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::ERROR_FAILED_SERVICE_CONTROLLER_CONNECT;
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
        SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW,
        SERVICE_WIN32_OWN_PROCESS,
    };

    static STOP: AtomicBool = AtomicBool::new(false);
    static SHUTDOWN: AtomicBool = AtomicBool::new(false);
    static STATUS_HANDLE: AtomicPtr<std::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());
    static CHECKPOINT: AtomicU32 = AtomicU32::new(0);
    static MOUNT_POINT: OnceLock<String> = OnceLock::new();

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn report(state: u32) {
        report_exit(state, 0);
    }

    unsafe fn report_exit(state: u32, exit_code: u32) {
        let pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING || state == SERVICE_START_PENDING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            },
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: if pending {
                CHECKPOINT.fetch_add(1, Ordering::SeqCst) + 1
            } else {
                0
            },
            dwWaitHint: if !pending {
                0
            } else if SHUTDOWN.load(Ordering::SeqCst) {
                4_000
            } else {
                30_000
            },
        };
        let handle = STATUS_HANDLE.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE;
        if !handle.is_null() {
            SetServiceStatus(handle, &status);
        }
    }

    unsafe extern "system" fn control_handler(control: u32) {
        if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
            if control == SERVICE_CONTROL_SHUTDOWN {
                SHUTDOWN.store(true, Ordering::SeqCst);
            }
            STOP.store(true, Ordering::SeqCst);
            report(SERVICE_STOP_PENDING);
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name = wide("TeleStashService");
        let handle = RegisterServiceCtrlHandlerW(name.as_ptr(), Some(control_handler));
        if handle.is_null() {
            std::process::exit(1);
        }
        STATUS_HANDLE.store(handle as _, Ordering::SeqCst);
        report(SERVICE_START_PENDING);
        if !super::registry::drive_enabled() {
            report(SERVICE_STOPPED);
            return;
        }
        let mount_point = super::registry::drive_letter()
            .or_else(|| MOUNT_POINT.get().cloned())
            .unwrap_or_else(|| "T:".to_string());
        let system_letter = std::env::var("SystemDrive")
            .ok()
            .and_then(|v| v.chars().next())
            .map(|c| c.to_ascii_uppercase());
        if system_letter.is_some_and(|c| mount_point.starts_with(c)) {
            report_exit(SERVICE_STOPPED, 1);
            return;
        }
        let host = td_mount::win::mount_drive_with_owner(
            &mount_point,
            super::registry::owner_pin(),
            Some(std::sync::Arc::new(|sid: &str| {
                super::registry::write_owner_sid(sid)
            })),
        );
        match host {
            Ok(host) => {
                if STOP.load(Ordering::SeqCst) {
                    report(SERVICE_STOP_PENDING);
                } else {
                    report(SERVICE_RUNNING);
                }
                while !STOP.load(Ordering::SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                let (tx, rx) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    drop(host);
                    let _ = tx.send(());
                });
                let wait = if SHUTDOWN.load(Ordering::SeqCst) {
                    std::time::Duration::from_secs(3)
                } else {
                    std::time::Duration::from_secs(20)
                };
                let deadline = std::time::Instant::now() + wait;
                loop {
                    match rx.recv_timeout(std::time::Duration::from_millis(500)) {
                        Ok(()) => break,
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                            report(SERVICE_STOP_PENDING);
                            if std::time::Instant::now() >= deadline {
                                report(SERVICE_STOPPED);
                                std::process::exit(0);
                            }
                        }
                        Err(_) => break,
                    }
                }
                report(SERVICE_STOPPED);
            }
            Err(_) => report_exit(SERVICE_STOPPED, 1),
        }
    }

    pub fn run_as_service(mount_point: &str) -> Result<bool, u32> {
        let _ = MOUNT_POINT.set(mount_point.to_string());
        unsafe {
            let name = wide("TeleStashService");
            let table = [
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: name.as_ptr() as *mut u16,
                    lpServiceProc: Some(service_main),
                },
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: std::ptr::null_mut(),
                    lpServiceProc: None,
                },
            ];
            if StartServiceCtrlDispatcherW(table.as_ptr()) != 0 {
                return Ok(true);
            }
            let error = windows_sys::Win32::Foundation::GetLastError();
            if error == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
                Ok(false)
            } else {
                Err(error)
            }
        }
    }
}

#[cfg(windows)]
fn main() {
    let mut mount_arg: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--mount" => match args.next() {
                Some(value) => mount_arg = Some(value),
                None => {
                    eprintln!("td-service: --mount requires a drive letter, e.g. T:");
                    std::process::exit(2);
                }
            },
            "--help" | "-h" => {
                println!("td-service [--mount T:]");
                println!("Keeps the Tele Stash drive mounted. The letter comes from DriveLetter in HKLM\\SOFTWARE\\TeleStash; --mount is only a fallback.");
                return;
            }
            other => {
                eprintln!("td-service: unknown option {other}");
                std::process::exit(2);
            }
        }
    }

    let fallback = match &mount_arg {
        Some(value) => match parse_drive_letter(value) {
            Some(letter) => letter,
            None => {
                eprintln!("td-service: mount point must be a drive letter from D: to Z:, e.g. T:");
                std::process::exit(2);
            }
        },
        None => "T:".to_string(),
    };

    match win_service::run_as_service(&fallback) {
        Ok(true) => return,
        Ok(false) => {}
        Err(error) => {
            eprintln!("td-service: service dispatcher failed (error {error})");
            std::process::exit(1);
        }
    }

    // Console run (not started by the service controller):
    // the same DriveEnabled gate as service_main. Without
    // it, running this exe by hand mounted the drive again
    // after the user removed it in Settings.
    if !registry::drive_enabled() {
        println!(
            "td-service: the drive is removed in Settings (DriveEnabled is off), not mounting"
        );
        return;
    }
    let mount_point = if mount_arg.is_some() {
        fallback
    } else {
        registry::drive_letter().unwrap_or(fallback)
    };
    let _host = match td_mount::win::mount_drive_with_owner(
        &mount_point,
        registry::owner_pin(),
        Some(std::sync::Arc::new(|sid: &str| {
            registry::write_owner_sid(sid)
        })),
    ) {
        Ok(host) => host,
        Err(err) => {
            eprintln!(
                "td-service: could not mount {mount_point} ({err:?}). \
                 Check that WinFsp is installed and the drive letter is free."
            );
            std::process::exit(1);
        }
    };
    println!("td-service: {mount_point} mounted, holding the Tele Stash drive");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

#[cfg(not(windows))]
fn main() {
    println!("td-service: Windows-only component, nothing to do on this platform");
}

#[cfg(test)]
mod tests {
    use super::{parse_drive_enabled, parse_drive_letter, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ};

    #[test]
    fn drive_letter_exact_shape_only() {
        assert_eq!(parse_drive_letter("T").as_deref(), Some("T:"));
        assert_eq!(parse_drive_letter("t:").as_deref(), Some("T:"));
        assert_eq!(parse_drive_letter("C"), None);
        assert_eq!(parse_drive_letter("c:"), None);
        assert_eq!(parse_drive_letter(" T ").as_deref(), Some("T:"));
        for bad in ["T::", "XY", "T:\\", "T :", "7", "7:", "", "  ", ":", "é"] {
            assert_eq!(parse_drive_letter(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn drive_enabled_parsing_matches_app_and_installer() {
        for on in ["1", "true", "TRUE", "True", " true "] {
            assert!(parse_drive_enabled(Some(on)), "{on:?}");
        }
        for off in ["0", "false", "FALSE", "False", " false "] {
            assert!(!parse_drive_enabled(Some(off)), "{off:?}");
        }
        // Missing/unrecognized keeps the enabled default.
        assert!(parse_drive_enabled(None));
        assert!(parse_drive_enabled(Some("yes")));
    }

    #[test]
    fn registry_read_accepts_expand_sz() {
        assert_eq!(RRF_RT_REG_SZ, 0x2);
        assert_eq!(RRF_RT_REG_EXPAND_SZ, 0x4);
    }
}
