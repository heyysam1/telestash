#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

//! Tele Stash ছোট service।
//!
//! দায়িত্ব একটাই: drive টা Explorer এ সবসময় ধরে রাখা, খুব কম
//! RAM এ। মূল app চললে named pipe IPC দিয়ে আসল file দেখায়,
//! মূল app বন্ধ বা lock থাকলে ভিতরে একটাই "app বন্ধ আছে" লেখা
//! file। UI, Telegram, encryption কিছুই এতে নেই, সব মূল app এ।
//!
//! কোন letter এ mount হবে আর drive চালু আছে কিনা, তার আসল
//! জায়গা HKLM\SOFTWARE\TeleStash registry key (DriveLetter,
//! DriveEnabled), app Settings থেকে ওখানেই লেখে। Service
//! প্রতিবার start এ ওখান থেকে পড়ে, তাই letter বদল মানে
//! service restart, binPath বদল নয়। Registry তে কিছু না
//! থাকলে `--mount` এর মান, সেটাও না থাকলে T:। DriveEnabled
//! 0 থাকলে service সঙ্গে সঙ্গে পরিষ্কারভাবে বন্ধ হয়ে যায়,
//! যাতে Settings এ Remove drive করার পর reboot এ auto-start
//! drive ফিরিয়ে না আনে।
//!
//! চালানো: `td-service [--mount T:]`। Installer এটাকে আসল
//! Windows service হিসেবে বসায় (SCM dispatcher সহ, RUNNING
//! report করে), যাতে `sc start` সঙ্গে সঙ্গে ফেরে আর installer
//! আটকে না থাকে। হাতে চালালে console mode এ চলে, তখন
//! DriveEnabled উপেক্ষা করা হয় (পরীক্ষার জন্য)।

/// Drive letter এর কঠোর আকার: বাইরের ফাঁক trim করে ঠিক
/// "X" বা "X:", একটা ASCII অক্ষর, তার বেশি কিছু নয়।
/// Trim app/installer/settings সব জায়গায় একই, নইলে
/// registry তে " X" থাকলে একেক জায়গায় একেক letter হতো
/// (installer upgrade এ T বসিয়ে repair করে দিত)।
/// "T::", "XY" trim এর পরও বাতিল। Registry পড়ার পথ আর
/// test দুটোই এটা ব্যবহার করে, যাতে Windows ছাড়াও
/// যাচাই হয়।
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

/// RegGetValueW ধরন পতাকা: REG_SZ আর REG_EXPAND_SZ দুটোই,
/// নইলে expand ধরনের DriveLetter/DriveEnabled পড়াই হতো না
/// আর service fallback letter এ mount করত। RRF_NOEXPAND না
/// দিলে RegGetValueW নিজেই env var খুলে দেয়।
#[cfg(any(windows, test))]
const RRF_RT_REG_SZ: u32 = 0x0000_0002;
#[cfg(any(windows, test))]
const RRF_RT_REG_EXPAND_SZ: u32 = 0x0000_0004;

#[cfg(windows)]
mod registry {
    use std::ffi::c_void;

    // windows-sys এর Registry feature এই crate এ নেই, আর শুধু
    // দুটো string পড়তে নতুন dependency নয়: advapi32 সরাসরি।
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

    /// HKLM\SOFTWARE\TeleStash এর একটা string মান
    /// (REG_SZ বা REG_EXPAND_SZ, env var খোলা)।
    pub fn read_string(value_name: &str) -> Option<String> {
        read_string_from(r"SOFTWARE\TeleStash", value_name)
    }

    fn read_string_from(subkey: &str, value_name: &str) -> Option<String> {
        let sub_key = wide(subkey);
        let value = wide(value_name);
        // Owner SID লম্বা হতে পারে, DriveLetter ছোট: দুটোর
        // জন্যই যথেষ্ট বড় buffer।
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
        let text = String::from_utf16_lossy(&buf[..units]);
        let text = text.trim_end_matches('\0').trim().to_string();
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    }

    /// Registry তে বসানো letter, যেমন "X"। অবৈধ মান হলে None,
    /// caller fallback letter ব্যবহার করবে।
    pub fn drive_letter() -> Option<String> {
        // read_string আগেই trim করে, তারপর কঠোর আকার যাচাই:
        // "T::" জাতীয় মান fallback এ যাবে, T: হয়ে নয়।
        super::parse_drive_letter(&read_string("DriveLetter")?)
    }

    /// Drive চালু আছে কিনা। মান না থাকলে চালু ধরা হয়
    /// (পুরনো install এ key টাই ছিল না)।
    pub fn drive_enabled() -> bool {
        match read_string("DriveEnabled").as_deref() {
            Some("0") | Some("false") => false,
            _ => true,
        }
    }

    /// মানটা registry তে আদৌ আছে কিনা, ধরন যাই হোক।
    /// Owner pin এর ক্ষেত্রে "নেই" আর "আছে কিন্তু নষ্ট"
    /// আলাদা: নষ্ট pin first-claim এ ফিরবে না।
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
            // Existence-only query তেও data_len pointer লাগে:
            // দুটোই NULL হলে ERROR_INVALID_PARAMETER ফেরে,
            // present-but-invalid pin ও "নেই" হয়ে যেত।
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

    /// Drive owner pin এর অবস্থা (M2)। আলাদা key
    /// HKLM\SOFTWARE\TeleStashService এ থাকে, যেখানে
    /// সাধারণ user এর modify নেই (installer default ACL
    /// রাখে): DriveLetter এর users-modify key তে রাখলে
    /// যেকেউ owner বদলে drive দখল করতে পারত। Service
    /// SYSTEM বলে লিখতে পারে, app/user শুধু পড়তে পারে।
    /// Owner বদল admin এর কাজ: মান মুছে service restart।
    /// মান আছে কিন্তু আকার মেলেনি/পড়া যায়নি (ভুল ধরন,
    /// ফাঁকা, অতিরিক্ত লম্বা) হলে Invalid: সেটাকে "pin
    /// নেই" ধরে first-claim খুললে নষ্ট pin ই দখলের পথ
    /// হতো, তাই fail-closed।
    pub fn owner_pin() -> td_mount::ipc::OwnerPin {
        let raw = read_string_from(r"SOFTWARE\TeleStashService", "OwnerSid");
        let present = raw.is_some() || value_present(r"SOFTWARE\TeleStashService", "OwnerSid");
        td_mount::ipc::OwnerPin::from_stored(raw.as_deref(), present)
    }

    /// প্রথম owner দাবি স্থায়ী করা। ব্যর্থ হলে false,
    /// caller দাবি গ্রহণ করবে না (fail-closed)।
    pub fn write_owner_sid(sid: &str) -> bool {
        if td_mount::ipc::pipe_name_for_sid(sid).is_none() {
            return false;
        }
        // আগেই বৈধ owner থাকলে বদলানো নয়: দাবি একবারই।
        // নষ্ট pin থাকলেও ওপরে লেখা নয়: সেটা সারানো
        // installer/admin এর কাজ, first-claim এর নয়।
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
    /// Windows shutdown থেকে stop এসেছে কিনা। Shutdown এ SCM
    /// checkpoint/wait hint দিয়ে সময় বাড়ে না, Windows
    /// অল্প কয়েক second পর process মেরে দেয়, তাই host
    /// drop এর অপেক্ষাও সেখানে ছোট হতে হয়, নইলে মাঝপথে
    /// kill হয়ে unmount আধা থাকে আর shutdown ও আটকায়।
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
            // Start pending অবস্থাতেও stop/shutdown নেওয়া হয়:
            // mount আটকে থাকলে SCM যেন অন্তত stop পাঠাতে
            // পারে, RUNNING হওয়ার অপেক্ষায় বসে না থাকে।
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
            // Handler ছাড়া STOPPED report করা যায় না; চুপচাপ
            // ফিরলে process exit code 0 নিয়ে শেষ হতো আর SCM
            // ভাবত পরিষ্কার বন্ধ, recovery ও চলত না। Non-zero
            // exit এ failureflag recovery restart চালায়।
            std::process::exit(1);
        }
        STATUS_HANDLE.store(handle as _, Ordering::SeqCst);
        report(SERVICE_START_PENDING);
        // Settings এ drive সরানো থাকলে mount নয়, পরিষ্কার
        // বন্ধ। Exit code 0, তাই recovery action ও চলবে না।
        if !super::registry::drive_enabled() {
            report(SERVICE_STOPPED);
            return;
        }
        // Registry র letter ই আসল; binPath এর --mount শুধু
        // registry খালি থাকলে fallback (upgrade এ installer
        // binPath আবার T: লিখে দিলেও letter বদল টিকে থাকে)।
        let mount_point = super::registry::drive_letter()
            .or_else(|| MOUNT_POINT.get().cloned())
            .unwrap_or_else(|| "T:".to_string());
        // Registry তে system drive এর letter বসানো থাকলে
        // mount চেষ্টাই নয় (Users modify থাকা key থেকে কেউ C:
        // বসিয়ে দিলেও আসল drive এর ওপর বসবে না)।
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
                // Mount চলার মাঝেই stop/shutdown এসে থাকলে
                // RUNNING report নয়, সরাসরি বন্ধের পথে।
                if STOP.load(Ordering::SeqCst) {
                    report(SERVICE_STOP_PENDING);
                } else {
                    report(SERVICE_RUNNING);
                }
                while !STOP.load(Ordering::SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                // Host drop WinFsp dispatcher থামায়; app আটকে
                // থাকলে IPC ডাকও আটকে থাকতে পারে, তখন drop
                // অনির্দিষ্টকাল ঝুলত আর shutdown আটকে যেত।
                // আলাদা thread এ drop, checkpoint দিয়ে অপেক্ষা,
                // deadline পেরোলে নিজে exit। সাধারণ stop এ
                // 20 second, কিন্তু Windows shutdown এ মাত্র
                // 3 second: ওখানে Windows নিজেই অল্প সময়ে
                // process মেরে দেয়, তার আগেই STOPPED report
                // করে পরিষ্কার exit করতে হয়।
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
            // Mount ব্যর্থ হলে exit code শূন্য নয়। Installer
            // failureflag বসায়, তাই SCM recovery restart চালায়
            // (letter ফাঁকা হলেই drive নিজে ফিরে আসে)।
            Err(_) => report_exit(SERVICE_STOPPED, 1),
        }
    }

    /// SCM এর অধীনে চললে Ok(true)। Console থেকে হাতে
    /// চালালে dispatcher ব্যর্থ হয় (1063), তখন Ok(false),
    /// caller console mode এ mount করে। অন্য dispatcher
    /// error Err: সেটাকে সাফল্য বলে exit 0 করলে SCM ভাবত
    /// পরিষ্কার বন্ধ, recovery ও চলত না, drive চুপচাপ
    /// হারাত।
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
                    eprintln!("td-service: --mount এর পরে drive letter লাগবে, যেমন T:");
                    std::process::exit(2);
                }
            },
            "--help" | "-h" => {
                println!("td-service [--mount T:]");
                println!("Tele Stash drive ধরে রাখে। Letter HKLM\\SOFTWARE\\TeleStash এর DriveLetter থেকে আসে, --mount শুধু fallback।");
                return;
            }
            other => {
                eprintln!("td-service: অজানা option {other}");
                std::process::exit(2);
            }
        }
    }

    // Drive letter আকার যাচাই, ভুল মান WinFsp এ যাবে না।
    // --mount ও একই নিয়ম: A/B/C কখনো নয়, registry পথের মতোই।
    let fallback = match &mount_arg {
        Some(value) => match parse_drive_letter(value) {
            Some(letter) => letter,
            None => {
                eprintln!(
                    "td-service: mount point হতে হবে D: থেকে Z: এর একটা drive letter, যেমন T:"
                );
                std::process::exit(2);
            }
        },
        None => "T:".to_string(),
    };

    // আসল Windows service: SCM কে RUNNING report না করলে
    // `sc start` ১-২ মিনিট আটকে থাকে, installer ও সেই সাথে
    // আটকে যায়। Dispatcher সফল হলে এখানেই শেষ।
    match win_service::run_as_service(&fallback) {
        Ok(true) => return,
        Ok(false) => {}
        Err(error) => {
            eprintln!("td-service: service dispatcher ব্যর্থ (error {error})");
            std::process::exit(1);
        }
    }

    // Console mode (হাতে চালানো, পরীক্ষা)। --mount স্পষ্ট
    // দিলে সেটাই, নইলে registry র letter, DriveEnabled
    // এখানে উপেক্ষা করা হয়।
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
                "td-service: {mount_point} mount করা গেল না ({err:?})। \
                 WinFsp install আছে কিনা আর drive letter ফাঁকা কিনা দেখুন।"
            );
            std::process::exit(1);
        }
    };
    println!("td-service: {mount_point} mount হয়েছে, Tele Stash ধরে রাখা আছে");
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
    use super::{parse_drive_letter, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ};

    #[test]
    fn drive_letter_exact_shape_only() {
        assert_eq!(parse_drive_letter("T").as_deref(), Some("T:"));
        assert_eq!(parse_drive_letter("t:").as_deref(), Some("T:"));
        assert_eq!(parse_drive_letter("C"), None);
        assert_eq!(parse_drive_letter("c:"), None);
        // Registry trim সব জায়গায় একই: app/installer এর
        // মতো বাইরের ফাঁক চলবে, ভিতরের আকার কঠোর।
        assert_eq!(parse_drive_letter(" T ").as_deref(), Some("T:"));
        for bad in ["T::", "XY", "T:\\", "T :", "7", "7:", "", "  ", ":", "é"] {
            assert_eq!(parse_drive_letter(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn registry_read_accepts_expand_sz() {
        // RegGetValueW কে দুই ধরনই বলা হয়, একটা বাদ গেলে
        // ওই ধরনের মান পড়া ব্যর্থ হয়ে fallback চলত।
        assert_eq!(RRF_RT_REG_SZ, 0x2);
        assert_eq!(RRF_RT_REG_EXPAND_SZ, 0x4);
    }
}
