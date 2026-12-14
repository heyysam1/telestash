#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

//! Tele Stash ছোট service।
//!
//! দায়িত্ব একটাই: T: drive টা Explorer এ সবসময় ধরে রাখা, খুব কম
//! RAM এ। মূল app চললে named pipe IPC দিয়ে আসল file দেখায়,
//! মূল app বন্ধ বা lock থাকলে ভিতরে একটাই "app বন্ধ আছে" লেখা
//! file। UI, Telegram, encryption কিছুই এতে নেই, সব মূল app এ।
//!
//! চালানো: `td-service [--mount T:]`। Installer এটাকে আসল
//! Windows service হিসেবে বসায় (SCM dispatcher সহ, RUNNING
//! report করে), যাতে `sc start` সঙ্গে সঙ্গে ফেরে আর installer
//! আটকে না থাকে। হাতে চালালে console mode এ চলে।

#[cfg(windows)]
mod win_service {
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::Foundation::ERROR_FAILED_SERVICE_CONTROLLER_CONNECT;
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };

    static STOP: AtomicBool = AtomicBool::new(false);
    static mut STATUS_HANDLE: SERVICE_STATUS_HANDLE = std::ptr::null_mut();
    static mut MOUNT_POINT: String = String::new();

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn report(state: u32) {
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP
            } else {
                0
            },
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };
        SetServiceStatus(STATUS_HANDLE, &status);
    }

    unsafe extern "system" fn control_handler(control: u32) {
        if control == SERVICE_CONTROL_STOP {
            report(SERVICE_STOP_PENDING);
            STOP.store(true, Ordering::SeqCst);
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name = wide("TeleStashService");
        STATUS_HANDLE = RegisterServiceCtrlHandlerW(name.as_ptr(), Some(control_handler));
        if STATUS_HANDLE.is_null() {
            return;
        }
        report(SERVICE_START_PENDING);
        let mount_point = MOUNT_POINT.clone();
        let host = td_mount::win::mount_drive(&mount_point);
        match host {
            Ok(_host) => {
                report(SERVICE_RUNNING);
                while !STOP.load(Ordering::SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                drop(_host);
                report(SERVICE_STOPPED);
            }
            Err(_) => report(SERVICE_STOPPED),
        }
    }

    /// SCM এর অধীনে চললে true। Console থেকে হাতে চালালে
    /// dispatcher ব্যর্থ হয় (1063), তখন false, caller console
    /// mode এ mount করে।
    pub fn run_as_service(mount_point: &str) -> bool {
        unsafe {
            MOUNT_POINT = mount_point.to_string();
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
                return true;
            }
            windows_sys::Win32::Foundation::GetLastError()
                != ERROR_FAILED_SERVICE_CONTROLLER_CONNECT
        }
    }
}

#[cfg(windows)]
fn main() {
    let mut mount_point = "T:".to_string();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--mount" => match args.next() {
                Some(value) => mount_point = value,
                None => {
                    eprintln!("td-service: --mount এর পরে drive letter লাগবে, যেমন T:");
                    std::process::exit(2);
                }
            },
            "--help" | "-h" => {
                println!("td-service [--mount T:]");
                println!("Tele Stash এর T: drive ধরে রাখে। মূল app না চললে ভিতরে বন্ধের লেখা দেখায়।");
                return;
            }
            other => {
                eprintln!("td-service: অজানা option {other}");
                std::process::exit(2);
            }
        }
    }

    // আসল Windows service: SCM কে RUNNING report না করলে
    // `sc start` ১-২ মিনিট আটকে থাকে, installer ও সেই সাথে
    // আটকে যায়। Dispatcher সফল হলে এখানেই শেষ।
    if win_service::run_as_service(&mount_point) {
        return;
    }

    // Console mode (হাতে চালানো, পরীক্ষা)।
    let _host = match td_mount::win::mount_drive(&mount_point) {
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
