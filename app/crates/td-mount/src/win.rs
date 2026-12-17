//! WinFsp adapter: Windows এ T: drive এর মুখ।
//!
//! এখানে শুধু অনুবাদ: Explorer এর ডাক [`DriveBackend`] এর ডাকে
//! বদলে দেওয়া। Backend দুই রকম হতে পারে:
//! - মূল app চলছে: named pipe দিয়ে [`IpcClient`], আসল file।
//! - মূল app বন্ধ বা lock: [`AppOffBackend`], ভিতরে একটাই
//!   "app বন্ধ আছে" লেখা file।
//!
//! প্রতিটা ডাকের আগে backend যাচাই হয়: app বন্ধ থাকলে pipe এ
//! যোগাযোগের চেষ্টা, app চালু হলেই পরের ডাক থেকে আসল file।
//! App মাঝপথে বন্ধ হলে পড়ার ডাক app-off রূপে ফিরে যায়, লেখার
//! ডাক error দেয়, যাতে লেখা চুপচাপ হারিয়ে না যায়।
//!
//! এই file শুধু Windows এ compile হয়। Linux VM এ এর logic এর
//! অংশ (IPC, app-off, path) test হয়, WinFsp এর সাথে আসল
//! আচরণ Windows এই যাচাই করতে হবে।

use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use winfsp::constants::FspCleanupFlags;
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    VolumeInfo, WideNameInfo,
};
use winfsp::{FspError, Result, U16CStr};
use winfsp_sys::FspFileSystemOperationProcessIdF;

use crate::ipc::{
    normalize_path, owner_pipe_candidates, pipe_sid_from_name, pipe_wait_timeout_ms, AppOffBackend,
    AppState, DriveBackend, IpcClient, OwnerPin, PIPE_CONNECT_TIMEOUT, PIPE_HANDSHAKE_TIMEOUT,
    PIPE_NAME_PREFIX,
};
use crate::{
    wildcard_match, CallerCache, CallerGate, Node, NodeKind, OpenPaths, PendingCleanup, VfsError,
};

const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
/// NtCreateFile এর FILE_DIRECTORY_FILE flag।
const FILE_DIRECTORY_FILE: u32 = 0x1;

/// Named pipe এর client প্রান্ত, প্রতিটা read/write এ
/// deadline সহ। Synchronous `File` হলে আটকে থাকা app
/// (hang, debugger এ থামা, উত্তর না দেওয়া) WinFsp thread
/// অনির্দিষ্টকাল ধরে রাখত, drive এর ডাক আর ফিরত না।
/// তাই handle টা FILE_FLAG_OVERLAPPED দিয়ে খোলা, প্রতিটা
/// I/O overlapped, সীমা পেরোলে CancelIoEx করে
/// completion এর জন্য অপেক্ষা করে TimedOut ফেরত যায়।
/// Cancel এর পর completion না দেখে buffer/OVERLAPPED
/// ফেলে দেওয়া যাবে না, kernel তখনো ওতে লিখতে পারে।
/// Timeout এর পর frame অবস্থা অনিশ্চিত বলে client
/// connection টাই ফেলে দেয় (IpcClient disconnected)।
struct PipeStream {
    handle: *mut c_void,
    event: *mut c_void,
    timeout_ms: Arc<AtomicU64>,
}

// Handle দুটো শুধু এই struct এর, I/O একবারে একটাই
// (IpcClient এর stream lock), thread বদলালে মালিকানাও
// বদলায়। Raw pointer বলে নিজে থেকে Send নয়।
unsafe impl Send for PipeStream {}

impl PipeStream {
    /// খোলা pipe handle এর মালিকানা নেওয়া। Event বানানো
    /// না গেলে handle বন্ধ করে error।
    fn new(handle: *mut c_void) -> io::Result<Self> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::CreateEventW;
        unsafe {
            // Manual-reset, শুরুতে unsignaled, নামহীন।
            let event = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
            if event.is_null() {
                let err = io::Error::last_os_error();
                CloseHandle(handle);
                return Err(err);
            }
            Ok(Self {
                handle,
                event,
                timeout_ms: Arc::new(AtomicU64::new(PIPE_HANDSHAKE_TIMEOUT.as_millis() as u64)),
            })
        }
    }

    /// IpcClient কে দেওয়ার timeout বসানোর পথ: handshake/
    /// Hello তে ছোট সীমা, file ডাকে উদার সীমা।
    fn timeout_setter(&self) -> Arc<dyn Fn(std::time::Duration) + Send + Sync> {
        let timeout_ms = self.timeout_ms.clone();
        Arc::new(move |timeout| {
            timeout_ms.store(timeout.as_millis() as u64, Ordering::Relaxed);
        })
    }

    fn io_op(&mut self, write: bool, buf: *mut u8, len: usize) -> io::Result<usize> {
        use windows_sys::Win32::Foundation::{
            ERROR_IO_PENDING, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
        };
        use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
        use windows_sys::Win32::System::Threading::{ResetEvent, WaitForSingleObject};
        use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
        if len == 0 {
            return Ok(0);
        }
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        unsafe {
            if ResetEvent(self.event) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut overlapped: OVERLAPPED = std::mem::zeroed();
            overlapped.hEvent = self.event;
            let mut transferred: u32 = 0;
            let started = if write {
                WriteFile(self.handle, buf, len, &mut transferred, &mut overlapped)
            } else {
                ReadFile(self.handle, buf, len, &mut transferred, &mut overlapped)
            };
            if started != 0 {
                return Ok(transferred as usize);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(err);
            }
            let timeout_ms = self.timeout_ms.load(Ordering::Relaxed);
            let timeout_ms = u32::try_from(timeout_ms).unwrap_or(u32::MAX - 1);
            match WaitForSingleObject(self.event, timeout_ms) {
                WAIT_OBJECT_0 => {
                    if GetOverlappedResult(self.handle, &overlapped, &mut transferred, 0) == 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(transferred as usize)
                    }
                }
                WAIT_TIMEOUT => {
                    // বাতিল করে completion পর্যন্ত অপেক্ষা:
                    // তার আগে ফিরলে kernel মরা buffer এ
                    // লিখতে পারত। বাতিলের মুখে I/O শেষ হয়ে
                    // গেলেও TimedOut ই ফেরত, frame অবস্থা
                    // অনিশ্চিত বলে connection ফেলে দেওয়া হয়।
                    CancelIoEx(self.handle, &overlapped);
                    let mut ignored: u32 = 0;
                    GetOverlappedResult(self.handle, &overlapped, &mut ignored, 1);
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Tele Stash app pipe উত্তর দেয়নি",
                    ))
                }
                WAIT_FAILED => {
                    let err = io::Error::last_os_error();
                    CancelIoEx(self.handle, &overlapped);
                    let mut ignored: u32 = 0;
                    GetOverlappedResult(self.handle, &overlapped, &mut ignored, 1);
                    Err(err)
                }
                _ => {
                    CancelIoEx(self.handle, &overlapped);
                    let mut ignored: u32 = 0;
                    GetOverlappedResult(self.handle, &overlapped, &mut ignored, 1);
                    Err(io::Error::new(io::ErrorKind::Other, "pipe অপেক্ষা ব্যর্থ"))
                }
            }
        }
    }
}

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.io_op(false, buf.as_mut_ptr(), buf.len())
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.io_op(true, buf.as_ptr() as *mut u8, buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        // FlushFileBuffers নয়: ওটা client সব পড়া পর্যন্ত
        // অনির্দিষ্টকাল আটকে থাকে। Overlapped write শেষ
        // মানেই data pipe এ গেছে, আলাদা flush লাগে না।
        Ok(())
    }
}

impl Drop for PipeStream {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        unsafe {
            // ঝুলন্ত I/O নেই: io_op প্রতিবার completion
            // দেখেই ফেরে, তাই handle বন্ধ নিরাপদ।
            CloseHandle(self.handle);
            CloseHandle(self.event);
        }
    }
}

/// যাচাই হওয়া pipe এ handshake, timeout সহ।
fn connect_client(stream: PipeStream) -> io::Result<IpcClient<PipeStream>> {
    let setter = stream.timeout_setter();
    IpcClient::connect_with_timeout(stream, Some(setter))
}

/// Pipe squatting ঠেকানো: অন্য process আগে pipe বানিয়ে বসলে
/// service (LocalSystem) তার সাথে কথা বলত, Explorer এর লেখা
/// ভুয়া app এর কাছে যেত। তাই SECURITY_IDENTIFICATION QoS
/// দিয়ে জুড়ে server PID বের করে যাচাই: server exe হতে হবে
/// service এর পাশের TeleStash.exe। মিল না হলে connection বাদ।
/// Process এর user SID। Drive শুধু app owner user এর: অন্য
/// interactive user (IU) একই PC তে login করে থাকলেও owner
/// এর file পাবে না। সিদ্ধান্তটা (pid, তৈরির সময়) ধরে মনে
/// থাকে (F03, [`CallerCache`]), তাই PID আবার ব্যবহার হলেও
/// পুরনো অনুমতি টেকে না, আবার প্রতি read/write chunk এ
/// token খুলে SID বেরও করতে হয় না।
/// খোলা process handle থেকে SID: PID দিয়ে আবার খুললে
/// মাঝে process মরে PID অন্য process পেয়ে যেতে পারত
/// (TOCTOU), তখন exe একজনের আর SID আরেকজনের মিলত।
fn process_handle_user_sid(process: *mut c_void) -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    unsafe {
        let mut token: *mut c_void = std::ptr::null_mut();
        let token_ok = OpenProcessToken(process, TOKEN_QUERY, &mut token);
        if token_ok == 0 || token.is_null() {
            if !token.is_null() {
                CloseHandle(token);
            }
            return None;
        }
        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return None;
        }
        // TOKEN_USER pointer-aligned; Vec<u8> cast করলে
        // misaligned reference (UB) হতো।
        let mut buffer = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        );
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        let token_user = &*(buffer.as_ptr() as *const TOKEN_USER);
        let mut sid_string: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(token_user.User.Sid, &mut sid_string) == 0 || sid_string.is_null()
        {
            return None;
        }
        let mut len = 0usize;
        while *sid_string.add(len) != 0 {
            len += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_string, len));
        LocalFree(sid_string as _);
        Some(sid)
    }
}

/// Process তৈরির সময় (FILETIME এর দুই অংশ মিলিয়ে এক
/// সংখ্যা)। PID এর সাথে জুড়ে process টার পরিচয়: PID আবার
/// ব্যবহার হলে তৈরির সময় আলাদা হবেই। জানা না গেলে 0,
/// তখন caller cache ব্যবহার হয় না, প্রতিবার পুরো যাচাই।
fn process_handle_creation_time(process: *mut c_void) -> u64 {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetProcessTimes;
    unsafe {
        // windows-sys এর FILETIME এ Default নেই, zeroed ই পথ।
        let mut creation: FILETIME = std::mem::zeroed();
        let mut exit: FILETIME = std::mem::zeroed();
        let mut kernel: FILETIME = std::mem::zeroed();
        let mut user: FILETIME = std::mem::zeroed();
        let ok = GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user);
        if ok == 0 {
            return 0;
        }
        ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64
    }
}

/// Pipe তালিকা থেকে Tele Stash app এর pipe গুলো। নামে owner
/// SID থাকে, তাই কোন user এর app তা নাম থেকেই বোঝা যায়,
/// তবে বিশ্বাস নয়: জুড়ে server process এর আসল SID নামের
/// SID এর সাথে মেলানো হয়।
fn list_app_pipes() -> Vec<String> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstFileW, FindNextFileW, WIN32_FIND_DATAW,
    };
    let pattern: Vec<u16> = format!("{PIPE_NAME_PREFIX}*\0").encode_utf16().collect();
    let mut names = Vec::new();
    unsafe {
        let mut data: WIN32_FIND_DATAW = std::mem::zeroed();
        let handle = FindFirstFileW(pattern.as_ptr(), &mut data);
        if handle == INVALID_HANDLE_VALUE {
            return names;
        }
        loop {
            let len = data
                .cFileName
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(data.cFileName.len());
            let file_name = String::from_utf16_lossy(&data.cFileName[..len]);
            let full = format!(r"\\.\pipe\{file_name}");
            if pipe_sid_from_name(&full).is_some() {
                names.push(full);
            }
            if FindNextFileW(handle, &mut data) == 0 {
                break;
            }
        }
        FindClose(handle);
    }
    names
}

fn connect_verified_pipe(owner_sid: Option<&str>) -> io::Result<(PipeStream, String)> {
    // একটাই aggregate deadline সব candidate মিলিয়ে:
    // প্রত্যেক candidate নিজের পুরো PIPE_CONNECT_TIMEOUT
    // পেলে মোট অপেক্ষা candidate সংখ্যার গুণ হতো।
    let deadline = std::time::Instant::now() + PIPE_CONNECT_TIMEOUT;
    let names = list_app_pipes();
    // Owner জানা থাকলে শুধু owner এর pipe (M2): আগে sort
    // করে সবগুলো চেষ্টা হতো, owner এর app বন্ধ থাকলে
    // অন্য user এর app drive দখল করে নিত।
    let candidates = owner_pipe_candidates(&names, owner_sid);
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "Tele Stash app pipe নেই");
    for name in candidates {
        if std::time::Instant::now() >= deadline {
            last_err = io::Error::new(io::ErrorKind::TimedOut, "Tele Stash app pipe ব্যস্ত");
            break;
        }
        let Some(expected_sid) = pipe_sid_from_name(name).map(str::to_string) else {
            continue;
        };
        match connect_one_pipe(name, &expected_sid, deadline) {
            Ok(pair) => return Ok(pair),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn connect_one_pipe(
    pipe_name: &str,
    expected_sid: &str,
    deadline: std::time::Instant,
) -> io::Result<(PipeStream, String)> {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_PIPE_BUSY, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE,
        OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let name: Vec<u16> = format!("{pipe_name}\0").encode_utf16().collect();
    unsafe {
        // সব pipe instance ব্যস্ত থাকলে CreateFileW
        // ERROR_PIPE_BUSY দেয়; WaitNamedPipeW দিয়ে ফাঁকা
        // instance এর জন্য অপেক্ষা, কিন্তু মোট
        // PIPE_CONNECT_TIMEOUT পর্যন্তই, অনির্দিষ্টকাল নয়।
        // FILE_FLAG_OVERLAPPED: পরের read/write এ deadline
        // বসানো যায় (PipeStream)।
        let handle = loop {
            let handle = CreateFileW(
                name.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                FILE_SHARE_NONE,
                std::ptr::null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            );
            if handle != INVALID_HANDLE_VALUE {
                break handle;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
                return Err(err);
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            // বাকি সময় 1ms এর কম হলে as_millis() 0 দিত,
            // আর WaitNamedPipeW তে 0 মানে server এর
            // default অপেক্ষা, deadline ছাড়িয়ে যেত।
            // Helper অন্তত 1ms দেয়, শূন্য বাকিতে None।
            let Some(wait_ms) = pipe_wait_timeout_ms(remaining) else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Tele Stash app pipe ব্যস্ত",
                ));
            };
            // ফাঁকা instance এলে আবার CreateFileW; মাঝে
            // অন্য client নিয়ে নিলে loop আবার ঘুরবে,
            // deadline এর ভিতরেই। Wait ব্যর্থ হলে (pipe
            // সরে গেছে জাতীয়) অল্প ঘুম, নইলে deadline
            // পর্যন্ত ব্যস্ত ঘূর্ণি হতো।
            if WaitNamedPipeW(name.as_ptr(), wait_ms) == 0 {
                // ঘুমটাও deadline এর ভিতরে: বাকি সময়ের
                // বেশি ঘুমালে aggregate সীমা ছাড়াত।
                let nap = deadline
                    .saturating_duration_since(std::time::Instant::now())
                    .min(std::time::Duration::from_millis(20));
                if !nap.is_zero() {
                    std::thread::sleep(nap);
                }
            }
        };
        let stream = PipeStream::new(handle)?;
        let mut pid: u32 = 0;
        if GetNamedPipeServerProcessId(handle, &mut pid) == 0 || pid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe server যাচাই হয়নি",
            ));
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe server যাচাই হয়নি",
            ));
        }
        // PID reuse race: pipe বানানো process মরে তার PID
        // আসল app পেলে শুধু PID মিলিয়ে যাচাই পাস হতো,
        // অথচ pipe অন্যের। দুই বাঁধন: handle খোলার পর
        // pipe এর server PID আবার একই কিনা, আর process
        // শুরুর সময় pipe তৈরির পরে কিনা (আসল app pipe
        // বানায় নিজে শুরুর পরে, তাই তার creation pipe এর
        // আগেই থাকবে; reuse হওয়া process pipe এর পরে
        // শুরু)। GetFileTime pipe এ ব্যর্থ হলে দ্বিতীয়
        // বাঁধন ছাড়াই এগোনো, ভুল করে আসল app আটকানো নয়।
        let mut pid_again: u32 = 0;
        if GetNamedPipeServerProcessId(handle, &mut pid_again) == 0 || pid_again != pid {
            CloseHandle(process);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe server যাচাই হয়নি",
            ));
        }
        {
            use windows_sys::Win32::Foundation::FILETIME;
            use windows_sys::Win32::Storage::FileSystem::GetFileTime;
            let mut pipe_creation: FILETIME = std::mem::zeroed();
            let mut pipe_access: FILETIME = std::mem::zeroed();
            let mut pipe_write: FILETIME = std::mem::zeroed();
            if GetFileTime(
                handle,
                &mut pipe_creation,
                &mut pipe_access,
                &mut pipe_write,
            ) != 0
            {
                let pipe_created = ((pipe_creation.dwHighDateTime as u64) << 32)
                    | pipe_creation.dwLowDateTime as u64;
                let process_created = process_handle_creation_time(process);
                if pipe_created != 0 && process_created > pipe_created {
                    CloseHandle(process);
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "pipe server যাচাই হয়নি",
                    ));
                }
            }
        }
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ok =
            QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
        if ok == 0 {
            CloseHandle(process);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe server যাচাই হয়নি",
            ));
        }
        let server_exe = String::from_utf16_lossy(&buf[..len as usize]);
        let expected = std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(|d| d.join("TeleStash.exe")));
        let matches =
            expected.is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case(&server_exe));
        if !matches {
            CloseHandle(process);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe server Tele Stash app নয়",
            ));
        }
        // একই খোলা handle থেকে SID: PID আবার খুললে
        // মাঝের ফাঁকে PID reuse হয়ে অন্য process এর SID
        // মিলিয়ে ফেলা যেত।
        let owner_sid = process_handle_user_sid(process);
        CloseHandle(process);
        let Some(owner_sid) = owner_sid else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe server এর user যাচাই হয়নি",
            ));
        };
        // নামে লেখা SID আর server process এর আসল SID একই
        // হতে হবে: অন্যের SID নামে বসিয়ে pipe দখল করা যাবে না।
        if owner_sid != expected_sid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe নামের user আর app এর user মেলেনি",
            ));
        }
        Ok((stream, owner_sid))
    }
}

enum Backend {
    Off(AppOffBackend),
    App(Arc<IpcClient<PipeStream>>),
}

/// Backend এর snapshot: আসল ডাক চলার সময় WinFs এর
/// backend lock ধরে থাকা নয়। App client Arc বলে ডাকটা
/// lock ছেড়েই চলতে পারে, বড় download অন্য ডাক আটকায় না।
enum BackendSnapshot {
    Off(AppOffBackend),
    App(Arc<IpcClient<PipeStream>>),
}

impl Backend {
    fn snapshot(&self) -> BackendSnapshot {
        match self {
            Backend::Off(off) => BackendSnapshot::Off(AppOffBackend { locked: off.locked }),
            Backend::App(client) => BackendSnapshot::App(client.clone()),
        }
    }
    fn is_off(&self) -> bool {
        matches!(self, Backend::Off(_))
    }
}

impl BackendSnapshot {
    fn is_off(&self) -> bool {
        matches!(self, BackendSnapshot::Off(_))
    }
}

/// অতিরিক্ত pipe connection এর হিসাব। মূল connection
/// ছাড়াও সর্বোচ্চ তিনটা: একটায় বড় download চললেও
/// lookup/readdir/অন্য read বাকিগুলো দিয়ে এগোয়। App
/// এর backend lock ই single-writer নিয়ম ধরে রাখে,
/// service এর একটা mutex নয়।
#[derive(Default)]
struct ClientPool {
    idle: Vec<Arc<IpcClient<PipeStream>>>,
    total: usize,
    /// Backend বদলালে বাড়ে: আগের app এর pooled client
    /// নতুন backend এর pool এ ফিরবে না। Generation pool
    /// lock এর ভিতরেই থাকে, হিসাব (total) আর generation
    /// একসাথে বদলায়, মাঝের race এ হিসাব ভাঙে না।
    generation: u64,
}

const MAX_EXTRA_PIPE_CLIENTS: usize = 3;

struct CheckedOutClient {
    client: Arc<IpcClient<PipeStream>>,
    pooled: bool,
    generation: u64,
}

enum Checkout {
    Client(CheckedOutClient),
    Locked,
}

/// T: drive এর filesystem। Service এটা mount করে ধরে রাখে।
pub struct WinFs {
    backend: Mutex<Backend>,
    client_pool: Mutex<ClientPool>,
    last_connect_try: Mutex<Option<std::time::Instant>>,
    last_state_try: Mutex<Option<std::time::Instant>>,
    /// Cleanup এ remove/flush ব্যর্থ হলে এখানে জমে, পরের
    /// অনুমোদিত ডাকে আবার চেষ্টা হয়। Cleanup এর error ফেরত
    /// দেওয়ার পথ WinFsp এ নেই, তাই চুপচাপ ফেলে দেওয়া নয়
    /// (M7)। Handle বন্ধই লেখা শেষের সংকেত, app
    /// FlushFileBuffers না ডাকলে cleanup ছাড়া staged
    /// সম্পাদনা queue তে যাওয়ার আর কোনো মুহূর্ত নেই।
    /// শুধু owner caller এর cleanup ই এখানে জমে: অন্য user
    /// এর delete/flush জমলে পরের owner ডাকে সেটা owner এর
    /// অনুমতিতে চলত।
    pending_cleanup: Mutex<PendingCleanup>,
    /// যাচাই করা app process এর owner user SID। একবার জানা
    /// হলে drive শুধু ওই user আর SYSTEM এর, অন্য interactive
    /// user এর নয়। App বন্ধ হলেও থাকে।
    owner_sid: Mutex<Option<String>>,
    /// Stored owner pin আছে কিন্তু নষ্ট: fail-closed।
    /// কোনো pipe এ জোড়া হবে না, first-claim fallback ও
    /// নয়, drive app-off notice এই থাকবে যতক্ষণ না
    /// installer/admin pin সারিয়ে service restart হয়।
    owner_pin_invalid: bool,
    /// প্রথম owner দাবি স্থায়ীভাবে লেখার পথ (service এর
    /// admin/SYSTEM-only registry)। লেখা ব্যর্থ হলে দাবি
    /// গ্রহণ নয়, fail-closed: নইলে service restart এই
    /// আবার অন্য user দাবি করতে পারত।
    owner_persist: Option<std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync>>,
    sd_cache: Mutex<Option<(String, Vec<u8>)>>,
    /// Caller যাচাইয়ের হিসাব (F03): প্রতি chunk এ token/SID
    /// যাচাই নয়, (pid, তৈরির সময়) ধরে সিদ্ধান্ত মনে থাকে।
    caller_cache: Mutex<CallerCache>,
    /// সব খোলা handle এর বর্তমান path: rename এ সবাই
    /// সরে, replace/মোছায় গন্তব্যের handle detached হয়।
    open_paths: Mutex<OpenPaths>,
}

/// Drive এর security descriptor: SYSTEM full, app owner
/// user শুধু পড়া/লেখা/execute/delete, full
/// access নয়, Authenticated Users (network/service account
/// সহ) বা Everyone নয়। WinFsp এর default descriptor এর
/// ওপর ভরসা না করে নিজেরটা দেওয়া হয় (M7)। Persistent
/// ACL নেই, প্রতিটা file এই একই descriptor পায়; আসল
/// অনুমতি মূল app এর lock/device হিসাবেই, pipe DACL ও
/// শুধু owner আর SYSTEM কে ঢুকতে দেয়।
fn build_security_descriptor(owner_sid: Option<&str>) -> Vec<u8> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::GetSecurityDescriptorLength;
    // Owner জানা থাকলে শুধু owner user পড়া/লেখা/execute/
    // delete পায়। Owner অজানা থাকলে app-off notice দেখার
    // জন্য interactive user শুধু পড়া/execute, লেখা বা delete
    // নয়। SYSTEM সবসময় full।
    let (trustee, rights) = match owner_sid {
        Some(sid) => (sid, "FRFWFXSD"),
        None => ("IU", "FRFX"),
    };
    let sddl_text = format!("O:SYG:SYD:P(A;;FA;;;SY)(A;;{rights};;;{trustee})\0");
    let sddl: Vec<u16> = sddl_text.encode_utf16().collect();
    unsafe {
        let mut descriptor: *mut c_void = std::ptr::null_mut();
        let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        );
        if ok == 0 || descriptor.is_null() {
            return Vec::new();
        }
        let len = GetSecurityDescriptorLength(descriptor) as usize;
        let bytes = std::slice::from_raw_parts(descriptor as *const u8, len).to_vec();
        LocalFree(descriptor as _);
        bytes
    }
}

impl Default for WinFs {
    fn default() -> Self {
        Self::new()
    }
}

impl WinFs {
    pub fn new() -> Self {
        Self::new_with_owner(OwnerPin::Unpinned, None)
    }

    pub fn new_with_owner(
        owner_pin: OwnerPin,
        owner_persist: Option<std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync>>,
    ) -> Self {
        Self {
            backend: Mutex::new(Backend::Off(AppOffBackend { locked: false })),
            client_pool: Mutex::new(ClientPool::default()),
            last_connect_try: Mutex::new(None),
            last_state_try: Mutex::new(None),
            pending_cleanup: Mutex::new(PendingCleanup::new()),
            // বৈধ pin থাকলে সেটাই owner; pin না থাকলে
            // first-claim; pin নষ্ট হলে fail-closed (নিচের
            // পতাকা), অজানা ধরে নতুন দাবি নয়।
            owner_pin_invalid: owner_pin == OwnerPin::Invalid,
            owner_sid: Mutex::new(owner_pin.pinned_sid().map(str::to_string)),
            owner_persist,
            sd_cache: Mutex::new(None),
            caller_cache: Mutex::new(CallerCache::new()),
            open_paths: Mutex::new(OpenPaths::new()),
        }
    }

    /// মূল app এসেছে কিনা দেখা। App বন্ধ থাকলে প্রতিবার pipe
    /// খোলার চেষ্টা হয়, খরচ নামমাত্র, app চালু হলেই ধরা পড়ে।
    fn ensure_backend(&self) -> BackendSnapshot {
        let primary = {
            let mut backend = self.backend.lock().unwrap_or_else(|e| e.into_inner());
            if backend.is_off() {
                if self.owner_pin_invalid {
                    // নষ্ট pin: কোনো app জুড়বে না, first-claim
                    // এ ফিরে যাওয়াও নয়। Notice file ই থাকবে
                    // যতক্ষণ না pin সারিয়ে restart হয়।
                    return backend.snapshot();
                }
                // প্রতি ডাকে pipe খোলার চেষ্টা নয়, দুই second পরপর।
                // Explorer এক folder খুললেই অনেক ডাক আসে।
                let mut last = self
                    .last_connect_try
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let due = last
                    .map(|t| t.elapsed() >= std::time::Duration::from_secs(2))
                    .unwrap_or(true);
                if due {
                    *last = Some(std::time::Instant::now());
                    drop(last);
                    let preferred = self
                        .owner_sid
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    if let Ok((file, claimed_sid)) = connect_verified_pipe(preferred.as_deref()) {
                        // Owner দাবি (M2): জানা owner এর বাইরে
                        // কেউ নয় (filter আগেই করেছে), অজানা
                        // থাকলে প্রথম যাচাই হওয়া app ই owner,
                        // কিন্তু স্থায়ীভাবে লেখা সফল হলেই। লেখা
                        // ব্যর্থ হলে backend বসে না, app-off
                        // notice থাকে, পরের চেষ্টায় আবার হবে।
                        let claim_ok = match &preferred {
                            Some(owner) => owner == &claimed_sid,
                            None => self
                                .owner_persist
                                .as_ref()
                                .map(|persist| persist(&claimed_sid))
                                .unwrap_or(true),
                        };
                        if claim_ok {
                            {
                                let mut owner =
                                    self.owner_sid.lock().unwrap_or_else(|e| e.into_inner());
                                if owner.as_deref().is_some_and(|old| old != claimed_sid) {
                                    self.pending_cleanup
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .clear();
                                }
                                *owner = Some(claimed_sid);
                            }
                            if let Ok(client) = connect_client(file) {
                                *backend = match client.state() {
                                    AppState::Ready => Backend::App(Arc::new(client)),
                                    AppState::Locked => {
                                        Backend::Off(AppOffBackend { locked: true })
                                    }
                                };
                                self.clear_client_pool();
                            }
                        }
                    }
                }
                return backend.snapshot();
            }
            match &*backend {
                Backend::App(client) => client.clone(),
                Backend::Off(_) => unreachable!(),
            }
        };
        // App lock/unlock হলে handshake এর state পুরনো:
        // দুই second পরপর Hello দিয়ে নতুন state, lock
        // হলে drive এ lock notice, app বন্ধ হলে app-off
        // notice। মূল connection এ download চললে সেটার
        // পেছনে অপেক্ষা নয়: অতিরিক্ত connection দিয়ে
        // যাচাই, না পেলে এই round বাদ।
        let due = {
            let mut last = self
                .last_state_try
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let due = last
                .map(|t| t.elapsed() >= std::time::Duration::from_secs(2))
                .unwrap_or(true);
            if due {
                *last = Some(std::time::Instant::now());
            }
            due
        };
        if due {
            let state = match primary.try_refresh_state() {
                Some(state) => Some(state),
                None => match self.checkout_client(&primary) {
                    Checkout::Locked => {
                        return BackendSnapshot::Off(AppOffBackend { locked: true });
                    }
                    Checkout::Client(checked) if checked.pooled => {
                        let state = checked.client.refresh_state();
                        let disconnected = checked.client.disconnected();
                        self.return_client(checked);
                        if disconnected {
                            self.transition_off(false, Some(&primary));
                            return BackendSnapshot::Off(AppOffBackend { locked: false });
                        }
                        Some(state)
                    }
                    Checkout::Client(_) => None,
                },
            };
            if primary.disconnected() {
                self.transition_off(false, Some(&primary));
            } else if state == Some(AppState::Locked) {
                self.transition_off(true, Some(&primary));
            }
        }
        self.backend
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot()
    }

    fn clear_client_pool(&self) {
        let mut pool = self.client_pool.lock().unwrap_or_else(|e| e.into_inner());
        pool.idle.clear();
        pool.total = 0;
        pool.generation = pool.generation.wrapping_add(1);
    }

    fn transition_off(&self, locked: bool, expected: Option<&Arc<IpcClient<PipeStream>>>) {
        let mut backend = self.backend.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(expected) = expected {
            match &*backend {
                Backend::App(client) if Arc::ptr_eq(client, expected) => {}
                _ => return,
            }
        }
        *backend = Backend::Off(AppOffBackend { locked });
        self.clear_client_pool();
    }

    /// ডাকের জন্য pipe connection: ফাঁকা pooled থাকলে
    /// সেটা, না থাকলে সীমার ভিতরে নতুন যাচাই করা
    /// connection, তাও না হলে মূলটাই (তার stream lock এ
    /// সারি)। নতুন connection ও owner SID যাচাই পেরিয়েই
    /// আসে, মূলটার মতোই।
    fn checkout_client(&self, primary: &Arc<IpcClient<PipeStream>>) -> Checkout {
        let generation;
        {
            let mut pool = self.client_pool.lock().unwrap_or_else(|e| e.into_inner());
            generation = pool.generation;
            while let Some(client) = pool.idle.pop() {
                if client.disconnected() {
                    pool.total = pool.total.saturating_sub(1);
                    continue;
                }
                return Checkout::Client(CheckedOutClient {
                    client,
                    pooled: true,
                    generation,
                });
            }
            if pool.total >= MAX_EXTRA_PIPE_CLIENTS {
                return Checkout::Client(CheckedOutClient {
                    client: primary.clone(),
                    pooled: false,
                    generation,
                });
            }
            pool.total += 1;
        }
        let owner = self
            .owner_sid
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let connected = owner.as_deref().and_then(|owner| {
            // App এর accept loop একটা করে instance বানায়:
            // একসাথে কয়েকটা extra connection এলে মাঝের
            // মুহূর্তে pipe busy হতে পারে, অল্প retry তে
            // পরের instance টা পাওয়া যায়। না পেলে মূল
            // connection এই fallback।
            for attempt in 0..5 {
                if attempt > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                let Some((file, claimed_sid)) = connect_verified_pipe(Some(owner)).ok() else {
                    continue;
                };
                if claimed_sid != owner {
                    return None;
                }
                if let Ok(client) = connect_client(file) {
                    return Some(client);
                }
            }
            None
        });
        // Reservation এর হিসাব generation মিললেই কমবে:
        // মাঝখানে pool reset হয়ে থাকলে total আগেই শূন্য,
        // পুরনো reservation নতুন generation এর হিসাব খাবে
        // না, আর পুরনো app এর connection দিয়ে ডাকও নয়।
        let still_current = {
            let mut pool = self.client_pool.lock().unwrap_or_else(|e| e.into_inner());
            if pool.generation != generation {
                false
            } else {
                if !matches!(&connected, Some(client) if client.state() == AppState::Ready) {
                    pool.total = pool.total.saturating_sub(1);
                }
                true
            }
        };
        if !still_current {
            return Checkout::Locked;
        }
        match connected {
            Some(client) if client.state() == AppState::Ready => {
                Checkout::Client(CheckedOutClient {
                    client: Arc::new(client),
                    pooled: true,
                    generation,
                })
            }
            Some(_) => {
                self.transition_off(true, Some(primary));
                Checkout::Locked
            }
            None => Checkout::Client(CheckedOutClient {
                client: primary.clone(),
                pooled: false,
                generation,
            }),
        }
    }

    fn return_client(&self, checked: CheckedOutClient) {
        if !checked.pooled {
            return;
        }
        let mut pool = self.client_pool.lock().unwrap_or_else(|e| e.into_inner());
        if checked.generation != pool.generation {
            // Pool আগেই reset হয়েছে, হিসাব আবার কমানো নয়।
            return;
        }
        if checked.client.disconnected() {
            pool.total = pool.total.saturating_sub(1);
        } else {
            pool.idle.push(checked.client);
        }
    }

    /// পড়ার ডাক। Pipe ভেঙে গেলে backend app-off হয়ে যায়,
    /// কিন্তু এই ডাকের error টাই ফেরত যায়, notice file দিয়ে
    /// আবার চেষ্টা নয়, নইলে আসল file হঠাৎ নেই বলে দেখাত।
    /// Backend এর নিজের Io error এ backend বদলায় না।
    /// জমে থাকা delete আবার চেষ্টা। সফল হলে তালিকা থেকে
    /// সরে, ব্যর্থ হলে থাকে।
    fn retry_pending_cleanup(&self, client: &Arc<IpcClient<PipeStream>>, try_only: bool) {
        let mut pending = if try_only {
            match self.pending_cleanup.try_lock() {
                Ok(pending) => pending,
                Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
                // অন্য ডাক cleanup চালাচ্ছে (download এর
                // পেছনে আটকে থাকতে পারে): পড়ার ডাক তার
                // জন্য থামবে না, পরের ডাকে আবার হবে।
                Err(std::sync::TryLockError::WouldBlock) => return,
            }
        } else {
            self.pending_cleanup
                .lock()
                .unwrap_or_else(|e| e.into_inner())
        };
        if pending.is_empty() {
            return;
        }
        let mut backend = client.clone();
        let mut removed = Vec::new();
        pending.retry_deletes(|path, directory| {
            let ok = backend.remove(path, directory).is_ok();
            if ok {
                removed.push(path.to_string());
            }
            ok
        });
        pending.retry_flushes(|path| backend.flush(path).is_ok());
        drop(pending);
        if !removed.is_empty() {
            let mut open = self.open_paths.lock().unwrap_or_else(|e| e.into_inner());
            for path in &removed {
                open.detach(path);
            }
        }
    }

    fn security_descriptor(&self) -> Vec<u8> {
        let owner = self
            .owner_sid
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let key = owner.clone().unwrap_or_default();
        let mut cache = self.sd_cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cached_key, bytes)) = cache.as_ref() {
            if *cached_key == key {
                return bytes.clone();
            }
        }
        let bytes = build_security_descriptor(owner.as_deref());
        *cache = Some((key, bytes.clone()));
        bytes
    }

    /// ডাক দেওয়া process টা owner user এর কিনা। Owner জানা
    /// না থাকলে app-off notice, সবার জন্য খোলা। SYSTEM
    /// (pid 4 / S-1-5-18) সবসময় পারবে। একই process এর
    /// সিদ্ধান্ত (pid, তৈরির সময়) ধরে মনে থাকে (F03): প্রতি
    /// read/write chunk এ process খুলে token থেকে SID বের
    /// করা হতো, একটা WinFsp write এ তিনবার পর্যন্ত। PID
    /// আবার ব্যবহার হলে তৈরির সময় মিলবে না, আবার পুরো
    /// যাচাই হবে। যাচাই ব্যর্থ হলে (SID পাওয়া যায়নি)
    /// সিদ্ধান্ত মনে থাকে না, পরের ডাকে আবার চেষ্টা হয়।
    fn caller_allowed(&self) -> bool {
        self.caller_gate().may_act()
    }

    fn caller_gate(&self) -> CallerGate {
        let owner = self
            .owner_sid
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(owner) = owner else {
            return CallerGate::Allowed;
        };
        let pid = unsafe { FspFileSystemOperationProcessIdF() };
        if pid == 4 {
            return CallerGate::Allowed;
        }
        if pid == 0 {
            return CallerGate::UnknownPid;
        }
        // একই খোলা handle থেকে creation time আর SID:
        // আলাদা করে PID খুললে মাঝে PID reuse হয়ে পুরনো
        // creation time এর নামে নতুন process এর অনুমতি
        // cache হয়ে যেত।
        let process = unsafe {
            windows_sys::Win32::System::Threading::OpenProcess(
                windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        if process.is_null() {
            return CallerGate::Denied;
        }
        let created = process_handle_creation_time(process);
        if let Some(allowed) = self
            .caller_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&owner, pid, created)
        {
            unsafe { windows_sys::Win32::Foundation::CloseHandle(process) };
            return if allowed {
                CallerGate::Allowed
            } else {
                CallerGate::Denied
            };
        }
        let sid = process_handle_user_sid(process);
        unsafe { windows_sys::Win32::Foundation::CloseHandle(process) };
        let Some(sid) = sid else {
            return CallerGate::Denied;
        };
        let allowed = sid == owner || sid == "S-1-5-18";
        self.caller_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .put(&owner, pid, created, allowed);
        if allowed {
            CallerGate::Allowed
        } else {
            CallerGate::Denied
        }
    }

    fn read_op<T>(
        &self,
        op: impl Fn(&mut dyn DriveBackend) -> std::result::Result<T, VfsError>,
    ) -> std::result::Result<T, VfsError> {
        self.run_op(op, false)
    }

    /// লেখার ডাক: app বন্ধ হলে error ই ফেরত, ভান নয়।
    fn write_op<T>(
        &self,
        op: impl FnOnce(&mut dyn DriveBackend) -> std::result::Result<T, VfsError>,
    ) -> std::result::Result<T, VfsError> {
        self.run_op(op, true)
    }

    /// ডাকটা backend lock ছেড়ে, নিজের pipe connection এ:
    /// একটা বড় download চললেও lookup/readdir/অন্য read
    /// অন্য connection দিয়ে এগোয়। লেখা app এর backend
    /// lock এ সারি দেয় (single writer), service এর
    /// mutex এ নয়। Pipe ভেঙে গেলে backend app-off হয়ে
    /// যায়, কিন্তু এই ডাকের error টাই ফেরত যায়, notice
    /// file দিয়ে আবার চেষ্টা নয়।
    fn run_op<T>(
        &self,
        op: impl FnOnce(&mut dyn DriveBackend) -> std::result::Result<T, VfsError>,
        write: bool,
    ) -> std::result::Result<T, VfsError> {
        let snapshot = self.ensure_backend();
        if !snapshot.is_off() && !self.caller_allowed() {
            return Err(VfsError::ReadOnly);
        }
        match snapshot {
            BackendSnapshot::Off(mut off) => op(&mut off),
            BackendSnapshot::App(primary) => {
                let checked = match self.checkout_client(&primary) {
                    Checkout::Locked => {
                        let mut off = AppOffBackend { locked: true };
                        return op(&mut off);
                    }
                    Checkout::Client(checked) => checked,
                };
                // জমে থাকা cleanup: লেখার ডাকে সবসময়,
                // পড়ার ডাকে শুধু অতিরিক্ত connection
                // পেলে (মূলটায় download চললে তার পেছনে
                // পড়া আটকানো নয়)।
                if write || checked.pooled {
                    self.retry_pending_cleanup(&checked.client, !write);
                }
                let mut backend = checked.client.clone();
                let result = op(&mut backend);
                if result.is_err() && checked.client.disconnected() {
                    self.transition_off(false, Some(&primary));
                }
                self.return_client(checked);
                result
            }
        }
    }
}

pub struct WinFileContext {
    /// WinFs এর OpenPaths registry তে নথিভুক্ত path ধারক:
    /// rename এ সব খোলা handle একসাথে সরে, replace বা
    /// মোছায় এই handle detached (None) হয়, তখন কোনো
    /// ডাকই একই path এর নতুন file এ যাবে না।
    path: Arc<Mutex<Option<String>>>,
    directory: bool,
    dir_buffer: DirBuffer,
    delete_pending: Mutex<bool>,
}

impl WinFileContext {
    fn path(&self) -> Result<String> {
        self.path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| fsp_error(VfsError::NotFound))
    }
}

fn to_path(file_name: &U16CStr) -> String {
    normalize_path(&file_name.to_string_lossy())
}

fn attributes(node: &Node, read_only: bool) -> u32 {
    match node.kind {
        NodeKind::Directory => FILE_ATTRIBUTE_DIRECTORY,
        NodeKind::RegularFile => {
            if read_only {
                FILE_ATTRIBUTE_READONLY
            } else {
                FILE_ATTRIBUTE_NORMAL
            }
        }
    }
}

fn unix_to_filetime(unix: i64) -> u64 {
    if unix <= 0 {
        return 0;
    }
    (unix as u64)
        .saturating_add(11_644_473_600)
        .saturating_mul(10_000_000)
}

fn fill_info(info: &mut FileInfo, node: &Node, read_only: bool) {
    info.file_attributes = attributes(node, read_only);
    info.file_size = node.size;
    info.allocation_size = node.size.div_ceil(4096) * 4096;
    // জানা থাকলে আসল বদলের সময় (FILETIME: 1601 থেকে
    // 100ns একক), অজানা হলে শূন্য। বানানো সময় বসানো হয়
    // না: ভুল সময় backup/sync tool কে ভুল বোঝাত। একটাই
    // সময় জানা বলে চারটাতেই সেটাই।
    let filetime = unix_to_filetime(node.modified_unix);
    info.creation_time = filetime;
    info.last_access_time = filetime;
    info.last_write_time = filetime;
    info.change_time = filetime;
    info.index_number = node.ino;
}

fn fsp_error(err: VfsError) -> FspError {
    let kind = match err {
        VfsError::NotFound => io::ErrorKind::NotFound,
        VfsError::NotDirectory => io::ErrorKind::NotADirectory,
        VfsError::IsDirectory => io::ErrorKind::IsADirectory,
        VfsError::AlreadyExists => io::ErrorKind::AlreadyExists,
        VfsError::InvalidName => io::ErrorKind::InvalidFilename,
        VfsError::DirectoryNotEmpty => io::ErrorKind::DirectoryNotEmpty,
        VfsError::ReadOnly => io::ErrorKind::PermissionDenied,
        VfsError::PermissionDenied => io::ErrorKind::PermissionDenied,
        VfsError::Io => io::ErrorKind::Other,
    };
    FspError::IO(kind)
}

impl FileSystemContext for WinFs {
    type FileContext = WinFileContext;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        sd_buffer: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> Result<FileSecurity> {
        let path = to_path(file_name);
        let node = self
            .read_op(|backend| backend.lookup(&path))
            .map_err(fsp_error)?;
        let sd = self.security_descriptor();
        if sd.is_empty() {
            // Descriptor বানানো যায়নি: খালি descriptor দিলে
            // WinFsp default (সবার জন্য খোলা হতে পারে) বসাত।
            return Err(fsp_error(VfsError::Io));
        }
        if let Some(buffer) = sd_buffer {
            if buffer.len() >= sd.len() && !sd.is_empty() {
                // c_void এর আকার 1 byte, buffer এর দৈর্ঘ্যই
                // byte ধারণক্ষমতা।
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        sd.as_ptr(),
                        buffer.as_mut_ptr() as *mut u8,
                        sd.len(),
                    );
                }
            }
        }
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: sd.len() as u64,
            attributes: attributes(&node, false),
        })
    }

    fn open(
        &self,
        file_name: &U16CStr,
        _create_options: u32,
        _granted_access: u32,
        file_info: &mut OpenFileInfo,
    ) -> Result<Self::FileContext> {
        let path = to_path(file_name);
        let node = self
            .read_op(|backend| backend.lookup(&path))
            .map_err(fsp_error)?;
        fill_info(file_info.as_mut(), &node, false);
        Ok(WinFileContext {
            directory: node.kind == NodeKind::Directory,
            path: self
                .open_paths
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .register(path),
            dir_buffer: DirBuffer::new(),
            delete_pending: Mutex::new(false),
        })
    }

    fn close(&self, _context: Self::FileContext) {}

    fn create(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: u32,
        _file_attributes: u32,
        _security_descriptor: Option<&[c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> Result<Self::FileContext> {
        let path = to_path(file_name);
        let directory = create_options & FILE_DIRECTORY_FILE != 0;
        let node = self
            .write_op(|backend| backend.create(&path, directory))
            .map_err(fsp_error)?;
        fill_info(file_info.as_mut(), &node, false);
        Ok(WinFileContext {
            directory,
            path: self
                .open_paths
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .register(path),
            dir_buffer: DirBuffer::new(),
            delete_pending: Mutex::new(false),
        })
    }

    fn cleanup(&self, context: &Self::FileContext, _file_name: Option<&U16CStr>, flags: u32) {
        // অন্য user এর cleanup জমা হবে না: জমলে পরের owner
        // ডাকের retry তে ওই delete/flush owner এর অনুমতিতে
        // চলত। Owner এর নিজের cleanup app বন্ধ থাকলেও জমে,
        // app ফিরলে retry হবে।
        if !self.caller_gate().may_enqueue_cleanup() {
            return;
        }
        let pending = *context
            .delete_pending
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if pending && FspCleanupFlags::FspCleanupDelete.is_flagged(flags) {
            // মোছা মানে trash, মূল app এর index এ tombstone হবে।
            // ব্যর্থ হলে পরের ডাকে আবার চেষ্টার জন্য জমা থাকে,
            // cleanup error ফেরত দেওয়ার পথ নেই বলে চুপচাপ
            // হারানো নয়।
            // Detached handle (replace/মোছা হয়ে গেছে):
            // একই path এর নতুন file মোছা নয়।
            let Ok(path) = context.path() else {
                return;
            };
            if self
                .write_op(|backend| backend.remove(&path, context.directory))
                .is_err()
            {
                self.pending_cleanup
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .enqueue_delete(path, context.directory);
            } else {
                // মোছার handle টা detached নয়: delete-pending
                // file ওই handle দিয়ে বন্ধ হওয়া পর্যন্ত পড়া
                // যায়। বাকি খোলা handle detached, একই path
                // এ নতুন file বসলে সেটায় যাবে না।
                self.open_paths
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .detach_except(&path, Some(&context.path));
            }
        } else if !context.directory {
            // Handle বন্ধ: লেখা শেষ। FlushFileBuffers ডাকা
            // না হলেও staged সম্পাদনা এখন queue তে যাবে,
            // নইলে copy শেষ দেখালেও file কখনো উঠত না।
            // Dirty না হলে flush no-op। ব্যর্থ হলে পরের
            // ডাকে আবার চেষ্টার জন্য জমা থাকে।
            let Ok(path) = context.path() else {
                return;
            };
            if self.write_op(|backend| backend.flush(&path)).is_err() {
                self.pending_cleanup
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .enqueue_flush(path);
            }
        }
    }

    fn flush(&self, context: Option<&Self::FileContext>, file_info: &mut FileInfo) -> Result<()> {
        if let Some(context) = context {
            let path = context.path()?;
            // লেখা শেষের সংকেত মূল app কে, upload queue তে
            // যাওয়ার এটাই মুহূর্ত।
            if !context.directory {
                self.write_op(|backend| backend.flush(&path))
                    .map_err(fsp_error)?;
            }
            let node = self
                .read_op(|backend| backend.lookup(&path))
                .map_err(fsp_error)?;
            fill_info(file_info, &node, false);
        }
        Ok(())
    }

    fn get_file_info(&self, context: &Self::FileContext, file_info: &mut FileInfo) -> Result<()> {
        let path = context.path()?;
        let node = self
            .read_op(|backend| backend.lookup(&path))
            .map_err(fsp_error)?;
        fill_info(file_info, &node, false);
        Ok(())
    }

    fn overwrite(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        _replace_file_attributes: bool,
        allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        file_info: &mut FileInfo,
    ) -> Result<()> {
        // Overwrite মানে file শূন্য থেকে আবার লেখা।
        // allocation_size শুধু জায়গার ইঙ্গিত, ওই মাপে
        // truncate করলে শূন্য byte ভরা file দাঁড়াত (M7)।
        let _ = allocation_size;
        let path = context.path()?;
        self.write_op(|backend| backend.truncate(&path, 0))
            .map_err(fsp_error)?;
        let node = self
            .read_op(|backend| backend.lookup(&path))
            .map_err(fsp_error)?;
        fill_info(file_info, &node, false);
        Ok(())
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> Result<u32> {
        if marker.is_none() {
            // Pattern থাকলে শুধু মেলা entry ই ফিরবে (`dir *.txt`
            // জাতীয় খোঁজ): WinFsp ছাঁকে না, adapter এর দায়।
            let pattern = pattern.map(|p| p.to_string_lossy());
            let matches = |name: &str| match &pattern {
                None => true,
                Some(pattern) => wildcard_match(pattern, name),
            };
            let path = context.path()?;
            let entries = self
                .read_op(|backend| backend.readdir(&path))
                .map_err(fsp_error)?;
            let lock = context.dir_buffer.acquire(true, None)?;
            // "." আর ".." Explorer আশা করে, root ছাড়া।
            if path != "/" {
                for name in [".", ".."].into_iter().filter(|name| matches(name)) {
                    let mut info = DirInfo::<255>::new();
                    info.file_info_mut().file_attributes = FILE_ATTRIBUTE_DIRECTORY;
                    info.set_name(name)?;
                    lock.write(&mut info)?;
                }
            }
            for entry in entries.iter().filter(|entry| matches(&entry.name)) {
                let mut info = DirInfo::<255>::new();
                fill_info(info.file_info_mut(), entry, false);
                // একটা লম্বা নামের জন্য পুরো folder ব্যর্থ নয়।
                if info.set_name(&entry.name).is_err() {
                    continue;
                }
                lock.write(&mut info)?;
            }
        }
        Ok(context.dir_buffer.read(marker, buffer))
    }

    fn rename(
        &self,
        _context: &Self::FileContext,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> Result<()> {
        let from = to_path(file_name);
        let to = to_path(new_file_name);
        self.write_op(|backend| backend.rename(&from, &to, replace_if_exists))
            .map_err(fsp_error)?;
        // শুধু এই handle নয়, একই file/folder এর সব খোলা
        // handle নতুন path এ; replace এ গন্তব্যের খোলা
        // handle detached।
        self.open_paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rename(&from, &to, replace_if_exists);
        Ok(())
    }

    fn set_basic_info(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        _creation_time: u64,
        _last_access_time: u64,
        _last_write_time: u64,
        _last_change_time: u64,
        file_info: &mut FileInfo,
    ) -> Result<()> {
        // Attribute/সময় বদল এখন রাখা হয় না, Explorer এর ডাক
        // ফিরিয়ে না দিয়ে বর্তমান তথ্য জানিয়ে দেওয়া হয়।
        let path = context.path()?;
        let node = self
            .read_op(|backend| backend.lookup(&path))
            .map_err(fsp_error)?;
        fill_info(file_info, &node, false);
        Ok(())
    }

    fn set_delete(
        &self,
        context: &Self::FileContext,
        _file_name: &U16CStr,
        delete_file: bool,
    ) -> Result<()> {
        let path = context.path()?;
        if delete_file && path == "/" {
            return Err(fsp_error(VfsError::InvalidName));
        }
        // File হোক folder হোক, delete বসানো বা তোলা দুটোই
        // শুধু owner caller এর: আগে file এর ক্ষেত্রে caller
        // যাচাই ছিল না, অন্য user delete_pending বসালে
        // cleanup ব্যর্থ হয়ে জমত আর owner এর পরের ডাকে
        // retry তে file মুছে যেত।
        let backend_off = self.ensure_backend().is_off();
        if !self.caller_allowed() {
            return Err(fsp_error(VfsError::ReadOnly));
        }
        if delete_file {
            // আগেই যাচাই: folder খালি না হলে Explorer কে এখনই
            // জানাতে হবে, cleanup এ চুপচাপ ব্যর্থ নয়।
            if context.directory {
                let entries = self
                    .read_op(|backend| backend.readdir(&path))
                    .map_err(fsp_error)?;
                if !entries.is_empty() {
                    return Err(fsp_error(VfsError::DirectoryNotEmpty));
                }
            }
            if backend_off {
                return Err(fsp_error(VfsError::ReadOnly));
            }
        }
        *context
            .delete_pending
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = delete_file;
        Ok(())
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> Result<()> {
        // Allocation size বসানো EOF বদলানো নয়: allocation
        // বর্তমান মাপের বেশি হলে file শূন্য দিয়ে বড় হয়ে যাবে
        // না, কম হলেই EOF ওই মাপে নামবে।
        let path = context.path()?;
        let target = if set_allocation_size {
            let node = self
                .read_op(|backend| backend.lookup(&path))
                .map_err(fsp_error)?;
            new_size.min(node.size)
        } else {
            new_size
        };
        self.write_op(|backend| backend.truncate(&path, target))
            .map_err(fsp_error)?;
        let node = self
            .read_op(|backend| backend.lookup(&path))
            .map_err(fsp_error)?;
        fill_info(file_info, &node, false);
        Ok(())
    }

    fn read(&self, context: &Self::FileContext, buffer: &mut [u8], offset: u64) -> Result<u32> {
        let size = buffer.len().min(u32::MAX as usize) as u32;
        let path = context.path()?;
        let data = self
            .read_op(|backend| backend.read(&path, offset, size))
            .map_err(fsp_error)?;
        let n = data.len().min(buffer.len());
        buffer[..n].copy_from_slice(&data[..n]);
        Ok(n as u32)
    }

    fn write(
        &self,
        context: &Self::FileContext,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> Result<u32> {
        let path = context.path()?;
        // Append (write_to_eof): offset এখানে lookup করে
        // বসানো নয়, backend নিজের lock এ তখনকার EOF ধরে
        // লেখে। নইলে দুটো সমান্তরাল append একই offset
        // পেয়ে একে অন্যকে মুছে দিত। Constrained paging
        // write এ append নয়: EOF পেরিয়ে বাড়ানো যাবে না,
        // তখনকার মাপে কাটা backend এরই কাজ।
        let written = self
            .write_op(|backend| {
                if write_to_eof && !constrained_io {
                    backend.write_append(&path, buffer)
                } else if constrained_io {
                    let offset = if write_to_eof {
                        backend.lookup(&path)?.size
                    } else {
                        offset
                    };
                    backend.write_constrained(&path, offset, buffer)
                } else {
                    backend.write(&path, offset, buffer)
                }
            })
            .map_err(fsp_error)?;
        let node = self
            .read_op(|backend| backend.lookup(&path))
            .map_err(fsp_error)?;
        fill_info(file_info, &node, false);
        Ok(written)
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> Result<()> {
        // Telegram এ সীমা নেই, ভুয়া সীমা দেখানো হবে না। মোট আর
        // ফাঁকা দুটোই বড় সংখ্যা নয়, Explorer যাতে ভুল হিসাব
        // না দেখায় সেজন্য আসল ব্যবহার মূল app এর storage
        // হিসাব থেকে পরে বসবে। আপাতত label টাই আসল তথ্য।
        out_volume_info.set_volume_label("Tele Stash");
        // ফাঁকা 0 দেখালে Explorer copy শুরুতেই আটকে দেয়।
        // Telegram এর আসল সীমা অনেক বড়, তাই বড় ধারণক্ষমতা
        // দেখানো হয়, আসল ব্যবহার মূল app এর storage পাতায়।
        out_volume_info.total_size = 1024 * 1024 * 1024 * 1024;
        out_volume_info.free_size = 1024 * 1024 * 1024 * 1024;
        Ok(())
    }
}

/// T: drive mount করে dispatcher চালু করা। ফেরত আসা host ধরে
/// রাখলেই drive থাকে, drop করলে সরে যায়। Service এর কাজ এই
/// host টা সবসময় ধরে রাখা।
pub fn mount_drive(mount_point: &str) -> Result<winfsp::host::FileSystemHost<WinFs>> {
    mount_drive_with_owner(mount_point, OwnerPin::Unpinned, None)
}

pub fn mount_drive_with_owner(
    mount_point: &str,
    owner_pin: OwnerPin,
    owner_persist: Option<std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync>>,
) -> Result<winfsp::host::FileSystemHost<WinFs>> {
    let _init = winfsp::winfsp_init()?;
    let mut params = winfsp::host::VolumeParams::new();
    params.filesystem_name("TeleStash");
    params.sector_size(512);
    params.sectors_per_allocation_unit(8);
    params.max_component_length(255);
    // ACL file অনুযায়ী জমে না, get_security_by_name এর
    // একই descriptor সবাই পায়। Case-insensitive নাম,
    // Windows এর নিয়মে।
    params.persistent_acls(false);
    params.case_sensitive_search(false);
    params.case_preserved_names(true);
    let mut host =
        winfsp::host::FileSystemHost::new(params, WinFs::new_with_owner(owner_pin, owner_persist))?;
    host.mount(mount_point)?;
    host.start()?;
    Ok(host)
}
