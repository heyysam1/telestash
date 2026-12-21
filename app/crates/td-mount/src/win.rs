use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use winfsp::constants::FspCleanupFlags;
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    VolumeInfo, WideNameInfo,
};
use winfsp::{FspError, Result, U16CStr};
use winfsp_sys::FspFileSystemOperationProcessIdF;

use crate::ipc::{
    deadline_remaining_ms, normalize_path, owner_pipe_candidates, pipe_sid_from_name,
    pipe_wait_timeout_ms, wide_path_eq_ignore_ascii_case, AppOffBackend, AppState, DriveBackend,
    IpcClient, OwnerPin, PIPE_CONNECT_TIMEOUT, PIPE_HANDSHAKE_TIMEOUT, PIPE_NAME_PREFIX,
};
use crate::{
    continuation_allowed, fold_component, unix_to_filetime, volume_capacity, volume_free,
    wildcard_match, CallerCache, CallerGate, CleanupAction, Node, NodeKind, OpenPaths,
    PendingCleanup, VfsError,
};

const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const FILE_DIRECTORY_FILE: u32 = 0x1;

struct PipeStream {
    handle: *mut c_void,
    event: *mut c_void,
    /// Epoch-millis deadline for the current request
    /// frame. The timeout setter arms it once per frame;
    /// every chunk wait spends from the same budget, so
    /// a peer dripping bytes cannot stretch the timeout
    /// chunk by chunk while holding the client lock.
    deadline_ms: Arc<AtomicU64>,
}

fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

unsafe impl Send for PipeStream {}

impl PipeStream {
    fn new(handle: *mut c_void) -> io::Result<Self> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::CreateEventW;
        unsafe {
            let event = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
            if event.is_null() {
                let err = io::Error::last_os_error();
                CloseHandle(handle);
                return Err(err);
            }
            Ok(Self {
                handle,
                event,
                deadline_ms: Arc::new(AtomicU64::new(
                    now_epoch_ms() + PIPE_HANDSHAKE_TIMEOUT.as_millis() as u64,
                )),
            })
        }
    }

    fn timeout_setter(&self) -> Arc<dyn Fn(std::time::Duration) + Send + Sync> {
        let deadline_ms = self.deadline_ms.clone();
        Arc::new(move |timeout| {
            deadline_ms.store(
                now_epoch_ms() + timeout.as_millis() as u64,
                Ordering::Relaxed,
            );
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
            let Some(timeout_ms) =
                deadline_remaining_ms(self.deadline_ms.load(Ordering::Relaxed), now_epoch_ms())
            else {
                CancelIoEx(self.handle, &overlapped);
                let mut ignored: u32 = 0;
                GetOverlappedResult(self.handle, &overlapped, &mut ignored, 1);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Tele Stash app pipe did not respond",
                ));
            };
            match WaitForSingleObject(self.event, timeout_ms) {
                WAIT_OBJECT_0 => {
                    if GetOverlappedResult(self.handle, &overlapped, &mut transferred, 0) == 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(transferred as usize)
                    }
                }
                WAIT_TIMEOUT => {
                    CancelIoEx(self.handle, &overlapped);
                    let mut ignored: u32 = 0;
                    GetOverlappedResult(self.handle, &overlapped, &mut ignored, 1);
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Tele Stash app pipe did not respond",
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
                    Err(io::Error::new(io::ErrorKind::Other, "pipe wait failed"))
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
        Ok(())
    }
}

impl Drop for PipeStream {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        unsafe {
            CloseHandle(self.handle);
            CloseHandle(self.event);
        }
    }
}

fn connect_client(stream: PipeStream) -> io::Result<IpcClient<PipeStream>> {
    let setter = stream.timeout_setter();
    IpcClient::connect_with_timeout(stream, Some(setter))
}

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
        let sid = String::from_utf16(std::slice::from_raw_parts(sid_string, len)).ok();
        LocalFree(sid_string as _);
        sid
    }
}

fn process_handle_creation_time(process: *mut c_void) -> u64 {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetProcessTimes;
    unsafe {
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
    let deadline = std::time::Instant::now() + PIPE_CONNECT_TIMEOUT;
    let names = list_app_pipes();
    let candidates = owner_pipe_candidates(&names, owner_sid);
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "Tele Stash app pipe not found");
    for name in candidates {
        if std::time::Instant::now() >= deadline {
            last_err = io::Error::new(io::ErrorKind::TimedOut, "Tele Stash app pipe busy");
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
            let Some(wait_ms) = pipe_wait_timeout_ms(remaining) else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Tele Stash app pipe busy",
                ));
            };
            if WaitNamedPipeW(name.as_ptr(), wait_ms) == 0 {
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
                "pipe server could not be verified",
            ));
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe server could not be verified",
            ));
        }
        let mut pid_again: u32 = 0;
        if GetNamedPipeServerProcessId(handle, &mut pid_again) == 0 || pid_again != pid {
            CloseHandle(process);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe server could not be verified",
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
                        "pipe server could not be verified",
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
                "pipe server could not be verified",
            ));
        }
        let expected: Option<Vec<u16>> = std::env::current_exe().ok().and_then(|e| {
            e.parent().map(|dir| {
                use std::os::windows::ffi::OsStrExt;
                dir.join("TeleStash.exe")
                    .as_os_str()
                    .encode_wide()
                    .collect()
            })
        });
        let matches = expected.is_some_and(|expected| {
            wide_path_eq_ignore_ascii_case(&buf[..len as usize], &expected)
        });
        if !matches {
            CloseHandle(process);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe server is not the Tele Stash app",
            ));
        }
        let owner_sid = process_handle_user_sid(process);
        CloseHandle(process);
        let Some(owner_sid) = owner_sid else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe server user could not be verified",
            ));
        };
        if owner_sid != expected_sid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe name user and app user do not match",
            ));
        }
        Ok((stream, owner_sid))
    }
}

enum Backend {
    Off(AppOffBackend),
    App(Arc<IpcClient<PipeStream>>),
}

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

#[derive(Default)]
struct ClientPool {
    idle: Vec<Arc<IpcClient<PipeStream>>>,
    total: usize,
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

pub struct WinFs {
    backend: Mutex<Backend>,
    client_pool: Mutex<ClientPool>,
    last_connect_try: Mutex<Option<std::time::Instant>>,
    last_state_try: Mutex<Option<std::time::Instant>>,
    pending_cleanup: Mutex<PendingCleanup>,
    owner_sid: Mutex<Option<String>>,
    owner_pin_invalid: bool,
    owner_persist: Option<std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync>>,
    sd_cache: Mutex<Option<(String, Vec<u8>)>>,
    caller_cache: Mutex<CallerCache>,
    open_paths: Mutex<OpenPaths>,
    /// Serializes path resolution against rename and
    /// delete-on-close, mirroring the FUSE adapter: a flush
    /// or write that snapshotted the old path while a rename
    /// was in flight would act on a name that no longer
    /// holds the staged file. Rename and the deleting
    /// cleanup take the write side; operations that resolve
    /// a handle to a path and act on it take the read side,
    /// so parallel writes and cleanup flushes still run
    /// through the pooled pipe clients concurrently.
    path_serial: RwLock<()>,
}

fn build_security_descriptor(owner_sid: Option<&str>) -> Vec<u8> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::GetSecurityDescriptorLength;
    // The pinned owner gets full access to their own
    // drive: the narrower FRFWFXSD set lacks DELETE_CHILD
    // and WRITE_DAC, which Explorer requests when copying
    // into the drive root, so every paste failed with
    // "Destination Folder Access Denied" even though the
    // backend was ready. Access stays owner-only.
    // Unpinned (installer pin declined / first claim not yet
    // persisted): granting Interactive Users only FRFX made
    // every Explorer paste fail with Access Denied before the
    // backend was even asked, although the drive was ON and
    // unlocked. The backend still refuses writes while locked
    // and the IPC pipe still verifies the app owner, so the
    // SD must not be the thing denying the signed-in user.
    // Unpinned means the app has not claimed the drive yet
    // (backend off/locked); no interactive user gets an ACE
    // until the verified owner SID is pinned in memory.
    let sddl_text = match owner_sid {
        Some(sid) => format!("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})\0"),
        None => "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)\0".to_string(),
    };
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
            owner_pin_invalid: owner_pin == OwnerPin::Invalid,
            owner_sid: Mutex::new(owner_pin.pinned_sid().map(str::to_string)),
            owner_persist,
            sd_cache: Mutex::new(None),
            caller_cache: Mutex::new(CallerCache::new()),
            open_paths: Mutex::new(OpenPaths::new()),
            path_serial: RwLock::new(()),
        }
    }

    fn ensure_backend(&self) -> BackendSnapshot {
        self.ensure_backend_inner(false)
    }

    /// Like `ensure_backend`, but a connected app's state is
    /// refreshed now instead of serving the up-to-2s-old
    /// throttle cache. An off backend already denies, so it
    /// needs no forced reconnect to stay safe.
    /// For continuation directory pages, whose cached names get
    /// no server round-trip of their own: a lock that landed
    /// inside the throttle window must still stop them.
    fn ensure_backend_fresh(&self) -> BackendSnapshot {
        self.ensure_backend_inner(true)
    }

    fn ensure_backend_inner(&self, force_state_refresh: bool) -> BackendSnapshot {
        let primary = {
            let backend = self.backend.lock().unwrap_or_else(|e| e.into_inner());
            if backend.is_off() {
                if self.owner_pin_invalid {
                    return backend.snapshot();
                }
                let mut last = self
                    .last_connect_try
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let due = last
                    .map(|t| t.elapsed() >= std::time::Duration::from_secs(2))
                    .unwrap_or(true);
                if !due {
                    return backend.snapshot();
                }
                // Claim this attempt, then drop every lock
                // before connecting: the pipe connect plus
                // Hello handshake can take seconds, and
                // holding the backend mutex through it
                // stalled every other operation (and the
                // teardown path) behind one reconnect.
                // Other callers see the claim in
                // last_connect_try and serve the off
                // snapshot instead of queueing.
                *last = Some(std::time::Instant::now());
                drop(last);
                let preferred = self
                    .owner_sid
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                drop(backend);
                if let Ok((file, claimed_sid)) = connect_verified_pipe(preferred.as_deref()) {
                    // Handshake first, pin second: the
                    // owner pin is permanent, so it is only
                    // written once the claimant has proved
                    // it speaks the protocol, not merely
                    // that a verified exe owns the pipe.
                    if let Ok(client) = connect_client(file) {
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
                            let mut backend =
                                self.backend.lock().unwrap_or_else(|e| e.into_inner());
                            if backend.is_off() {
                                *backend = match client.state() {
                                    AppState::Ready => Backend::App(Arc::new(client)),
                                    AppState::Locked => {
                                        Backend::Off(AppOffBackend { locked: true })
                                    }
                                };
                                self.clear_client_pool();
                            }
                            return backend.snapshot();
                        }
                    }
                }
                return self
                    .backend
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .snapshot();
            }
            match &*backend {
                Backend::App(client) => client.clone(),
                Backend::Off(_) => unreachable!(),
            }
        };
        let due = {
            let mut last = self
                .last_state_try
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // A forced refresh also restarts the throttle, so
            // normal operations keep their 2s cadence from here.
            let due = force_state_refresh
                || last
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
            } else if force_state_refresh && state.is_none() {
                // The primary stream was busy and no pooled
                // client could answer, so the state is unknown.
                // A normal operation would queue on the primary
                // and the server would judge it, but a
                // continuation page serves cached names with no
                // round-trip, so fail closed for this page
                // instead of trusting the stale Ready snapshot.
                // The backend itself is left alone; the next
                // page retries the refresh.
                return BackendSnapshot::Off(AppOffBackend { locked: true });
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
            // A few quick retries cover the accept-loop
            // race (previous instance not yet replaced).
            // A connect that already burned its full busy
            // timeout, or a handshake that failed, will
            // not succeed by repeating it five times while
            // this operation stalls; fall back to the
            // primary client instead.
            for attempt in 0..5 {
                if attempt > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                let (file, claimed_sid) = match connect_verified_pipe(Some(owner)) {
                    Ok(pair) => pair,
                    Err(err) if err.kind() == io::ErrorKind::TimedOut => return None,
                    Err(_) => continue,
                };
                if claimed_sid != owner {
                    return None;
                }
                return connect_client(file).ok();
            }
            None
        });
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
            return;
        }
        if checked.client.disconnected() {
            pool.total = pool.total.saturating_sub(1);
        } else {
            pool.idle.push(checked.client);
        }
    }

    fn retry_pending_cleanup(&self, client: &Arc<IpcClient<PipeStream>>, try_only: bool) {
        // Take the queue and drop its lock before the IPC
        // calls: holding it through removes/flushes (each
        // up to the IO timeout) stalled every enqueue
        // behind this retry. Failures merge back after.
        let mut pending = {
            let mut queue = if try_only {
                match self.pending_cleanup.try_lock() {
                    Ok(queue) => queue,
                    Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
                    Err(std::sync::TryLockError::WouldBlock) => return,
                }
            } else {
                self.pending_cleanup
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
            };
            if queue.is_empty() {
                return;
            }
            queue.take_all()
        };
        let backend = client.clone();
        let mut removed = Vec::new();
        pending.retry_deletes(|path, directory| {
            // Already gone is the goal state, not a failure
            // to retry forever while the path stays blocked.
            let ok = matches!(
                backend.remove(path, directory),
                Ok(()) | Err(VfsError::NotFound)
            );
            if ok {
                removed.push(path.to_string());
            }
            ok
        });
        pending.retry_flushes(|path| backend.flush(path).is_ok());
        if !pending.is_empty() {
            self.pending_cleanup
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .merge(pending);
        }
        if !removed.is_empty() {
            let mut ready_parents = Vec::new();
            {
                let mut open = self.open_paths.lock().unwrap_or_else(|e| e.into_inner());
                for path in &removed {
                    open.detach(path);
                    open.clear_delete_pending(path);
                }
                // Removing the last child can make pending
                // parent (and grandparent) deletes ready.
                ready_parents = open.any_ready_pending_deletes();
            }
            if !ready_parents.is_empty() {
                let mut queue = self
                    .pending_cleanup
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for (parent, directory) in ready_parents {
                    queue.enqueue_delete(parent, directory);
                }
            }
        }
    }

    fn path_read(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        self.path_serial.read().unwrap_or_else(|e| e.into_inner())
    }

    fn path_write(&self) -> std::sync::RwLockWriteGuard<'_, ()> {
        self.path_serial.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Queue every pending delete that became ready, e.g. a
    /// parent directory whose last child handle just closed
    /// normally. Without this the parent stays delete-pending
    /// (and blocked) until the service restarts, because the
    /// child's own cleanup is a plain flush.
    fn enqueue_ready_pending_deletes(&self, own: Option<(&str, bool)>) {
        let ready = self
            .open_paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .any_ready_pending_deletes();
        if ready.is_empty() {
            return;
        }
        let mut pending = self
            .pending_cleanup
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ = own;
        for (path, directory) in ready {
            pending.enqueue_delete(path, directory);
        }
    }

    /// A delete-pending path stays blocked until its queued
    /// remove succeeds; give that remove a chance to run
    /// before refusing an open/create/rename on it.
    fn try_retry_pending_cleanup(&self) {
        if !self.caller_gate().may_enqueue_cleanup() {
            return;
        }
        if let BackendSnapshot::App(client) = self.ensure_backend() {
            self.retry_pending_cleanup(&client, false);
        }
    }

    fn delete_pending_blocks(&self, path: &str) -> bool {
        let blocked = self
            .open_paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .delete_pending_blocks(path);
        if !blocked {
            return false;
        }
        self.try_retry_pending_cleanup();
        self.open_paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .delete_pending_blocks(path)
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
        op: impl Fn(&dyn DriveBackend) -> std::result::Result<T, VfsError>,
    ) -> std::result::Result<T, VfsError> {
        self.run_op(op, false)
    }

    fn write_op<T>(
        &self,
        op: impl FnOnce(&dyn DriveBackend) -> std::result::Result<T, VfsError>,
    ) -> std::result::Result<T, VfsError> {
        self.run_op(op, true)
    }

    fn run_op<T>(
        &self,
        op: impl FnOnce(&dyn DriveBackend) -> std::result::Result<T, VfsError>,
        write: bool,
    ) -> std::result::Result<T, VfsError> {
        let snapshot = self.ensure_backend();
        if !snapshot.is_off() && !self.caller_allowed() {
            return Err(VfsError::ReadOnly);
        }
        match snapshot {
            BackendSnapshot::Off(off) => op(&off),
            BackendSnapshot::App(primary) => {
                let checked = match self.checkout_client(&primary) {
                    Checkout::Locked => {
                        let off = AppOffBackend { locked: true };
                        return op(&off);
                    }
                    Checkout::Client(checked) => checked,
                };
                if write || checked.pooled {
                    self.retry_pending_cleanup(&checked.client, !write);
                }
                let backend = checked.client.clone();
                let result = op(&backend);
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

fn to_path(file_name: &U16CStr) -> Result<String> {
    // Strict, never lossy: an unpaired surrogate in a
    // Win32 name would become U+FFFD, and two different
    // names could collide onto the same stored file.
    let text = file_name
        .to_string()
        .map_err(|_| fsp_error(VfsError::InvalidName))?;
    Ok(normalize_path(&text))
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

fn fill_info(info: &mut FileInfo, node: &Node, read_only: bool) {
    info.file_attributes = attributes(node, read_only);
    info.file_size = node.size;
    info.allocation_size = node.size.div_ceil(4096) * 4096;
    let filetime = unix_to_filetime(node.modified_unix);
    info.creation_time = filetime;
    info.last_access_time = filetime;
    info.last_write_time = filetime;
    info.change_time = filetime;
    info.index_number = node.ino;
}

fn set_dir_name(info: &mut DirInfo<255>, name: &str) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = std::ffi::OsStr::new(name).encode_wide().collect();
    info.set_name_raw(wide.as_slice())
}

fn delete_pending_error() -> FspError {
    // STATUS_DELETE_PENDING
    FspError::NTSTATUS(0xC000_0056u32 as i32)
}

fn fsp_error(err: VfsError) -> FspError {
    // The winfsp crate's IO mapping has no DirectoryNotEmpty
    // arm and falls back to STATUS_UNEXPECTED_IO_ERROR, so
    // report STATUS_DIRECTORY_NOT_EMPTY directly.
    if err == VfsError::DirectoryNotEmpty {
        return FspError::NTSTATUS(0xC000_0101u32 as i32);
    }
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
        let _serial = self.path_read();
        let path = to_path(file_name)?;
        if self
            .open_paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .delete_pending_blocks(&path)
        {
            return Err(delete_pending_error());
        }
        let node = self
            .read_op(|backend| backend.lookup(&path))
            .map_err(fsp_error)?;
        let sd = self.security_descriptor();
        if sd.is_empty() {
            return Err(fsp_error(VfsError::Io));
        }
        if let Some(buffer) = sd_buffer {
            if buffer.len() >= sd.len() && !sd.is_empty() {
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
        let _serial = self.path_read();
        let path = to_path(file_name)?;
        if self.delete_pending_blocks(&path) {
            return Err(delete_pending_error());
        }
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
        let _serial = self.path_read();
        let path = to_path(file_name)?;
        if self.delete_pending_blocks(&path) {
            return Err(delete_pending_error());
        }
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
        let own_pending = *context
            .delete_pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            || FspCleanupFlags::FspCleanupDelete.is_flagged(flags);
        let Ok(path) = context.path() else {
            self.open_paths
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .note_cleanup(&context.path);
            self.enqueue_ready_pending_deletes(None);
            return;
        };
        if !self.caller_gate().may_enqueue_cleanup() {
            // A denied caller must not act on the file, but
            // its handle is closing: record that so it does
            // not block a pending delete forever, and queue
            // the delete if this was the last handle.
            self.open_paths
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .note_cleanup(&context.path);
            self.enqueue_ready_pending_deletes(Some((&path, context.directory)));
            return;
        }
        // Decide under the read side so a racing rename
        // cannot move the file between the path snapshot and
        // the decision. Delete-on-close only runs at the
        // last handle's cleanup; earlier cleanups record it
        // pending and leave the staged file for the handles
        // still using it.
        let action = {
            let _serial = self.path_read();
            let action = self
                .open_paths
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .cleanup_action(
                    &path,
                    &context.path,
                    own_pending && path != "/",
                    context.directory,
                );
            if action == CleanupAction::Flush && !context.directory {
                if self.write_op(|backend| backend.flush(&path)).is_err() {
                    self.pending_cleanup
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .enqueue_flush(path.clone());
                }
            }
            action
        };
        if action != CleanupAction::Delete {
            self.enqueue_ready_pending_deletes(Some((&path, context.directory)));
            return;
        }
        // The pending record blocks opens and renames of the
        // path while the read side is dropped, so the path
        // is stable until the write side is held. Re-decide
        // there in case another handle appeared meanwhile.
        let _serial = self.path_write();
        let action = self
            .open_paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cleanup_action(&path, &context.path, true, context.directory);
        if action != CleanupAction::Delete {
            return;
        }
        match self.write_op(|backend| backend.remove(&path, context.directory)) {
            Ok(()) | Err(VfsError::NotFound) => {
                {
                    let mut open = self.open_paths.lock().unwrap_or_else(|e| e.into_inner());
                    open.detach_except(&path, Some(&context.path));
                    open.clear_delete_pending(&path);
                }
                // Removing the last child can make pending
                // parent (and grandparent) deletes ready;
                // queue every one, not just the first, or
                // the outer remove wedges on the inner.
                self.enqueue_ready_pending_deletes(None);
            }
            Err(_) => {
                // Keep the pending record: the path stays
                // blocked until the queued remove succeeds.
                self.pending_cleanup
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .enqueue_delete(path, context.directory);
            }
        }
    }

    fn flush(&self, context: Option<&Self::FileContext>, file_info: &mut FileInfo) -> Result<()> {
        let _serial = self.path_read();
        if let Some(context) = context {
            let path = context.path()?;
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
        let _serial = self.path_read();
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
        let _ = allocation_size;
        let _serial = self.path_read();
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
        let _serial = self.path_read();
        if !marker.is_none() {
            // Continuation page: entries are cached from the
            // first page, so re-check locked/caller now; a lock
            // or caller change since then must not leak names.
            // Fresh, not the throttled ensure_backend: a lock
            // inside its 2s window would otherwise still look
            // Ready here.
            let backend_off = self.ensure_backend_fresh().is_off();
            if !continuation_allowed(backend_off, self.caller_gate()) {
                return Err(fsp_error(VfsError::ReadOnly));
            }
        }
        if marker.is_none() {
            let pattern = match pattern {
                Some(pattern) => Some(
                    pattern
                        .to_string()
                        .map_err(|_| fsp_error(VfsError::InvalidName))?,
                ),
                None => None,
            };
            let matches = |name: &str| match &pattern {
                None => true,
                Some(pattern) => wildcard_match(pattern, name),
            };
            let path = context.path()?;
            let entries = self
                .read_op(|backend| backend.readdir(&path))
                .map_err(fsp_error)?;
            let lock = context.dir_buffer.acquire(true, None)?;
            if path != "/" {
                for name in [".", ".."].into_iter().filter(|name| matches(name)) {
                    let mut info = DirInfo::<255>::new();
                    info.file_info_mut().file_attributes = FILE_ATTRIBUTE_DIRECTORY;
                    set_dir_name(&mut info, name)?;
                    lock.write(&mut info)?;
                }
            }
            let mut seen = std::collections::HashSet::new();
            if path != "/" {
                seen.insert(fold_component("."));
                seen.insert(fold_component(".."));
            }
            for entry in entries.iter().filter(|entry| matches(&entry.name)) {
                if !seen.insert(fold_component(&entry.name)) {
                    continue;
                }
                let mut info = DirInfo::<255>::new();
                fill_info(info.file_info_mut(), entry, false);
                if set_dir_name(&mut info, &entry.name).is_err() {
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
        let from = to_path(file_name)?;
        let to = to_path(new_file_name)?;
        if self.delete_pending_blocks(&from) || self.delete_pending_blocks(&to) {
            return Err(delete_pending_error());
        }
        let _serial = self.path_write();
        {
            let open = self.open_paths.lock().unwrap_or_else(|e| e.into_inner());
            if open.delete_pending_blocks_rename(&from) || open.delete_pending_blocks(&to) {
                return Err(delete_pending_error());
            }
        }
        self.write_op(|backend| backend.rename(&from, &to, replace_if_exists))
            .map_err(fsp_error)?;
        // handle detached.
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
        let _serial = self.path_read();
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
        let _serial = self.path_read();
        let path = context.path()?;
        if delete_file && path == "/" {
            return Err(fsp_error(VfsError::InvalidName));
        }
        let backend_off = self.ensure_backend().is_off();
        if !self.caller_allowed() {
            return Err(fsp_error(VfsError::ReadOnly));
        }
        if delete_file {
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
        let _serial = self.path_read();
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
        let _serial = self.path_read();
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
        let _serial = self.path_read();
        let path = context.path()?;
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
        out_volume_info.set_volume_label("Tele Stash");
        // Used comes piggybacked on Hello (refreshed by
        // ensure_backend); locked/off or another caller sees 0.
        let used = match self.ensure_backend() {
            BackendSnapshot::App(client) if self.caller_allowed() => client.used_bytes(),
            _ => 0,
        };
        out_volume_info.total_size = volume_capacity(used);
        out_volume_info.free_size = volume_free(used);
        Ok(())
    }
}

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
    params.persistent_acls(false);
    params.case_sensitive_search(false);
    params.case_preserved_names(true);
    let mut host =
        winfsp::host::FileSystemHost::new(params, WinFs::new_with_owner(owner_pin, owner_persist))?;
    host.mount(mount_point)?;
    host.start()?;
    Ok(host)
}
