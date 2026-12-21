use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use td_core::activity::{
    date_of, days_in_month, heat_level, month_activity, storage_stats, totals_by_device,
    ActivityFilter, LogEntry, LogKind, StorageStats,
};
use td_core::crypto::{open_with_master_key, seal_with_master_key};
use td_core::crypto::{
    unwrap_file_key, unwrap_master_key, wrap_file_key, wrap_master_key, FileKey, KdfParams,
    MasterKey, WrappedKey,
};
use td_core::devices::{
    Decision, DenyReason, DeviceAction, DeviceRecord, DeviceRegistry, DeviceState,
};
use td_core::index::{
    choose_latest_valid_snapshot_from_refs, extract_snapshot_descriptor, make_caption,
    make_snapshot_with_checkpoint, name_key, names_collide, open_journal_batch, parse_caption,
    read_snapshot, rebuild_from_captions, seal_journal_batch, validate_name, DeviceId, DriveId,
    DriveIndex, FileEntry, FileId, FolderEntry, FolderId, JournalEnvelope, JournalRecord,
    PartCaption, ScannedCaption, Snapshot, MAX_SNAPSHOT_SCAN_BYTES, MAX_SNAPSHOT_VERSION,
    ROOT_FOLDER_ID,
};
use td_core::parts::{split_and_encrypt_streaming, PartMeta, PartSinkEvent, DEFAULT_PART_SIZE};
use td_core::queue::UploadQueue;
use td_core::recovery::{normalize_code, RecoveryCodeSet, RecoveryEntry};
use td_core::versions::{check_duplicate, DuplicateDecision, FileVersion, VersionStore};

pub const RECORD_CAPTION_PREFIX: &str = "TDREC1:";
const SESSION_TTL_SECS: i64 = 30 * 24 * 3600;
const SESSION_WRAP_KEY_FILE: &str = "session-wrap-key.bin";
const DESCRIPTOR_MAGIC: &[u8; 8] = b"TDVAULT1";
pub fn local_tz_offset_secs(unix: i64) -> i64 {
    use chrono::TimeZone;
    chrono::Local
        .timestamp_opt(unix, 0)
        .single()
        .map(|dt| i64::from(dt.offset().local_minus_utc()))
        .unwrap_or(0)
}

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("{0}")]
    Core(#[from] td_core::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Transport(String),
    #[error("{0}")]
    State(String),
    #[error("{0}")]
    AlreadyExists(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    InvalidName(String),
    #[error("{0}")]
    Locked(String),
    #[error("{0}")]
    Duplicate(String),
    #[error("{0}")]
    Unchanged(String),
}

impl EngineError {
    /// Stable, secret-free code for the problem report.
    /// The free-text message cannot go in the report: the
    /// sanitizer redacts everything after words like
    /// "code" or "phone", which left reports unreadable
    /// ("submit-error setup: [redacted] [redacted] is
    /// [redacted]"). The variant plus io kind is safe and
    /// still tells apart the failure classes.
    pub fn diag_code(&self) -> String {
        match self {
            EngineError::Core(e) => format!("core-{}", core_diag_code(e)),
            EngineError::Io(e) => format!("io-{:?}", e.kind()).to_lowercase(),
            EngineError::Transport(_) => "transport".into(),
            EngineError::State(_) => "state".into(),
            EngineError::AlreadyExists(_) => "already-exists".into(),
            EngineError::NotFound(_) => "not-found".into(),
            EngineError::InvalidName(_) => "invalid-name".into(),
            EngineError::Locked(_) => "locked".into(),
            EngineError::Duplicate(_) => "duplicate".into(),
            EngineError::Unchanged(_) => "unchanged".into(),
        }
    }
}

fn core_diag_code(e: &td_core::Error) -> &'static str {
    match e {
        td_core::Error::Io(_) => "io",
        td_core::Error::Decrypt => "decrypt",
        td_core::Error::PartChecksum { .. } => "part-checksum",
        td_core::Error::FileChecksum => "file-checksum",
        td_core::Error::MissingPart { .. } => "missing-part",
        td_core::Error::DuplicatePart { .. } => "duplicate-part",
        td_core::Error::PartLength { .. } => "part-length",
        td_core::Error::Malformed(_) => "malformed",
        td_core::Error::RecoveryCodeNotFound => "recovery-not-found",
        td_core::Error::RecoveryCodeUsed => "recovery-used",
        td_core::Error::RecoveryDeleteNeedsConfirm => "recovery-delete-confirm",
        td_core::Error::Kdf => "kdf",
        td_core::Error::Random => "random",
        td_core::Error::CaptionTooLong { .. } => "caption-too-long",
        td_core::Error::SnapshotCorrupt => "snapshot-corrupt",
        td_core::Error::SnapshotChainMismatch => "snapshot-chain",
    }
}

pub type Result<T> = std::result::Result<T, EngineError>;

type SyncFileLookup = HashMap<(FolderId, String), (FileId, [u8; 32], u64, bool)>;
type SyncNameLookup = std::collections::HashSet<(FolderId, String)>;
type SyncFolderLookup = HashMap<(FolderId, String), FolderId>;

fn state_err(msg: &str) -> EngineError {
    EngineError::State(msg.to_string())
}

fn hash_file(path: &Path) -> Result<([u8; 32], u64)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut len = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        len = len.saturating_add(n as u64);
    }
    Ok((*hasher.finalize().as_bytes(), len))
}

fn open_regular_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: junction/symlink
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT
        if meta.file_attributes() & 0x400 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Symlinks/junctions are not synced",
            ));
        }
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "This is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(file)
}

struct SyncDir {
    #[cfg(any(unix, windows))]
    handle: std::fs::File,
    #[cfg(not(unix))]
    path: PathBuf,
}

fn sync_name_ok(name: &std::ffi::OsStr) -> bool {
    #[cfg(unix)]
    use std::os::unix::ffi::OsStrExt as _;
    #[cfg(not(unix))]
    let bytes: Vec<u8> = name.to_string_lossy().into_owned().into_bytes();
    #[cfg(unix)]
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." {
        return false;
    }
    if bytes.contains(&b'/') || bytes.contains(&0) {
        return false;
    }
    #[cfg(windows)]
    if bytes.contains(&b'\\') || bytes.contains(&b':') {
        return false;
    }
    true
}

impl SyncDir {
    fn open_root(path: &Path) -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            let handle = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
                .open(path)?;
            if !handle.metadata()?.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "The sync folder is not a folder",
                ));
            }
            Ok(Self { handle })
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            let handle = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(0x0200_0000)
                .open(path)?;
            if !handle.metadata()?.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "The sync folder is not a folder",
                ));
            }
            Ok(Self {
                handle,
                path: path.to_path_buf(),
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            if !std::fs::metadata(path)?.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "The sync folder is not a folder",
                ));
            }
            Ok(Self {
                path: path.to_path_buf(),
            })
        }
    }

    fn entries(&self) -> std::io::Result<Vec<(std::ffi::OsString, bool)>> {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            use std::os::unix::io::AsRawFd as _;
            let dup = unsafe { libc::fcntl(self.handle.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
            if dup < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let dir = unsafe { libc::fdopendir(dup) };
            if dir.is_null() {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(dup) };
                return Err(err);
            }
            let mut entries: Vec<(std::ffi::OsString, bool)> = Vec::new();
            let mut read_err: Option<std::io::Error> = None;
            loop {
                #[cfg(target_os = "linux")]
                unsafe {
                    *libc::__errno_location() = 0;
                }
                #[cfg(any(target_os = "macos", target_os = "freebsd"))]
                unsafe {
                    *libc::__error() = 0;
                }
                let entry = unsafe { libc::readdir(dir) };
                if entry.is_null() {
                    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
                    {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error().is_some_and(|code| code != 0) {
                            read_err = Some(err);
                        }
                    }
                    break;
                }
                let name_bytes =
                    unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes() };
                if name_bytes == b"." || name_bytes == b".." {
                    continue;
                }
                let kind = unsafe { (*entry).d_type };
                let is_dir = if kind == libc::DT_DIR {
                    true
                } else if kind == libc::DT_REG {
                    false
                } else if kind == libc::DT_UNKNOWN {
                    let cname = match std::ffi::CString::new(name_bytes) {
                        Ok(cname) => cname,
                        Err(_) => continue,
                    };
                    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
                    let ok = unsafe {
                        libc::fstatat(
                            self.handle.as_raw_fd(),
                            cname.as_ptr(),
                            &mut stat,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    };
                    if ok != 0 {
                        continue;
                    }
                    if stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
                        true
                    } else if stat.st_mode & libc::S_IFMT == libc::S_IFREG {
                        false
                    } else {
                        continue;
                    }
                } else {
                    continue;
                };
                entries.push((std::ffi::OsString::from_vec(name_bytes.to_vec()), is_dir));
            }
            unsafe { libc::closedir(dir) };
            if let Some(err) = read_err {
                return Err(err);
            }
            entries.sort();
            Ok(entries)
        }
        #[cfg(not(unix))]
        {
            let mut entries: Vec<(std::ffi::OsString, bool)> = Vec::new();
            for entry in std::fs::read_dir(&self.path)? {
                let entry = entry?;
                if let Ok(kind) = entry.file_type() {
                    if !kind.is_symlink() && (kind.is_file() || kind.is_dir()) {
                        entries.push((entry.file_name(), kind.is_dir()));
                    }
                }
            }
            entries.sort();
            Ok(entries)
        }
    }

    fn open_child(&self, name: &std::ffi::OsStr) -> std::io::Result<Self> {
        if !sync_name_ok(name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Invalid subfolder name",
            ));
        }
        #[cfg(unix)]
        {
            let handle = self.open_at(name, true)?;
            Ok(Self { handle })
        }
        #[cfg(windows)]
        {
            let handle = self.open_relative(name, true)?;
            Ok(Self {
                handle,
                path: self.path.join(name),
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let path = self.path.join(name);
            let meta = std::fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "The subfolder changed",
                ));
            }
            Ok(Self { path })
        }
    }

    fn open_file(&self, name: &std::ffi::OsStr) -> std::io::Result<std::fs::File> {
        if !sync_name_ok(name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Invalid file name",
            ));
        }
        #[cfg(unix)]
        {
            self.open_at(name, false)
        }
        #[cfg(windows)]
        {
            self.open_relative(name, false)
        }
        #[cfg(not(any(unix, windows)))]
        {
            open_regular_nofollow(&self.path.join(name))
        }
    }

    #[cfg(unix)]
    fn open_at(&self, name: &std::ffi::OsStr, dir: bool) -> std::io::Result<std::fs::File> {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::io::{AsRawFd as _, FromRawFd as _};
        let cname = std::ffi::CString::new(name.as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "The name contains NUL")
        })?;
        let flags = libc::O_RDONLY
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | if dir {
                libc::O_DIRECTORY
            } else {
                libc::O_NONBLOCK
            };
        let fd = unsafe { libc::openat(self.handle.as_raw_fd(), cname.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        let meta = file.metadata()?;
        if dir != meta.is_dir() || (!dir && !meta.is_file()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "The sync entry changed",
            ));
        }
        Ok(file)
    }

    #[cfg(windows)]
    fn open_relative(&self, name: &std::ffi::OsStr, dir: bool) -> std::io::Result<std::fs::File> {
        use std::os::windows::ffi::OsStrExt as _;
        use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _};

        #[repr(C)]
        struct UnicodeString {
            length: u16,
            maximum_length: u16,
            buffer: *mut u16,
        }
        #[repr(C)]
        struct ObjectAttributes {
            length: u32,
            root_directory: *mut std::ffi::c_void,
            object_name: *mut UnicodeString,
            attributes: u32,
            security_descriptor: *mut std::ffi::c_void,
            security_quality_of_service: *mut std::ffi::c_void,
        }
        #[repr(C)]
        struct IoStatusBlock {
            status: isize,
            information: usize,
        }
        #[link(name = "ntdll")]
        extern "system" {
            fn NtCreateFile(
                file_handle: *mut *mut std::ffi::c_void,
                desired_access: u32,
                object_attributes: *mut ObjectAttributes,
                io_status_block: *mut IoStatusBlock,
                allocation_size: *mut i64,
                file_attributes: u32,
                share_access: u32,
                create_disposition: u32,
                create_options: u32,
                ea_buffer: *mut std::ffi::c_void,
                ea_length: u32,
            ) -> i32;
            fn RtlNtStatusToDosError(status: i32) -> u32;
        }
        let mut wide: Vec<u16> = name.encode_wide().collect();
        let byte_len = u16::try_from(wide.len().saturating_mul(2)).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "The name is too long")
        })?;
        let mut unicode = UnicodeString {
            length: byte_len,
            maximum_length: byte_len,
            buffer: wide.as_mut_ptr(),
        };
        let mut attrs = ObjectAttributes {
            length: std::mem::size_of::<ObjectAttributes>() as u32,
            root_directory: self.handle.as_raw_handle(),
            object_name: &mut unicode,
            // OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE
            attributes: 0x40 | 0x1000,
            security_descriptor: std::ptr::null_mut(),
            security_quality_of_service: std::ptr::null_mut(),
        };
        let mut io_status = IoStatusBlock {
            status: 0,
            information: 0,
        };
        let mut raw: *mut std::ffi::c_void = std::ptr::null_mut();
        // FILE_READ_DATA/FILE_LIST_DIRECTORY (0x1) |
        // FILE_READ_ATTRIBUTES (0x80) | SYNCHRONIZE.
        let desired_access = 0x1 | 0x80 | 0x0010_0000;
        let share_access = 0x1 | 0x2 | 0x4;
        let create_options = if dir { 0x1 } else { 0x40 } | 0x20;
        let status = unsafe {
            NtCreateFile(
                &mut raw,
                desired_access,
                &mut attrs,
                &mut io_status,
                std::ptr::null_mut(),
                0,
                share_access,
                1,
                create_options,
                std::ptr::null_mut(),
                0,
            )
        };
        if status < 0 {
            let dos = unsafe { RtlNtStatusToDosError(status) };
            return Err(std::io::Error::from_raw_os_error(dos as i32));
        }
        let file = unsafe { std::fs::File::from_raw_handle(raw) };
        let meta = file.metadata()?;
        use std::os::windows::fs::MetadataExt as _;
        if meta.file_attributes() & 0x400 != 0 || dir != meta.is_dir() || (!dir && !meta.is_file())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "The sync entry changed",
            ));
        }
        Ok(file)
    }
}

enum SyncDirSource {
    Open(Arc<SyncDir>),
    Child(Arc<SyncDir>, std::ffi::OsString),
}

impl SyncDirSource {
    fn resolve(self) -> std::io::Result<Arc<SyncDir>> {
        match self {
            Self::Open(dir) => Ok(dir),
            Self::Child(parent, name) => Ok(Arc::new(parent.open_child(&name)?)),
        }
    }
}

struct PositionalReader {
    file: std::fs::File,
    offset: u64,
}

impl std::io::Read for PositionalReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        #[cfg(unix)]
        let n = {
            use std::os::unix::fs::FileExt as _;
            self.file.read_at(buf, self.offset)?
        };
        #[cfg(windows)]
        let n = {
            use std::os::windows::fs::FileExt as _;
            self.file.seek_read(buf, self.offset)?
        };
        #[cfg(not(any(unix, windows)))]
        let n = {
            use std::io::{Read as _, Seek as _};
            let mut file = &self.file;
            file.seek(std::io::SeekFrom::Start(self.offset))?;
            file.read(buf)?
        };
        self.offset = self.offset.saturating_add(n as u64);
        Ok(n)
    }
}

fn hash_reader(file: std::fs::File) -> Result<([u8; 32], u64)> {
    let mut reader = PositionalReader { file, offset: 0 };
    let mut hasher = blake3::Hasher::new();
    let mut len = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        len = len.saturating_add(n as u64);
    }
    Ok((*hasher.finalize().as_bytes(), len))
}

fn file_matches_hash(path: &Path, manifest: &td_core::parts::Manifest) -> bool {
    match hash_file(path) {
        Ok((hash, len)) => hash == manifest.plaintext_blake3 && len == manifest.total_plaintext_len,
        Err(_) => false,
    }
}

/// Cache reader pins and pending deletions share one lock: with
/// separate locks a pin could land between the pinned check and
/// the delete (or between the last release and the pending check),
/// deleting a file a reader was about to use or leaking the
/// pending deletion forever.
#[derive(Default)]
struct CachePinState {
    counts: HashMap<PathBuf, usize>,
    delete_pending: std::collections::HashSet<PathBuf>,
}

enum CacheDeleteOutcome {
    Deleted,
    Missing,
    Pinned,
    Failed(std::io::Error),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct VerifiedCacheFile {
    len: u64,
    modified: Option<std::time::SystemTime>,
    changed: i128,
    created: i128,
    identity: u128,
    hash: [u8; 32],
}

impl VerifiedCacheFile {
    fn same_stamp(&self, other: &Self) -> bool {
        self.identity != 0
            && self.changed != 0
            && self.len == other.len
            && self.modified == other.modified
            && self.changed == other.changed
            && self.identity == other.identity
            && (self.created == 0 || other.created == 0 || self.created == other.created)
    }
}

fn cache_stamp(path: &Path) -> Option<VerifiedCacheFile> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    let (identity, changed, created) = {
        use std::os::unix::fs::MetadataExt;
        let identity = ((meta.dev() as u128) << 64) | meta.ino() as u128;
        let changed = meta.ctime() as i128 * 1_000_000_000 + meta.ctime_nsec() as i128;
        let created = meta
            .created()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i128)
            .unwrap_or(0);
        (identity, changed, created)
    };
    #[cfg(windows)]
    let (identity, changed, created) = {
        // ChangeTime/CreationTime GetFileInformationByHandleEx
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FileBasicInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
            BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO,
        };
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let mut basic: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
        let (identity, changed, created) = match std::fs::File::open(path) {
            Ok(file) => {
                let handle = file.as_raw_handle() as _;
                let identity = if unsafe { GetFileInformationByHandle(handle, &mut info) } != 0 {
                    let index = ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64;
                    ((info.dwVolumeSerialNumber as u128) << 64) | index as u128
                } else {
                    0
                };
                let (changed, created) = if unsafe {
                    GetFileInformationByHandleEx(
                        handle,
                        FileBasicInfo,
                        &mut basic as *mut FILE_BASIC_INFO as *mut core::ffi::c_void,
                        std::mem::size_of::<FILE_BASIC_INFO>() as u32,
                    )
                } != 0
                {
                    (basic.ChangeTime as i128, basic.CreationTime as i128)
                } else {
                    (0, 0)
                };
                (identity, changed, created)
            }
            Err(_) => (0, 0, 0),
        };
        (identity, changed, created)
    };
    #[cfg(not(any(unix, windows)))]
    let (identity, changed, created) = (0u128, 0i128, 0i128);
    Some(VerifiedCacheFile {
        len: meta.len(),
        modified: meta.modified().ok(),
        changed,
        created,
        identity,
        hash: [0u8; 32],
    })
}

pub fn sync_dir(path: &Path) -> std::io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    sync_dir_inner(path)
}

#[cfg(unix)]
fn sync_dir_inner(path: &Path) -> std::io::Result<()> {
    std::fs::File::open(path)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir_inner(path: &Path) -> std::io::Result<()> {
    let _ = path;
    Ok(())
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_inner(path, bytes)
}

fn read_capped(path: &Path, cap: u64) -> std::io::Result<Option<Vec<u8>>> {
    let file = match open_regular_nofollow(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "The state file is larger than the limit",
        ));
    }
    Ok(Some(bytes))
}

const MAX_SETTINGS_FILE_BYTES: u64 = 64 * 1024;
const MAX_STATE_COMMIT_BYTES: u64 = 64 * 1024;
const MAX_SNAPSHOT_HEAD_BYTES: u64 = 1024 * 1024;
const MAX_DEVICES_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PENDING_FILE_BYTES: u64 = td_core::queue::MAX_QUEUE_FILE_BYTES;

fn read_capped_text(path: &Path, cap: u64) -> Option<String> {
    let bytes = read_capped(path, cap).ok()??;
    String::from_utf8(bytes).ok()
}

struct CappedWriter<W: std::io::Write> {
    inner: W,
    remaining: u64,
}

impl<W: std::io::Write> std::io::Write for CappedWriter<W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.len() as u64 > self.remaining {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "A download part is larger than expected",
            ));
        }
        let written = self.inner.write(data)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn hash_file_hex(path: &Path) -> Option<String> {
    let mut file = open_regular_nofollow(path).ok()?;
    if file.metadata().ok()?.len() > MAX_PENDING_FILE_BYTES {
        return None;
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64)?;
        if total > MAX_PENDING_FILE_BYTES {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex(hasher.finalize().as_bytes()))
}

#[cfg_attr(not(windows), allow(dead_code))]
#[cfg(any(windows, test))]
pub(crate) fn is_valid_sid_string(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() < 3 || parts.len() > 17 {
        return false;
    }
    let number = |part: &str, max: u64| {
        !part.is_empty()
            && (part.len() == 1 || !part.starts_with('0'))
            && part.bytes().all(|b| b.is_ascii_digit())
            && part.parse::<u64>().is_ok_and(|value| value <= max)
    };
    parts[0] == "1"
        && number(parts[1], (1 << 48) - 1)
        && parts[2..].iter().all(|part| number(part, u32::MAX as u64))
}

#[cfg(windows)]
pub fn current_user_sid_string() -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut std::ffi::c_void,
            needed,
            &mut needed,
        );
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        let user = std::ptr::read_unaligned(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_text: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid_text) == 0 || sid_text.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *sid_text.add(len) != 0 {
            len += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(sid_text, len));
        LocalFree(sid_text as _);
        if is_valid_sid_string(&text) {
            Some(text)
        } else {
            None
        }
    }
}

#[cfg(windows)]
pub(crate) fn create_private_file_windows(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{LocalFree, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_SHARE_DELETE,
    };
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let sid = current_user_sid_string().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Could not get the current user SID",
        )
    })?;
    let sddl: Vec<u16> = format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})\0")
        .encode_utf16()
        .collect();
    unsafe {
        let mut descriptor: *mut std::ffi::c_void = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let handle = CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_SHARE_DELETE,
            &mut attrs,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        );
        let err = std::io::Error::last_os_error();
        LocalFree(descriptor as _);
        if handle == INVALID_HANDLE_VALUE {
            return Err(err);
        }
        Ok(std::fs::File::from_raw_handle(handle as _))
    }
}

pub fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(windows)]
    {
        create_private_file_windows(path)
    }
    #[cfg(not(windows))]
    {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
            options.custom_flags(libc::O_NOFOLLOW);
        }
        options.open(path)
    }
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(state_err("The secret folder is not a real folder"));
        }
    }
    std::fs::create_dir_all(path)?;
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(state_err("The secret folder is not a real folder"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(path)?;
        dir.set_permissions(std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn create_spool_dir(root: &Path) -> Result<PathBuf> {
    ensure_private_dir(root)?;
    for _ in 0..16 {
        let mut suffix = [0u8; 12];
        if getrandom::fill(&mut suffix).is_err() {
            return Err(state_err("Could not create a name for the spool folder"));
        }
        let dir = root.join(hex(&suffix));
        match std::fs::create_dir(&dir) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
                }
                sync_dir(root)?;
                return Ok(dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(state_err("Could not create the spool folder"))
}

fn write_atomic_inner(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut last_error = None;
    for _ in 0..16 {
        let mut suffix = [0u8; 12];
        if getrandom::fill(&mut suffix).is_err() {
            return Err(state_err("Could not create a name for the temporary file"));
        }
        let tmp = path.with_extension(format!(
            "{}.tmp-{}",
            path.extension().and_then(|e| e.to_str()).unwrap_or(""),
            hex(&suffix)
        ));
        let created = create_private_file(&tmp);
        let mut file = match created {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_error = Some(e);
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let result = (|| -> Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, path)?;
            if let Some(parent) = path.parent() {
                sync_dir(parent)?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        return result;
    }
    Err(last_error
        .map(EngineError::from)
        .unwrap_or_else(|| state_err("Could not create the temporary file")))
}

pub fn passphrase_strong_enough(passphrase: &str) -> bool {
    let leet: String = passphrase
        .to_lowercase()
        .chars()
        .map(|c| match c {
            '@' | '4' => 'a',
            '0' => 'o',
            '1' | '!' => 'i',
            '3' => 'e',
            '5' | '$' => 's',
            '7' => 't',
            c => c,
        })
        .collect();
    for weak in [
        "password",
        "123456",
        "qwerty",
        "letmein",
        "telegram",
        "telestash",
        "iloveyou",
        "correcthorsebatterystaple",
        "thequickbrownfox",
    ] {
        let compact: String = leet.chars().filter(|c| c.is_alphanumeric()).collect();
        if compact.contains(weak) {
            return false;
        }
    }
    let words: Vec<String> = passphrase
        .split_whitespace()
        .map(|w| {
            w.trim_matches(|c: char| !c.is_alphanumeric())
                .trim_end_matches(|c: char| c.is_ascii_digit())
                .to_lowercase()
        })
        .filter(|w| !w.is_empty())
        .collect();
    let counted: Vec<&String> = words
        .iter()
        .filter(|w| {
            let distinct_chars: std::collections::BTreeSet<char> = w.chars().collect();
            w.chars().count() >= 3
                && w.chars().any(|c| c.is_alphabetic())
                && distinct_chars.len() >= 3
        })
        .collect();
    let distinct: std::collections::BTreeSet<&String> = counted.iter().copied().collect();
    const SEQS: &[&[&str]] = &[
        &[
            "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
            "eleven", "twelve",
        ],
        &[
            "january",
            "february",
            "march",
            "april",
            "may",
            "june",
            "july",
            "august",
            "september",
            "october",
            "november",
            "december",
        ],
        &[
            "monday",
            "tuesday",
            "wednesday",
            "thursday",
            "friday",
            "saturday",
            "sunday",
        ],
        &[
            "red", "orange", "yellow", "green", "blue", "purple", "pink", "black", "white",
        ],
        &[
            "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
            "juliet", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo",
            "sierra", "tango", "uniform", "victor", "whiskey", "xray", "yankee", "zulu",
        ],
    ];
    for seq in SEQS {
        if words.iter().filter(|w| seq.contains(&w.as_str())).count() >= 3 {
            return false;
        }
    }
    let joined: String = words.concat();
    for row in [
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
        "abcdefghijklmnopqrstuvwxyz",
    ] {
        for window in row.as_bytes().windows(5) {
            if joined.contains(std::str::from_utf8(window).unwrap()) {
                return false;
            }
        }
        let reversed: String = row.chars().rev().collect();
        for window in reversed.as_bytes().windows(5) {
            if joined.contains(std::str::from_utf8(window).unwrap()) {
                return false;
            }
        }
    }
    if words.len() >= 5 && distinct.len() >= 5 && passphrase.chars().count() >= 25 {
        return true;
    }
    if words.len() <= 1 {
        let chars: Vec<char> = passphrase.chars().collect();
        if chars.len() < 20 {
            return false;
        }
        for period in 1..=chars.len() / 2 {
            if chars
                .iter()
                .enumerate()
                .all(|(i, c)| *c == chars[i % period])
            {
                return false;
            }
        }
        let lower: Vec<char> = passphrase.to_lowercase().chars().collect();
        let mut run = 1usize;
        for pair in lower.windows(2) {
            if (pair[1] as u32) == (pair[0] as u32) + 1
                && pair[0].is_ascii_alphanumeric()
                && pair[1].is_ascii_alphanumeric()
            {
                run += 1;
                if run >= 6 {
                    return false;
                }
            } else {
                run = 1;
            }
        }
        let classes = [
            chars.iter().any(|c| c.is_lowercase()),
            chars.iter().any(|c| c.is_uppercase()),
            chars.iter().any(|c| c.is_ascii_digit()),
            chars.iter().any(|c| !c.is_alphanumeric()),
        ]
        .iter()
        .filter(|p| **p)
        .count();
        let distinct_chars: std::collections::BTreeSet<char> = chars.iter().copied().collect();
        return classes >= 3 && distinct_chars.len() >= 10;
    }
    false
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelRef {
    pub id: i64,
    pub title: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginStep {
    Authorized {
        name: String,
    },
    /// The login attempt was dropped (the account's 2FA state
    /// changed mid-login); sign-in restarts at the phone step.
    NeedsLogin,
    NeedsCode,
    NeedsPassword {
        hint: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminPreset {
    PostOnly,
    Full,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminRef {
    pub user_id: i64,
    pub name: String,
    pub username: Option<String>,
    pub creator: bool,
    pub can_post: bool,
    pub can_delete: bool,
    pub can_add_admins: bool,
}

#[derive(Clone, Debug)]
pub struct ScannedMessage {
    pub message_id: i64,
    pub date_unix: i64,
    pub caption: String,
    pub document: Option<Vec<u8>>,
}

pub const DEFAULT_CHANNEL_NAME: &str = "Tele Stash Cloud";
pub const CHANNEL_LOGO_PNG: &[u8] = include_bytes!("../../../../assets/logo.png");

pub trait ChannelTransport {
    fn is_authorized(&mut self) -> Result<bool>;
    fn request_code(&mut self, phone: &str) -> Result<LoginStep>;
    fn submit_code(&mut self, code: &str) -> Result<LoginStep>;
    fn submit_password(&mut self, password: &str) -> Result<LoginStep>;
    fn sign_out(&mut self) -> Result<()> {
        Ok(())
    }
    fn shutdown(&mut self) -> Result<()> {
        Ok(())
    }
    fn create_private_channel(&mut self, title: &str) -> Result<ChannelRef>;
    fn list_channels(&mut self) -> Result<Vec<ChannelRef>>;
    fn set_channel_photo(&mut self, _channel_id: i64, _photo_png: &[u8]) -> Result<()> {
        Err(state_err(
            "Setting the channel photo is not supported by this transport",
        ))
    }
    fn delete_channel(&mut self, _channel_id: i64) -> Result<()> {
        Err(state_err(
            "Deleting the channel is not supported by this transport",
        ))
    }
    fn upload_part(
        &mut self,
        channel_id: i64,
        opaque_name: &str,
        bytes: &[u8],
        caption: &str,
    ) -> Result<i64>;
    fn upload_part_file(
        &mut self,
        channel_id: i64,
        opaque_name: &str,
        path: &Path,
        caption: &str,
    ) -> Result<i64>;
    fn download_part(&mut self, channel_id: i64, message_id: i64) -> Result<Vec<u8>>;
    fn download_part_to_writer(
        &mut self,
        channel_id: i64,
        message_id: i64,
        writer: &mut dyn std::io::Write,
    ) -> Result<u64>;
    fn post_record(&mut self, channel_id: i64, kind: &str, bytes: &[u8]) -> Result<i64>;
    fn scan_channel(&mut self, channel_id: i64) -> Result<Vec<ScannedMessage>>;
    fn list_admins(&mut self, _channel_id: i64) -> Result<Vec<AdminRef>> {
        Err(state_err(
            "Listing admins is not supported by this transport",
        ))
    }
    fn add_admin(&mut self, _channel_id: i64, _username: &str, _preset: AdminPreset) -> Result<()> {
        Err(state_err(
            "Adding an admin is not supported by this transport",
        ))
    }
    fn self_user_id(&mut self) -> Result<Option<i64>> {
        Ok(None)
    }
    fn delete_messages(&mut self, _channel_id: i64, _message_ids: &[i64]) -> Result<usize> {
        Err(state_err(
            "Deleting messages is not supported by this transport",
        ))
    }
}

pub trait SessionStore: Send {
    fn save(&mut self, target: &str, secret: &str) -> Result<()>;
    fn load(&mut self, target: &str) -> Result<Option<String>>;
    fn clear(&mut self, target: &str) -> Result<()>;
}

#[derive(Default)]
pub struct MemorySessionStore {
    secrets: std::collections::HashMap<String, zeroize::Zeroizing<String>>,
}

impl SessionStore for MemorySessionStore {
    fn save(&mut self, target: &str, secret: &str) -> Result<()> {
        self.secrets.insert(
            target.to_string(),
            zeroize::Zeroizing::new(secret.to_string()),
        );
        Ok(())
    }
    fn load(&mut self, target: &str) -> Result<Option<String>> {
        Ok(self.secrets.get(target).map(|s| s.to_string()))
    }
    fn clear(&mut self, target: &str) -> Result<()> {
        self.secrets.remove(target);
        Ok(())
    }
}

/// Mac Keychain, Linux Secret Service.
pub struct KeyringSessionStore;

impl KeyringSessionStore {
    fn entry(target: &str) -> Result<keyring::Entry> {
        keyring::Entry::new("telegram-drive", target)
            .map_err(|e| EngineError::State(format!("keyring: {e}")))
    }
}

impl SessionStore for KeyringSessionStore {
    fn save(&mut self, target: &str, secret: &str) -> Result<()> {
        Self::entry(target)?
            .set_password(secret)
            .map_err(|e| EngineError::State(format!("keyring: {e}")))
    }
    fn load(&mut self, target: &str) -> Result<Option<String>> {
        match Self::entry(target)?.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(EngineError::State(format!("keyring: {e}"))),
        }
    }
    fn clear(&mut self, target: &str) -> Result<()> {
        match Self::entry(target)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(EngineError::State(format!("keyring: {e}"))),
        }
    }
}

pub struct UnavailableTransport {
    pub reason: String,
}

impl ChannelTransport for UnavailableTransport {
    fn is_authorized(&mut self) -> Result<bool> {
        Ok(false)
    }
    fn request_code(&mut self, _phone: &str) -> Result<LoginStep> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn submit_code(&mut self, _code: &str) -> Result<LoginStep> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn submit_password(&mut self, _password: &str) -> Result<LoginStep> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn create_private_channel(&mut self, _title: &str) -> Result<ChannelRef> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn list_channels(&mut self) -> Result<Vec<ChannelRef>> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn set_channel_photo(&mut self, _c: i64, _photo_png: &[u8]) -> Result<()> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn delete_channel(&mut self, _c: i64) -> Result<()> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn upload_part(&mut self, _c: i64, _n: &str, _b: &[u8], _cap: &str) -> Result<i64> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn download_part(&mut self, _c: i64, _m: i64) -> Result<Vec<u8>> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn upload_part_file(&mut self, _c: i64, _n: &str, _p: &Path, _cap: &str) -> Result<i64> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn download_part_to_writer(
        &mut self,
        _c: i64,
        _m: i64,
        _w: &mut dyn std::io::Write,
    ) -> Result<u64> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn post_record(&mut self, _c: i64, _k: &str, _b: &[u8]) -> Result<i64> {
        Err(EngineError::Transport(self.reason.clone()))
    }
    fn scan_channel(&mut self, _c: i64) -> Result<Vec<ScannedMessage>> {
        Err(EngineError::Transport(self.reason.clone()))
    }
}

const MAX_CACHE_LIMIT_MB: u64 = 1_048_576; // 1 TiB
const MAX_LOCK_TIMEOUT_MIN: u64 = 1_440;
const MAX_SPEED_LIMIT_KIB_PER_SEC: u64 = 10_000_000;

fn encode_sync_folder(path: &str) -> String {
    let mut out = String::new();
    for ch in path.chars() {
        if ch == '%' || ch == ' ' || (ch as u32) < 0x20 || ch as u32 == 0x7f {
            for byte in ch.to_string().bytes() {
                out.push_str(&format!("%{byte:02X}"));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn decode_sync_folder(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub dark: bool,
    pub drive_enabled: bool,
    pub autostart: bool,
    pub drive_letter: char,
    pub cache_limit_mb: u64,
    pub lock_timeout_min: u64,
    pub upload_limit_kib_per_sec: Option<u64>,
    pub download_limit_kib_per_sec: Option<u64>,
    pub sync_folder: Option<String>,
    pub sync_enabled: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            dark: true,
            drive_enabled: true,
            autostart: true,
            drive_letter: 'T',
            cache_limit_mb: 512,
            lock_timeout_min: 0,
            upload_limit_kib_per_sec: None,
            download_limit_kib_per_sec: None,
            sync_folder: None,
            sync_enabled: false,
        }
    }
}

impl Settings {
    pub fn encode(&self) -> String {
        format!(
            "dark={}\ndrive_enabled={}\nautostart={}\ndrive_letter={}\ncache_limit_mb={}\nlock_timeout_min={}\nupload_limit_kib_per_sec={}\ndownload_limit_kib_per_sec={}\nupload_limit_kbps={}\ndownload_limit_kbps={}\nsync_folder={}\nsync_folder_escaped={}\nsync_enabled={}\n",
            self.dark,
            self.drive_enabled,
            self.autostart,
            self.drive_letter,
            self.cache_limit_mb,
            self.lock_timeout_min,
            self.upload_limit_kib_per_sec
                .map(|v| v.to_string())
                .unwrap_or_default(),
            self.download_limit_kib_per_sec
                .map(|v| v.to_string())
                .unwrap_or_default(),
            self.upload_limit_kib_per_sec
                .map(|v| v.to_string())
                .unwrap_or_default(),
            self.download_limit_kib_per_sec
                .map(|v| v.to_string())
                .unwrap_or_default(),
            self.sync_folder
                .clone()
                .unwrap_or_default()
                .replace(['\n', '\r'], " "),
            self.sync_folder
                .as_deref()
                .map(encode_sync_folder)
                .unwrap_or_default(),
            self.sync_enabled,
        )
    }

    pub fn decode(text: &str) -> Self {
        Self::decode_reported(text).0
    }

    pub fn decode_reported(text: &str) -> (Self, Vec<&'static str>) {
        let mut s = Self::default();
        let mut invalid: Vec<&'static str> = Vec::new();
        let parse_bool = |value: &str| match value.trim() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        };
        let mut upload_new: Option<Option<u64>> = None;
        let mut download_new: Option<Option<u64>> = None;
        let mut upload_legacy: Option<u64> = None;
        let mut download_legacy: Option<u64> = None;
        let mut sync_folder_escaped: Option<Option<String>> = None;
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k.trim() {
                "dark" => match parse_bool(v) {
                    Some(value) => s.dark = value,
                    None => invalid.push("dark"),
                },
                "drive_enabled" => match parse_bool(v) {
                    Some(value) => s.drive_enabled = value,
                    None => invalid.push("drive_enabled"),
                },
                "autostart" => match parse_bool(v) {
                    Some(value) => s.autostart = value,
                    None => invalid.push("autostart"),
                },
                "drive_letter" => {
                    let value = v.trim().as_bytes();
                    let valid = (value.len() == 1 || (value.len() == 2 && value[1] == b':'))
                        && value[0].is_ascii_alphabetic()
                        && value[0].to_ascii_uppercase() >= b'D';
                    if valid {
                        s.drive_letter = (value[0] as char).to_ascii_uppercase();
                    } else {
                        invalid.push("drive_letter");
                    }
                }
                "cache_limit_mb" => match v.trim().parse::<u64>() {
                    Ok(value) if value <= MAX_CACHE_LIMIT_MB => s.cache_limit_mb = value,
                    _ => {
                        s.cache_limit_mb = Settings::default().cache_limit_mb;
                        invalid.push("cache_limit_mb");
                    }
                },
                "lock_timeout_min" => match v.trim().parse::<u64>() {
                    Ok(value) if value <= MAX_LOCK_TIMEOUT_MIN => s.lock_timeout_min = value,
                    _ => {
                        s.lock_timeout_min = Settings::default().lock_timeout_min;
                        invalid.push("lock_timeout_min");
                    }
                },
                "upload_limit_kib_per_sec" => {
                    let v = v.trim();
                    upload_new = if v.is_empty() {
                        Some(None)
                    } else {
                        match v.parse::<u64>() {
                            Ok(value) if (1..=MAX_SPEED_LIMIT_KIB_PER_SEC).contains(&value) => {
                                Some(Some(value))
                            }
                            _ => {
                                invalid.push("upload_limit_kib_per_sec");
                                None
                            }
                        }
                    };
                }
                "download_limit_kib_per_sec" => {
                    let v = v.trim();
                    download_new = if v.is_empty() {
                        Some(None)
                    } else {
                        match v.parse::<u64>() {
                            Ok(value) if (1..=MAX_SPEED_LIMIT_KIB_PER_SEC).contains(&value) => {
                                Some(Some(value))
                            }
                            _ => {
                                invalid.push("download_limit_kib_per_sec");
                                None
                            }
                        }
                    };
                }
                "upload_limit_kbps" => {
                    let v = v.trim();
                    upload_legacy = if v.is_empty() {
                        None
                    } else {
                        match v.parse::<u64>() {
                            Ok(value) if (1..=MAX_SPEED_LIMIT_KIB_PER_SEC).contains(&value) => {
                                Some(value)
                            }
                            _ => {
                                invalid.push("upload_limit_kbps");
                                None
                            }
                        }
                    };
                }
                "download_limit_kbps" => {
                    let v = v.trim();
                    download_legacy = if v.is_empty() {
                        None
                    } else {
                        match v.parse::<u64>() {
                            Ok(value) if (1..=MAX_SPEED_LIMIT_KIB_PER_SEC).contains(&value) => {
                                Some(value)
                            }
                            _ => {
                                invalid.push("download_limit_kbps");
                                None
                            }
                        }
                    };
                }
                "sync_folder" => {
                    let v = v.trim();
                    s.sync_folder = if v.is_empty() {
                        None
                    } else {
                        Some(v.to_string())
                    };
                }
                "sync_folder_escaped" => {
                    let v = v.trim();
                    sync_folder_escaped = if v.is_empty() {
                        Some(None)
                    } else {
                        match decode_sync_folder(v) {
                            Some(path) => Some(Some(path)),
                            None => {
                                invalid.push("sync_folder");
                                None
                            }
                        }
                    };
                }
                "sync_enabled" => match parse_bool(v) {
                    Some(value) => s.sync_enabled = value,
                    None => invalid.push("sync_enabled"),
                },
                _ => {}
            }
        }
        if let Some(folder) = sync_folder_escaped {
            s.sync_folder = folder;
        }
        s.upload_limit_kib_per_sec = upload_new.unwrap_or(upload_legacy);
        s.download_limit_kib_per_sec = download_new.unwrap_or(download_legacy);
        (s, invalid)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_atomic(path, self.encode().as_bytes())
    }

    pub fn load(path: &Path) -> Self {
        Self::load_reported(path).0
    }

    pub fn load_reported(path: &Path) -> (Self, Option<String>) {
        match read_capped(path, MAX_SETTINGS_FILE_BYTES) {
            Ok(None) => (Self::default(), None),
            Ok(Some(bytes)) => match String::from_utf8(bytes) {
                Ok(text) => {
                    let (settings, invalid) = Self::decode_reported(&text);
                    let error = (!invalid.is_empty()).then(|| {
                        format!(
                            "Some settings values could not be read ({}); defaults were used for them",
                            invalid.join(", ")
                        )
                    });
                    (settings, error)
                }
                Err(_) => (
                    Self::default(),
                    Some(
                        "The settings file is corrupt (not UTF-8); default settings were used"
                            .into(),
                    ),
                ),
            },
            Err(e) => (
                Self::default(),
                Some(format!(
                    "Could not read the settings ({e}); default settings were used"
                )),
            ),
        }
    }
}

#[derive(Clone, Debug)]
pub struct VaultDescriptor {
    pub drive_id: DriveId,
    pub passphrase_wrapped: WrappedKey,
    pub recovery: RecoveryCodeSet,
    pub verifier: Option<([u8; 24], Vec<u8>)>,
    pub generation: u64,
    pub mac: Option<([u8; 24], Vec<u8>)>,
}

const DESCRIPTOR_VERIFIER_AAD: &[u8] = b"telegram-drive/descriptor-verifier/v1";
const DESCRIPTOR_MAC_AAD: &[u8] = b"telegram-drive/descriptor-mac/v1";

fn write_wrapped(out: &mut Vec<u8>, w: &WrappedKey) {
    out.extend_from_slice(&w.salt);
    out.extend_from_slice(&w.nonce);
    out.extend_from_slice(&w.kdf.memory_kib.to_be_bytes());
    out.extend_from_slice(&w.kdf.iterations.to_be_bytes());
    out.extend_from_slice(&w.kdf.parallelism.to_be_bytes());
    out.extend_from_slice(&(w.ciphertext.len() as u32).to_be_bytes());
    out.extend_from_slice(&w.ciphertext);
}

fn take<'a>(data: &'a [u8], off: &mut usize, n: usize) -> Result<&'a [u8]> {
    let end = off
        .checked_add(n)
        .ok_or_else(|| state_err("The descriptor is corrupt"))?;
    let slice = data
        .get(*off..end)
        .ok_or_else(|| state_err("The descriptor is corrupt"))?;
    *off = end;
    Ok(slice)
}

fn read_wrapped(data: &[u8], off: &mut usize) -> Result<WrappedKey> {
    let salt: [u8; 16] = take(data, off, 16)?.try_into().unwrap();
    let nonce: [u8; 24] = take(data, off, 24)?.try_into().unwrap();
    let u32_at = |data: &[u8], off: &mut usize| -> Result<u32> {
        Ok(u32::from_be_bytes(take(data, off, 4)?.try_into().unwrap()))
    };
    let kdf = KdfParams {
        memory_kib: u32_at(data, off)?,
        iterations: u32_at(data, off)?,
        parallelism: u32_at(data, off)?,
    };
    kdf.validate()
        .map_err(|_| state_err("The descriptor is corrupt"))?;
    let len = u32_at(data, off)? as usize;
    if len != 48 {
        return Err(state_err("The descriptor is corrupt"));
    }
    let ciphertext = take(data, off, len)?.to_vec();
    Ok(WrappedKey {
        salt,
        nonce,
        ciphertext,
        kdf,
    })
}

impl VaultDescriptor {
    pub fn try_encode(&self) -> Result<Vec<u8>> {
        let encoded = self.encode();
        Self::decode(&encoded)?;
        Ok(encoded)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_body();
        if let Some((nonce, ct)) = &self.mac {
            out.push(1);
            out.extend_from_slice(nonce);
            out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
            out.extend_from_slice(ct);
        }
        out
    }

    fn encode_body(&self) -> Vec<u8> {
        let mut out = DESCRIPTOR_MAGIC.to_vec();
        out.extend_from_slice(&self.drive_id);
        write_wrapped(&mut out, &self.passphrase_wrapped);
        out.extend_from_slice(&(self.recovery.entries.len() as u32).to_be_bytes());
        for entry in &self.recovery.entries {
            out.push(u8::from(entry.used));
            write_wrapped(&mut out, &entry.wrapped);
        }
        match &self.verifier {
            Some((nonce, ct)) => {
                out.push(1);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
                out.extend_from_slice(ct);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.generation.to_be_bytes());
        out
    }

    pub fn ensure_verifier(&mut self, dmk: &MasterKey) -> Result<()> {
        if self.verifier.is_none() {
            self.verifier = Some(seal_with_master_key(
                dmk,
                DESCRIPTOR_VERIFIER_AAD,
                &self.drive_id,
            )?);
        }
        Ok(())
    }

    pub fn seal_metadata(&mut self, dmk: &MasterKey) -> Result<()> {
        self.ensure_verifier(dmk)?;
        let hash = blake3::hash(&self.encode_body());
        self.mac = Some(seal_with_master_key(
            dmk,
            DESCRIPTOR_MAC_AAD,
            hash.as_bytes(),
        )?);
        Ok(())
    }

    pub fn verify_metadata(&self, dmk: &MasterKey) -> bool {
        match &self.mac {
            None => false,
            Some((nonce, ct)) => open_with_master_key(dmk, DESCRIPTOR_MAC_AAD, nonce, ct)
                .is_ok_and(|plain| plain == blake3::hash(&self.encode_body()).as_bytes()),
        }
    }

    pub fn verify_dmk(&self, dmk: &MasterKey) -> bool {
        match &self.verifier {
            None => false,
            Some((nonce, ct)) => open_with_master_key(dmk, DESCRIPTOR_VERIFIER_AAD, nonce, ct)
                .is_ok_and(|plain| plain == self.drive_id),
        }
    }

    pub fn is_authentic_among(&self, dmk: &MasterKey, candidates: &[VaultDescriptor]) -> bool {
        if self.verify_metadata(dmk) {
            return true;
        }
        self.mac.is_none()
            && self.generation == 0
            && self.verifier.is_none()
            && !candidates
                .iter()
                .any(|c| c.drive_id == self.drive_id && c.verify_metadata(dmk))
    }

    pub fn bump_generation(&mut self) -> Result<()> {
        self.generation = self
            .generation
            .checked_add(1)
            .filter(|g| *g <= td_core::index::MAX_REVISION)
            .ok_or_else(|| state_err("The vault descriptor generation has reached its limit"))?;
        Ok(())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        if !data.starts_with(DESCRIPTOR_MAGIC) {
            return Err(state_err("Not a vault descriptor"));
        }
        let mut off = DESCRIPTOR_MAGIC.len();
        let drive_id: DriveId = data
            .get(off..off + 16)
            .ok_or_else(|| state_err("The descriptor is corrupt"))?
            .try_into()
            .unwrap();
        off += 16;
        let passphrase_wrapped = read_wrapped(data, &mut off)?;
        let count = u32::from_be_bytes(
            data.get(off..off + 4)
                .ok_or_else(|| state_err("The descriptor is corrupt"))?
                .try_into()
                .unwrap(),
        ) as usize;
        off += 4;
        if count > 64 {
            return Err(state_err("The descriptor is corrupt"));
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let used_byte = *data
                .get(off)
                .ok_or_else(|| state_err("The descriptor is corrupt"))?;
            if used_byte > 1 {
                return Err(state_err("The descriptor is corrupt"));
            }
            off += 1;
            let wrapped = read_wrapped(data, &mut off)?;
            entries.push(RecoveryEntry {
                wrapped,
                used: used_byte == 1,
            });
        }
        let verifier = match data.get(off) {
            None => None,
            Some(0) => {
                off += 1;
                None
            }
            Some(1) => {
                off += 1;
                let nonce: [u8; 24] = take(data, &mut off, 24)?.try_into().unwrap();
                let len = u32::from_be_bytes(take(data, &mut off, 4)?.try_into().unwrap()) as usize;
                if len > 1024 {
                    return Err(state_err("The descriptor is corrupt"));
                }
                Some((nonce, take(data, &mut off, len)?.to_vec()))
            }
            Some(_) => return Err(state_err("The descriptor is corrupt")),
        };
        let generation = if off == data.len() {
            0
        } else {
            u64::from_be_bytes(take(data, &mut off, 8)?.try_into().unwrap())
        };
        let mac = match data.get(off) {
            None => None,
            Some(0) => return Err(state_err("The descriptor is corrupt")),
            Some(1) => {
                off += 1;
                let nonce: [u8; 24] = take(data, &mut off, 24)?.try_into().unwrap();
                let len = u32::from_be_bytes(take(data, &mut off, 4)?.try_into().unwrap()) as usize;
                if len > 1024 {
                    return Err(state_err("The descriptor is corrupt"));
                }
                Some((nonce, take(data, &mut off, len)?.to_vec()))
            }
            Some(_) => return Err(state_err("The descriptor is corrupt")),
        };
        if off != data.len() {
            return Err(state_err("The descriptor is corrupt"));
        }
        if generation > td_core::index::MAX_REVISION {
            return Err(state_err("The descriptor is corrupt"));
        }
        if mac.is_none() && (generation > 0 || verifier.is_some()) {
            return Err(state_err("The descriptor is corrupt"));
        }
        Ok(Self {
            drive_id,
            passphrase_wrapped,
            recovery: RecoveryCodeSet { entries },
            verifier,
            generation,
            mac,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetupState {
    NeedsLogin,
    NeedsCode,
    NeedsPassword,
    NeedsChannel,
    NeedsPassphrase { existing: bool },
    ShowingRecoveryCodes,
    Locked,
    Ready,
}

struct PendingPart {
    meta: PartMeta,
    caption: String,
    path: PathBuf,
}

struct PendingUpload {
    entry: FileEntry,
    parts: Vec<PendingPart>,
    addresses: Vec<(u32, i64)>,
    spool_dir: PathBuf,
    base: Option<([u8; 32], u64)>,
}

impl PendingUpload {
    fn cleanup_spool(&self) {
        for part in &self.parts {
            let _ = std::fs::remove_file(&part.path);
        }
        let _ = std::fs::remove_dir(&self.spool_dir);
    }
}

// ---------------------------------------------------------------------
// ---------------------------------------------------------------------

type SnapshotList = Vec<(i64, Snapshot)>;
type JournalIdentities = Vec<(i64, Vec<(DeviceId, u64)>)>;

struct CheckpointSeed {
    devices: DeviceRegistry,
    versions: Vec<FileVersion>,
    pending_purges: std::collections::BTreeMap<FileId, u64>,
}

fn part_addresses_complete(
    manifest: &td_core::parts::Manifest,
    part_addresses: &[(u32, i64)],
) -> bool {
    if manifest.validate().is_err() {
        return false;
    }
    let mut indexes = std::collections::BTreeSet::new();
    let mut message_ids = std::collections::BTreeSet::new();
    for (index, message_id) in part_addresses {
        if *message_id <= 0
            || *message_id > i64::from(i32::MAX)
            || !indexes.insert(*index)
            || !message_ids.insert(*message_id)
        {
            return false;
        }
    }
    indexes
        == manifest
            .parts
            .iter()
            .map(|part| part.index)
            .collect::<std::collections::BTreeSet<_>>()
}

fn entry_is_complete(entry: &FileEntry) -> bool {
    entry.missing_parts.is_empty()
        && part_addresses_complete(&entry.manifest, &entry.part_addresses)
}

fn version_is_complete(version: &FileVersion) -> bool {
    version.manifest.file_id == version.file_id
        && part_addresses_complete(&version.manifest, &version.part_addresses)
}

/// (devices, removed, allowed_folders, index files,
fn encode_checkpoint(
    devices: &DeviceRegistry,
    versions: &VersionStore,
    index: &DriveIndex,
    pending_purges: &std::collections::BTreeMap<FileId, u64>,
) -> Vec<u8> {
    fn u32b(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_be_bytes());
    }
    fn u64b(out: &mut Vec<u8>, v: u64) {
        out.extend_from_slice(&v.to_be_bytes());
    }
    fn i64b(out: &mut Vec<u8>, v: i64) {
        out.extend_from_slice(&v.to_be_bytes());
    }
    fn opt_u64(out: &mut Vec<u8>, v: Option<u64>) {
        match v {
            Some(v) => {
                out.push(1);
                u64b(out, v);
            }
            None => out.push(0),
        }
    }
    let mut out = vec![1u8];
    u32b(&mut out, devices.devices.len() as u32);
    for d in devices.devices.values() {
        out.extend_from_slice(&d.id);
        u32b(&mut out, d.name.len() as u32);
        out.extend_from_slice(d.name.as_bytes());
        i64b(&mut out, d.first_seen_unix);
        i64b(&mut out, d.last_active_unix);
        out.push(d.state.code());
        out.push(u8::from(d.read_only));
        opt_u64(&mut out, d.upload_limit_bytes_per_sec);
        opt_u64(&mut out, d.download_limit_bytes_per_sec);
        opt_u64(&mut out, d.monthly_limit_bytes);
        match &d.allowed_folders {
            Some(folders) => {
                out.push(1);
                u32b(&mut out, folders.len() as u32);
                for folder in folders {
                    out.extend_from_slice(folder);
                }
            }
            None => out.push(0),
        }
        out.push(u8::from(d.recovery_codes_allowed));
    }
    u32b(&mut out, devices.removed.len() as u32);
    for id in &devices.removed {
        out.extend_from_slice(id);
    }
    match &devices.recovery_folder_id {
        Some(folder) => {
            out.push(1);
            out.extend_from_slice(folder);
        }
        None => out.push(0),
    }
    // An incomplete version can never be restored; checkpointing it
    // would also block a complete rebuild of the same revision
    // (record_current keeps the first copy), so it is left out and
    // the journal/caption history remains the source for it.
    let version_files: Vec<(&FileId, Vec<&FileVersion>)> = index
        .files
        .keys()
        .map(|id| {
            (
                id,
                versions
                    .versions_of(id)
                    .into_iter()
                    .filter(|version| version_is_complete(version))
                    .collect::<Vec<_>>(),
            )
        })
        .filter(|(_, list)| !list.is_empty())
        .collect();
    u32b(&mut out, version_files.len() as u32);
    for (file_id, list) in version_files {
        out.extend_from_slice(file_id);
        u32b(&mut out, list.len() as u32);
        for v in list {
            u64b(&mut out, v.revision);
            let m = &v.manifest;
            out.extend_from_slice(&m.file_id);
            u64b(&mut out, m.total_plaintext_len);
            u64b(&mut out, m.part_size);
            u32b(&mut out, m.chunk_size);
            out.extend_from_slice(&m.nonce_prefix);
            out.extend_from_slice(&m.plaintext_blake3);
            u32b(&mut out, m.parts.len() as u32);
            for part in &m.parts {
                u32b(&mut out, part.index);
                u64b(&mut out, part.ciphertext_len);
                out.extend_from_slice(&part.blake3);
                u32b(&mut out, part.first_chunk);
                u32b(&mut out, part.chunk_count);
            }
            out.extend_from_slice(&v.wrapped_file_key.0);
            u32b(&mut out, v.wrapped_file_key.1.len() as u32);
            out.extend_from_slice(&v.wrapped_file_key.1);
            u32b(&mut out, v.part_addresses.len() as u32);
            for (part_index, message_id) in &v.part_addresses {
                u32b(&mut out, *part_index);
                i64b(&mut out, *message_id);
            }
            i64b(&mut out, v.created_unix);
            i64b(&mut out, v.superseded_unix);
            out.extend_from_slice(&v.device_id);
        }
    }
    u32b(&mut out, pending_purges.len() as u32);
    for (id, base_revision) in pending_purges {
        out.extend_from_slice(id);
        u64b(&mut out, *base_revision);
    }
    out
}

struct CheckpointReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> CheckpointReader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn bool(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn count(&mut self, max: u32) -> Option<usize> {
        let count = self.u32()?;
        if count > max {
            return None;
        }
        Some(count as usize)
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn opt_u64(&mut self) -> Option<Option<u64>> {
        match self.u8()? {
            0 => Some(None),
            1 => Some(Some(self.u64()?)),
            _ => None,
        }
    }
    fn arr16(&mut self) -> Option<[u8; 16]> {
        self.take(16)?.try_into().ok()
    }
    fn arr24(&mut self) -> Option<[u8; 24]> {
        self.take(24)?.try_into().ok()
    }
    fn arr32(&mut self) -> Option<[u8; 32]> {
        self.take(32)?.try_into().ok()
    }
    fn bytes(&mut self, max: usize) -> Option<Vec<u8>> {
        let len = self.u32()? as usize;
        if len > max {
            return None;
        }
        Some(self.take(len)?.to_vec())
    }
}

fn decode_checkpoint(bytes: &[u8]) -> Option<CheckpointSeed> {
    if bytes.is_empty() {
        return None;
    }
    let mut r = CheckpointReader { bytes, pos: 0 };
    if r.u8()? != 1 {
        return None;
    }
    let mut devices = DeviceRegistry::new();
    for _ in 0..r.count(100_000)? {
        let id = r.arr16()?;
        let name = String::from_utf8(r.bytes(4096)?).ok()?;
        let first_seen_unix = r.i64()?;
        let last_active_unix = r.i64()?;
        let state = DeviceState::from_code(r.u8()?)?;
        let read_only = r.bool()?;
        let upload_limit_bytes_per_sec = r.opt_u64()?;
        let download_limit_bytes_per_sec = r.opt_u64()?;
        let monthly_limit_bytes = r.opt_u64()?;
        let allowed_folders = match r.u8()? {
            0 => None,
            1 => {
                let mut set = std::collections::BTreeSet::new();
                for _ in 0..r.count(100_000)? {
                    if !set.insert(r.arr16()?) {
                        return None;
                    }
                }
                Some(set)
            }
            _ => return None,
        };
        let recovery_codes_allowed = r.bool()?;
        let record = DeviceRecord {
            id,
            name,
            first_seen_unix,
            last_active_unix,
            state,
            read_only,
            upload_limit_bytes_per_sec,
            download_limit_bytes_per_sec,
            monthly_limit_bytes,
            allowed_folders,
            recovery_codes_allowed,
        };
        if devices.devices.insert(id, record).is_some() {
            return None;
        }
    }
    for _ in 0..r.count(100_000)? {
        let id = r.arr16()?;
        if devices.devices.contains_key(&id) || !devices.removed.insert(id) {
            return None;
        }
    }
    devices.recovery_folder_id = match r.u8()? {
        0 => None,
        1 => Some(r.arr16()?),
        _ => return None,
    };
    let mut versions = Vec::new();
    let mut seen_files = std::collections::BTreeSet::new();
    for _ in 0..r.count(1_000_000)? {
        let file_id = r.arr16()?;
        if !seen_files.insert(file_id) {
            return None;
        }
        let mut seen_revisions = std::collections::BTreeSet::new();
        for _ in 0..r.count(100_000)? {
            let revision = r.u64()?;
            if revision == 0
                || revision > td_core::index::MAX_REVISION
                || !seen_revisions.insert(revision)
            {
                return None;
            }
            let manifest = td_core::parts::Manifest {
                file_id: r.arr16()?,
                total_plaintext_len: r.u64()?,
                part_size: r.u64()?,
                chunk_size: r.u32()?,
                nonce_prefix: r.arr16()?,
                plaintext_blake3: r.arr32()?,
                parts: {
                    let mut parts = Vec::new();
                    for _ in 0..r.count(1_000_000)? {
                        parts.push(PartMeta {
                            index: r.u32()?,
                            ciphertext_len: r.u64()?,
                            blake3: r.arr32()?,
                            first_chunk: r.u32()?,
                            chunk_count: r.u32()?,
                        });
                    }
                    parts
                },
            };
            if manifest.file_id != file_id || manifest.validate().is_err() {
                return None;
            }
            let wrapped_nonce = r.arr24()?;
            let wrapped_ct = r.bytes(1024)?;
            if wrapped_ct.len() != 48 {
                return None;
            }
            let mut part_addresses = Vec::new();
            let mut seen_parts = std::collections::BTreeSet::new();
            for _ in 0..r.count(1_000_000)? {
                let part_index = r.u32()?;
                let message_id = r.i64()?;
                if message_id == 0
                    || part_index as usize >= manifest.parts.len()
                    || !seen_parts.insert(part_index)
                {
                    return None;
                }
                part_addresses.push((part_index, message_id));
            }
            let version = FileVersion {
                file_id,
                revision,
                manifest,
                wrapped_file_key: (wrapped_nonce, wrapped_ct),
                part_addresses,
                created_unix: r.i64()?,
                superseded_unix: r.i64()?,
                device_id: r.arr16()?,
            };
            // Drop incomplete versions from older checkpoints: they
            // cannot be restored and would block a complete rebuild
            // of the same revision from journal history.
            if version_is_complete(&version) {
                versions.push(version);
            }
        }
    }
    let mut pending_purges = std::collections::BTreeMap::new();
    for _ in 0..r.count(1_000_000)? {
        let id = r.arr16()?;
        let base_revision = r.u64()?;
        if base_revision > td_core::index::MAX_REVISION
            || pending_purges.insert(id, base_revision).is_some()
        {
            return None;
        }
    }
    if r.pos != bytes.len() {
        return None;
    }
    Some(CheckpointSeed {
        devices,
        versions,
        pending_purges,
    })
}

#[derive(Clone, Copy, Default)]
struct KnownHead {
    snapshot_sequence: u64,
    snapshot_hash: [u8; 32],
    descriptor_generation: u64,
}

struct HealthSnapshot<T> {
    transport: Arc<Mutex<T>>,
    channel: Option<ChannelRef>,
    lock_generation: u64,
    part_addresses: Vec<i64>,
    file_count: usize,
    snapshot_created_unix: Option<i64>,
    snapshot_sequence: u64,
    recovery_used: Vec<bool>,
    failed_jobs: usize,
}

pub struct Engine<T: ChannelTransport> {
    pub transport: Arc<Mutex<T>>,
    pub state: SetupState,
    pub settings: Settings,
    pub account_name: Option<String>,
    pending_login_phone: Option<zeroize::Zeroizing<String>>,
    pub channel: Option<ChannelRef>,
    pub available_channels: Vec<ChannelRef>,
    pub channel_photo_error: Option<String>,
    pub admins: Vec<AdminRef>,
    pub devices: DeviceRegistry,
    pub selected_device: Option<[u8; 16]>,
    pub activity_filter: ActivityFilter,
    pub activity_month_offset: i32,
    pub activity_selected_day: Option<u32>,
    pub session_error: Option<String>,
    session_clear_failed: bool,
    session_store: Box<dyn SessionStore>,
    session_wrap_key: Option<zeroize::Zeroizing<[u8; 32]>>,
    session_wrap_key_persisted: bool,
    state_dir: Option<PathBuf>,
    last_cache_prune_unix: i64,
    pub index: DriveIndex,
    pub queue: UploadQueue,
    pub log: Vec<LogEntry>,
    descriptor: Option<VaultDescriptor>,
    descriptor_candidates: Vec<VaultDescriptor>,
    dmk: Option<MasterKey>,
    passphrase_memory: Option<zeroize::Zeroizing<String>>,
    unlocked_via_recovery: bool,
    unlock_failures: u32,
    unlock_not_before_unix: i64,
    pending_codes: Vec<String>,
    pending: HashMap<u64, PendingUpload>,
    pending_sealed: Option<Vec<u8>>,
    device_id: [u8; 16],
    device_id_persisted: bool,
    kdf: KdfParams,
    part_size: u64,
    snapshot_sequence: u64,
    snapshot_hash: [u8; 32],
    known_snapshot_sequence: u64,
    known_snapshot_hash: [u8; 32],
    known_descriptor_generation: u64,
    known_heads: HashMap<[u8; 16], KnownHead>,
    legacy_claim_ineligible: std::collections::HashSet<[u8; 16]>,
    device_journal_pending: bool,
    device_rejoin_pending: bool,
    snapshot_created_unix: Option<i64>,
    snapshot_pending: bool,
    snapshot_in_flight: bool,
    snapshot_anchor_bypass: bool,
    pub versions: VersionStore,
    pending_purges: std::collections::BTreeMap<FileId, u64>,
    index_incomplete: bool,
    journal_gap_only: bool,
    repair_attempted: bool,
    descriptor_scan_truncated: bool,
    scan_journal_incomplete: bool,
    restrictions_unknown: bool,
    known_head_unreadable: bool,
    expected_snapshot_head_hash: Option<String>,
    journal_repair_delete_ids: Vec<i64>,
    purged_file_ids: std::collections::BTreeSet<FileId>,
    pub cache_dir: Option<PathBuf>,
    verified_cache: Mutex<HashMap<PathBuf, VerifiedCacheFile>>,
    cache_pins: Mutex<CachePinState>,
    #[cfg(test)]
    cache_hash_checks: usize,
    pub spool_dir: Option<PathBuf>,
    pub last_error: Option<String>,
    pub mount_activity_unix: i64,
    pub lock_generation: u64,
}

fn random_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    for _ in 0..4 {
        if getrandom::fill(&mut id).is_ok() {
            return id;
        }
    }
    panic!("OS random source unavailable after retries");
}

pub fn now_unix() -> i64 {
    unix_seconds(std::time::SystemTime::now())
}

fn unix_seconds(now: std::time::SystemTime) -> i64 {
    match now.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => {
            let d = e.duration();
            let secs = d.as_secs().saturating_add(u64::from(d.subsec_nanos() > 0));
            i64::try_from(secs).map(|s| -s).unwrap_or(i64::MIN)
        }
    }
}

pub struct ChannelSync<T> {
    channel_id: i64,
    transport: Arc<Mutex<T>>,
    dmk: MasterKey,
    drive_id: Option<DriveId>,
}

impl<T: ChannelTransport> ChannelSync<T> {
    pub fn scan(&self) -> Result<Vec<ScannedMessage>> {
        self.transport
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .scan_channel(self.channel_id)
    }
}

pub struct PreparedUpload {
    pub job_id: u64,
    pub part_index: u32,
    pub channel_id: i64,
    pub opaque_name: String,
    pub path: PathBuf,
    pub caption: String,
    dmk: MasterKey,
    drive_id: Option<DriveId>,
}

pub struct SpoolCheck {
    upload: PreparedUpload,
    expected_hash: [u8; 32],
    expected_len: u64,
    quota_bytes: u64,
}

impl SpoolCheck {
    pub fn verify(&self) -> bool {
        match hash_file(&self.upload.path) {
            Ok((hash, len)) => hash == self.expected_hash && len == self.expected_len,
            Err(_) => false,
        }
    }
}

pub struct PreparedSnapshot<T: ChannelTransport> {
    channel_id: i64,
    blob: Vec<u8>,
    sequence: u64,
    hash: [u8; 32],
    transport: Arc<Mutex<T>>,
    dmk: MasterKey,
    drive_id: [u8; 16],
}

impl<T: ChannelTransport> PreparedSnapshot<T> {
    pub fn execute(&self) -> Result<i64> {
        let mut transport = self.transport.lock().unwrap_or_else(|e| e.into_inner());
        match transport.post_record(self.channel_id, "snapshot", &self.blob) {
            Ok(id) => Ok(id),
            Err(e) => {
                // A lost response must not make the caller reuse this
                // sequence for a different snapshot blob (same
                // sequence, different hash blocks later loads), so
                // verify by scan exactly like journal/descriptor
                // posts do in post_record_verified.
                let caption = format!("{RECORD_CAPTION_PREFIX}snapshot");
                if let Ok(messages) = transport.scan_channel(self.channel_id) {
                    if let Some(found) = messages.iter().find(|m| {
                        m.caption == caption && m.document.as_deref() == Some(&self.blob[..])
                    }) {
                        return Ok(found.message_id);
                    }
                }
                Err(e)
            }
        }
    }
}

pub enum QueueStep<T: ChannelTransport> {
    Idle,
    Progressed,
    CheckSpool(Box<SpoolCheck>),
    Upload(PreparedUpload),
    /// commit_snapshot.
    Snapshot(Box<PreparedSnapshot<T>>),
}

pub struct PreparedEnqueue {
    folder: FolderId,
    name: String,
    source: PathBuf,
    source_file: Option<std::fs::File>,
    source_len: u64,
    replacing: Option<FileEntry>,
    file_id: FileId,
    dmk: MasterKey,
    descriptor: VaultDescriptor,
    channel_id: i64,
    spool_root: PathBuf,
    part_size: u64,
}

impl PreparedEnqueue {
    pub fn hash_source(&self) -> Result<([u8; 32], u64)> {
        match &self.source_file {
            Some(file) => hash_reader(file.try_clone()?),
            None => hash_file(&self.source),
        }
    }

    pub fn execute(self) -> Result<EnqueuedSpool> {
        let spool_dir = create_spool_dir(&self.spool_root)?;
        let result = self.execute_into(&spool_dir);
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&spool_dir);
        }
        result
    }

    fn execute_into(self, spool_dir: &Path) -> Result<EnqueuedSpool> {
        sync_dir(&self.spool_root)?;
        if let Some(parent) = self.spool_root.parent() {
            sync_dir(parent)?;
        }
        let file_key = FileKey::try_generate()?;
        let mut spooled: Vec<(PartMeta, PathBuf)> = Vec::new();
        let mut current_part: Option<(u32, std::fs::File, PathBuf)> = None;
        let reader: Box<dyn std::io::Read> = match &self.source_file {
            Some(file) => Box::new(PositionalReader {
                file: file.try_clone()?,
                offset: 0,
            }),
            None => Box::new(std::fs::File::open(&self.source)?),
        };
        let reader = reader.take(self.source_len.saturating_add(1));
        let manifest = split_and_encrypt_streaming(
            reader,
            self.file_id,
            &file_key,
            self.part_size,
            td_core::crypto::CHUNK_SIZE.min(self.part_size as usize),
            |event| {
                use std::io::Write as _;
                match event {
                    PartSinkEvent::Record { part_index, bytes } => {
                        if current_part
                            .as_ref()
                            .is_none_or(|(index, _, _)| *index != part_index)
                        {
                            let path = spool_dir.join(format!("part-{part_index}.bin"));
                            let file = create_private_file(&path)?;
                            current_part = Some((part_index, file, path));
                        }
                        let (_, file, _) = current_part.as_mut().unwrap();
                        file.write_all(bytes)?;
                        Ok(())
                    }
                    PartSinkEvent::Finished(meta) => {
                        let (_, file, path) = current_part
                            .take()
                            .ok_or(td_core::Error::Malformed("spool part missing"))?;
                        file.sync_all()?;
                        drop(file);
                        spooled.push((meta.clone(), path));
                        Ok(())
                    }
                }
            },
        )?;
        if manifest.total_plaintext_len != self.source_len {
            return Err(state_err(
                "The file changed in the meantime; please try again",
            ));
        }
        let entry = FileEntry {
            id: self.file_id,
            folder: self.folder,
            name: self.name.clone(),
            manifest,
            wrapped_file_key: wrap_file_key(&self.dmk, &file_key)?,
            revision: self
                .replacing
                .as_ref()
                .map(|e| e.revision.saturating_add(1))
                .unwrap_or(1),
            trashed: false,
            trashed_unix: None,
            part_addresses: Vec::new(),
            missing_parts: Vec::new(),
        };
        let mut parts = Vec::new();
        for (meta, path) in spooled {
            let caption = make_caption(
                &self.dmk,
                &PartCaption::from_entry(self.descriptor.drive_id, &entry, &meta),
            )?;
            parts.push(PendingPart {
                meta,
                caption,
                path,
            });
        }
        sync_dir(spool_dir)?;
        Ok(EnqueuedSpool {
            prepared: self,
            entry,
            parts,
            spool_dir: spool_dir.to_path_buf(),
            armed: true,
        })
    }
}

pub struct EnqueuedSpool {
    prepared: PreparedEnqueue,
    entry: FileEntry,
    parts: Vec<PendingPart>,
    spool_dir: PathBuf,
    armed: bool,
}

impl Drop for EnqueuedSpool {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.spool_dir);
        }
    }
}

pub enum CacheDownloadStep<T> {
    Ready(PathBuf),
    Work(Box<PreparedCacheDownload<T>>),
}

enum CacheWorkKind {
    Verify {
        before: Option<VerifiedCacheFile>,
    },
    Download {
        tmp: PathBuf,
        file: Option<std::fs::File>,
    },
}

pub struct PreparedCacheDownload<T> {
    entry: FileEntry,
    dmk: MasterKey,
    channel_id: i64,
    transport: Arc<Mutex<T>>,
    spool_root: PathBuf,
    cache_path: PathBuf,
    kind: CacheWorkKind,
    armed: bool,
}

pub enum CacheDownloadOutcome {
    Verified(bool),
    Downloaded(Result<u64>),
}

impl<T: ChannelTransport> PreparedCacheDownload<T> {
    pub fn execute(mut self) -> (Self, CacheDownloadOutcome) {
        let outcome = match &mut self.kind {
            CacheWorkKind::Verify { .. } => CacheDownloadOutcome::Verified(file_matches_hash(
                &self.cache_path,
                &self.entry.manifest,
            )),
            CacheWorkKind::Download { file, .. } => {
                let result = (|| -> Result<u64> {
                    let mut file = file
                        .take()
                        .ok_or_else(|| state_err("The cache temporary file is missing"))?;
                    let written = download_entry_to_writer(
                        &self.transport,
                        self.channel_id,
                        &self.entry,
                        &self.dmk,
                        &self.spool_root,
                        &mut file,
                    )?;
                    file.sync_all()?;
                    if file.metadata()?.len() != written {
                        return Err(state_err("The download copy is incomplete"));
                    }
                    Ok(written)
                })();
                CacheDownloadOutcome::Downloaded(result)
            }
        };
        if matches!(self.kind, CacheWorkKind::Verify { .. }) {
            self.armed = false;
        }
        (self, outcome)
    }
}

impl<T> Drop for PreparedCacheDownload<T> {
    fn drop(&mut self) {
        if self.armed {
            if let CacheWorkKind::Download { tmp, file } = &mut self.kind {
                drop(file.take());
                let _ = std::fs::remove_file(tmp);
            }
        }
    }
}

fn download_entry_to_writer<T: ChannelTransport, W: std::io::Write>(
    transport: &Arc<Mutex<T>>,
    channel_id: i64,
    entry: &FileEntry,
    dmk: &MasterKey,
    spool: &Path,
    writer: &mut W,
) -> Result<u64> {
    if !entry.missing_parts.is_empty() {
        return Err(state_err(
            "Some parts of the file are missing from the channel",
        ));
    }
    let file_key = unwrap_file_key(dmk, &entry.wrapped_file_key.0, &entry.wrapped_file_key.1)?;
    let mut addresses = entry.part_addresses.clone();
    addresses.sort_by_key(|(index, _)| *index);
    addresses.dedup_by_key(|(index, _)| *index);
    if addresses.len() != entry.manifest.parts.len() {
        return Err(state_err(
            "Not all part addresses for the file are available",
        ));
    }
    let mut decryptor = td_core::parts::PartDecryptor::new(&entry.manifest, &file_key)?;
    ensure_private_dir(spool)?;
    let plain_tmp = spool.join(format!("download-plain-{}", hex(&random_id()[..8])));
    let result = (|| -> Result<u64> {
        let mut plain = create_private_file(&plain_tmp)?;
        for (index, message_id) in &addresses {
            let expected = entry
                .manifest
                .parts
                .iter()
                .find(|m| m.index == *index)
                .map(|m| m.ciphertext_len)
                .unwrap_or(0);
            let tmp = spool.join(format!("download-{}", hex(&random_id()[..8])));
            let part_result = (|| -> Result<()> {
                let file = create_private_file(&tmp)?;
                let mut capped = CappedWriter {
                    inner: file,
                    remaining: expected,
                };
                let got = transport
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .download_part_to_writer(channel_id, *message_id, &mut capped)?;
                let file = capped.inner;
                file.sync_all()?;
                if got != expected || file.metadata()?.len() != expected {
                    return Err(state_err(
                        "A part has the wrong size; the file in the channel may be corrupt",
                    ));
                }
                let reader = PositionalReader { file, offset: 0 };
                let mut capped = std::io::Read::take(reader, expected.saturating_add(1));
                decryptor.decrypt_part_reader(&mut capped, &mut plain)?;
                Ok(())
            })();
            match (part_result, std::fs::remove_file(&tmp)) {
                (Err(e), Err(cleanup)) if cleanup.kind() != std::io::ErrorKind::NotFound => {
                    return Err(state_err(&format!(
                        "{e}; the temporary file could not be deleted either: {cleanup}"
                    )))
                }
                (Err(e), _) => return Err(e),
                (Ok(()), Err(e)) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(e.into())
                }
                _ => {}
            }
        }
        let written = decryptor.finish(&mut plain)?;
        plain.sync_all()?;
        if plain.metadata()?.len() != written {
            return Err(state_err("The download copy is incomplete"));
        }
        let reader = PositionalReader {
            file: plain,
            offset: 0,
        };
        let mut capped = std::io::Read::take(reader, written);
        let copied = std::io::copy(&mut capped, writer)?;
        if copied != written {
            return Err(state_err("The download copy is incomplete"));
        }
        writer.flush()?;
        Ok(written)
    })();
    match (result, std::fs::remove_file(&plain_tmp)) {
        (Err(e), Err(cleanup)) if cleanup.kind() != std::io::ErrorKind::NotFound => Err(state_err(
            &format!("{e}; the plaintext temporary file could not be deleted either: {cleanup}"),
        )),
        (Err(e), _) => Err(e),
        (Ok(written), Ok(())) => Ok(written),
        (Ok(_), Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(state_err("The temporary download file was not found"))
        }
        (Ok(_), Err(e)) => Err(e.into()),
    }
}

impl<T: ChannelTransport> Engine<T> {
    pub fn new(transport: T, settings: Settings) -> Self {
        Self::with_transport_handle(Arc::new(Mutex::new(transport)), settings)
    }

    pub fn with_transport_handle(transport: Arc<Mutex<T>>, settings: Settings) -> Self {
        Self {
            transport,
            state: SetupState::NeedsLogin,
            settings,
            account_name: None,
            pending_login_phone: None,
            channel: None,
            available_channels: Vec::new(),
            channel_photo_error: None,
            admins: Vec::new(),
            devices: DeviceRegistry::new(),
            selected_device: None,
            activity_filter: ActivityFilter::All,
            activity_month_offset: 0,
            activity_selected_day: None,
            session_error: None,
            session_clear_failed: false,
            session_store: Box::new(MemorySessionStore::default()),
            session_wrap_key: None,
            session_wrap_key_persisted: false,
            state_dir: None,
            last_cache_prune_unix: i64::MIN,
            index: DriveIndex::new(),
            queue: UploadQueue::new(),
            log: Vec::new(),
            descriptor: None,
            descriptor_candidates: Vec::new(),
            dmk: None,
            passphrase_memory: None,
            unlocked_via_recovery: false,
            unlock_failures: 0,
            unlock_not_before_unix: 0,
            pending_codes: Vec::new(),
            pending: HashMap::new(),
            pending_sealed: None,
            device_id: random_id(),
            device_id_persisted: false,
            kdf: KdfParams::default(),
            part_size: DEFAULT_PART_SIZE,
            snapshot_sequence: 0,
            snapshot_hash: [0u8; 32],
            known_snapshot_sequence: 0,
            known_snapshot_hash: [0u8; 32],
            known_descriptor_generation: 0,
            known_heads: HashMap::new(),
            legacy_claim_ineligible: std::collections::HashSet::new(),
            device_journal_pending: false,
            device_rejoin_pending: false,
            snapshot_created_unix: None,
            snapshot_pending: false,
            snapshot_in_flight: false,
            snapshot_anchor_bypass: false,
            versions: VersionStore::new(),
            pending_purges: Default::default(),
            index_incomplete: false,
            journal_gap_only: false,
            repair_attempted: false,
            descriptor_scan_truncated: false,
            scan_journal_incomplete: false,
            restrictions_unknown: false,
            known_head_unreadable: false,
            expected_snapshot_head_hash: None,
            journal_repair_delete_ids: Vec::new(),
            purged_file_ids: Default::default(),
            cache_dir: None,
            verified_cache: Mutex::new(HashMap::new()),
            cache_pins: Mutex::new(CachePinState::default()),
            #[cfg(test)]
            cache_hash_checks: 0,
            spool_dir: None,
            last_error: None,
            mount_activity_unix: 0,
            lock_generation: 0,
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn with_test_params(mut self) -> Self {
        self.kdf = KdfParams {
            memory_kib: 19 * 1024,
            iterations: 2,
            parallelism: 1,
        };
        self.part_size = 64 * 1024;
        self
    }

    pub fn with_session_store(mut self, store: Box<dyn SessionStore>) -> Self {
        self.session_store = store;
        self
    }

    pub fn transport(&self) -> MutexGuard<'_, T> {
        self.transport.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn transport_handle(&self) -> Arc<Mutex<T>> {
        self.transport.clone()
    }

    pub fn device_id(&self) -> [u8; 16] {
        self.device_id
    }

    pub fn is_unlocked(&self) -> bool {
        self.dmk.is_some() && self.state == SetupState::Ready
    }

    fn spool_root(&self) -> PathBuf {
        self.spool_dir
            .clone()
            .unwrap_or_else(|| state_dir().join("pending-spool"))
    }

    fn require_unlocked(&self) -> Result<&MasterKey> {
        if !self.is_unlocked() {
            return Err(EngineError::Locked(
                "The drive is locked or setup is not finished".into(),
            ));
        }
        Ok(self.dmk.as_ref().unwrap())
    }

    fn upload_identity_matches(&self, prepared: &PreparedUpload) -> bool {
        self.channel
            .as_ref()
            .is_some_and(|c| c.id == prepared.channel_id)
            && self.descriptor.as_ref().map(|d| d.drive_id) == prepared.drive_id
            && self.dmk.as_ref().is_none_or(|dmk| dmk.0 == prepared.dmk.0)
    }

    pub fn check_authorized(&mut self) -> Result<bool> {
        let ok = self.transport().is_authorized()?;
        if ok && self.state == SetupState::NeedsLogin {
            self.pending_login_phone = None;
            self.state = SetupState::NeedsChannel;
        }
        Ok(ok)
    }

    pub fn login_phone(&mut self, phone: &str) -> Result<LoginStep> {
        if !matches!(
            self.state,
            SetupState::NeedsLogin | SetupState::NeedsCode | SetupState::NeedsPassword
        ) {
            return Err(state_err("Already signed in"));
        }
        if self.transport().is_authorized()? {
            self.state = SetupState::NeedsChannel;
            return Ok(LoginStep::Authorized {
                name: self.account_name.clone().unwrap_or_default(),
            });
        }
        if phone.trim().is_empty() {
            return Err(state_err("A phone number is required"));
        }
        let step = self.transport().request_code(phone.trim())?;
        self.pending_login_phone = Some(zeroize::Zeroizing::new(phone.trim().to_string()));
        self.apply_login_step(&step);
        Ok(step)
    }

    pub fn login_code(&mut self, code: &str) -> Result<LoginStep> {
        if self.state != SetupState::NeedsCode {
            return Err(state_err("Not at the code entry step"));
        }
        let step = self.transport().submit_code(code.trim())?;
        self.apply_login_step(&step);
        Ok(step)
    }

    pub fn resend_login_code(&mut self) -> Result<LoginStep> {
        if self.state != SetupState::NeedsCode {
            return Err(state_err("Not at the code entry step"));
        }
        let phone = self
            .pending_login_phone
            .as_ref()
            .map(|p| p.to_string())
            .ok_or_else(|| state_err("Enter your phone number again"))?;
        self.login_phone(&phone)
    }

    pub fn back_to_phone_login(&mut self) {
        if matches!(
            self.state,
            SetupState::NeedsCode | SetupState::NeedsPassword
        ) {
            self.pending_login_phone = None;
            self.state = SetupState::NeedsLogin;
        }
    }

    pub fn login_password(&mut self, password: &str) -> Result<LoginStep> {
        if self.state != SetupState::NeedsPassword {
            return Err(state_err("Not at the 2FA password entry step"));
        }
        let step = self.transport().submit_password(password)?;
        self.apply_login_step(&step);
        if matches!(step, LoginStep::NeedsLogin) {
            // State is already back at the phone step; surface
            // why, like the wrong-password error below.
            return Err(EngineError::Transport(
                "Your two-step verification settings changed while signing in; \
                 start sign-in again with your phone number"
                    .into(),
            ));
        }
        if matches!(step, LoginStep::NeedsPassword { .. }) {
            return Err(EngineError::Transport(
                "Wrong 2FA password; please enter it again".into(),
            ));
        }
        Ok(step)
    }

    fn apply_login_step(&mut self, step: &LoginStep) {
        if !matches!(
            self.state,
            SetupState::NeedsLogin | SetupState::NeedsCode | SetupState::NeedsPassword
        ) {
            return;
        }
        match step {
            LoginStep::Authorized { name } => {
                self.pending_login_phone = None;
                self.account_name = Some(name.clone());
                self.state = SetupState::NeedsChannel;
            }
            LoginStep::NeedsLogin => self.state = SetupState::NeedsLogin,
            LoginStep::NeedsCode => self.state = SetupState::NeedsCode,
            LoginStep::NeedsPassword { .. } => self.state = SetupState::NeedsPassword,
        }
    }

    fn reset_drive_state(&mut self) {
        self.pending_login_phone = None;
        self.lock_generation = self.lock_generation.wrapping_add(1);
        self.remember_known_head();
        self.index = DriveIndex::new();
        self.queue = UploadQueue::new();
        self.log.clear();
        self.descriptor = None;
        self.descriptor_candidates.clear();
        self.dmk = None;
        self.passphrase_memory = None;
        self.unlocked_via_recovery = false;
        self.pending_codes.clear();
        for pending in self.pending.values() {
            pending.cleanup_spool();
        }
        self.pending.clear();
        self.pending_sealed = None;
        self.devices = DeviceRegistry::new();
        self.selected_device = None;
        self.admins.clear();
        self.snapshot_sequence = 0;
        self.snapshot_hash = [0u8; 32];
        self.known_snapshot_sequence = 0;
        self.known_snapshot_hash = [0u8; 32];
        self.known_descriptor_generation = 0;
        self.snapshot_created_unix = None;
        self.versions = VersionStore::new();
        self.pending_purges.clear();
        self.purged_file_ids.clear();
        self.device_journal_pending = false;
        self.device_rejoin_pending = false;
        self.index_incomplete = false;
        self.journal_gap_only = false;
        self.repair_attempted = false;
        self.descriptor_scan_truncated = false;
        self.scan_journal_incomplete = false;
        self.restrictions_unknown = false;
        self.journal_repair_delete_ids.clear();
        self.channel_photo_error = None;
        self.session_error = None;
        self.last_error = match self.clear_cache() {
            Ok(_) => None,
            Err(e) => Some(format!("Could not delete the previous drive cache: {e}")),
        };
    }

    fn descriptor_candidate_list(&self) -> Vec<VaultDescriptor> {
        let mut list = Vec::new();
        if let Some(local) = &self.descriptor {
            list.push(local.clone());
        }
        let mut rest: Vec<VaultDescriptor> = Vec::new();
        for candidate in &self.descriptor_candidates {
            if !list.iter().any(|d| d.encode() == candidate.encode())
                && !rest.iter().any(|d| d.encode() == candidate.encode())
            {
                rest.push(candidate.clone());
            }
        }
        rest.sort_by_key(|d| d.generation);
        let mut low = 0usize;
        let mut high = rest.len();
        while low < high {
            list.push(rest[low].clone());
            low += 1;
            if low < high {
                high -= 1;
                list.push(rest[high].clone());
            }
        }
        list
    }

    fn collect_descriptor_candidates(
        &mut self,
        messages: &[ScannedMessage],
        scan_truncated: bool,
    ) -> Vec<(u64, i64, VaultDescriptor)> {
        let mut candidates: Vec<(u64, i64, VaultDescriptor, bool)> = Vec::new();
        for m in messages {
            let (descriptor, anchor) = match m.caption.strip_prefix(RECORD_CAPTION_PREFIX) {
                Some("descriptor") => (
                    m.document
                        .as_deref()
                        .and_then(|b| VaultDescriptor::decode(b).ok()),
                    false,
                ),
                Some("snapshot") => (
                    m.document
                        .as_deref()
                        .and_then(extract_snapshot_descriptor)
                        .and_then(|(drive_id, d)| {
                            VaultDescriptor::decode(&d)
                                .ok()
                                .filter(|decoded| decoded.drive_id == drive_id)
                        }),
                    true,
                ),
                _ => (None, false),
            };
            if let Some(d) = descriptor {
                candidates.push((d.generation, m.message_id, d, anchor));
            }
        }
        // Do not filter to known drive_ids: a channel whose vault
        // was recreated (new drive_id) next to a superseded known
        // descriptor would hide the real vault entirely. The cap
        // below bounds flood candidates, and authenticity is
        // verified against the passphrase/recovery code on unlock.
        let mut deduped: Vec<(u64, i64, VaultDescriptor, bool)> = Vec::new();
        let mut seen: HashMap<Vec<u8>, usize> = HashMap::new();
        for (generation, message_id, descriptor, anchor) in candidates {
            match seen.get(&descriptor.encode()) {
                Some(&index) => {
                    let existing = &mut deduped[index];
                    existing.1 = existing.1.min(message_id);
                    existing.3 = existing.3 || anchor;
                }
                None => {
                    seen.insert(descriptor.encode(), deduped.len());
                    deduped.push((generation, message_id, descriptor, anchor));
                }
            }
        }
        let mut candidates = deduped;
        const MAX_DESCRIPTOR_CANDIDATES: usize = 288;
        let over_cap = candidates.len() > MAX_DESCRIPTOR_CANDIDATES;
        if over_cap {
            let mut selected: std::collections::HashSet<Vec<u8>> = Default::default();
            let mut take = |pool: &mut Vec<&(u64, i64, VaultDescriptor, bool)>, quota: usize| {
                for candidate in pool.drain(..).take(quota) {
                    selected.insert(candidate.2.encode());
                }
            };
            let mut anchors: Vec<_> = candidates.iter().filter(|c| c.3).collect();
            anchors.sort_by_key(|c| std::cmp::Reverse(c.1));
            take(&mut anchors, 64);
            let mut oldest: Vec<_> = candidates.iter().filter(|c| !c.3).collect();
            oldest.sort_by_key(|c| c.1);
            take(&mut oldest, 112);
            let mut newest: Vec<_> = candidates.iter().filter(|c| !c.3).collect();
            newest.sort_by_key(|c| std::cmp::Reverse(c.1));
            take(&mut newest, 112);
            let mut by_generation: Vec<_> = candidates.iter().collect();
            by_generation.sort_by_key(|c| (std::cmp::Reverse(c.0), std::cmp::Reverse(c.1)));
            for candidate in by_generation {
                if selected.len() >= MAX_DESCRIPTOR_CANDIDATES {
                    break;
                }
                selected.insert(candidate.2.encode());
            }
            candidates.retain(|c| selected.contains(&c.2.encode()));
        }
        self.descriptor_scan_truncated = scan_truncated || over_cap;
        candidates.sort_by_key(|(generation, message_id, _, _)| {
            (
                std::cmp::Reverse(*generation),
                std::cmp::Reverse(*message_id),
            )
        });
        candidates
            .into_iter()
            .map(|(generation, message_id, descriptor, _)| (generation, message_id, descriptor))
            .collect()
    }

    fn remember_known_head(&mut self) {
        let Some(descriptor) = &self.descriptor else {
            return;
        };
        let drive_id = descriptor.drive_id;
        // Only the trusted known head may be remembered. The
        // observed snapshot_sequence/snapshot_hash can name a
        // forked or rolled-back snapshot that load rejected;
        // promoting it here (save/reset) would persist the fork
        // as the anchor and clear the rollback check on restart.
        // Legitimate promotion sets known_* first (load/commit).
        let sequence = self.known_snapshot_sequence;
        let hash = self.known_snapshot_hash;
        let generation = self.known_descriptor_generation;
        let head = self.known_heads.entry(drive_id).or_default();
        if sequence > head.snapshot_sequence {
            head.snapshot_sequence = sequence;
            head.snapshot_hash = hash;
        } else if sequence == head.snapshot_sequence
            && sequence > 0
            && head.snapshot_hash == [0u8; 32]
        {
            head.snapshot_hash = hash;
        }
        head.descriptor_generation = head.descriptor_generation.max(generation);
    }

    fn apply_known_head(&mut self, drive_id: [u8; 16]) {
        let head = self.known_heads.get(&drive_id).copied().unwrap_or_default();
        self.known_snapshot_sequence = head.snapshot_sequence;
        self.known_snapshot_hash = head.snapshot_hash;
        self.known_descriptor_generation = head.descriptor_generation;
    }

    fn claim_legacy_head(&mut self, drive_id: [u8; 16]) {
        if drive_id != [0u8; 16] && !self.legacy_claim_ineligible.contains(&drive_id) {
            if let Some(legacy) = self.known_heads.remove(&[0u8; 16]) {
                let head = self.known_heads.entry(drive_id).or_default();
                if legacy.snapshot_sequence > head.snapshot_sequence {
                    head.snapshot_sequence = legacy.snapshot_sequence;
                    head.snapshot_hash = legacy.snapshot_hash;
                } else if legacy.snapshot_sequence == head.snapshot_sequence
                    && head.snapshot_hash == [0u8; 32]
                {
                    head.snapshot_hash = legacy.snapshot_hash;
                }
                head.descriptor_generation =
                    head.descriptor_generation.max(legacy.descriptor_generation);
            }
        }
        self.apply_known_head(drive_id);
    }

    fn note_authentic_descriptor(&mut self, descriptor: &VaultDescriptor) {
        self.known_descriptor_generation =
            self.known_descriptor_generation.max(descriptor.generation);
        let head = self.known_heads.entry(descriptor.drive_id).or_default();
        head.descriptor_generation = head.descriptor_generation.max(descriptor.generation);
    }

    fn descriptor_rolled_back(&self, descriptor: &VaultDescriptor) -> bool {
        if self.known_head_unreadable {
            return true;
        }
        let known = self
            .known_heads
            .get(&descriptor.drive_id)
            .map(|h| h.descriptor_generation)
            .unwrap_or(0)
            .max(
                if self
                    .descriptor
                    .as_ref()
                    .is_some_and(|d| d.drive_id == descriptor.drive_id)
                {
                    self.known_descriptor_generation
                } else {
                    0
                },
            );
        descriptor.generation < known
    }

    pub fn create_channel(&mut self, title: &str) -> Result<ChannelRef> {
        let channel = self.transport().create_private_channel(title)?;
        let photo_error = self
            .transport()
            .set_channel_photo(channel.id, CHANNEL_LOGO_PNG)
            .err()
            .map(|e| e.to_string());
        self.reset_drive_state();
        self.channel_photo_error = photo_error;
        self.channel = Some(channel.clone());
        self.state = SetupState::NeedsPassphrase { existing: false };
        Ok(channel)
    }

    pub fn list_channels(&mut self) -> Result<Vec<ChannelRef>> {
        let channels = self.transport().list_channels()?;
        self.available_channels = channels.clone();
        Ok(channels)
    }

    pub fn choose_channel_at(&mut self, index: usize) -> Result<bool> {
        let channel = self
            .available_channels
            .get(index)
            .cloned()
            .ok_or_else(|| state_err("That channel is not in the list"))?;
        self.choose_existing_channel(channel)
    }

    pub fn apply_channel_logo(&mut self) -> Result<()> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Channel not found"))?;
        self.transport()
            .set_channel_photo(channel.id, CHANNEL_LOGO_PNG)?;
        self.channel_photo_error = None;
        Ok(())
    }

    // ---- Admin ----

    pub fn refresh_admins(&mut self) -> Result<Vec<AdminRef>> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Channel not found"))?;
        let admins = self.transport().list_admins(channel.id)?;
        self.admins = admins;
        Ok(self.admins.clone())
    }

    pub fn add_admin(&mut self, username: &str, preset: AdminPreset) -> Result<()> {
        self.require_unlocked()?;
        self.authorize_owner_self()?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Channel not found"))?;
        let username = username.trim();
        let username = username.strip_prefix('@').unwrap_or(username);
        if username.is_empty()
            || username.starts_with('@')
            || username.chars().any(|c| c.is_whitespace())
        {
            return Err(state_err("An admin username is required"));
        }
        self.transport().add_admin(channel.id, username, preset)?;
        if let Err(e) = self.refresh_admins() {
            self.last_error = Some(format!(
                "The admin was added, but the admin list could not be refreshed: {e}"
            ));
        }
        Ok(())
    }

    fn register_self_device(&mut self, now: i64, via_passphrase: bool) {
        let name = std::env::var("COMPUTERNAME")
            .ok()
            .filter(|n| !n.trim().is_empty())
            .or_else(|| {
                std::fs::read_to_string("/etc/hostname")
                    .ok()
                    .map(|n| n.trim().to_string())
                    .filter(|n| !n.is_empty())
            })
            .unwrap_or_else(|| "This device".to_string());
        let was_removed = via_passphrase && self.devices.removed.contains(&self.device_id);
        if via_passphrase {
            self.devices.allow_rejoin(&self.device_id);
        }
        let is_new = self.devices.register(self.device_id, name.clone(), now);
        let reactivated = via_passphrase && self.devices.reactivate(&self.device_id, now);
        if was_removed || reactivated {
            self.device_rejoin_pending = true;
        }
        if self.selected_device.is_none() {
            self.selected_device = Some(self.device_id);
        }
        let blocked = self
            .devices
            .devices
            .get(&self.device_id)
            .map(|d| d.state == DeviceState::Blocked)
            .unwrap_or(false);
        let paused = self
            .devices
            .devices
            .get(&self.device_id)
            .map(|d| d.state == DeviceState::Paused)
            .unwrap_or(false);
        if paused && (is_new || reactivated || self.device_journal_pending) {
            self.device_journal_pending = true;
        }
        if (is_new || reactivated || self.device_journal_pending)
            && !blocked
            && !paused
            && self.state == SetupState::Ready
            && self.channel.is_some()
            && self.descriptor.is_some()
        {
            let self_active = self
                .devices
                .devices
                .get(&self.device_id)
                .is_some_and(|d| d.state == DeviceState::Active);
            if self.device_rejoin_pending && !self_active {
                self.device_journal_pending = true;
                return;
            }
            let record = if self.device_rejoin_pending {
                JournalRecord::DeviceRejoined {
                    id: self.device_id,
                    name,
                    at_unix: now,
                }
            } else {
                JournalRecord::DeviceSeen {
                    id: self.device_id,
                    name,
                    at_unix: now,
                }
            };
            match self.journal(record, now) {
                Ok(()) => {
                    self.device_journal_pending = false;
                    self.device_rejoin_pending = false;
                }
                Err(e) => {
                    self.device_journal_pending = true;
                    self.last_error =
                        Some(format!("Device information could not be sent to the channel; it will be retried: {e}"));
                }
            }
        } else if (is_new || reactivated || was_removed) && !blocked {
            self.device_journal_pending = true;
        }
    }

    fn ensure_self_not_blocked(&mut self) -> Result<()> {
        let blocked = self
            .devices
            .devices
            .get(&self.device_id)
            .map(|d| d.state == DeviceState::Blocked)
            .unwrap_or(false);
        if blocked {
            self.dmk = None;
            self.passphrase_memory = None;
            self.unlocked_via_recovery = false;
            self.state = SetupState::Locked;
            return Err(state_err(
                "This device is blocked; unblock it from another device",
            ));
        }
        Ok(())
    }

    pub fn sync_from_channel(&mut self) -> Result<bool> {
        let scan = self.begin_channel_sync()?;
        let messages = scan.scan()?;
        self.finish_channel_sync(&scan, messages)
    }

    pub fn begin_channel_sync(&self) -> Result<ChannelSync<T>> {
        let (Some(dmk), Some(channel)) = (self.dmk.clone(), self.channel.clone()) else {
            return Err(state_err("Unlock first"));
        };
        Ok(ChannelSync {
            channel_id: channel.id,
            transport: self.transport.clone(),
            dmk,
            drive_id: self.descriptor.as_ref().map(|d| d.drive_id),
        })
    }

    pub fn finish_channel_sync(
        &mut self,
        scan: &ChannelSync<T>,
        messages: Vec<ScannedMessage>,
    ) -> Result<bool> {
        let same_session = self.dmk.as_ref().is_some_and(|dmk| dmk.0 == scan.dmk.0)
            && self
                .channel
                .as_ref()
                .is_some_and(|c| c.id == scan.channel_id)
            && self.descriptor.as_ref().map(|d| d.drive_id) == scan.drive_id;
        if !same_session {
            return Err(state_err("The session changed during sync"));
        }
        self.load_index_from_messages(messages)?;
        let result = match self.devices.devices.get(&self.device_id) {
            Some(d) if d.state == DeviceState::Blocked => {
                self.lock();
                Err(state_err(
                    "This device has been blocked; the drive is locked",
                ))
            }
            Some(d) if d.state == DeviceState::Revoked => {
                self.lock();
                Err(state_err(
                    "This device's session was revoked; sign in again with your passphrase",
                ))
            }
            None if self.devices.removed.contains(&self.device_id) => {
                self.lock();
                Err(state_err(
                    "This device was removed from the list; the drive is locked",
                ))
            }
            _ if self.device_journal_pending => {
                self.register_self_device(now_unix(), false);
                Ok(true)
            }
            None => {
                self.register_self_device(now_unix(), false);
                Ok(true)
            }
            _ => Ok(true),
        };
        if result.is_ok() {
            self.record_successful_sync(now_unix());
        }
        result
    }

    fn record_successful_sync(&mut self, now: i64) {
        self.log.retain(|entry| entry.kind != LogKind::Sync);
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::Sync,
            file_id: None,
            name: None,
            bytes: 0,
            success: true,
        });
    }

    fn clear_sync_error(&mut self) {
        if self
            .last_error
            .as_deref()
            .is_some_and(|error| error.starts_with("Sync problem:"))
        {
            self.last_error = None;
        }
    }

    pub(crate) fn authorize_self(
        &self,
        action: DeviceAction,
        folder: Option<&FolderId>,
        now: i64,
    ) -> Result<()> {
        self.authorize_self_transfer(action, folder, now, 0)
    }

    pub(crate) fn authorize_self_transfer(
        &self,
        action: DeviceAction,
        folder: Option<&FolderId>,
        now: i64,
        transfer_bytes: u64,
    ) -> Result<()> {
        if self.restrictions_unknown {
            return Err(EngineError::Locked(
                "The device limit record could not be read; actions are disabled for safety"
                    .to_string(),
            ));
        }
        let decide = |folder: Option<&FolderId>| {
            self.devices.authorize_transfer(
                &self.device_id,
                action,
                folder,
                &self.log,
                now,
                &local_tz_offset_secs,
                transfer_bytes,
            )
        };
        if let Some(folder) = folder {
            if let Some(recovery) = self.devices.recovery_folder_id {
                let recovery_allowed = self
                    .devices
                    .devices
                    .get(&self.device_id)
                    .is_some_and(|d| d.recovery_codes_allowed);
                if !recovery_allowed {
                    let mut cursor = Some(*folder);
                    let mut hops = 0usize;
                    while let Some(current) = cursor {
                        if current == recovery {
                            return Err(EngineError::Locked(
                                "This device is not allowed: RecoveryCodesHidden".to_string(),
                            ));
                        }
                        hops += 1;
                        if hops > self.index.folders.len() + 1 {
                            break;
                        }
                        cursor = self.index.folders.get(&current).and_then(|f| f.parent);
                    }
                }
            }
        }
        match decide(folder) {
            Decision::Allow => Ok(()),
            Decision::Deny(DenyReason::FolderNotAllowed) => {
                let Some(folder) = folder else {
                    return Err(EngineError::Locked(
                        "This device is not allowed: FolderNotAllowed".to_string(),
                    ));
                };
                let allowed = self
                    .devices
                    .devices
                    .get(&self.device_id)
                    .and_then(|d| d.allowed_folders.clone());
                if let Some(allowed) = allowed {
                    let mut cursor = self.index.folders.get(folder).and_then(|f| f.parent);
                    let mut hops = 0usize;
                    while let Some(current) = cursor {
                        hops += 1;
                        if hops > self.index.folders.len() + 1 {
                            break;
                        }
                        let Some(entry) = self.index.folders.get(&current) else {
                            break;
                        };
                        if entry.trashed {
                            break;
                        }
                        if allowed.contains(&current) {
                            return match decide(Some(&current)) {
                                Decision::Allow => Ok(()),
                                Decision::Deny(reason) => Err(EngineError::Locked(format!(
                                    "This device is not allowed: {reason:?}"
                                ))),
                            };
                        }
                        cursor = entry.parent;
                    }
                }
                Err(EngineError::Locked(
                    "This device is not allowed: FolderNotAllowed".to_string(),
                ))
            }
            Decision::Deny(reason) => Err(EngineError::Locked(format!(
                "This device is not allowed: {reason:?}"
            ))),
        }
    }

    fn authorize_owner_self(&self) -> Result<()> {
        if self.index_incomplete {
            return Err(state_err(
                "The list is incomplete; owner actions are disabled",
            ));
        }
        self.authorize_owner_self_allow_incomplete()
    }

    fn authorize_owner_self_allow_incomplete(&self) -> Result<()> {
        if self.restrictions_unknown {
            return Err(state_err(
                "The device limit record could not be read; owner actions are disabled",
            ));
        }
        match self.devices.authorize_owner(&self.device_id) {
            Decision::Allow => Ok(()),
            Decision::Deny(reason) => Err(EngineError::Locked(format!(
                "This device is not allowed: {reason:?}"
            ))),
        }
    }

    fn authorize_folder_own_and_parent(
        &self,
        id: &FolderId,
        parent: Option<&FolderId>,
        now: i64,
    ) -> Result<()> {
        self.authorize_self(DeviceAction::Modify, Some(id), now)?;
        match parent {
            Some(parent) => self.authorize_self(DeviceAction::Modify, Some(parent), now),
            None => self.authorize_owner_self(),
        }
    }

    pub(crate) fn device_can_access_folder(&self, folder: &FolderId, now: i64) -> bool {
        self.authorize_self(DeviceAction::View, Some(folder), now)
            .is_ok()
    }

    pub(crate) fn device_can_traverse_folder(&self, folder: &FolderId, now: i64) -> bool {
        if self.device_can_access_folder(folder, now) {
            return true;
        }
        if self.authorize_self(DeviceAction::View, None, now).is_err() {
            return false;
        }
        let Some(device) = self.devices.devices.get(&self.device_id) else {
            return false;
        };
        let Some(allowed) = &device.allowed_folders else {
            return false;
        };
        allowed.iter().any(|target| {
            if self.devices.recovery_folder_id.as_ref() == Some(target)
                && !device.recovery_codes_allowed
            {
                return false;
            }
            let mut cursor = Some(*target);
            let mut hops = 0usize;
            while let Some(current) = cursor {
                if &current == folder {
                    return true;
                }
                hops += 1;
                if hops > self.index.folders.len() + 1 {
                    return false;
                }
                cursor = self.index.folders.get(&current).and_then(|f| f.parent);
            }
            false
        })
    }

    pub fn effective_rate_limits_bytes_per_sec(&self) -> (Option<u64>, Option<u64>) {
        let device = self.devices.devices.get(&self.device_id);
        let combine = |settings_kib: Option<u64>, device_bytes: Option<u64>| {
            let settings_bytes = settings_kib
                .filter(|v| *v > 0)
                .map(|v| v.saturating_mul(1024));
            match (settings_bytes, device_bytes.filter(|v| *v > 0)) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, b) => b,
            }
        };
        (
            combine(
                self.settings.upload_limit_kib_per_sec,
                device.and_then(|d| d.upload_limit_bytes_per_sec),
            ),
            combine(
                self.settings.download_limit_kib_per_sec,
                device.and_then(|d| d.download_limit_bytes_per_sec),
            ),
        )
    }

    fn rotate_session_wrap_key(&mut self) -> bool {
        match MasterKey::try_generate() {
            Ok(key) => {
                self.session_wrap_key = Some(zeroize::Zeroizing::new(key.0));
                self.session_wrap_key_persisted = false;
                true
            }
            Err(_) => {
                self.session_wrap_key = None;
                self.session_wrap_key_persisted = false;
                self.session_error =
                    Some("Could not create the session wrap key; it will not reopen without the passphrase".into());
                false
            }
        }
    }

    fn session_wrap_key(&mut self) -> Option<MasterKey> {
        if self.session_wrap_key.is_none() && !self.rotate_session_wrap_key() {
            return None;
        }
        self.session_wrap_key.as_ref().map(|key| MasterKey(**key))
    }

    fn save_session(&mut self) {
        let (Some(channel), Some(descriptor), Some(dmk)) = (
            self.channel.clone(),
            self.descriptor.clone(),
            self.dmk.clone(),
        ) else {
            self.session_error = Some(
                "Could not save the session; it will not reopen without the passphrase".to_string(),
            );
            return;
        };
        if !self.session_wrap_key_persisted {
            self.session_error = Some(
                "Could not save the session wrap key; it will not reopen without the passphrase"
                    .to_string(),
            );
            return;
        }
        let Some(wrap_key) = self.session_wrap_key() else {
            return;
        };
        let aad = format!(
            "td-session-v3:{}:{}:{}",
            channel.id,
            hex(&descriptor.drive_id),
            hex(&self.device_id)
        );
        let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(40));
        plain.extend_from_slice(&now_unix().saturating_add(SESSION_TTL_SECS).to_be_bytes());
        plain.extend_from_slice(&dmk.0);
        let (nonce, ct) = match seal_with_master_key(&wrap_key, aad.as_bytes(), &plain) {
            Ok(sealed) => sealed,
            Err(e) => {
                self.session_error = Some(e.to_string());
                return;
            }
        };
        let secret = zeroize::Zeroizing::new(format!(
            "v3:{}:{}:{}:{}:{}",
            channel.id,
            hex(&descriptor.drive_id),
            hex(&self.device_id),
            hex(&nonce),
            hex(&ct)
        ));
        let target = format!("drive-{}", hex(&descriptor.drive_id));
        match self.session_store.save(&target, &secret) {
            Ok(()) => {
                self.session_error = None;
                self.session_clear_failed = false;
            }
            Err(e) => self.session_error = Some(e.to_string()),
        }
    }

    pub fn restore_session(&mut self) -> Result<bool> {
        if self.session_clear_failed {
            return Ok(false);
        }
        let (Some(channel), Some(descriptor)) = (&self.channel, &self.descriptor) else {
            return Ok(false);
        };
        let channel_id = channel.id;
        let candidates = self.descriptor_candidate_list();
        let mut drive_ids: Vec<DriveId> = vec![descriptor.drive_id];
        for candidate in &candidates {
            if !drive_ids.contains(&candidate.drive_id) {
                drive_ids.push(candidate.drive_id);
            }
        }
        let mut found: Option<(VaultDescriptor, MasterKey, i64)> = None;
        for drive_id in drive_ids {
            let target = format!("drive-{}", hex(&drive_id));
            let secret = match self.session_store.load(&target) {
                Ok(Some(secret)) => secret,
                Ok(None) => continue,
                Err(e) => {
                    self.session_error = Some(e.to_string());
                    continue;
                }
            };
            let secret = zeroize::Zeroizing::new(secret);
            let parts: Vec<&str> = secret.split(':').collect();
            if parts.first() == Some(&"v2") {
                let _ = self.session_store.clear(&target);
                continue;
            }
            if parts.len() != 6
                || parts[0] != "v3"
                || parts[1].parse::<i64>().ok() != Some(channel_id)
                || parts[2] != hex(&drive_id)
                || parts[3] != hex(&self.device_id)
            {
                continue;
            }
            let Some(wrap_key) = self.session_wrap_key.as_ref().map(|k| MasterKey(**k)) else {
                continue;
            };
            let (Some(nonce), Some(ct)) = (unhex_vec(parts[4]), unhex_vec(parts[5])) else {
                continue;
            };
            let Ok(nonce) = <[u8; 24]>::try_from(nonce.as_slice()) else {
                continue;
            };
            let aad = format!(
                "td-session-v3:{}:{}:{}",
                channel_id,
                hex(&drive_id),
                hex(&self.device_id)
            );
            let Ok(plain) = open_with_master_key(&wrap_key, aad.as_bytes(), &nonce, &ct) else {
                continue;
            };
            let plain = zeroize::Zeroizing::new(plain);
            if plain.len() != 40 {
                continue;
            }
            let expiry = i64::from_be_bytes(plain[..8].try_into().unwrap());
            if expiry <= now_unix() {
                let _ = self.session_store.clear(&target);
                continue;
            }
            let dmk = MasterKey(plain[8..].try_into().unwrap());
            if let Some(authentic) = candidates
                .iter()
                .filter(|d| d.drive_id == drive_id && d.verify_metadata(&dmk))
                .max_by_key(|d| d.generation)
            {
                found = Some((authentic.clone(), dmk, expiry));
                break;
            }
        }
        if let Some((authentic, dmk, _)) = &found {
            let fork = candidates.iter().any(|c| {
                c.drive_id == authentic.drive_id
                    && c.generation == authentic.generation
                    && c.encode_body() != authentic.encode_body()
                    && c.verify_metadata(dmk)
            });
            let truncated_replay = self.descriptor_scan_truncated
                && !(descriptor.encode() == authentic.encode()
                    && self.known_heads.get(&authentic.drive_id).is_some_and(|h| {
                        h.descriptor_generation == authentic.generation
                            && h.descriptor_generation > 0
                    }));
            if fork || truncated_replay {
                return Ok(false);
            }
        }
        let Some((authentic, dmk, expiry)) = found else {
            return Ok(false);
        };
        if self.descriptor_rolled_back(&authentic) {
            self.last_error = Some(
                "The channel's vault descriptor is older than the one seen before; unlocking is disabled"
                    .to_string(),
            );
            return Ok(false);
        }
        self.claim_legacy_head(authentic.drive_id);
        self.note_authentic_descriptor(&authentic);
        self.descriptor = Some(authentic);
        self.dmk = Some(dmk);
        if let Err(e) = self.load_index_from_channel() {
            self.dmk = None;
            return Err(e);
        }
        if self.devices.removed.contains(&self.device_id) {
            self.lock();
            return Err(state_err("This device was removed from the list"));
        }
        if self
            .devices
            .devices
            .get(&self.device_id)
            .is_some_and(|d| d.state == DeviceState::Revoked)
        {
            self.lock();
            return Err(state_err(
                "This device's session was revoked; sign in again with your passphrase",
            ));
        }
        self.state = SetupState::Ready;
        self.register_self_device(now_unix(), false);
        self.ensure_self_not_blocked()?;
        if expiry.saturating_sub(now_unix()) < SESSION_TTL_SECS / 2 {
            self.save_session();
        }
        self.restore_pending();
        Ok(true)
    }

    fn sorted_devices(&self) -> Vec<&td_core::devices::DeviceRecord> {
        let mut devices: Vec<_> = self.devices.devices.values().collect();
        devices.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then_with(|| a.id.cmp(&b.id))
        });
        devices
    }

    pub fn device_rows(&self) -> Vec<String> {
        self.sorted_devices()
            .into_iter()
            .map(|d| {
                format!(
                    "{} — {:?}{}",
                    d.name,
                    d.state,
                    if d.id == self.device_id {
                        " (this device)"
                    } else {
                        ""
                    }
                )
            })
            .collect()
    }

    pub fn select_device_at(&mut self, index: usize) -> Result<()> {
        let id = self
            .sorted_devices()
            .get(index)
            .map(|d| d.id)
            .ok_or_else(|| state_err("That device does not exist"))?;
        self.selected_device = Some(id);
        Ok(())
    }

    fn anchor_descriptor_generation(&mut self) -> Result<()> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Channel not found"))?;
        let dmk = self.require_unlocked()?.clone();
        let mut descriptor = self.ensure_descriptor_current(&dmk)?;
        descriptor.bump_generation()?;
        descriptor.seal_metadata(&dmk)?;
        self.post_record_verified(channel.id, "descriptor", &descriptor.encode())?;
        self.note_authentic_descriptor(&descriptor);
        self.descriptor = Some(descriptor);
        self.snapshot_anchor_bypass = true;
        self.post_snapshot_best_effort(now_unix());
        self.snapshot_anchor_bypass = false;
        Ok(())
    }

    pub fn device_control(&mut self, control: &str) -> Result<()> {
        self.require_unlocked()?;
        let id = self
            .selected_device
            .ok_or_else(|| state_err("No device selected"))?;
        // Self-lockout guard: tightening your ONLY device
        // (pause/block/revoke/remove/read-only) left no way
        // back in-app and forced a full re-setup. Refuse it
        // here, not just in the UI; another device can still
        // do it, and loosening (resume/unblock/read-only-off)
        // always stays allowed.
        if id == self.device_id
            && matches!(
                control,
                "block" | "revoke" | "pause" | "remove" | "read-only-on"
            )
            && !self.devices.devices.values().any(|d| {
                d.id != self.device_id && self.devices.authorize_owner(&d.id) == Decision::Allow
            })
        {
            return Err(state_err(
                "This is your only device, so it cannot be paused, blocked, revoked, removed or made read-only. Add another device first.",
            ));
        }
        // Tightening another device, or any control of
        // another device, needs owner authorization.
        // Loosening THIS device (resume/unblock/
        // read-only-off/reactivate) must stay possible
        // after passphrase unlock, or a device paused
        // before the self-lockout guard existed could
        // never recover in-app.
        // A folder-restricted, blocked or revoked device
        // must not loosen itself: those are owner-imposed.
        let own = self.devices.devices.get(&self.device_id);
        let self_loosening = id == self.device_id
            && !self.restrictions_unknown
            && own.is_some_and(|d| {
                d.allowed_folders.is_none()
                    && matches!(
                        d.state,
                        td_core::devices::DeviceState::Active
                            | td_core::devices::DeviceState::Paused
                    )
            })
            && matches!(control, "resume" | "read-only-off");
        let self_tightening = id == self.device_id
            && matches!(control, "block" | "revoke" | "pause" | "read-only-on");
        if !self_tightening && !self_loosening {
            self.authorize_owner_self()?;
        }
        let before = self.devices.clone();
        let done = match control {
            "revoke" => self.devices.revoke(&id),
            "block" => self.devices.block(&id),
            "unblock" => self.devices.unblock(&id),
            "pause" => self.devices.pause(&id),
            "resume" => self.devices.resume(&id),
            "read-only-on" | "read-only-off" => match self.devices.devices.get_mut(&id) {
                Some(d) => {
                    d.read_only = control == "read-only-on";
                    true
                }
                None => false,
            },
            "reactivate" => self.devices.reactivate(&id, now_unix()),
            "remove" => self.devices.remove(&id),
            _ => return Err(state_err("Unknown device control action")),
        };
        if !done {
            self.devices = before;
            return Err(state_err("Could not control the device"));
        }
        let now = now_unix();
        let record = if control == "remove" {
            JournalRecord::DeviceRemoved { id }
        } else {
            let d = self.devices.devices.get(&id).cloned();
            match d {
                Some(d) => JournalRecord::DeviceChanged {
                    id,
                    state_code: d.state.code(),
                    read_only: d.read_only,
                    upload_limit_bytes_per_sec: d.upload_limit_bytes_per_sec,
                    download_limit_bytes_per_sec: d.download_limit_bytes_per_sec,
                    monthly_limit_bytes: d.monthly_limit_bytes,
                    at_unix: now,
                },
                None => {
                    self.devices = before;
                    return Err(state_err("Could not control the device"));
                }
            }
        };
        if let Err(e) = self.journal(record, now) {
            self.devices = before;
            return Err(e);
        }
        if let Err(e) = self.anchor_descriptor_generation() {
            // The tightening journal is already posted; a failed
            // anchor must not leave a self-blocked/revoked/removed
            // device unlocked in this session.
            if id == self.device_id && matches!(control, "block" | "revoke" | "remove") {
                self.lock();
            }
            return Err(e);
        }
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::DeviceEvent,
            file_id: None,
            name: Some(control.to_string()),
            bytes: 0,
            success: true,
        });
        if control == "remove" {
            self.selected_device = self.sorted_devices().first().map(|d| d.id);
        }
        if id == self.device_id && matches!(control, "block" | "revoke" | "remove") {
            self.lock();
        }
        Ok(())
    }

    pub fn set_device_limits(
        &mut self,
        id: DeviceId,
        upload_limit_bytes_per_sec: Option<u64>,
        download_limit_bytes_per_sec: Option<u64>,
        monthly_limit_bytes: Option<u64>,
        now: i64,
    ) -> Result<()> {
        self.require_unlocked()?;
        self.authorize_owner_self()?;
        let before = self.devices.clone();
        let Some(d) = self.devices.devices.get_mut(&id) else {
            return Err(state_err("Device not found"));
        };
        d.upload_limit_bytes_per_sec = upload_limit_bytes_per_sec;
        d.download_limit_bytes_per_sec = download_limit_bytes_per_sec;
        d.monthly_limit_bytes = monthly_limit_bytes;
        let d = d.clone();
        let record = JournalRecord::DeviceChanged {
            id,
            state_code: d.state.code(),
            read_only: d.read_only,
            upload_limit_bytes_per_sec: d.upload_limit_bytes_per_sec,
            download_limit_bytes_per_sec: d.download_limit_bytes_per_sec,
            monthly_limit_bytes: d.monthly_limit_bytes,
            at_unix: now,
        };
        if let Err(e) = self.journal(record, now) {
            self.devices = before;
            return Err(e);
        }
        self.anchor_descriptor_generation()?;
        Ok(())
    }

    pub fn set_device_folder_access(
        &mut self,
        id: DeviceId,
        allowed_folders: Option<std::collections::BTreeSet<FolderId>>,
        recovery_codes_allowed: bool,
        now: i64,
    ) -> Result<()> {
        self.require_unlocked()?;
        self.authorize_owner_self()?;
        if !self.devices.devices.contains_key(&id) {
            return Err(state_err("Device not found"));
        }
        if self.devices.recovery_folder_id.is_none() {
            let matches: Vec<_> = self
                .index
                .folders
                .values()
                .filter(|f| {
                    !f.trashed && f.name == "Recovery Codes" && f.parent == Some(ROOT_FOLDER_ID)
                })
                .collect();
            match matches.len() {
                0 => {}
                1 => self.devices.recovery_folder_id = Some(matches[0].id),
                _ => return Err(state_err(
                    "There are multiple Recovery Codes folders; it is not clear which one is real",
                )),
            }
        }
        let before = self.devices.clone();
        let d = self.devices.devices.get_mut(&id).unwrap();
        d.allowed_folders = allowed_folders.clone();
        d.recovery_codes_allowed = recovery_codes_allowed;
        let record = JournalRecord::DeviceAccessChanged {
            id,
            allowed_folders: allowed_folders.map(|set| set.into_iter().collect()),
            recovery_codes_allowed,
            recovery_folder_id: self.devices.recovery_folder_id,
            at_unix: now,
        };
        if let Err(e) = self.journal(record, now) {
            self.devices = before;
            return Err(e);
        }
        self.anchor_descriptor_generation()?;
        Ok(())
    }

    pub fn journal_gap_pending(&self) -> bool {
        self.index_incomplete && self.journal_gap_only
    }

    pub fn known_head_repair_pending(&self) -> bool {
        self.known_head_unreadable
    }

    pub fn repair_known_head_anchor(&mut self, passphrase: &str) -> Result<()> {
        if !self.known_head_unreadable {
            return Err(state_err("No anchor repair state"));
        }
        let dir = self.state_dir.clone().ok_or_else(|| {
            state_err("The local state folder is not known; anchor repair cannot run")
        })?;
        self.known_head_unreadable = false;
        if let Err(e) = self.unlock(passphrase) {
            self.known_head_unreadable = true;
            self.restrictions_unknown = true;
            self.index_incomplete = true;
            return Err(e);
        }
        self.expected_snapshot_head_hash = None;
        if let Err(e) = self.save_local_state(&dir) {
            self.known_head_unreadable = true;
            self.restrictions_unknown = true;
            self.index_incomplete = true;
            self.lock();
            return Err(e);
        }
        Ok(())
    }

    pub fn accept_journal_gap_and_repair(&mut self, now: i64) -> Result<()> {
        self.require_unlocked()?;
        if self.passphrase_memory.is_none() {
            return Err(state_err(
                "To repair the journal, unlock with your passphrase and try again",
            ));
        }
        if !self.index_incomplete || !self.journal_gap_only {
            return Err(state_err("No journal gap repair state"));
        }
        if !self.restrictions_unknown {
            self.authorize_owner_self_allow_incomplete()?;
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Channel not found"))?;
        let admins = self.refresh_admins()?;
        let self_id = self.transport().self_user_id()?;
        let is_creator = self_id.is_some()
            && admins
                .iter()
                .any(|a| a.creator && Some(a.user_id) == self_id);
        if !is_creator {
            return Err(state_err(
                "Journal repair can only be done with the channel owner account; this account is not the owner",
            ));
        }
        self.index_incomplete = false;
        let restrictions_were_unknown = self.restrictions_unknown;
        self.restrictions_unknown = false;
        // Creator account plus passphrase were verified above, so
        // the repair snapshot may anchor even a restricted device.
        // Without the bypass prepare_snapshot silently posts
        // nothing for a restricted device and the corrupt journals
        // below would be deleted with no snapshot anchoring state.
        let sequence_before = self.snapshot_sequence;
        self.snapshot_anchor_bypass = true;
        let snapshot_result = self.post_snapshot(now);
        self.snapshot_anchor_bypass = false;
        if let Err(e) = snapshot_result {
            self.index_incomplete = true;
            self.restrictions_unknown = restrictions_were_unknown;
            return Err(e);
        }
        if self.snapshot_sequence <= sequence_before {
            self.index_incomplete = true;
            self.restrictions_unknown = restrictions_were_unknown;
            return Err(state_err(
                "The repair snapshot was not set; no journals were deleted",
            ));
        }
        let delete_ids = std::mem::take(&mut self.journal_repair_delete_ids);
        if !delete_ids.is_empty() {
            let delete_result = self.transport().delete_messages(channel.id, &delete_ids);
            match delete_result {
                Ok(deleted) if deleted >= delete_ids.len() => {}
                Ok(_) => {
                    self.journal_repair_delete_ids = delete_ids;
                    self.index_incomplete = true;
                    self.restrictions_unknown = restrictions_were_unknown;
                    return Err(state_err(
                        "Not all corrupt journals could be deleted; try again with the owner account",
                    ));
                }
                Err(e) => {
                    self.journal_repair_delete_ids = delete_ids;
                    self.index_incomplete = true;
                    self.restrictions_unknown = restrictions_were_unknown;
                    return Err(e);
                }
            }
        }
        if let Ok((valid_snapshots, identities)) = self.scan_history_for_prune(channel.id) {
            self.prune_channel_history(&valid_snapshots, &identities);
        }
        self.journal_gap_only = false;
        self.repair_attempted = true;
        match self.load_index_from_channel() {
            Ok(()) => Ok(()),
            Err(e) => {
                self.index_incomplete = true;
                self.journal_gap_only = true;
                self.restrictions_unknown = restrictions_were_unknown;
                Err(e)
            }
        }
    }

    pub fn reset_device_identity(&mut self, now: i64) -> Result<()> {
        self.require_unlocked()?;
        self.authorize_owner_self()?;
        if self.passphrase_memory.is_none() {
            return Err(state_err(
                "To reset the device identity, unlock with your passphrase and try again",
            ));
        }
        let old_id = self.device_id;
        let name = self
            .devices
            .devices
            .get(&old_id)
            .map(|d| d.name.clone())
            .unwrap_or_else(|| "This device".to_string());
        let new_id = random_id();
        let devices_before = self.devices.clone();
        let selected_before = self.selected_device;
        self.device_id = new_id;
        self.devices.register(new_id, name.clone(), now);
        self.devices.remove(&old_id);
        self.selected_device = Some(new_id);
        if let Err(e) = self.journal_batch(
            vec![
                JournalRecord::DeviceSeen {
                    id: new_id,
                    name,
                    at_unix: now,
                },
                JournalRecord::DeviceRemoved { id: old_id },
            ],
            now,
        ) {
            self.devices = devices_before;
            self.device_id = old_id;
            self.selected_device = selected_before;
            return Err(e);
        }
        self.save_session();
        if let Some(e) = &self.session_error {
            self.last_error = Some(format!(
                "A new identity was set, but the session could not be bound; the passphrase will be needed next time: {e}"
            ));
        }
        self.device_id_persisted = true;
        if let Some(dir) = self.state_dir.clone() {
            if let Err(e) = self.save_local_state(&dir) {
                self.last_error = Some(format!(
                    "A new identity was set, but it could not be saved to local state: {e}"
                ));
            }
        }
        Ok(())
    }

    pub fn cycle_selected_device_limit(&mut self, kind: &str, now: i64) -> Result<()> {
        let id = self
            .selected_device
            .ok_or_else(|| state_err("No device selected"))?;
        let d = self
            .devices
            .devices
            .get(&id)
            .cloned()
            .ok_or_else(|| state_err("Device not found"))?;
        let cycle_rate = |current: Option<u64>| match current {
            None => Some(1024 * 1024),
            Some(v) if v < 5 * 1024 * 1024 => Some(5 * 1024 * 1024),
            Some(v) if v < 10 * 1024 * 1024 => Some(10 * 1024 * 1024),
            _ => None,
        };
        let cycle_monthly = |current: Option<u64>| match current {
            None => Some(1024 * 1024 * 1024),
            Some(v) if v < 5 * 1024 * 1024 * 1024 => Some(5 * 1024 * 1024 * 1024),
            Some(v) if v < 10 * 1024 * 1024 * 1024 => Some(10 * 1024 * 1024 * 1024),
            _ => None,
        };
        let (up, down, monthly) = match kind {
            "upload" => (
                cycle_rate(d.upload_limit_bytes_per_sec),
                d.download_limit_bytes_per_sec,
                d.monthly_limit_bytes,
            ),
            "download" => (
                d.upload_limit_bytes_per_sec,
                cycle_rate(d.download_limit_bytes_per_sec),
                d.monthly_limit_bytes,
            ),
            "monthly" => (
                d.upload_limit_bytes_per_sec,
                d.download_limit_bytes_per_sec,
                cycle_monthly(d.monthly_limit_bytes),
            ),
            _ => return Err(state_err("Unknown limit")),
        };
        self.set_device_limits(id, up, down, monthly, now)
    }

    pub fn selected_device_stats(
        &self,
    ) -> (String, String, String, String, String, String, String) {
        let none = || "No limit".to_string();
        let Some(d) = self
            .selected_device
            .and_then(|id| self.devices.devices.get(&id))
        else {
            return (
                "0 B".into(),
                "0 B".into(),
                "0 B up · 0 B down".into(),
                "Never".into(),
                none(),
                none(),
                none(),
            );
        };
        let totals = totals_by_device(&self.log);
        let (up, down) = totals.get(&d.id).copied().unwrap_or((0, 0));
        let now = now_unix();
        let today = date_of(now, local_tz_offset_secs(now));
        let month = td_core::activity::device_month_bytes(
            &self.log,
            &d.id,
            today.year,
            today.month,
            &local_tz_offset_secs,
        );
        let rate = |v: Option<u64>| {
            v.map(|bytes_per_sec| format!("{}/s", format_bytes(bytes_per_sec)))
                .unwrap_or_else(none)
        };
        (
            format_bytes(up),
            format_bytes(down),
            format!(
                "{} up · {} down this month",
                format_bytes(month.0),
                format_bytes(month.1)
            ),
            if d.last_active_unix > 0 {
                d.last_active_unix.to_string()
            } else {
                "Never".into()
            },
            rate(d.upload_limit_bytes_per_sec),
            rate(d.download_limit_bytes_per_sec),
            d.monthly_limit_bytes.map(format_bytes).unwrap_or_else(none),
        )
    }

    pub fn selected_device_text(&self) -> String {
        let Some(id) = self.selected_device else {
            return "No device selected".to_string();
        };
        let Some(d) = self.devices.devices.get(&id) else {
            return "No device selected".to_string();
        };
        let totals = totals_by_device(&self.log);
        let (up, down) = totals.get(&id).copied().unwrap_or((0, 0));
        format!(
            "{}\nState: {:?} · Read only: {}\nUploaded {} · Downloaded {}\nLast active: {}",
            d.name,
            d.state,
            if d.read_only { "yes" } else { "no" },
            format_bytes(up),
            format_bytes(down),
            d.last_active_unix
        )
    }

    pub fn heatmap(&self, now: i64) -> (String, Vec<i32>, String, String, String, i32) {
        let today = date_of(now, local_tz_offset_secs(now));
        let offset = self.activity_month_offset.clamp(-1200, 0);
        let total_months = (today.year as i64)
            .saturating_mul(12)
            .saturating_add(today.month as i64 - 1)
            .saturating_add(offset as i64);
        let year = total_months.div_euclid(12) as i32;
        let month = (total_months.rem_euclid(12) + 1) as i32;
        let month = month as u32;
        let activity = month_activity(
            &self.log,
            year,
            month,
            &local_tz_offset_secs,
            None,
            self.activity_filter,
        );
        let max = activity
            .days
            .iter()
            .map(|d| d.total(self.activity_filter))
            .max()
            .unwrap_or(0);
        let mut levels: Vec<i32> = activity
            .days
            .iter()
            .map(|d| heat_level(d.total(self.activity_filter), max) as i32)
            .collect();
        levels.resize(35, -1);
        let names = [
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ];
        let selected = self
            .activity_selected_day
            .filter(|d| *d >= 1 && *d <= days_in_month(year, month))
            // A future day in the current month has no
            // activity to show; selecting it only confused.
            .filter(|d| !(year == today.year && month == today.month && *d > today.day))
            .unwrap_or(if year == today.year && month == today.month {
                today.day
            } else {
                1
            });
        let day = activity.days[(selected - 1) as usize];
        (
            format!("{} {}", names[(month - 1) as usize], year),
            levels,
            format!(
                "{} up · {} down",
                format_bytes(activity.uploaded),
                format_bytes(activity.downloaded)
            ),
            activity
                .busiest_day
                .map(|d| {
                    format!(
                        "{} {} · {}",
                        names[(month - 1) as usize],
                        d.day,
                        format_bytes(d.total(self.activity_filter))
                    )
                })
                .unwrap_or_else(|| "—".to_string()),
            format!(
                "{} {} — Uploaded {} · Downloaded {}",
                names[(month - 1) as usize],
                selected,
                format_bytes(day.uploaded),
                format_bytes(day.downloaded)
            ),
            selected as i32,
        )
    }

    pub fn choose_existing_channel(&mut self, channel: ChannelRef) -> Result<bool> {
        let messages = self.transport().scan_channel(channel.id)?;
        let scan_truncated = messages
            .iter()
            .any(|m| m.caption.strip_prefix(RECORD_CAPTION_PREFIX) == Some("truncated-descriptor"));
        let newest_descriptor = messages
            .iter()
            .filter(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor"))
            .max_by_key(|m| m.message_id);
        let candidates = self.collect_descriptor_candidates(&messages, scan_truncated);
        let scan_was_truncated = self.descriptor_scan_truncated;
        let mut unreadable_newer = false;
        if candidates.is_empty() {
            if newest_descriptor.is_some() {
                return Err(state_err(
                    "Could not read the vault descriptor; check the channel or connection and try again",
                ));
            }
            let orphan = messages.iter().any(|m| {
                m.caption.starts_with("TD1.") || m.caption.starts_with(RECORD_CAPTION_PREFIX)
            });
            if orphan {
                return Err(state_err(
                    "This channel already has Tele Stash data, but no vault descriptor was found. Setting up a new vault would make the existing files unreadable, so nothing was set up. Choose a channel that has a descriptor, or create a truly empty new channel.",
                ));
            }
        } else {
            let newest_readable = candidates
                .iter()
                .map(|(_, id, _)| *id)
                .max()
                .unwrap_or(i64::MIN);
            if messages.iter().any(|m| {
                m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor")
                    && m.document.is_none()
                    && m.message_id > newest_readable
            }) {
                unreadable_newer = true;
                self.last_error =
                    Some("One vault descriptor could not be read; the rest will be used for verification".to_string());
            }
        }
        let descriptor = candidates.first().map(|(_, _, d)| d.clone());
        // Choosing a channel while unlocked must lock the current
        // drive first (session, cache, lock generation), not just
        // drop the DMK: staged mount work keyed by lock_generation
        // could otherwise resume after re-unlock, and a different
        // channel kept the old drive's session restorable.
        let switching_drive = self
            .channel
            .as_ref()
            .is_some_and(|old| old.id != channel.id)
            || (self.descriptor.is_some()
                && self.descriptor.as_ref().map(|d| d.drive_id)
                    != descriptor.as_ref().map(|d| d.drive_id));
        if self.dmk.is_some() {
            self.lock();
        }
        if switching_drive {
            // Same channel but a different (or vanished) vault:
            // the old index, devices, pending uploads and snapshot
            // head belong to the old drive and must not carry over.
            self.reset_drive_state();
            self.descriptor_scan_truncated = scan_was_truncated;
            if unreadable_newer {
                let warning = "One vault descriptor could not be read; the rest will be used for verification";
                self.last_error = Some(match self.last_error.take() {
                    Some(existing) => format!("{existing}; {warning}"),
                    None => warning.to_string(),
                });
            }
        }
        self.channel = Some(channel);
        if let Some(d) = &descriptor {
            self.apply_known_head(d.drive_id);
        }
        self.descriptor_candidates = candidates.into_iter().map(|(_, _, d)| d).collect();
        match descriptor {
            Some(d) => {
                self.descriptor = Some(d);
                self.state = SetupState::NeedsPassphrase { existing: true };
                Ok(true)
            }
            None => {
                self.descriptor = None;
                self.descriptor_candidates.clear();
                self.state = SetupState::NeedsPassphrase { existing: false };
                Ok(false)
            }
        }
    }

    // ---- Passphrase, recovery code, lock/unlock ----

    pub fn set_passphrase(&mut self, passphrase: &str) -> Result<Vec<String>> {
        if self.state != (SetupState::NeedsPassphrase { existing: false })
            || self.descriptor.is_some()
        {
            return Err(state_err(
                "This channel already has a vault; unlock it with your passphrase",
            ));
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Select a channel first"))?;
        if !passphrase_strong_enough(passphrase) {
            return Err(state_err(
                "The passphrase is not strong enough: use a phrase of five to seven different words, not the same word repeated",
            ));
        }
        let messages = self.transport().scan_channel(channel.id)?;
        if messages
            .iter()
            .any(|m| m.caption.starts_with("TD1.") || m.caption.starts_with(RECORD_CAPTION_PREFIX))
        {
            return Err(state_err(
                "This channel already has Tele Stash data, so a new vault was not set up. Unlock it with your existing passphrase.",
            ));
        }
        let dmk = MasterKey::try_generate()?;
        let (recovery, codes) = RecoveryCodeSet::generate(&dmk, self.kdf)?;
        let mut descriptor = VaultDescriptor {
            drive_id: random_id(),
            passphrase_wrapped: wrap_master_key(passphrase.as_bytes(), &dmk, self.kdf)?,
            recovery,
            verifier: None,
            generation: 1,
            mac: None,
        };
        descriptor.seal_metadata(&dmk)?;
        self.post_record_verified(channel.id, "descriptor", &descriptor.encode())?;
        self.legacy_claim_ineligible.insert(descriptor.drive_id);
        self.apply_known_head(descriptor.drive_id);
        self.note_authentic_descriptor(&descriptor);
        self.descriptor = Some(descriptor);
        self.dmk = Some(dmk);
        self.passphrase_memory = Some(zeroize::Zeroizing::new(passphrase.to_string()));
        self.index = DriveIndex::new();
        self.pending_codes = codes.clone();
        self.state = SetupState::ShowingRecoveryCodes;
        self.post_snapshot_best_effort(now_unix());
        Ok(codes)
    }

    pub fn confirm_codes_written(&mut self, typed: &str) -> Result<()> {
        if self.state != SetupState::ShowingRecoveryCodes {
            return Err(state_err("Not at the recovery code display step"));
        }
        let typed = zeroize::Zeroizing::new(normalize_code(typed));
        if !self
            .pending_codes
            .iter()
            .any(|c| normalize_code(c) == *typed)
        {
            return Err(state_err(
                "The code you typed does not match; check it and type it again",
            ));
        }
        self.pending_codes.clear();
        self.state = SetupState::Ready;
        self.register_self_device(now_unix(), true);
        self.save_session();
        Ok(())
    }

    pub fn pending_codes(&self) -> &[String] {
        &self.pending_codes
    }

    fn refresh_descriptor_from_channel(&mut self) -> bool {
        let (Some(channel), Some(current)) = (self.channel.clone(), self.descriptor.clone()) else {
            return true;
        };
        let Ok(messages) = self.transport().scan_channel(channel.id) else {
            return false;
        };
        let scan_truncated = messages
            .iter()
            .any(|m| m.caption.strip_prefix(RECORD_CAPTION_PREFIX) == Some("truncated-descriptor"));
        // Keep descriptors for other drive_ids as unlock
        // candidates (a recreated vault next to a superseded known
        // descriptor must stay reachable); only same-drive
        // candidates may replace the current descriptor below.
        let mut candidates: Vec<(u64, i64, VaultDescriptor)> =
            self.collect_descriptor_candidates(&messages, scan_truncated);
        if candidates.is_empty() {
            return true;
        }
        let newest_readable = candidates
            .iter()
            .map(|(_, id, _)| *id)
            .max()
            .unwrap_or(i64::MIN);
        if messages.iter().any(|m| {
            m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor")
                && m.document.is_none()
                && m.message_id > newest_readable
        }) {
            self.last_error = Some(
                "One vault descriptor could not be read; the rest will be used for verification"
                    .to_string(),
            );
        }
        if !candidates
            .iter()
            .any(|(_, _, d)| d.encode() == current.encode())
        {
            candidates.push((current.generation, i64::MIN, current.clone()));
            candidates.sort_by_key(|(generation, message_id, _)| {
                (
                    std::cmp::Reverse(*generation),
                    std::cmp::Reverse(*message_id),
                )
            });
        }
        if let Some((generation, _, newest_same_drive)) = candidates
            .iter()
            .find(|(_, _, d)| d.drive_id == current.drive_id)
        {
            if *generation >= current.generation {
                self.descriptor = Some(newest_same_drive.clone());
            }
        }
        self.descriptor_candidates = candidates.into_iter().map(|(_, _, d)| d).collect();
        true
    }

    fn check_unlock_throttle(&self) -> Result<()> {
        let wait = self.unlock_not_before_unix.saturating_sub(now_unix());
        if wait > 0 {
            return Err(state_err(&format!(
                "Too many failed unlock attempts; try again in {wait} seconds"
            )));
        }
        Ok(())
    }

    fn note_unlock_failure(&mut self) {
        self.unlock_failures = self.unlock_failures.saturating_add(1);
        if self.unlock_failures >= 5 {
            let shift = (self.unlock_failures - 5).min(6);
            let delay = (5i64 << shift).min(300);
            self.unlock_not_before_unix = now_unix().saturating_add(delay);
        }
    }

    fn note_unlock_success(&mut self) {
        self.unlock_failures = 0;
        self.unlock_not_before_unix = 0;
    }

    pub fn unlock(&mut self, passphrase: &str) -> Result<()> {
        self.check_unlock_throttle()?;
        let local_descriptor_encode = self.descriptor.as_ref().map(|d| d.encode());
        if !self.refresh_descriptor_from_channel() {
            return Err(state_err(
                "The vault descriptor could not be verified; please try again",
            ));
        }
        if self.descriptor.is_none() {
            return Err(state_err("No vault descriptor; select a channel first"));
        }
        let mut candidates = self.descriptor_candidate_list();
        if let Some(local) = &local_descriptor_encode {
            candidates.sort_by_key(|c| c.encode() != *local);
        }
        let mut chosen: Option<(VaultDescriptor, MasterKey)> = None;
        let mut opened_but_tampered = false;
        let mut tried_wrapped: Vec<(&WrappedKey, Option<MasterKey>)> = Vec::new();
        const MAX_ARGON2_WORK: u64 = 16 * 64 * 1024 * 3;
        let mut argon2_work: u64 = 0;
        let mut argon2_budget_exhausted = false;
        for candidate in &candidates {
            if !tried_wrapped
                .iter()
                .any(|(w, _)| *w == &candidate.passphrase_wrapped)
                && argon2_work.saturating_add(
                    u64::from(candidate.passphrase_wrapped.kdf.memory_kib)
                        * u64::from(candidate.passphrase_wrapped.kdf.iterations),
                ) > MAX_ARGON2_WORK
            {
                argon2_budget_exhausted = true;
                break;
            }
            let dmk = match tried_wrapped
                .iter()
                .find(|(w, _)| *w == &candidate.passphrase_wrapped)
            {
                Some((_, cached)) => match cached {
                    Some(dmk) => dmk.clone(),
                    None => continue,
                },
                None => {
                    argon2_work = argon2_work.saturating_add(
                        u64::from(candidate.passphrase_wrapped.kdf.memory_kib)
                            * u64::from(candidate.passphrase_wrapped.kdf.iterations),
                    );
                    let opened =
                        unwrap_master_key(passphrase.as_bytes(), &candidate.passphrase_wrapped)
                            .ok();
                    tried_wrapped.push((&candidate.passphrase_wrapped, opened.clone()));
                    match opened {
                        Some(dmk) => dmk,
                        None => continue,
                    }
                }
            };
            let authentic = candidates
                .iter()
                .filter(|c| {
                    c.drive_id == candidate.drive_id
                        && c.passphrase_wrapped == candidate.passphrase_wrapped
                        && c.is_authentic_among(&dmk, &candidates)
                })
                .max_by_key(|c| c.generation);
            match authentic {
                Some(c) => {
                    chosen = Some((c.clone(), dmk));
                    break;
                }
                None => opened_but_tampered = true,
            }
        }
        let Some((descriptor, dmk)) = chosen else {
            self.note_unlock_failure();
            return Err(state_err(if opened_but_tampered {
                "The vault descriptor does not match; it may be corrupt"
            } else if argon2_budget_exhausted || self.descriptor_scan_truncated {
                "The vault descriptor scan was cut off at the limit; the real descriptor may be outside the scan"
            } else {
                "Wrong passphrase"
            }));
        };
        if candidates.iter().any(|c| {
            c.drive_id == descriptor.drive_id
                && c.generation > descriptor.generation
                && c.verify_metadata(&dmk)
        }) {
            return Err(state_err("Wrong passphrase"));
        }
        if self.descriptor_scan_truncated
            && !(local_descriptor_encode.as_deref() == Some(descriptor.encode().as_slice())
                && self.known_heads.get(&descriptor.drive_id).is_some_and(|h| {
                    h.descriptor_generation == descriptor.generation && h.descriptor_generation > 0
                }))
        {
            return Err(state_err(
                "The vault descriptor scan was cut off at the limit; the real descriptor may be outside the scan",
            ));
        }
        if candidates.iter().any(|c| {
            c.drive_id == descriptor.drive_id
                && c.generation == descriptor.generation
                && c.encode_body() != descriptor.encode_body()
                && c.verify_metadata(&dmk)
        }) {
            return Err(state_err(
                "There are two different vault descriptors for the same generation; try again after the change on the other device finishes",
            ));
        }
        if self.descriptor_rolled_back(&descriptor) {
            return Err(state_err(
                "The channel's vault descriptor is older than the one seen before; unlocking is disabled",
            ));
        }
        self.claim_legacy_head(descriptor.drive_id);
        self.note_authentic_descriptor(&descriptor);
        self.descriptor = Some(descriptor);
        self.dmk = Some(dmk);
        self.passphrase_memory = Some(zeroize::Zeroizing::new(passphrase.to_string()));
        if let Err(e) = self.load_index_from_channel() {
            self.dmk = None;
            self.passphrase_memory = None;
            return Err(e);
        }
        self.unlocked_via_recovery = false;
        self.state = SetupState::Ready;
        self.register_self_device(now_unix(), true);
        self.ensure_self_not_blocked()?;
        self.restore_pending();
        self.save_session();
        self.note_unlock_success();
        self.upgrade_descriptor_verifier();
        Ok(())
    }

    fn upgrade_descriptor_verifier(&mut self) {
        let (Some(channel), Some(mut descriptor), Some(dmk)) = (
            self.channel.clone(),
            self.descriptor.clone(),
            self.dmk.clone(),
        ) else {
            return;
        };
        if descriptor.verify_metadata(&dmk) {
            return;
        }
        if descriptor.bump_generation().is_err() {
            return;
        }
        if descriptor.seal_metadata(&dmk).is_err() {
            return;
        }
        if self
            .post_record_verified(channel.id, "descriptor", &descriptor.encode())
            .is_ok()
        {
            self.note_authentic_descriptor(&descriptor);
            self.descriptor = Some(descriptor);
        }
    }

    fn cleanup_superseded_descriptors(&mut self) {
        let Some(channel) = self.channel.clone() else {
            return;
        };
        let Some(dmk) = self.dmk.clone() else {
            return;
        };
        if let Err(e) = self.post_snapshot(now_unix()) {
            self.last_error = Some(format!("Could not upload the snapshot: {e}"));
            return;
        }
        let Some(descriptor) = self.descriptor.clone() else {
            return;
        };
        let scan_result = self.transport().scan_channel(channel.id);
        let messages = match scan_result {
            Ok(m) => m,
            Err(e) => {
                self.last_error = Some(format!("Could not verify the old descriptor: {e}"));
                return;
            }
        };
        let current = descriptor.encode();
        let mut delete: Vec<i64> = Vec::new();
        for m in messages
            .iter()
            .filter(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor"))
        {
            let Some(document) = m.document.as_deref() else {
                continue;
            };
            if document == current.as_slice() {
                continue;
            }
            let Ok(other) = VaultDescriptor::decode(document) else {
                continue;
            };
            if other.drive_id == descriptor.drive_id
                && other.generation >= descriptor.generation
                && other.verify_metadata(&dmk)
            {
                self.last_error =
                    Some("A new vault descriptor was set on another device; the old copy was not deleted".to_string());
                continue;
            }
            if other.drive_id != descriptor.drive_id {
                continue;
            }
            delete.push(m.message_id);
        }
        let snapshots: Vec<&ScannedMessage> = messages
            .iter()
            .filter(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}snapshot"))
            .collect();
        let mut validated: Vec<(&ScannedMessage, u64, Vec<u8>)> = Vec::new();
        let mut unvalidated_snapshot = false;
        for m in &snapshots {
            let Some(document) = m.document.as_deref() else {
                unvalidated_snapshot = true;
                continue;
            };
            match read_snapshot(document, &dmk, None) {
                Ok(snapshot) if snapshot.drive_id == descriptor.drive_id => {
                    validated.push((m, snapshot.meta.sequence, snapshot.descriptor));
                }
                _ => unvalidated_snapshot = true,
            }
        }
        let current_snapshot_sequence = validated
            .iter()
            .filter(|(_, _, embedded)| embedded == &current)
            .map(|(_, sequence, _)| *sequence)
            .max();
        if let (Some(anchor_sequence), false) = (current_snapshot_sequence, unvalidated_snapshot) {
            for (m, sequence, embedded) in &validated {
                if embedded == &current || *sequence >= anchor_sequence {
                    continue;
                }
                let embedded_newer = VaultDescriptor::decode(embedded).is_ok_and(|d| {
                    d.drive_id == descriptor.drive_id
                        && d.generation >= descriptor.generation
                        && d.verify_metadata(&dmk)
                });
                if !embedded_newer {
                    delete.push(m.message_id);
                }
            }
        }
        if delete.is_empty() {
            return;
        }
        delete.sort_unstable();
        delete.dedup();
        let delete_result = self.transport().delete_messages(channel.id, &delete);
        match delete_result {
            Ok(deleted) if deleted < delete.len() => {
                self.last_error = Some(
                    "Not all old descriptor copies could be deleted; try again with the owner account".to_string(),
                );
            }
            Ok(_) => {}
            Err(e) => {
                self.last_error = Some(format!(
                    "Could not delete the old descriptor copy ({e}); try again with the owner account"
                ));
            }
        }
    }

    pub fn unlock_with_recovery_code(&mut self, code: &str) -> Result<()> {
        self.check_unlock_throttle()?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Select a channel first"))?;
        let local_descriptor_encode = self.descriptor.as_ref().map(|d| d.encode());
        if !self.refresh_descriptor_from_channel() {
            return Err(state_err(
                "The vault descriptor could not be verified; please try again",
            ));
        }
        if self.descriptor.is_none() {
            return Err(state_err("No vault descriptor"));
        }
        let normalized = zeroize::Zeroizing::new(normalize_code(code));
        let mut candidates = self.descriptor_candidate_list();
        if let Some(local) = &local_descriptor_encode {
            candidates.sort_by_key(|c| c.encode() != *local);
        }
        let mut chosen: Option<(VaultDescriptor, MasterKey, usize)> = None;
        let mut failure: Option<EngineError> = None;
        let mut tried_wrapped: Vec<(&WrappedKey, Option<MasterKey>)> = Vec::new();
        const MAX_ARGON2_WORK: u64 = 16 * 64 * 1024 * 3;
        let mut argon2_work: u64 = 0;
        let mut argon2_budget_exhausted = false;
        for candidate in &candidates {
            let mut matched: Option<(&WrappedKey, MasterKey)> = None;
            for entry in candidate.recovery.entries.iter() {
                if !tried_wrapped.iter().any(|(w, _)| *w == &entry.wrapped)
                    && argon2_work.saturating_add(
                        u64::from(entry.wrapped.kdf.memory_kib)
                            * u64::from(entry.wrapped.kdf.iterations),
                    ) > MAX_ARGON2_WORK
                {
                    argon2_budget_exhausted = true;
                    break;
                }
                let opened = match tried_wrapped.iter().find(|(w, _)| *w == &entry.wrapped) {
                    Some((_, cached)) => cached.clone(),
                    None => {
                        argon2_work = argon2_work.saturating_add(
                            u64::from(entry.wrapped.kdf.memory_kib)
                                * u64::from(entry.wrapped.kdf.iterations),
                        );
                        let opened = unwrap_master_key(normalized.as_bytes(), &entry.wrapped).ok();
                        tried_wrapped.push((&entry.wrapped, opened.clone()));
                        opened
                    }
                };
                if let Some(dmk) = opened {
                    matched = Some((&entry.wrapped, dmk));
                    break;
                }
            }
            let Some((matched_wrapped, dmk)) = matched else {
                continue;
            };
            let authentic = candidates
                .iter()
                .filter(|c| c.drive_id == candidate.drive_id)
                .filter_map(|c| {
                    let index = c
                        .recovery
                        .entries
                        .iter()
                        .position(|e| &e.wrapped == matched_wrapped)?;
                    let ok = c.is_authentic_among(&dmk, &candidates);
                    ok.then_some((c, index))
                })
                .max_by_key(|(c, _)| c.generation);
            match authentic {
                Some((c, index)) => {
                    chosen = Some((c.clone(), dmk, index));
                    break;
                }
                None => {
                    failure = Some(state_err(
                        "The vault descriptor does not match; it may be corrupt",
                    ));
                }
            }
        }
        let Some((original, dmk, redeemed_index)) = chosen else {
            self.note_unlock_failure();
            if argon2_budget_exhausted && failure.is_none() {
                return Err(state_err(
                    "The vault descriptor scan was cut off at the limit; the real descriptor may be outside the scan",
                ));
            }
            return Err(failure.unwrap_or_else(|| td_core::Error::RecoveryCodeNotFound.into()));
        };
        if self.descriptor_scan_truncated
            && !(local_descriptor_encode.as_deref() == Some(original.encode().as_slice())
                && self.known_heads.get(&original.drive_id).is_some_and(|h| {
                    h.descriptor_generation == original.generation && h.descriptor_generation > 0
                }))
        {
            return Err(state_err(
                "The vault descriptor scan was cut off at the limit; the real descriptor may be outside the scan",
            ));
        }
        if candidates.iter().any(|c| {
            c.drive_id == original.drive_id
                && c.generation == original.generation
                && c.encode_body() != original.encode_body()
                && c.verify_metadata(&dmk)
        }) {
            return Err(state_err(
                "There are two different vault descriptors for the same generation; try again after the change on the other device finishes",
            ));
        }
        if let Some(newer) = candidates
            .iter()
            .filter(|c| {
                c.drive_id == original.drive_id
                    && c.generation > original.generation
                    && c.verify_metadata(&dmk)
            })
            .max_by_key(|c| c.generation)
        {
            let matched_wrapped = &original.recovery.entries[redeemed_index].wrapped;
            let used = newer
                .recovery
                .entries
                .iter()
                .find(|e| &e.wrapped == matched_wrapped)
                .is_some_and(|e| e.used);
            return Err(if used {
                td_core::Error::RecoveryCodeUsed.into()
            } else {
                td_core::Error::RecoveryCodeNotFound.into()
            });
        }
        if original.recovery.entries[redeemed_index].used {
            return Err(td_core::Error::RecoveryCodeUsed.into());
        }
        if self.descriptor_rolled_back(&original) {
            return Err(state_err(
                "The channel's vault descriptor is older than the one seen before; unlocking is disabled",
            ));
        }
        self.claim_legacy_head(original.drive_id);
        self.note_authentic_descriptor(&original);
        let mut descriptor = original.clone();
        let used_before: Vec<bool> = descriptor.recovery.entries.iter().map(|e| e.used).collect();
        descriptor.recovery.entries[redeemed_index].used = true;
        let redeemed_index = Some(redeemed_index);
        descriptor.bump_generation()?;
        descriptor.seal_metadata(&dmk)?;
        self.descriptor = Some(original.clone());
        self.dmk = Some(dmk.clone());
        self.passphrase_memory = None;
        if let Err(e) = self.load_index_from_channel() {
            self.dmk = None;
            self.state = SetupState::NeedsPassphrase { existing: true };
            return Err(e);
        }
        self.register_self_device(now_unix(), true);
        if let Err(e) = self.ensure_self_not_blocked() {
            self.dmk = None;
            self.state = SetupState::NeedsPassphrase { existing: true };
            return Err(e);
        }
        let mut preexisting_unreadable: Option<Vec<i64>> = None;
        let mut scan_error: Option<EngineError> = None;
        let mut race_unknown = false;
        for _ in 0..3 {
            let scan_result = self.transport().scan_channel(channel.id);
            match scan_result {
                Ok(messages) => {
                    let truncated = messages.iter().any(|m| {
                        m.caption == format!("{RECORD_CAPTION_PREFIX}truncated-descriptor")
                    });
                    let mut newest_authentic_id: Option<i64> = None;
                    let mut newer_authentic = false;
                    for m in messages
                        .iter()
                        .filter(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor"))
                    {
                        if let Some(other) = m
                            .document
                            .as_deref()
                            .and_then(|b| VaultDescriptor::decode(b).ok())
                            .filter(|d| d.drive_id == original.drive_id && d.verify_metadata(&dmk))
                        {
                            if other.generation > original.generation {
                                newer_authentic = true;
                            }
                            if other.generation >= original.generation {
                                newest_authentic_id = Some(
                                    newest_authentic_id
                                        .map_or(m.message_id, |id| id.max(m.message_id)),
                                );
                            }
                        }
                    }
                    let unreadable: Vec<i64> = messages
                        .iter()
                        .filter(|m| {
                            m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor")
                                && m.document.is_none()
                        })
                        .map(|m| m.message_id)
                        .collect();
                    let unreadable_newer = unreadable
                        .iter()
                        .any(|id| newest_authentic_id.is_none_or(|newest| *id > newest));
                    if truncated || newer_authentic || unreadable_newer {
                        race_unknown = true;
                        preexisting_unreadable = None;
                        continue;
                    }
                    race_unknown = false;
                    preexisting_unreadable = Some(unreadable);
                    break;
                }
                Err(e) => scan_error = Some(e),
            }
        }
        let Some(preexisting_unreadable) = preexisting_unreadable else {
            self.dmk = None;
            self.state = SetupState::NeedsPassphrase { existing: true };
            return Err(if race_unknown {
                state_err("Recovery code verification did not complete; please try again")
            } else {
                scan_error.unwrap_or_else(|| state_err("The recovery code could not be verified"))
            });
        };
        let descriptor_bytes = descriptor.encode();
        let posted = match self.post_record_verified(channel.id, "descriptor", &descriptor_bytes) {
            Ok(id) => id,
            Err(e) => {
                let mut found: Option<i64> = None;
                let mut scan_completed = false;
                for _ in 0..3 {
                    let scan_result = self.transport().scan_channel(channel.id);
                    if let Ok(messages) = scan_result {
                        if messages.iter().any(|m| {
                            m.caption == format!("{RECORD_CAPTION_PREFIX}truncated-descriptor")
                        }) {
                            continue;
                        }
                        scan_completed = true;
                        found = messages
                            .iter()
                            .find(|m| {
                                m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor")
                                    && m.document.as_deref() == Some(descriptor_bytes.as_slice())
                            })
                            .map(|m| m.message_id);
                        break;
                    }
                }
                match found {
                    Some(id) => id,
                    None => {
                        self.dmk = None;
                        self.state = SetupState::NeedsPassphrase { existing: true };
                        return Err(if scan_completed {
                            e
                        } else {
                            state_err(
                                "It is not known whether the recovery code descriptor reached the channel; the code may have been used. Before trying again, try your passphrase or the next code",
                            )
                        });
                    }
                }
            }
        };
        if let Some(index) = redeemed_index {
            let mut scan_result = self.transport().scan_channel(channel.id);
            for _ in 0..2 {
                if scan_result.is_ok() {
                    break;
                }
                scan_result = self.transport().scan_channel(channel.id);
            }
            match scan_result {
                Ok(messages) => {
                    let scan_truncated = messages.iter().any(|m| {
                        m.caption == format!("{RECORD_CAPTION_PREFIX}truncated-descriptor")
                    });
                    let unknown_earlier = scan_truncated
                        || messages.iter().any(|m| {
                            m.message_id < posted
                                && !preexisting_unreadable.contains(&m.message_id)
                                && m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor")
                                && m.document.is_none()
                        });
                    let lost_race = messages.iter().any(|m| {
                        m.message_id < posted
                            && m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor")
                            && m.document
                                .as_deref()
                                .and_then(|b| VaultDescriptor::decode(b).ok())
                                .is_some_and(|d| {
                                    d.drive_id == descriptor.drive_id
                                        && d.verify_metadata(&dmk)
                                        && ((d.recovery.entries.get(index).is_some_and(|e| e.used)
                                            && !used_before.get(index).copied().unwrap_or(true))
                                            // A concurrent descriptor change
                                            // (add/delete/redeem on another
                                            // device) forks at the same
                                            // generation; index-based check
                                            // alone misses it when entries
                                            // shifted. Earlier authentic
                                            // descriptor that is neither the
                                            // base nor ours means we lost.
                                            || (d.generation >= descriptor.generation
                                                && d.encode_body() != descriptor.encode_body()))
                                })
                    });
                    if lost_race || unknown_earlier {
                        let delete_result = self.transport().delete_messages(channel.id, &[posted]);
                        let deleted = matches!(delete_result, Ok(n) if n >= 1);
                        if !deleted && lost_race {
                            // Our fork descriptor (code marked used)
                            // is still in the channel, so the same
                            // code cannot simply be tried again.
                            self.refresh_descriptor_from_channel();
                            self.dmk = None;
                            self.state = SetupState::NeedsPassphrase { existing: true };
                            return Err(state_err(
                                "The vault changed on another device and the recovery descriptor could not be removed; the code may have been used. Try your passphrase or the next code",
                            ));
                        } else if !deleted && !lost_race {
                            self.last_error = Some(
                                "Recovery code verification did not complete, but the drive was unlocked because the code has been used"
                                    .to_string(),
                            );
                        } else {
                            self.refresh_descriptor_from_channel();
                            self.dmk = None;
                            self.state = SetupState::NeedsPassphrase { existing: true };
                            return Err(state_err(if lost_race {
                                "The vault changed on another device; try again with the same code"
                            } else {
                                "Recovery code verification did not complete; please try again"
                            }));
                        }
                    }
                }
                Err(e) => {
                    let delete_result = self.transport().delete_messages(channel.id, &[posted]);
                    match delete_result {
                        Ok(deleted) if deleted >= 1 => {
                            self.dmk = None;
                            self.state = SetupState::NeedsPassphrase { existing: true };
                            return Err(EngineError::State(format!(
                                "The recovery code could not be verified; please try again: {e}"
                            )));
                        }
                        _ => {
                            self.last_error = Some(format!(
                                "Recovery code verification did not complete ({e}), but the drive was unlocked because the code has been used"
                            ));
                        }
                    }
                }
            }
        }
        self.note_authentic_descriptor(&descriptor);
        self.descriptor = Some(descriptor);
        self.unlocked_via_recovery = true;
        self.state = SetupState::Ready;
        self.register_self_device(now_unix(), true);
        self.restore_pending();
        self.save_session();
        self.note_unlock_success();
        self.cleanup_superseded_descriptors();
        Ok(())
    }

    fn ensure_descriptor_current(&mut self, dmk: &MasterKey) -> Result<VaultDescriptor> {
        let base = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("No vault"))?;
        if !self.refresh_descriptor_from_channel() {
            return Err(state_err(
                "The vault descriptor could not be verified; please try again",
            ));
        }
        let candidates = self.descriptor_candidate_list();
        if let Some(newer) = candidates
            .iter()
            .filter(|c| {
                c.drive_id == base.drive_id
                    && c.verify_metadata(dmk)
                    && (c.generation > base.generation
                        || (c.generation == base.generation
                            && c.encode_body() != base.encode_body()))
            })
            .max_by_key(|c| c.generation)
        {
            self.descriptor = Some(newer.clone());
            self.note_authentic_descriptor(newer);
            return Err(state_err(
                "The vault descriptor changed on another device; lock, unlock again, and try again",
            ));
        }
        self.descriptor = Some(base.clone());
        Ok(base)
    }

    pub fn reset_passphrase_after_recovery(&mut self, new: &str) -> Result<()> {
        if !self.unlocked_via_recovery {
            return Err(state_err(
                "To set a new passphrase, sign in with a recovery code, or change it using your old passphrase",
            ));
        }
        self.authorize_owner_self()?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Channel not found"))?;
        let dmk = self.require_unlocked()?.clone();
        let mut descriptor = self.ensure_descriptor_current(&dmk)?;
        if !passphrase_strong_enough(new) {
            return Err(state_err(
                "The passphrase is not strong enough: use a phrase of five to seven different words, not the same word repeated",
            ));
        }
        descriptor.passphrase_wrapped = wrap_master_key(new.as_bytes(), &dmk, self.kdf)?;
        descriptor.bump_generation()?;
        descriptor.seal_metadata(&dmk)?;
        self.post_record_verified(channel.id, "descriptor", &descriptor.encode())?;
        self.note_authentic_descriptor(&descriptor);
        self.descriptor = Some(descriptor);
        self.passphrase_memory = Some(zeroize::Zeroizing::new(new.to_string()));
        self.unlocked_via_recovery = false;
        self.cleanup_superseded_descriptors();
        Ok(())
    }

    pub fn needs_passphrase_reset(&self) -> bool {
        self.unlocked_via_recovery && self.is_unlocked()
    }

    pub fn lock(&mut self) {
        self.lock_generation = self.lock_generation.wrapping_add(1);
        let rotated = self.rotate_session_wrap_key();
        if let Some(dir) = self.state_dir.clone() {
            let wrap_path = dir.join(SESSION_WRAP_KEY_FILE);
            let written = if rotated {
                let key = **self.session_wrap_key.as_ref().unwrap();
                write_atomic(&wrap_path, &key)
            } else {
                Err(state_err("OS random unavailable"))
            };
            match written {
                Ok(()) => self.session_wrap_key_persisted = true,
                Err(e) => {
                    if std::fs::remove_file(&wrap_path).is_err() && wrap_path.exists() {
                        self.session_clear_failed = true;
                    }
                    self.session_error = Some(format!("Could not save the session wrap key: {e}"));
                    self.last_error =
                        Some("Could not save the session wrap key; it will not reopen without the passphrase".to_string());
                }
            }
        }
        let target = self
            .descriptor
            .as_ref()
            .map(|d| format!("drive-{}", hex(&d.drive_id)));
        if let Some(target) = target {
            if let Err(e) = self.session_store.clear(&target) {
                self.session_error = Some(e.to_string());
                self.session_clear_failed = true;
                self.last_error = Some(
                    "Could not delete the session; it will not reopen without the passphrase"
                        .to_string(),
                );
            }
        }
        self.dmk = None;
        self.passphrase_memory = None;
        self.unlocked_via_recovery = false;
        self.pending_codes.clear();
        if let Err(e) = self.clear_cache() {
            self.last_error = Some(format!("Could not delete the cache: {e}"));
        }
        if self.descriptor.is_some() {
            self.state = SetupState::Locked;
        }
    }

    pub fn reveal_passphrase(&self) -> Option<&str> {
        if self.is_unlocked() && self.authorize_owner_self().is_ok() {
            self.passphrase_memory.as_ref().map(|p| p.as_str())
        } else {
            None
        }
    }

    pub fn add_recovery_code(&mut self) -> Result<String> {
        if self.state != SetupState::Ready {
            return Err(state_err("Finish setup and unlock the drive first"));
        }
        self.authorize_owner_self()?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Channel not found"))?;
        let dmk = self.require_unlocked()?.clone();
        let mut descriptor = self.ensure_descriptor_current(&dmk)?;
        let code = descriptor.recovery.add_code(&dmk, self.kdf)?;
        descriptor.bump_generation()?;
        descriptor.seal_metadata(&dmk)?;
        self.post_record_verified(channel.id, "descriptor", &descriptor.encode())?;
        self.note_authentic_descriptor(&descriptor);
        self.descriptor = Some(descriptor);
        self.pending_codes = vec![code.clone()];
        self.cleanup_superseded_descriptors();
        Ok(code)
    }

    pub fn change_passphrase(&mut self, old: &str, new: &str) -> Result<()> {
        self.authorize_owner_self()?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Channel not found"))?;
        let dmk = self.require_unlocked()?.clone();
        let mut descriptor = self.ensure_descriptor_current(&dmk)?;
        let old_dmk = unwrap_master_key(old.as_bytes(), &descriptor.passphrase_wrapped)
            .map_err(|_| state_err("Wrong old passphrase"))?;
        if old_dmk.0 != dmk.0 {
            return Err(state_err(
                "The vault descriptor does not match; it may be corrupt",
            ));
        }
        if !passphrase_strong_enough(new) {
            return Err(state_err(
                "The passphrase is not strong enough: use a phrase of five to seven different words, not the same word repeated",
            ));
        }
        descriptor.passphrase_wrapped = wrap_master_key(new.as_bytes(), &dmk, self.kdf)?;
        descriptor.bump_generation()?;
        descriptor.seal_metadata(&dmk)?;
        self.post_record_verified(channel.id, "descriptor", &descriptor.encode())?;
        self.note_authentic_descriptor(&descriptor);
        self.descriptor = Some(descriptor);
        self.passphrase_memory = Some(zeroize::Zeroizing::new(new.to_string()));
        self.cleanup_superseded_descriptors();
        Ok(())
    }

    pub fn log_out(&mut self) -> Result<()> {
        let result = self.transport().sign_out();
        self.lock();
        self.pending_login_phone = None;
        self.account_name = None;
        self.state = SetupState::NeedsLogin;
        result
    }

    pub fn health_text(&self) -> String {
        match (&self.channel, self.is_unlocked()) {
            (Some(channel), true) => format!(
                "OK · {} · {} files · snapshot {}",
                channel.title,
                self.index.files.len(),
                self.snapshot_sequence
            ),
            (Some(_), false) => "Locked".to_string(),
            (None, _) => "No channel".to_string(),
        }
    }

    pub fn recovery_status(&self) -> Vec<bool> {
        self.descriptor
            .as_ref()
            .map(|d| d.recovery.entries.iter().map(|e| e.used).collect())
            .unwrap_or_default()
    }

    fn load_index_from_channel(&mut self) -> Result<()> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Channel not found"))?;
        if self.dmk.is_none() {
            return Err(state_err("locked"));
        }
        let messages = self.transport().scan_channel(channel.id)?;
        self.load_index_from_messages(messages)
    }

    fn load_index_from_messages(&mut self, messages: Vec<ScannedMessage>) -> Result<()> {
        let dmk = self
            .dmk
            .as_ref()
            .ok_or_else(|| state_err("locked"))?
            .clone();
        let drive_id = self.descriptor.as_ref().map(|d| d.drive_id);
        self.index_incomplete = false;
        self.journal_gap_only = false;
        self.journal_repair_delete_ids.clear();
        let snapshot_scan_truncated = messages
            .iter()
            .any(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}truncated-snapshot"));
        let scan_truncated = messages
            .iter()
            .any(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}truncated-scan"));
        let mut warnings: Vec<String> = Vec::new();

        let snapshot_messages: Vec<&ScannedMessage> = messages
            .iter()
            .filter(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}snapshot"))
            .collect();
        let missing_snapshots = snapshot_messages
            .iter()
            .filter(|m| m.document.is_none())
            .count();
        let snapshot_blob_count = snapshot_messages
            .iter()
            .filter(|m| m.document.is_some())
            .count();
        let valid_snapshots: Vec<(i64, Snapshot)> = snapshot_messages
            .iter()
            .filter_map(|m| {
                let blob = m.document.as_deref()?;
                let snap = read_snapshot(blob, &dmk, None).ok()?;
                if drive_id.is_some_and(|id| snap.drive_id != id) {
                    return None;
                }
                Some((m.message_id, snap))
            })
            .collect();
        let mut all_records: Vec<(i64, JournalEnvelope)> = Vec::new();
        let mut journal_message_identities: Vec<(i64, Vec<(DeviceId, u64)>)> = Vec::new();
        let mut unreadable_journals = 0usize;
        let mut corrupted_journals = 0usize;
        let mut backdated_journals = 0usize;
        let mut missing_journals = 0usize;
        for m in messages
            .iter()
            .filter(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}journal"))
        {
            match &m.document {
                Some(blob) => {
                    match open_journal_batch(&dmk, &drive_id.unwrap_or([0u8; 16]), blob) {
                        Ok(batch) => {
                            let batch: Vec<JournalEnvelope> = batch
                                .into_iter()
                                .filter(|env| {
                                    let ok = m.date_unix == 0
                                        || env
                                            .timestamp_unix
                                            .saturating_sub(m.date_unix)
                                            .unsigned_abs()
                                            <= td_core::index::TRASH_TIME_SKEW_SECS as u64;
                                    if !ok {
                                        backdated_journals += 1;
                                    }
                                    ok
                                })
                                .collect();
                            journal_message_identities.push((
                                m.message_id,
                                batch
                                    .iter()
                                    .map(|env| (env.device_id, env.sequence))
                                    .collect(),
                            ));
                            all_records.extend(batch.into_iter().map(|env| (m.message_id, env)));
                        }
                        Err(_) => {
                            if blob.len() >= 8 + 24 + 16
                                && (&blob[..8] == b"TDJRNL03"
                                    || &blob[..8] == b"TDJRNL02"
                                    || &blob[..8] == b"TDJRNL01")
                            {
                                corrupted_journals += 1;
                                self.journal_repair_delete_ids.push(m.message_id);
                            } else {
                                unreadable_journals += 1;
                            }
                        }
                    }
                }
                None => {
                    missing_journals += 1;
                    self.journal_repair_delete_ids.push(m.message_id);
                }
            }
        }
        if unreadable_journals > 0 {
            warnings.push(format!(
                "{unreadable_journals} journal records could not be read"
            ));
        }
        if corrupted_journals > 0 {
            warnings.push(format!(
                "{corrupted_journals} journal records are corrupt; writing is disabled"
            ));
        }
        if backdated_journals > 0 {
            warnings.push(format!(
                "The time of {backdated_journals} journal records does not match the server time; writing is disabled"
            ));
        }
        if missing_journals > 0 {
            warnings.push(format!(
                "{missing_journals} journal records could not be downloaded"
            ));
        }
        all_records.sort_by(|a, b| td_core::index::journal_order(&a.1, &b.1));
        let mut deduped: Vec<(i64, JournalEnvelope)> = Vec::with_capacity(all_records.len());
        let mut seen_identities: std::collections::HashSet<([u8; 16], u64)> =
            std::collections::HashSet::new();
        for (message_id, record) in all_records {
            if deduped.last().is_some_and(|(_, last)| last == &record) {
                if let Some((last_id, _)) = deduped.last_mut() {
                    *last_id = (*last_id).max(message_id);
                }
                continue;
            }
            if !seen_identities.insert((record.device_id, record.sequence)) {
                if record.device_id == self.device_id {
                    warnings.push(
                        "This device's identity appears to be in use elsewhere too (two kinds of journal records from the same device id). Reset this device's identity from the Devices page, or records may be lost"
                            .into(),
                    );
                } else {
                    warnings.push(format!(
                        "Journal record {} exists in two versions from the same device; both were kept",
                        record.sequence
                    ));
                }
            }
            deduped.push((message_id, record));
        }
        let all_records = deduped;
        let journal_record_count = all_records.len();

        let valid_snapshot_refs: Vec<&Snapshot> =
            valid_snapshots.iter().map(|(_, snap)| snap).collect();
        let snapshot = choose_latest_valid_snapshot_from_refs(&valid_snapshot_refs).cloned();
        let snapshot_present = snapshot.is_some();
        let chosen_sequence = snapshot
            .as_ref()
            .map(|snap| snap.meta.sequence)
            .unwrap_or(0)
            .max(self.known_snapshot_sequence);
        let newer_format_snapshot = snapshot_messages.iter().any(|m| {
            m.document.as_deref().is_some_and(|blob| {
                td_core::index::snapshot_header_peek(blob).is_some_and(
                    |(version, peek_drive_id, sequence)| {
                        version > MAX_SNAPSHOT_VERSION
                            && drive_id.is_some_and(|id| id == peek_drive_id)
                            && sequence > chosen_sequence
                    },
                )
            })
        });
        let snapshot_message_id = snapshot.as_ref().and_then(|snap| {
            valid_snapshots
                .iter()
                .filter(|(_, other)| {
                    other.meta.hash == snap.meta.hash && other.meta.sequence == snap.meta.sequence
                })
                .map(|(id, _)| *id)
                .max()
        });
        let present: std::collections::HashSet<(DeviceId, u64)> = all_records
            .iter()
            .map(|(_, record)| (record.device_id, record.sequence))
            .collect();
        let journal_gap_possible = all_records.iter().any(|(_, record)| {
            record.sequence > 1
                && !present.contains(&(record.device_id, record.sequence - 1))
                && !snapshot.as_ref().is_some_and(|snap| {
                    snap.index
                        .journal_applied(&record.device_id, record.sequence - 1)
                        || (snap
                            .index
                            .journal_applied(&record.device_id, record.sequence)
                            && snap
                                .index
                                .journal_seen
                                .get(&record.device_id)
                                .copied()
                                .unwrap_or(0)
                                >= record.sequence)
                })
        });
        let missing_newer_snapshot = snapshot_messages.iter().any(|m| {
            m.document.is_none()
                && snapshot_message_id.is_none_or(|chosen_id| m.message_id > chosen_id)
        });
        let checkpoint_undecodable = snapshot.as_ref().is_some_and(|snap| {
            !snap.checkpoint.is_empty() && decode_checkpoint(&snap.checkpoint).is_none()
        });
        // A current-format snapshot without a checkpoint (the old
        // oversize fallback) carries no device registry; treating
        // it as authoritative would wipe restrictions whose device
        // journals were already pruned.
        let checkpoint_missing = snapshot
            .as_ref()
            .is_some_and(|snap| snap.checkpoint.is_empty() && snap.meta.version >= 5);
        let snapshot_descriptor_stale = snapshot.as_ref().is_some_and(|snap| {
            let Some(current) = &self.descriptor else {
                return false;
            };
            match VaultDescriptor::decode(&snap.descriptor) {
                Ok(embedded) => {
                    embedded.drive_id != current.drive_id
                        || embedded.generation < current.generation
                        || !embedded.verify_metadata(&dmk)
                }
                Err(_) => current.generation > 1,
            }
        });
        let snapshot_rollback = match &snapshot {
            None => self.known_snapshot_sequence > 0,
            Some(snap) => {
                snap.meta.sequence < self.known_snapshot_sequence
                    || (snap.meta.sequence == self.known_snapshot_sequence
                        && self.known_snapshot_sequence > 0
                        && snap.meta.hash != self.known_snapshot_hash)
                    || (snap.meta.sequence == self.known_snapshot_sequence.saturating_add(1)
                        && self.known_snapshot_sequence > 0
                        && snap.meta.previous_hash != self.known_snapshot_hash)
            }
        };
        let snapshot_truncated_unknown = snapshot_scan_truncated
            && !snapshot.as_ref().is_some_and(|snap| {
                snap.meta.sequence == self.known_snapshot_sequence
                    && snap.meta.hash == self.known_snapshot_hash
                    && self.known_snapshot_sequence > 0
            });
        self.restrictions_unknown = checkpoint_undecodable
            || checkpoint_missing
            || snapshot_descriptor_stale
            || snapshot_rollback
            || snapshot_truncated_unknown
            || newer_format_snapshot
            || self.known_head_unreadable;
        if newer_format_snapshot {
            warnings.push(
                "This drive was used with a newer app version; writing with this older version is disabled. Please update the app."
                    .into(),
            );
        }
        if snapshot_descriptor_stale {
            warnings.push(
                "The snapshot is from the time of an old vault descriptor; writing is disabled until the device limit is verified".into(),
            );
        }
        if checkpoint_undecodable {
            warnings.push(
                "The device record in the snapshot could not be read; writing and permissions are disabled for safety".into(),
            );
        }
        if checkpoint_missing {
            warnings.push(
                "The snapshot has no device record; writing and permissions are disabled for safety".into(),
            );
        }
        self.scan_journal_incomplete = missing_journals > 0
            || corrupted_journals > 0
            || scan_truncated
            || journal_gap_possible
            || missing_newer_snapshot
            || checkpoint_undecodable
            || checkpoint_missing
            || snapshot_descriptor_stale
            || snapshot_rollback
            || snapshot_truncated_unknown
            || newer_format_snapshot
            || self.known_head_unreadable
            || backdated_journals > 0;
        let seed = snapshot.as_ref().and_then(|snap| {
            decode_checkpoint(&snap.checkpoint)
                .map(|seed| (seed, snap.index.clone(), snap.created_unix))
        });
        let rebuild_records: Vec<JournalEnvelope> = match (&snapshot, &seed) {
            (Some(snap), Some(_)) => all_records
                .iter()
                .filter(|(message_id, record)| {
                    !snap
                        .index
                        .journal_applied(&record.device_id, record.sequence)
                        || snapshot_message_id.is_some_and(|id| *message_id > id)
                })
                .map(|(_, record)| record.clone())
                .collect(),
            _ => all_records
                .iter()
                .map(|(_, record)| record.clone())
                .collect(),
        };
        self.rebuild_versions_and_devices(&rebuild_records, seed);
        let all_records: Vec<JournalEnvelope> =
            all_records.into_iter().map(|(_, record)| record).collect();
        let mut repair_blocked = checkpoint_undecodable
            || backdated_journals > 0
            || snapshot_rollback
            || newer_format_snapshot
            || self.known_head_unreadable;
        if backdated_journals > 0 || newer_format_snapshot {
            self.index_incomplete = true;
        }
        if checkpoint_undecodable || checkpoint_missing {
            self.index_incomplete = true;
        }
        if snapshot_truncated_unknown {
            // A truncated snapshot scan may hide a newer snapshot
            // (and its restrictions). Marking only
            // restrictions_unknown let load promote the chosen
            // snapshot to the known head; on restart it then
            // matched the head exactly and the truncation check
            // cleared itself.
            self.index_incomplete = true;
        }
        let mut journal_gap = false;
        let note_conflicts = |conflicts: &[td_core::index::Conflict],
                              warnings: &mut Vec<String>,
                              journal_gap: &mut bool| {
            if conflicts.iter().any(|c| {
                matches!(c.kind, td_core::index::ConflictKind::SequenceGap { .. })
                    || c.also_gap.is_some()
            }) {
                *journal_gap = true;
            }
            if !conflicts.is_empty() {
                warnings.push(format!(
                    "{} journal records could not be matched",
                    conflicts.len()
                ));
            }
        };
        let missing_blocking_snapshots = snapshot_messages
            .iter()
            .filter(|m| {
                m.document.is_none()
                    && snapshot_message_id.is_none_or(|chosen_id| m.message_id > chosen_id)
            })
            .count();
        if missing_blocking_snapshots > 0 || missing_journals > 0 || corrupted_journals > 0 {
            self.index_incomplete = true;
        }
        if missing_snapshots > 0 {
            warnings.push(format!(
                "{missing_snapshots} snapshots could not be downloaded; the list may come from an older snapshot"
            ));
        }
        if snapshot.is_none() && snapshot_blob_count > 0 {
            warnings.push("No snapshot could be read; the list was restored from captions".into());
        }
        if snapshot_scan_truncated {
            warnings
                .push("The snapshot scan was cut off at the limit; an older snapshot may be outside the scan".into());
        }
        if scan_truncated {
            self.index_incomplete = true;
            warnings.push("The channel scan was cut off at the limit; writing is disabled".into());
        }
        if snapshot.is_none() && self.known_snapshot_sequence > 0 {
            self.index_incomplete = true;
            repair_blocked = true;
            warnings.push(
                "A previously seen snapshot is no longer available; writing is disabled".into(),
            );
        }
        if let Some(snapshot) = snapshot {
            if snapshot.meta.sequence < self.known_snapshot_sequence {
                self.index_incomplete = true;
                repair_blocked = true;
                warnings.push(
                    "The channel snapshot is older than the previously seen snapshot; writing is disabled".into(),
                );
            } else if snapshot.meta.sequence == self.known_snapshot_sequence
                && self.known_snapshot_sequence > 0
                && snapshot.meta.hash != self.known_snapshot_hash
            {
                self.index_incomplete = true;
                repair_blocked = true;
                warnings.push(
                    "A different snapshot was found at the same sequence; writing is disabled"
                        .into(),
                );
            } else if snapshot.meta.sequence == self.known_snapshot_sequence.saturating_add(1)
                && self.known_snapshot_sequence > 0
                && snapshot.meta.previous_hash != self.known_snapshot_hash
            {
                self.index_incomplete = true;
                repair_blocked = true;
                warnings.push(
                    "The snapshot's previous hash does not match the known snapshot; writing is disabled".into(),
                );
            }
            if snapshot_descriptor_stale {
                self.index_incomplete = true;
            }
            if snapshot.meta.sequence >= self.known_snapshot_sequence
                && !self.index_incomplete
                && !snapshot_truncated_unknown
            {
                self.known_snapshot_sequence = snapshot.meta.sequence;
                self.known_snapshot_hash = snapshot.meta.hash;
                self.remember_known_head();
            }
            self.snapshot_sequence = snapshot.meta.sequence;
            self.snapshot_hash = snapshot.meta.hash;
            self.snapshot_created_unix = Some(snapshot.created_unix);
            let legacy = snapshot.meta.version < 3;
            let legacy_sequence = snapshot.journal_sequence;
            self.index = snapshot.index;
            if legacy && legacy_sequence > 0 {
                let mut colliding: Vec<JournalEnvelope> = Vec::new();
                for record in all_records.iter().filter(|r| r.sequence <= legacy_sequence) {
                    let collision = all_records.iter().any(|other| {
                        other.sequence == record.sequence && other.device_id != record.device_id
                    });
                    if collision {
                        colliding.push(record.clone());
                    } else {
                        self.index
                            .journal_mark_applied(&record.device_id, record.sequence);
                    }
                }
                if !colliding.is_empty() {
                    warnings.push(format!(
                        "The old journal had counter conflicts in {} records; they were reconciled again",
                        colliding.len()
                    ));
                    let report = self.index.replay_journal(colliding);
                    note_conflicts(&report.conflicts, &mut warnings, &mut journal_gap);
                    if !report.gaps.is_empty() {
                        journal_gap = true;
                    }
                }
            }
            let records: Vec<JournalEnvelope> = all_records
                .into_iter()
                .filter(|r| !self.index.journal_applied(&r.device_id, r.sequence))
                .collect();
            let report = self.index.replay_journal(records);
            note_conflicts(&report.conflicts, &mut warnings, &mut journal_gap);
            if !report.gaps.is_empty() {
                journal_gap = true;
            }
        } else {
            let scanned: Vec<ScannedCaption> = messages
                .iter()
                .filter(|m| m.caption.starts_with("TD1."))
                .map(|m| ScannedCaption {
                    text: m.caption.clone(),
                    message_id: m.message_id,
                })
                .collect();
            let report =
                rebuild_from_captions(&dmk, &drive_id.unwrap_or([0u8; 16]), &scanned, now_unix());
            if !report.conflicts.is_empty() {
                warnings.push(format!(
                    "{} mismatches while restoring from captions",
                    report.conflicts.len()
                ));
            }
            if !report.incomplete_files.is_empty() {
                warnings.push(format!(
                    "Not all parts were found for {} files",
                    report.incomplete_files.len()
                ));
            }
            self.index = report.index;
            if !all_records.is_empty() {
                let replay = self.index.replay_journal(all_records);
                note_conflicts(&replay.conflicts, &mut warnings, &mut journal_gap);
                if !replay.gaps.is_empty() {
                    journal_gap = true;
                }
            }
        }
        if journal_gap {
            warnings.push("A journal record in the middle is missing; writing is disabled".into());
            self.index_incomplete = true;
        }
        if self.index_incomplete {
            self.journal_gap_only = if snapshot_present {
                !repair_blocked
                    && missing_blocking_snapshots == 0
                    && (snapshot_descriptor_stale
                        || checkpoint_missing
                        || snapshot_truncated_unknown
                        || corrupted_journals > 0
                        || missing_journals > 0
                        || (!self.repair_attempted && (journal_gap || scan_truncated)))
            } else {
                !repair_blocked
                    && journal_gap
                    && missing_blocking_snapshots == 0
                    && missing_journals == 0
                    && corrupted_journals == 0
                    && !scan_truncated
                    && !self.repair_attempted
            };
        } else {
            self.repair_attempted = false;
        }
        for id in &self.index.purging {
            self.pending_purges.entry(*id).or_insert(0);
        }
        for id in self.pending_purges.keys() {
            self.index.files.remove(id);
        }
        if !self.pending_purges.is_empty() {
            warnings.push(format!(
                "The purge of {} files is incomplete; running trash purge again will finish it",
                self.pending_purges.len()
            ));
        }
        for id in &self.purged_file_ids {
            self.index.files.remove(id);
            self.index.purging.remove(id);
            self.index.purged.insert(*id);
        }
        self.pending_purges
            .retain(|id, _| !self.index.purged.contains(id));
        let purged: Vec<FileId> = self.index.purged.iter().copied().collect();
        let mut placeholder_cleanup: Vec<FileId> = purged.clone();
        for id in self.pending_purges.keys() {
            if !placeholder_cleanup.contains(id) {
                placeholder_cleanup.push(*id);
            }
        }
        for id in &purged {
            self.index.files.remove(id);
            self.index.purging.remove(id);
            self.purged_file_ids.insert(*id);
        }
        for id in &placeholder_cleanup {
            if self.index.folders.get(id).is_some_and(|f| f.revision == 0) {
                let child_files: Vec<FileId> = self
                    .index
                    .files
                    .values()
                    .filter(|f| &f.folder == id)
                    .map(|f| f.id)
                    .collect();
                for file_id in child_files {
                    let Some((base, trashed)) = self
                        .index
                        .files
                        .get(&file_id)
                        .map(|f| (f.name.clone(), f.trashed))
                    else {
                        continue;
                    };
                    let mut name = base.clone();
                    if !trashed {
                        let mut attempt = 0u32;
                        loop {
                            let collision = self.index.files.values().any(|f| {
                                !f.trashed
                                    && f.folder == ROOT_FOLDER_ID
                                    && f.id != file_id
                                    && names_collide(&f.name, &name)
                            }) || self.index.folders.values().any(|f| {
                                !f.trashed
                                    && f.parent == Some(ROOT_FOLDER_ID)
                                    && names_collide(&f.name, &name)
                            });
                            if !collision && validate_name(&name).is_ok() {
                                break;
                            }
                            attempt += 1;
                            name = if attempt == 1 {
                                format!("{base} (recovered)")
                            } else {
                                format!("{base} (recovered {attempt})")
                            };
                            if validate_name(&name).is_err() {
                                name = format!("recovered-{attempt}");
                            }
                        }
                    }
                    if let Some(file) = self.index.files.get_mut(&file_id) {
                        file.folder = ROOT_FOLDER_ID;
                        file.name = name;
                    }
                }
                let child_folders: Vec<FolderId> = self
                    .index
                    .folders
                    .values()
                    .filter(|f| f.parent.as_ref() == Some(id))
                    .map(|f| f.id)
                    .collect();
                for folder_id in child_folders {
                    let Some((base, trashed)) = self
                        .index
                        .folders
                        .get(&folder_id)
                        .map(|f| (f.name.clone(), f.trashed))
                    else {
                        continue;
                    };
                    let mut name = base.clone();
                    if !trashed {
                        let mut attempt = 0u32;
                        loop {
                            let collision = self.index.files.values().any(|f| {
                                !f.trashed
                                    && f.folder == ROOT_FOLDER_ID
                                    && names_collide(&f.name, &name)
                            }) || self.index.folders.values().any(|f| {
                                !f.trashed
                                    && f.parent == Some(ROOT_FOLDER_ID)
                                    && f.id != folder_id
                                    && names_collide(&f.name, &name)
                            });
                            if !collision && validate_name(&name).is_ok() {
                                break;
                            }
                            attempt += 1;
                            name = if attempt == 1 {
                                format!("{base} (recovered)")
                            } else {
                                format!("{base} (recovered {attempt})")
                            };
                            if validate_name(&name).is_err() {
                                name = format!("Recovered folder {attempt}");
                            }
                        }
                    }
                    if let Some(folder) = self.index.folders.get_mut(&folder_id) {
                        folder.parent = Some(ROOT_FOLDER_ID);
                        folder.name = name;
                    }
                }
                self.index.folders.remove(id);
            }
        }
        let load_now = now_unix();
        let mut stamped = 0usize;
        for file in self.index.files.values_mut() {
            if file.trashed && file.trashed_unix.is_none() {
                file.trashed_unix = Some(load_now);
                stamped += 1;
            }
        }
        for folder in self.index.folders.values_mut() {
            if folder.trashed && folder.trashed_unix.is_none() {
                folder.trashed_unix = Some(load_now);
                stamped += 1;
            }
        }
        if stamped > 0 {
            warnings.push(format!(
                "The trash time of {stamped} trashed items was unknown; 30 days from now was assumed"
            ));
        }
        self.last_error = if warnings.is_empty() {
            None
        } else {
            Some(warnings.join("; "))
        };
        let needs_compaction = journal_record_count >= 500 || stamped > 0;
        let needs_prune = journal_record_count >= 500 || valid_snapshots.len() > 3;
        if (needs_compaction || needs_prune)
            && !self.index_incomplete
            && self
                .authorize_self(DeviceAction::Modify, None, now_unix())
                .is_ok()
        {
            let warnings_text = self.last_error.clone();
            if needs_compaction {
                self.post_snapshot_best_effort(now_unix());
            }
            if needs_prune {
                self.prune_channel_history(&valid_snapshots, &journal_message_identities);
            }
            if warnings_text.is_some() {
                self.last_error = warnings_text;
            }
        }
        Ok(())
    }

    fn rebuild_versions_and_devices(
        &mut self,
        records: &[JournalEnvelope],
        seed: Option<(CheckpointSeed, DriveIndex, i64)>,
    ) {
        let journal_incomplete = self.scan_journal_incomplete;
        if journal_incomplete {
        } else {
            for d in self.devices.devices.values_mut() {
                d.read_only = false;
                d.upload_limit_bytes_per_sec = None;
                d.download_limit_bytes_per_sec = None;
                d.monthly_limit_bytes = None;
                d.allowed_folders = None;
                d.recovery_codes_allowed = false;
            }
            self.devices.recovery_folder_id = None;
        }
        self.versions = VersionStore::new();
        self.pending_purges.clear();
        self.purged_file_ids.clear();
        let mut current: HashMap<FileId, (FileEntry, i64)> = HashMap::new();
        let mut seeded_sim: Option<DriveIndex> = None;
        if let Some((mut seed, sim_index, created_unix)) = seed {
            if journal_incomplete {
                let severity = |state: DeviceState| match state {
                    DeviceState::Active => 0,
                    DeviceState::Paused => 1,
                    DeviceState::Revoked => 2,
                    DeviceState::Blocked => 3,
                };
                let tighter = |old: Option<u64>, new: Option<u64>| match (old, new) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, b) => b,
                };
                for local in self.devices.devices.values() {
                    if seed.devices.removed.contains(&local.id) {
                        continue;
                    }
                    match seed.devices.devices.get_mut(&local.id) {
                        Some(device) => {
                            if severity(local.state) > severity(device.state) {
                                device.state = local.state;
                            }
                            device.read_only = device.read_only || local.read_only;
                            device.upload_limit_bytes_per_sec = tighter(
                                device.upload_limit_bytes_per_sec,
                                local.upload_limit_bytes_per_sec,
                            );
                            device.download_limit_bytes_per_sec = tighter(
                                device.download_limit_bytes_per_sec,
                                local.download_limit_bytes_per_sec,
                            );
                            device.monthly_limit_bytes =
                                tighter(device.monthly_limit_bytes, local.monthly_limit_bytes);
                            device.allowed_folders =
                                match (&device.allowed_folders, &local.allowed_folders) {
                                    (Some(a), Some(b)) => {
                                        Some(a.intersection(b).copied().collect())
                                    }
                                    (Some(a), None) => Some(a.clone()),
                                    (None, Some(b)) => Some(b.clone()),
                                    (None, None) => None,
                                };
                            device.recovery_codes_allowed =
                                device.recovery_codes_allowed && local.recovery_codes_allowed;
                        }
                        None => {
                            seed.devices.devices.insert(local.id, local.clone());
                        }
                    }
                }
                for id in &self.devices.removed {
                    seed.devices.devices.remove(id);
                    seed.devices.removed.insert(*id);
                }
                if seed.devices.recovery_folder_id.is_none() {
                    seed.devices.recovery_folder_id = self.devices.recovery_folder_id;
                }
            }
            self.devices = seed.devices;
            for version in seed.versions.into_iter().filter(version_is_complete) {
                let dummy = FileEntry {
                    id: version.file_id,
                    folder: sim_index
                        .files
                        .get(&version.file_id)
                        .map(|f| f.folder)
                        .unwrap_or(ROOT_FOLDER_ID),
                    name: "version".to_string(),
                    manifest: version.manifest.clone(),
                    wrapped_file_key: version.wrapped_file_key.clone(),
                    revision: version.revision,
                    trashed: false,
                    trashed_unix: None,
                    part_addresses: version.part_addresses.clone(),
                    missing_parts: Vec::new(),
                };
                self.versions.record_current(
                    &dummy,
                    version.created_unix,
                    version.superseded_unix,
                    version.device_id,
                );
            }
            self.pending_purges = seed
                .pending_purges
                .iter()
                .filter(|(id, _)| sim_index.purging.contains(*id))
                .map(|(id, base)| (*id, *base))
                .collect();
            for id in &sim_index.purging {
                self.pending_purges.entry(*id).or_insert(0);
            }
            self.purged_file_ids = sim_index.purged.clone();
            current = sim_index
                .files
                .values()
                .map(|entry| (entry.id, (entry.clone(), created_unix)))
                .collect();
            seeded_sim = Some(sim_index);
        }
        let mut sim = seeded_sim.unwrap_or_default();
        for env in records {
            let mut duplicate_tightening = false;
            let accepted = match sim.apply_journal_outcome(env) {
                td_core::index::ApplyOutcome::Applied
                | td_core::index::ApplyOutcome::AppliedWithGap(_) => true,
                td_core::index::ApplyOutcome::Rejected(c)
                    if matches!(c.kind, td_core::index::ConflictKind::DuplicateSequence)
                        && match &env.record {
                            JournalRecord::DeviceRemoved { .. } => true,
                            JournalRecord::DeviceAccessChanged {
                                allowed_folders,
                                recovery_codes_allowed,
                                ..
                            } => allowed_folders.is_some() || !recovery_codes_allowed,
                            JournalRecord::DeviceChanged {
                                state_code,
                                read_only,
                                upload_limit_bytes_per_sec,
                                download_limit_bytes_per_sec,
                                monthly_limit_bytes,
                                ..
                            } => {
                                *state_code != 0
                                    || *read_only
                                    || upload_limit_bytes_per_sec.is_some()
                                    || download_limit_bytes_per_sec.is_some()
                                    || monthly_limit_bytes.is_some()
                            }
                            _ => false,
                        } =>
                {
                    duplicate_tightening = true;
                    true
                }
                td_core::index::ApplyOutcome::Rejected(_) => false,
            };
            if !accepted {
                continue;
            }
            match &env.record {
                JournalRecord::FileAdded { entry } => {
                    self.purged_file_ids.remove(&entry.id);
                    current.insert(entry.id, ((**entry).clone(), env.timestamp_unix));
                }
                JournalRecord::FileUpdated { entry, .. } => {
                    if let Some((old, created)) = current.get(&entry.id) {
                        if entry_is_complete(old) {
                            self.versions.record_current(
                                old,
                                *created,
                                env.timestamp_unix,
                                env.device_id,
                            );
                        }
                    }
                    current.insert(entry.id, ((**entry).clone(), env.timestamp_unix));
                }
                JournalRecord::FilePurgeStarted { id, base_revision } => {
                    self.pending_purges.insert(*id, *base_revision);
                }
                JournalRecord::FilePurged { id, .. } => {
                    self.pending_purges.remove(id);
                    self.purged_file_ids.insert(*id);
                    current.remove(id);
                    self.versions.remove_file(id);
                }
                JournalRecord::DeviceSeen { id, name, at_unix } => {
                    let is_new = self.devices.register(*id, name.clone(), *at_unix);
                    if !is_new {
                        if let Some(d) = self.devices.devices.get_mut(id) {
                            d.name = name.clone();
                            d.last_active_unix = (*at_unix).max(d.last_active_unix);
                        }
                    }
                }
                JournalRecord::DeviceRejoined { id, name, at_unix } => {
                    self.devices.allow_rejoin(id);
                    let is_new = self.devices.register(*id, name.clone(), *at_unix);
                    if !is_new {
                        if let Some(d) = self.devices.devices.get_mut(id) {
                            d.name = name.clone();
                            if d.state == DeviceState::Revoked {
                                d.state = DeviceState::Active;
                            }
                        }
                    }
                }
                JournalRecord::DeviceChanged {
                    id,
                    state_code,
                    read_only,
                    upload_limit_bytes_per_sec,
                    download_limit_bytes_per_sec,
                    monthly_limit_bytes,
                    at_unix,
                } => {
                    if !self.devices.devices.contains_key(id) {
                        self.devices.register(*id, "Device".to_string(), *at_unix);
                    }
                    if let Some(d) = self.devices.devices.get_mut(id) {
                        if duplicate_tightening {
                            let severity = |state: DeviceState| match state {
                                DeviceState::Active => 0,
                                DeviceState::Paused => 1,
                                DeviceState::Revoked => 2,
                                DeviceState::Blocked => 3,
                            };
                            if let Some(state) = DeviceState::from_code(*state_code) {
                                if severity(state) > severity(d.state) {
                                    d.state = state;
                                }
                            }
                            d.read_only = d.read_only || *read_only;
                            let tighter = |old: Option<u64>, new: Option<u64>| match (old, new) {
                                (Some(a), Some(b)) => Some(a.min(b)),
                                (Some(a), None) => Some(a),
                                (None, b) => b,
                            };
                            d.upload_limit_bytes_per_sec =
                                tighter(d.upload_limit_bytes_per_sec, *upload_limit_bytes_per_sec);
                            d.download_limit_bytes_per_sec = tighter(
                                d.download_limit_bytes_per_sec,
                                *download_limit_bytes_per_sec,
                            );
                            d.monthly_limit_bytes =
                                tighter(d.monthly_limit_bytes, *monthly_limit_bytes);
                        } else {
                            if let Some(state) = DeviceState::from_code(*state_code) {
                                d.state = state;
                            }
                            d.read_only = *read_only;
                            d.upload_limit_bytes_per_sec = *upload_limit_bytes_per_sec;
                            d.download_limit_bytes_per_sec = *download_limit_bytes_per_sec;
                            d.monthly_limit_bytes = *monthly_limit_bytes;
                        }
                    }
                }
                JournalRecord::DeviceAccessChanged {
                    id,
                    allowed_folders,
                    recovery_codes_allowed,
                    recovery_folder_id,
                    at_unix,
                } => {
                    if !self.devices.devices.contains_key(id) {
                        self.devices.register(*id, "Device".to_string(), *at_unix);
                    }
                    if recovery_folder_id.is_some() {
                        self.devices.recovery_folder_id = *recovery_folder_id;
                    }
                    if let Some(d) = self.devices.devices.get_mut(id) {
                        if duplicate_tightening {
                            if let Some(new) = allowed_folders {
                                let new_set: std::collections::BTreeSet<FolderId> =
                                    new.iter().copied().collect();
                                d.allowed_folders = Some(match &d.allowed_folders {
                                    Some(old) => old.intersection(&new_set).copied().collect(),
                                    None => new_set,
                                });
                            }
                            d.recovery_codes_allowed =
                                d.recovery_codes_allowed && *recovery_codes_allowed;
                        } else {
                            d.allowed_folders = allowed_folders
                                .as_ref()
                                .map(|folders| folders.iter().copied().collect());
                            d.recovery_codes_allowed = *recovery_codes_allowed;
                        }
                    }
                }
                JournalRecord::DeviceRemoved { id } => {
                    self.devices.remove(id);
                }
                _ => {}
            }
        }
    }

    fn post_snapshot(&mut self, now: i64) -> Result<()> {
        if self.snapshot_in_flight {
            self.snapshot_pending = true;
            return Err(state_err(
                "A snapshot is moving to another stage; please try again in a little while",
            ));
        }
        if let Some(prepared) = self.prepare_snapshot(now)? {
            let result = prepared.execute();
            self.commit_snapshot(&prepared, result, now)?;
        }
        Ok(())
    }

    fn prepare_snapshot(&mut self, now: i64) -> Result<Option<PreparedSnapshot<T>>> {
        if self.snapshot_in_flight {
            self.snapshot_pending = true;
            return Ok(None);
        }
        if self.restrictions_unknown {
            // The anchor bypass waives only this device's own
            // newly tightened restriction; it must never cement a
            // registry whose restrictions could not be read, or a
            // restart would treat the incomplete checkpoint as
            // authoritative and drop the unknown restrictions.
            return Err(state_err(
                "The device limit record could not be read; the snapshot was not set",
            ));
        }
        if !self.snapshot_anchor_bypass
            && self.devices.devices.contains_key(&self.device_id)
            && self.authorize_owner_self_allow_incomplete().is_err()
        {
            return Ok(None);
        }
        if self.index_incomplete {
            return Err(state_err(
                "The list is incomplete; the snapshot was not set",
            ));
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Channel not found"))?;
        let mut descriptor = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("No vault"))?;
        let dmk = self
            .dmk
            .as_ref()
            .ok_or_else(|| state_err("locked"))?
            .clone();
        if !descriptor.verify_metadata(&dmk) {
            descriptor.bump_generation()?;
            descriptor.seal_metadata(&dmk)?;
            self.post_record_verified(channel.id, "descriptor", &descriptor.encode())?;
            self.note_authentic_descriptor(&descriptor);
            self.descriptor = Some(descriptor.clone());
        }
        let sequence = self
            .snapshot_sequence
            .max(self.known_snapshot_sequence)
            .checked_add(1)
            .filter(|s| *s <= td_core::index::MAX_JOURNAL_SEQUENCE)
            .ok_or_else(|| state_err("The snapshot sequence has reached its limit"))?;
        let checkpoint = encode_checkpoint(
            &self.devices,
            &self.versions,
            &self.index,
            &self.pending_purges,
        );
        let (meta, blob) = make_snapshot_with_checkpoint(
            &self.index,
            descriptor.drive_id,
            &dmk,
            sequence,
            self.snapshot_hash,
            now,
            &descriptor.encode(),
            &checkpoint,
        )?;
        let (meta, blob) = if blob.len() > MAX_SNAPSHOT_SCAN_BYTES
            || checkpoint.len() > td_core::index::MAX_CHECKPOINT_BYTES
        {
            // An empty checkpoint would be read back as no device
            // registry at all, wiping restrictions once the device
            // journals are pruned. Keep the registry (the part that
            // carries restrictions) and drop only versions/purges.
            let registry_checkpoint = encode_checkpoint(
                &self.devices,
                &VersionStore::new(),
                &DriveIndex::new(),
                &std::collections::BTreeMap::new(),
            );
            if registry_checkpoint.len() > td_core::index::MAX_CHECKPOINT_BYTES {
                return Err(state_err(
                    "The snapshot scan is larger than the limit; the snapshot was not set",
                ));
            }
            let (meta, blob) = make_snapshot_with_checkpoint(
                &self.index,
                descriptor.drive_id,
                &dmk,
                sequence,
                self.snapshot_hash,
                now,
                &descriptor.encode(),
                &registry_checkpoint,
            )?;
            if blob.len() > MAX_SNAPSHOT_SCAN_BYTES {
                return Err(state_err(
                    "The snapshot scan is larger than the limit; the snapshot was not set",
                ));
            }
            (meta, blob)
        } else {
            (meta, blob)
        };
        self.snapshot_in_flight = true;
        Ok(Some(PreparedSnapshot {
            channel_id: channel.id,
            blob,
            sequence,
            hash: meta.hash,
            transport: self.transport.clone(),
            dmk,
            drive_id: descriptor.drive_id,
        }))
    }

    pub fn commit_snapshot(
        &mut self,
        prepared: &PreparedSnapshot<T>,
        result: Result<i64>,
        now: i64,
    ) -> Result<()> {
        self.snapshot_in_flight = false;
        result?;
        let identity_ok = self.dmk.as_ref().is_some_and(|dmk| dmk.0 == prepared.dmk.0)
            && self.descriptor.as_ref().map(|d| d.drive_id) == Some(prepared.drive_id)
            && self.channel.as_ref().map(|c| c.id) == Some(prepared.channel_id);
        if !identity_ok {
            // The snapshot is in the channel even though the session
            // changed before commit; remember its head for that drive
            // so a later snapshot does not reuse the sequence with a
            // different blob.
            let head = self.known_heads.entry(prepared.drive_id).or_default();
            if prepared.sequence > head.snapshot_sequence {
                head.snapshot_sequence = prepared.sequence;
                head.snapshot_hash = prepared.hash;
            }
            return Ok(());
        }
        let expected = self
            .snapshot_sequence
            .max(self.known_snapshot_sequence)
            .saturating_add(1);
        if prepared.sequence != expected {
            return Ok(());
        }
        self.snapshot_sequence = prepared.sequence;
        self.snapshot_hash = prepared.hash;
        self.known_snapshot_sequence = prepared.sequence;
        self.known_snapshot_hash = prepared.hash;
        self.snapshot_created_unix = Some(now);
        self.remember_known_head();
        Ok(())
    }

    fn post_snapshot_best_effort(&mut self, now: i64) {
        if let Err(e) = self.post_snapshot(now) {
            self.last_error = Some(format!("Could not upload the snapshot: {e}"));
        }
    }

    fn prune_channel_history(
        &mut self,
        valid_snapshots: &SnapshotList,
        journal_message_identities: &JournalIdentities,
    ) {
        if self.index_incomplete || self.authorize_owner_self().is_err() {
            return;
        }
        let (Some(channel), Some(descriptor)) = (self.channel.clone(), self.descriptor.clone())
        else {
            return;
        };
        let mut snapshots: Vec<(i64, Snapshot)> = valid_snapshots
            .iter()
            .filter(|(_, snap)| snap.drive_id == descriptor.drive_id)
            .cloned()
            .collect();
        if self.snapshot_sequence > 0
            && !snapshots
                .iter()
                .any(|(_, snap)| snap.meta.hash == self.snapshot_hash)
        {
            snapshots.push((
                i64::MAX,
                Snapshot {
                    meta: td_core::index::SnapshotMeta {
                        sequence: self.snapshot_sequence,
                        previous_hash: [0u8; 32],
                        hash: self.snapshot_hash,
                        version: 6,
                    },
                    drive_id: descriptor.drive_id,
                    journal_sequence: 0,
                    created_unix: self.snapshot_created_unix.unwrap_or(0),
                    descriptor: descriptor.encode(),
                    index: DriveIndex::new(),
                    checkpoint: Vec::new(),
                },
            ));
        }
        if snapshots.is_empty() {
            return;
        }
        let best_version = snapshots
            .iter()
            .map(|(_, snap)| snap.meta.version)
            .max()
            .unwrap_or(0);
        let mut pool: Vec<&(i64, Snapshot)> = snapshots
            .iter()
            .filter(|(_, snap)| snap.meta.version == best_version)
            .collect();
        let chain_linked = |snap: &Snapshot| {
            (snap.meta.sequence <= 1 && snap.meta.previous_hash == [0u8; 32])
                || snapshots.iter().any(|(_, prev)| {
                    prev.meta.hash == snap.meta.previous_hash
                        && prev.meta.sequence.saturating_add(1) == snap.meta.sequence
                })
        };
        let has_child = |snap: &Snapshot| {
            snapshots.iter().any(|(_, child)| {
                child.meta.previous_hash == snap.meta.hash
                    && child.meta.sequence == snap.meta.sequence.saturating_add(1)
            })
        };
        pool.sort_by(|a, b| {
            b.1.meta
                .sequence
                .cmp(&a.1.meta.sequence)
                .then_with(|| has_child(&b.1).cmp(&has_child(&a.1)))
                .then_with(|| chain_linked(&b.1).cmp(&chain_linked(&a.1)))
                .then_with(|| b.0.cmp(&a.0))
        });
        let mut seen_hashes = std::collections::HashSet::new();
        pool.retain(|(_, snap)| seen_hashes.insert(snap.meta.hash));
        let winner_hash = {
            let refs: Vec<&Snapshot> = snapshots.iter().map(|(_, snap)| snap).collect();
            choose_latest_valid_snapshot_from_refs(&refs).map(|snap| snap.meta.hash)
        };
        let mut kept_ids: std::collections::HashSet<i64> =
            pool.iter().take(3).map(|(id, _)| *id).collect();
        if let Some(hash) = winner_hash {
            if let Some((id, _)) = pool.iter().find(|(_, snap)| snap.meta.hash == hash) {
                kept_ids.insert(*id);
            }
        }
        let kept: Vec<&(i64, Snapshot)> = pool
            .iter()
            .copied()
            .filter(|(id, _)| kept_ids.contains(id))
            .collect();
        let oldest_kept = kept
            .iter()
            .min_by_key(|(_, snap)| snap.meta.sequence)
            .map(|entry| &entry.1);
        let mut delete: Vec<i64> = Vec::new();
        if let Some(oldest) = oldest_kept {
            let mut newest_by_hash: std::collections::HashMap<[u8; 32], i64> =
                std::collections::HashMap::new();
            for (message_id, snap) in &snapshots {
                let entry = newest_by_hash.entry(snap.meta.hash).or_insert(*message_id);
                *entry = (*entry).max(*message_id);
            }
            for (message_id, snap) in &snapshots {
                if *message_id == i64::MAX || kept_ids.contains(message_id) {
                    continue;
                }
                let duplicate_copy = kept
                    .iter()
                    .any(|(_, other)| other.meta.hash == snap.meta.hash)
                    || newest_by_hash
                        .get(&snap.meta.hash)
                        .is_some_and(|id| id != message_id);
                let superseded = snap.meta.sequence < oldest.meta.sequence
                    && !(snap.meta.version < best_version
                        && snap.meta.hash == oldest.meta.previous_hash);
                let flood_excess =
                    snap.meta.version == best_version && snap.meta.sequence == oldest.meta.sequence;
                if duplicate_copy || superseded || flood_excess {
                    delete.push(*message_id);
                }
            }
            if decode_checkpoint(&oldest.checkpoint).is_some() {
                for (message_id, identities) in journal_message_identities {
                    if !identities.is_empty()
                        && identities.iter().all(|(device_id, sequence)| {
                            oldest.index.journal_applied(device_id, *sequence)
                        })
                    {
                        delete.push(*message_id);
                    }
                }
            }
        }
        if delete.is_empty() {
            return;
        }
        delete.sort_unstable();
        delete.dedup();
        let delete_result = self.transport().delete_messages(channel.id, &delete);
        match delete_result {
            Ok(deleted) if deleted < delete.len() => {
                self.last_error = Some(
                    "Not all old journals/snapshots could be deleted; try again with the owner account"
                        .to_string(),
                );
            }
            Ok(_) => {}
            Err(e) => {
                self.last_error = Some(format!(
                    "Could not delete the old journals/snapshots ({e}); try again with the owner account"
                ));
            }
        }
    }

    fn scan_history_for_prune(
        &mut self,
        channel_id: i64,
    ) -> Result<(SnapshotList, JournalIdentities)> {
        let dmk = self.require_unlocked()?.clone();
        let drive_id = self.descriptor.as_ref().map(|d| d.drive_id);
        let messages = self.transport().scan_channel(channel_id)?;
        let mut valid_snapshots = Vec::new();
        let mut identities = Vec::new();
        for m in &messages {
            if m.caption == format!("{RECORD_CAPTION_PREFIX}snapshot") {
                if let Some(blob) = m.document.as_deref() {
                    if let Ok(snap) = read_snapshot(blob, &dmk, None) {
                        if drive_id.is_none_or(|id| snap.drive_id == id) {
                            valid_snapshots.push((m.message_id, snap));
                        }
                    }
                }
            } else if m.caption == format!("{RECORD_CAPTION_PREFIX}journal") {
                if let Some(blob) = m.document.as_deref() {
                    if let Ok(batch) =
                        open_journal_batch(&dmk, &drive_id.unwrap_or([0u8; 16]), blob)
                    {
                        identities.push((
                            m.message_id,
                            batch
                                .iter()
                                .map(|env| (env.device_id, env.sequence))
                                .collect(),
                        ));
                    }
                }
            }
        }
        Ok((valid_snapshots, identities))
    }

    fn post_record_verified(&mut self, channel_id: i64, kind: &str, bytes: &[u8]) -> Result<i64> {
        if kind == "descriptor" {
            VaultDescriptor::decode(bytes)?;
        }
        let posted = self.transport().post_record(channel_id, kind, bytes);
        match posted {
            Ok(id) => Ok(id),
            Err(e) => {
                let caption = format!("{RECORD_CAPTION_PREFIX}{kind}");
                if let Ok(messages) = self.transport().scan_channel(channel_id) {
                    if let Some(found) = messages
                        .iter()
                        .find(|m| m.caption == caption && m.document.as_deref() == Some(bytes))
                    {
                        return Ok(found.message_id);
                    }
                }
                Err(e)
            }
        }
    }

    fn journal(&mut self, record: JournalRecord, now: i64) -> Result<()> {
        self.journal_batch(vec![record], now)
    }

    fn journal_batch(&mut self, records: Vec<JournalRecord>, now: i64) -> Result<()> {
        if self.index_incomplete {
            return Err(state_err(
                "The list was read incompletely (journal/snapshot download failed); writing is disabled. Fix the connection and reopen the app",
            ));
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Channel not found"))?;
        let dmk = self.require_unlocked()?.clone();
        let base_sequence = self.index.next_journal_counter(&self.device_id);
        if base_sequence > td_core::index::MAX_JOURNAL_SEQUENCE
            || self.index.journal_lamport >= td_core::index::MAX_JOURNAL_SEQUENCE
        {
            return Err(state_err(
                "The journal counter has reached its limit; reset the device identity",
            ));
        }
        let base_lamport = self.index.journal_lamport;
        let envs: Vec<JournalEnvelope> = records
            .into_iter()
            .enumerate()
            .map(|(i, record)| JournalEnvelope {
                sequence: base_sequence.saturating_add(i as u64),
                device_id: self.device_id,
                timestamp_unix: now,
                lamport: base_lamport.saturating_add(1 + i as u64),
                record,
            })
            .collect();
        let backup = self.index.clone();
        for env in &envs {
            if let td_core::index::ApplyOutcome::Rejected(c) = self.index.apply_journal_outcome(env)
            {
                self.index = backup;
                return Err(state_err(&format!("journal conflict: {:?}", c.kind)));
            }
        }
        let drive_id = self
            .descriptor
            .as_ref()
            .map(|d| d.drive_id)
            .unwrap_or([0u8; 16]);
        let blob = match seal_journal_batch(&dmk, &drive_id, &envs) {
            Ok(blob) => blob,
            Err(e) => {
                self.index = backup;
                return Err(e.into());
            }
        };
        let post_result = self.post_record_verified(channel.id, "journal", &blob);
        if let Err(e) = post_result {
            self.index = backup;
            for env in &envs {
                self.index.journal_mark_seen(&env.device_id, env.sequence);
                self.index.journal_lamport = self.index.journal_lamport.max(env.lamport);
            }
            return Err(e);
        }
        Ok(())
    }

    // ---- Folder, trash ----

    fn check_name_available(
        &self,
        folder: &FolderId,
        name: &str,
        exclude_file: Option<&FileId>,
        exclude_folder: Option<&FolderId>,
    ) -> Result<()> {
        validate_name(name).map_err(|_| {
            EngineError::InvalidName("That name cannot be used: it must not be empty, end with a dot or space, be a reserved name such as CON, or contain / \\ : * ? \" < > |".into())
        })?;
        let taken = self.index.files.values().any(|f| {
            !f.trashed
                && &f.folder == folder
                && Some(&f.id) != exclude_file
                && names_collide(&f.name, name)
        }) || self.index.folders.values().any(|f| {
            !f.trashed
                && f.parent.as_ref() == Some(folder)
                && Some(&f.id) != exclude_folder
                && names_collide(&f.name, name)
        });
        if taken {
            return Err(EngineError::AlreadyExists(
                "That name already exists; rename it and try again".into(),
            ));
        }
        Ok(())
    }

    fn check_folder_usable(&self, folder: &FolderId) -> Result<()> {
        // The whole ancestor chain must be live and reach the root:
        // a live folder under a trashed/missing ancestor is an
        // orphan nothing can reach, so it is not usable either.
        let mut cursor = Some(*folder);
        let mut hops = 0usize;
        while let Some(current) = cursor {
            hops += 1;
            if hops > self.index.folders.len() + 1 {
                return Err(state_err("The folder structure is corrupt"));
            }
            match self.index.folders.get(&current) {
                Some(f) if f.trashed => {
                    return Err(EngineError::NotFound("The folder is in the trash".into()));
                }
                Some(f) => {
                    if current == ROOT_FOLDER_ID {
                        return Ok(());
                    }
                    match f.parent {
                        Some(parent) => cursor = Some(parent),
                        None => {
                            return Err(EngineError::NotFound(
                                "The folder has no parent folder".into(),
                            ));
                        }
                    }
                }
                None => return Err(EngineError::NotFound("Folder not found".into())),
            }
        }
        Err(EngineError::NotFound("Folder not found".into()))
    }

    fn unique_name_in(
        &self,
        folder: &FolderId,
        base: &str,
        exclude_file: Option<&FileId>,
        exclude_folder: Option<&FolderId>,
    ) -> String {
        if self
            .check_name_available(folder, base, exclude_file, exclude_folder)
            .is_ok()
        {
            return base.to_string();
        }
        for attempt in 1..=1000u32 {
            let suffix = if attempt == 1 {
                " (restored)".to_string()
            } else {
                format!(" (restored {attempt})")
            };
            let (stem, ext) = match base.rfind('.') {
                Some(dot) if dot > 0 => (&base[..dot], &base[dot..]),
                _ => (base, ""),
            };
            let mut stem = stem.to_string();
            while stem.encode_utf16().count()
                + suffix.encode_utf16().count()
                + ext.encode_utf16().count()
                > 255
                && !stem.is_empty()
            {
                stem.pop();
            }
            let candidate = format!("{stem}{suffix}{ext}");
            if self
                .check_name_available(folder, &candidate, exclude_file, exclude_folder)
                .is_ok()
            {
                return candidate;
            }
        }
        format!("restored-{}", hex(&random_id()[..8]))
    }

    pub fn create_folder(&mut self, parent: FolderId, name: &str, now: i64) -> Result<FolderId> {
        self.require_unlocked()?;
        self.check_folder_usable(&parent)?;
        self.check_name_available(&parent, name, None, None)?;
        self.authorize_self(DeviceAction::Modify, Some(&parent), now)?;
        let id = random_id();
        let entry = FolderEntry {
            id,
            parent: Some(parent),
            name: name.to_string(),
            revision: 1,
            trashed: false,
            trashed_unix: None,
        };
        self.journal(JournalRecord::FolderCreated { entry }, now)?;
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::FolderCreate,
            file_id: None,
            name: Some(name.to_string()),
            bytes: 0,
            success: true,
        });
        Ok(id)
    }

    pub fn trash_file(&mut self, id: FileId, now: i64) -> Result<()> {
        self.require_unlocked()?;
        let file = self
            .index
            .files
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("File not found".into()))?;
        if file.trashed {
            return Err(state_err("The file is already in the trash"));
        }
        let (base, folder) = (file.revision, file.folder);
        self.authorize_self(DeviceAction::Modify, Some(&folder), now)?;
        self.journal(
            JournalRecord::FileTrashed {
                id,
                at_unix: now,
                base_revision: base,
            },
            now,
        )
    }

    pub fn restore_file(&mut self, id: FileId, now: i64) -> Result<()> {
        self.require_unlocked()?;
        let file = self
            .index
            .files
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("File not found".into()))?;
        if !file.trashed {
            return Err(state_err("The file is not in the trash"));
        }
        let (base, folder, name) = (file.revision, file.folder, file.name.clone());
        if self.check_folder_usable(&folder).is_ok() {
            self.authorize_self(DeviceAction::Modify, Some(&folder), now)?;
            return self.journal(
                JournalRecord::FileRestored {
                    id,
                    base_revision: base,
                },
                now,
            );
        }
        // The parent folder is trashed, missing or orphaned:
        // restoring in place would leave the file unreachable, so
        // move it to the root and restore it in one journal batch.
        // Authorize the source folder even when it is missing
        // from the index: the recovery-folder and restriction
        // checks key off the id, and skipping them would let a
        // root-only device extract a recovery file.
        self.authorize_self(DeviceAction::Modify, Some(&folder), now)?;
        self.authorize_self(DeviceAction::Modify, Some(&ROOT_FOLDER_ID), now)?;
        let mut records = Vec::new();
        let mut revision = base;
        let root_name = self.unique_name_in(&ROOT_FOLDER_ID, &name, Some(&id), None);
        if root_name != name {
            records.push(JournalRecord::FileRenamed {
                id,
                name: root_name,
                base_revision: revision,
            });
            revision = revision
                .checked_add(1)
                .ok_or_else(|| state_err("The revision has reached its limit"))?;
        }
        records.push(JournalRecord::FileMoved {
            id,
            folder: ROOT_FOLDER_ID,
            base_revision: revision,
        });
        revision = revision
            .checked_add(1)
            .ok_or_else(|| state_err("The revision has reached its limit"))?;
        records.push(JournalRecord::FileRestored {
            id,
            base_revision: revision,
        });
        self.journal_batch(records, now)
    }

    pub fn rename_file(&mut self, id: FileId, name: &str, now: i64) -> Result<()> {
        self.require_unlocked()?;
        let file = self
            .index
            .files
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("File not found".into()))?;
        let (base, folder) = (file.revision, file.folder);
        self.check_name_available(&folder, name, Some(&id), None)?;
        self.authorize_self(DeviceAction::Modify, Some(&folder), now)?;
        self.journal(
            JournalRecord::FileRenamed {
                id,
                name: name.to_string(),
                base_revision: base,
            },
            now,
        )?;
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::Rename,
            file_id: Some(id),
            name: Some(name.to_string()),
            bytes: 0,
            success: true,
        });
        Ok(())
    }

    pub fn move_file(&mut self, id: FileId, folder: FolderId, now: i64) -> Result<()> {
        self.require_unlocked()?;
        self.check_folder_usable(&folder)?;
        let file = self
            .index
            .files
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("File not found".into()))?;
        let (base, name, source) = (file.revision, file.name.clone(), file.folder);
        self.check_name_available(&folder, &name, Some(&id), None)?;
        self.authorize_self(DeviceAction::Modify, Some(&source), now)?;
        self.authorize_self(DeviceAction::Modify, Some(&folder), now)?;
        self.journal(
            JournalRecord::FileMoved {
                id,
                folder,
                base_revision: base,
            },
            now,
        )?;
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::Move,
            file_id: Some(id),
            name: None,
            bytes: 0,
            success: true,
        });
        Ok(())
    }

    pub fn rename_folder(&mut self, id: FolderId, name: &str, now: i64) -> Result<()> {
        self.require_unlocked()?;
        if id == ROOT_FOLDER_ID {
            return Err(state_err("The root folder cannot be renamed"));
        }
        let folder = self
            .index
            .folders
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("Folder not found".into()))?;
        let (base, parent) = (folder.revision, folder.parent);
        if let Some(parent) = parent {
            self.check_name_available(&parent, name, None, Some(&id))?;
        } else {
            return Err(state_err(
                "The folder has no parent folder; restore or move it first",
            ));
        }
        self.authorize_folder_own_and_parent(&id, parent.as_ref(), now)?;
        self.journal(
            JournalRecord::FolderRenamed {
                id,
                name: name.to_string(),
                base_revision: base,
            },
            now,
        )
    }

    pub fn trash_folder(&mut self, id: FolderId, now: i64) -> Result<()> {
        self.require_unlocked()?;
        if id == ROOT_FOLDER_ID {
            return Err(state_err("The root folder cannot be deleted"));
        }
        let folder = self
            .index
            .folders
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("Folder not found".into()))?;
        if folder.trashed {
            return Err(state_err("The folder is already in the trash"));
        }
        let parent = folder.parent;
        self.authorize_folder_own_and_parent(&id, parent.as_ref(), now)?;
        // Collect the whole live subtree first, then trash it in a
        // single journal batch: a failure part-way (journal post,
        // authorization) leaves the tree untouched instead of a
        // half-deleted folder. Children go before their parents so
        // each FolderTrashed applies with no live descendants.
        let mut subtree: Vec<FolderId> = vec![id];
        let mut subtree_set: std::collections::HashSet<FolderId> = [id].into_iter().collect();
        let mut cursor = 0;
        while cursor < subtree.len() {
            let current = subtree[cursor];
            cursor += 1;
            if cursor > self.index.folders.len() + 1 {
                return Err(state_err("The folder structure is corrupt"));
            }
            for child in self.index.folders.values() {
                if !child.trashed && child.parent == Some(current) && subtree_set.insert(child.id) {
                    subtree.push(child.id);
                }
            }
        }
        if self
            .pending
            .values()
            .any(|pending| subtree_set.contains(&pending.entry.folder))
        {
            return Err(state_err(
                "An upload into this folder is still in progress; wait for it or cancel it first",
            ));
        }
        for folder_id in &subtree {
            self.authorize_self(DeviceAction::Modify, Some(folder_id), now)?;
        }
        let mut records: Vec<JournalRecord> = Vec::new();
        for file in self.index.files.values() {
            if !file.trashed && subtree_set.contains(&file.folder) {
                records.push(JournalRecord::FileTrashed {
                    id: file.id,
                    at_unix: now,
                    base_revision: file.revision,
                });
            }
        }
        for folder_id in subtree.iter().rev() {
            let entry = self
                .index
                .folders
                .get(folder_id)
                .ok_or_else(|| EngineError::NotFound("Folder not found".into()))?;
            records.push(JournalRecord::FolderTrashed {
                id: *folder_id,
                at_unix: now,
                base_revision: entry.revision,
            });
        }
        self.journal_batch(records, now)
    }

    pub fn restore_folder(&mut self, id: FolderId, now: i64) -> Result<()> {
        self.require_unlocked()?;
        let folder = self
            .index
            .folders
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("Folder not found".into()))?;
        if !folder.trashed {
            return Err(state_err("The folder is not in the trash"));
        }
        let (base, parent, name) = (folder.revision, folder.parent, folder.name.clone());
        let parent_usable = parent.is_some_and(|parent| self.check_folder_usable(&parent).is_ok());
        if parent_usable {
            self.authorize_folder_own_and_parent(&id, parent.as_ref(), now)?;
            return self.journal(
                JournalRecord::FolderRestored {
                    id,
                    base_revision: base,
                },
                now,
            );
        }
        // Parent trashed, missing or orphaned: restore at the root
        // in one journal batch instead of leaving the folder
        // unreachable inside a trashed/missing parent.
        self.authorize_folder_own_and_parent(&id, parent.as_ref(), now)?;
        self.authorize_self(DeviceAction::Modify, Some(&ROOT_FOLDER_ID), now)?;
        let mut records = Vec::new();
        let mut revision = base;
        let root_name = self.unique_name_in(&ROOT_FOLDER_ID, &name, None, Some(&id));
        if root_name != name {
            records.push(JournalRecord::FolderRenamed {
                id,
                name: root_name,
                base_revision: revision,
            });
            revision = revision
                .checked_add(1)
                .ok_or_else(|| state_err("The revision has reached its limit"))?;
        }
        records.push(JournalRecord::FolderMoved {
            id,
            parent: ROOT_FOLDER_ID,
            base_revision: revision,
        });
        revision = revision
            .checked_add(1)
            .ok_or_else(|| state_err("The revision has reached its limit"))?;
        records.push(JournalRecord::FolderRestored {
            id,
            base_revision: revision,
        });
        self.journal_batch(records, now)
    }

    pub fn move_folder(&mut self, id: FolderId, parent: FolderId, now: i64) -> Result<()> {
        self.require_unlocked()?;
        if id == ROOT_FOLDER_ID {
            return Err(state_err("The root folder cannot be moved"));
        }
        self.check_folder_usable(&parent)?;
        let folder = self
            .index
            .folders
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("Folder not found".into()))?;
        let (base, name) = (folder.revision, folder.name.clone());
        let mut cursor = Some(parent);
        let mut hops = 0;
        while let Some(current) = cursor {
            if current == id {
                return Err(state_err("A folder cannot be moved inside itself"));
            }
            hops += 1;
            if hops > self.index.folders.len() + 1 {
                return Err(state_err("The folder structure is corrupt"));
            }
            cursor = self.index.folders.get(&current).and_then(|f| f.parent);
        }
        self.check_name_available(&parent, &name, None, Some(&id))?;
        self.authorize_self(DeviceAction::Modify, Some(&id), now)?;
        if let Some(source_parent) = folder.parent {
            self.authorize_self(DeviceAction::Modify, Some(&source_parent), now)?;
        }
        self.authorize_self(DeviceAction::Modify, Some(&parent), now)?;
        self.journal(
            JournalRecord::FolderMoved {
                id,
                parent,
                base_revision: base,
            },
            now,
        )
    }

    pub fn rename_move_file(
        &mut self,
        id: FileId,
        to_folder: FolderId,
        to_name: &str,
        trash_dest: Option<FileId>,
        now: i64,
    ) -> Result<()> {
        self.require_unlocked()?;
        self.check_folder_usable(&to_folder)?;
        validate_name(to_name)
            .map_err(|_| EngineError::InvalidName("That name cannot be used".into()))?;
        let file = self
            .index
            .files
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("File not found".into()))?;
        if file.trashed {
            return Err(state_err("A file in the trash cannot be moved"));
        }
        let (base, from_folder, from_name) = (file.revision, file.folder, file.name.clone());
        let taken =
            self.index.files.values().any(|f| {
                !f.trashed
                    && f.folder == to_folder
                    && f.id != id
                    && Some(f.id) != trash_dest
                    && names_collide(&f.name, to_name)
            }) || self.index.folders.values().any(|f| {
                !f.trashed && f.parent == Some(to_folder) && names_collide(&f.name, to_name)
            });
        if taken {
            return Err(EngineError::AlreadyExists(
                "That name already exists; rename it and try again".into(),
            ));
        }
        self.authorize_self(DeviceAction::Modify, Some(&from_folder), now)?;
        self.authorize_self(DeviceAction::Modify, Some(&to_folder), now)?;
        let mut records = Vec::new();
        if let Some(dest) = trash_dest {
            if dest == id {
                return Err(state_err("An item cannot replace itself"));
            }
            let dest_file = self
                .index
                .files
                .get(&dest)
                .ok_or_else(|| EngineError::NotFound("Destination file not found".into()))?;
            if dest_file.trashed {
                return Err(state_err("The destination is already in the trash"));
            }
            if dest_file.folder != to_folder || !names_collide(&dest_file.name, to_name) {
                return Err(state_err(
                    "The destination file is not the destination of this rename",
                ));
            }
            let (dest_base, dest_folder) = (dest_file.revision, dest_file.folder);
            self.authorize_self(DeviceAction::Modify, Some(&dest_folder), now)?;
            records.push(JournalRecord::FileTrashed {
                id: dest,
                at_unix: now,
                base_revision: dest_base,
            });
        }
        let moved = from_folder != to_folder;
        let renamed = from_name != to_name;
        let mut revision = base;
        if moved && renamed {
            let temp = self.temp_move_name(&from_folder, &to_folder);
            records.push(JournalRecord::FileRenamed {
                id,
                name: temp,
                base_revision: revision,
            });
            revision = revision
                .checked_add(1)
                .ok_or_else(|| state_err("The revision has reached its limit"))?;
        }
        if moved {
            records.push(JournalRecord::FileMoved {
                id,
                folder: to_folder,
                base_revision: revision,
            });
            revision = revision
                .checked_add(1)
                .ok_or_else(|| state_err("The revision has reached its limit"))?;
        }
        if renamed {
            records.push(JournalRecord::FileRenamed {
                id,
                name: to_name.to_string(),
                base_revision: revision,
            });
        }
        if records.is_empty() {
            return Ok(());
        }
        self.journal_batch(records, now)?;
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: if renamed {
                LogKind::Rename
            } else {
                LogKind::Move
            },
            file_id: Some(id),
            name: renamed.then(|| to_name.to_string()),
            bytes: 0,
            success: true,
        });
        Ok(())
    }

    pub fn rename_move_folder(
        &mut self,
        id: FolderId,
        to_parent: FolderId,
        to_name: &str,
        trash_dest: Option<FolderId>,
        now: i64,
    ) -> Result<()> {
        self.require_unlocked()?;
        if id == ROOT_FOLDER_ID {
            return Err(state_err("The root folder cannot be moved"));
        }
        self.check_folder_usable(&to_parent)?;
        validate_name(to_name)
            .map_err(|_| EngineError::InvalidName("That name cannot be used".into()))?;
        let mut cursor = Some(to_parent);
        let mut hops = 0;
        while let Some(current) = cursor {
            if current == id {
                return Err(state_err("A folder cannot be moved inside itself"));
            }
            hops += 1;
            if hops > self.index.folders.len() + 1 {
                return Err(state_err("The folder structure is corrupt"));
            }
            cursor = self.index.folders.get(&current).and_then(|f| f.parent);
        }
        let folder = self
            .index
            .folders
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("Folder not found".into()))?;
        if folder.trashed {
            return Err(state_err("A folder in the trash cannot be moved"));
        }
        let (base, from_parent, from_name) = (folder.revision, folder.parent, folder.name.clone());
        let taken = self
            .index
            .files
            .values()
            .any(|f| !f.trashed && f.folder == to_parent && names_collide(&f.name, to_name))
            || self.index.folders.values().any(|f| {
                !f.trashed
                    && f.parent == Some(to_parent)
                    && f.id != id
                    && Some(f.id) != trash_dest
                    && names_collide(&f.name, to_name)
            });
        if taken {
            return Err(EngineError::AlreadyExists(
                "That name already exists; rename it and try again".into(),
            ));
        }
        self.authorize_folder_own_and_parent(&id, from_parent.as_ref(), now)?;
        self.authorize_self(DeviceAction::Modify, Some(&to_parent), now)?;
        let mut records = Vec::new();
        if let Some(dest) = trash_dest {
            if dest == id {
                return Err(state_err("An item cannot replace itself"));
            }
            let dest_folder = self
                .index
                .folders
                .get(&dest)
                .ok_or_else(|| EngineError::NotFound("Destination folder not found".into()))?;
            if dest_folder.trashed {
                return Err(state_err("The destination is already in the trash"));
            }
            if dest_folder.parent != Some(to_parent) || !names_collide(&dest_folder.name, to_name) {
                return Err(state_err(
                    "The destination folder is not the destination of this rename",
                ));
            }
            let (dest_base, dest_parent) = (dest_folder.revision, dest_folder.parent);
            self.authorize_folder_own_and_parent(&dest, dest_parent.as_ref(), now)?;
            records.push(JournalRecord::FolderTrashed {
                id: dest,
                at_unix: now,
                base_revision: dest_base,
            });
        }
        let moved = from_parent != Some(to_parent);
        let renamed = from_name != to_name;
        let mut revision = base;
        if moved && renamed {
            let temp = match from_parent {
                Some(parent) => self.temp_move_name(&parent, &to_parent),
                None => self.temp_move_name(&to_parent, &to_parent),
            };
            records.push(JournalRecord::FolderRenamed {
                id,
                name: temp,
                base_revision: revision,
            });
            revision = revision
                .checked_add(1)
                .ok_or_else(|| state_err("The revision has reached its limit"))?;
        }
        if moved {
            records.push(JournalRecord::FolderMoved {
                id,
                parent: to_parent,
                base_revision: revision,
            });
            revision = revision
                .checked_add(1)
                .ok_or_else(|| state_err("The revision has reached its limit"))?;
        }
        if renamed {
            records.push(JournalRecord::FolderRenamed {
                id,
                name: to_name.to_string(),
                base_revision: revision,
            });
        }
        if records.is_empty() {
            return Ok(());
        }
        self.journal_batch(records, now)
    }

    fn temp_move_name(&self, from_folder: &FolderId, to_folder: &FolderId) -> String {
        loop {
            let name = format!(".telestash-move-{}", hex(&random_id()[..8]));
            let taken = [*from_folder, *to_folder].iter().any(|folder| {
                self.index
                    .files
                    .values()
                    .any(|f| !f.trashed && &f.folder == folder && names_collide(&f.name, &name))
                    || self.index.folders.values().any(|f| {
                        !f.trashed
                            && f.parent.as_ref() == Some(folder)
                            && names_collide(&f.name, &name)
                    })
            });
            if !taken {
                return name;
            }
        }
    }

    pub fn enqueue_upload(
        &mut self,
        folder: FolderId,
        name: &str,
        data: &[u8],
        now: i64,
    ) -> Result<u64> {
        self.enqueue_inner(
            folder,
            name,
            Cursor::new(data),
            now,
            None,
            Some((*blake3::hash(data).as_bytes(), data.len() as u64)),
        )
    }

    pub fn enqueue_replace_upload(
        &mut self,
        file_id: FileId,
        data: &[u8],
        now: i64,
    ) -> Result<u64> {
        let current = self
            .index
            .files
            .get(&file_id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("File not found".into()))?;
        if current.trashed {
            return Err(state_err(
                "A file in the trash cannot be changed; restore it first",
            ));
        }
        self.enqueue_inner(
            current.folder,
            &current.name.clone(),
            Cursor::new(data),
            now,
            Some(current),
            Some((*blake3::hash(data).as_bytes(), data.len() as u64)),
        )
    }

    pub fn enqueue_replace_upload_file(
        &mut self,
        file_id: FileId,
        path: &Path,
        now: i64,
    ) -> Result<u64> {
        let prepared = self.prepare_enqueue_replace_upload_file(file_id, path, now)?;
        let known = prepared.hash_source()?;
        self.check_prepared_enqueue(&prepared, known, now)?;
        let spool = prepared.execute()?;
        self.finish_enqueue(spool, now)
    }

    pub fn prepare_enqueue_replace_upload_file(
        &mut self,
        file_id: FileId,
        path: &Path,
        now: i64,
    ) -> Result<PreparedEnqueue> {
        let current = self
            .index
            .files
            .get(&file_id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("File not found".into()))?;
        if current.trashed {
            return Err(state_err(
                "A file in the trash cannot be changed; restore it first",
            ));
        }
        let folder = current.folder;
        let name = current.name.clone();
        self.prepare_enqueue_inner(folder, &name, path, Some(current), now, None)
    }

    pub fn prepare_enqueue_replace_upload_file_nofollow(
        &mut self,
        file_id: FileId,
        path: &Path,
        now: i64,
    ) -> Result<PreparedEnqueue> {
        let current = self
            .index
            .files
            .get(&file_id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("File not found".into()))?;
        if current.trashed {
            return Err(state_err(
                "A file in the trash cannot be changed; restore it first",
            ));
        }
        let folder = current.folder;
        let name = current.name.clone();
        self.prepare_enqueue_inner(
            folder,
            &name,
            path,
            Some(current),
            now,
            Some(open_regular_nofollow(path)?),
        )
    }

    pub fn prepare_enqueue_replace_upload_file_handle(
        &mut self,
        file_id: FileId,
        file: std::fs::File,
        now: i64,
    ) -> Result<PreparedEnqueue> {
        let current = self
            .index
            .files
            .get(&file_id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("File not found".into()))?;
        if current.trashed {
            return Err(state_err(
                "A file in the trash cannot be changed; restore it first",
            ));
        }
        let folder = current.folder;
        let name = current.name.clone();
        self.prepare_enqueue_inner(
            folder,
            &name,
            Path::new(&name),
            Some(current),
            now,
            Some(file),
        )
    }

    fn prepare_enqueue_inner(
        &mut self,
        folder: FolderId,
        name: &str,
        path: &Path,
        replacing: Option<FileEntry>,
        now: i64,
        source_file: Option<std::fs::File>,
    ) -> Result<PreparedEnqueue> {
        let dmk = self.require_unlocked()?.clone();
        self.check_folder_usable(&folder)?;
        if replacing.is_none() {
            self.check_name_available(&folder, name, None, None)?;
        } else {
            validate_name(name)
                .map_err(|_| EngineError::InvalidName("That name cannot be used".into()))?;
        }
        let meta = match &source_file {
            Some(file) => file.metadata()?,
            None => std::fs::metadata(path)?,
        };
        if !meta.is_file() {
            return Err(state_err("This is not a file"));
        }
        self.authorize_self_transfer(DeviceAction::Upload, Some(&folder), now, meta.len())?;
        let descriptor = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("No vault"))?;
        let channel_id = self
            .channel
            .as_ref()
            .map(|c| c.id)
            .ok_or_else(|| state_err("Channel not found"))?;
        let file_id = replacing.as_ref().map(|e| e.id).unwrap_or_else(random_id);
        if self.pending.values().any(|p| p.entry.id == file_id)
            || self
                .queue
                .jobs
                .iter()
                .any(|j| j.file_id == file_id && !j.is_finished())
        {
            return Err(EngineError::Duplicate(
                "An upload of this file is already in the queue".into(),
            ));
        }
        Ok(PreparedEnqueue {
            folder,
            name: name.to_string(),
            source: path.to_path_buf(),
            source_file,
            source_len: meta.len(),
            replacing,
            file_id,
            dmk,
            descriptor,
            channel_id,
            spool_root: self.spool_root(),
            part_size: self.part_size,
        })
    }

    pub fn check_prepared_enqueue(
        &self,
        prepared: &PreparedEnqueue,
        known: ([u8; 32], u64),
        now: i64,
    ) -> Result<()> {
        self.authorize_self_transfer(DeviceAction::Upload, Some(&prepared.folder), now, known.1)?;
        self.check_content_duplicate(
            prepared.folder,
            &prepared.name,
            prepared.replacing.as_ref(),
            &known.0,
            known.1,
        )
    }

    pub fn finish_enqueue(&mut self, mut spool: EnqueuedSpool, now: i64) -> Result<u64> {
        self.validate_enqueue_spool(&spool, now)?;
        let total_len = spool.entry.manifest.total_plaintext_len;
        let parts_total = spool.parts.len() as u32;
        let job_id = self.queue.enqueue(
            spool.prepared.file_id,
            spool.prepared.name.clone(),
            total_len,
            parts_total,
            now,
        );
        let base = spool
            .prepared
            .replacing
            .as_ref()
            .map(|old| (old.manifest.plaintext_blake3, old.revision));
        self.pending.insert(
            job_id,
            PendingUpload {
                entry: spool.entry.clone(),
                parts: std::mem::take(&mut spool.parts),
                addresses: Vec::new(),
                spool_dir: spool.spool_dir.clone(),
                base,
            },
        );
        spool.armed = false;
        Ok(job_id)
    }

    fn validate_enqueue_spool(&self, spool: &EnqueuedSpool, now: i64) -> Result<()> {
        let prepared = &spool.prepared;
        let dmk = self.require_unlocked()?;
        if dmk.0 != prepared.dmk.0
            || self.descriptor.as_ref().map(|d| d.drive_id) != Some(prepared.descriptor.drive_id)
            || self.channel.as_ref().map(|c| c.id) != Some(prepared.channel_id)
        {
            return Err(state_err("The session changed while preparing the upload"));
        }
        self.check_folder_usable(&prepared.folder)?;
        if let Some(old) = &prepared.replacing {
            let current = self
                .index
                .files
                .get(&old.id)
                .ok_or_else(|| EngineError::NotFound("File not found".into()))?;
            if current.trashed
                || current.revision != old.revision
                || current.folder != old.folder
                || current.name != old.name
                || current.manifest.plaintext_blake3 != old.manifest.plaintext_blake3
            {
                return Err(state_err(
                    "The file changed in the meantime; please try again",
                ));
            }
        } else {
            self.check_name_available(&prepared.folder, &prepared.name, None, None)?;
        }
        self.authorize_self_transfer(
            DeviceAction::Upload,
            Some(&prepared.folder),
            now,
            spool.entry.manifest.total_plaintext_len,
        )?;
        if self
            .pending
            .values()
            .any(|p| p.entry.id == prepared.file_id)
            || self
                .queue
                .jobs
                .iter()
                .any(|j| j.file_id == prepared.file_id && !j.is_finished())
        {
            return Err(EngineError::Duplicate(
                "An upload of this file is already in the queue".into(),
            ));
        }
        self.check_content_duplicate(
            prepared.folder,
            &prepared.name,
            prepared.replacing.as_ref(),
            &spool.entry.manifest.plaintext_blake3,
            spool.entry.manifest.total_plaintext_len,
        )
    }

    fn check_content_duplicate(
        &self,
        folder: FolderId,
        name: &str,
        replacing: Option<&FileEntry>,
        hash: &[u8; 32],
        len: u64,
    ) -> Result<()> {
        if let Some(current) = replacing {
            // Same content only means "unchanged" when the stored
            // copy is complete; an incomplete entry must be repaired
            // by re-uploading the same content.
            if &current.manifest.plaintext_blake3 == hash
                && current.manifest.total_plaintext_len == len
                && entry_is_complete(current)
            {
                return Err(EngineError::Unchanged(
                    "The content is the same; no new version needs to be uploaded".into(),
                ));
            }
        } else {
            match check_duplicate(&self.index, &folder, name, hash, len) {
                DuplicateDecision::Proceed => {}
                DuplicateDecision::AlreadyExists { .. } => {
                    return Err(EngineError::Duplicate(
                        "The same file already exists; it was not uploaded again".into(),
                    ));
                }
                DuplicateDecision::NameConflict { .. } => {
                    return Err(EngineError::AlreadyExists(
                        "A different file with the same name exists; rename it and try again"
                            .into(),
                    ));
                }
            }
        }
        if len > 0
            && self.pending.values().any(|p| {
                &p.entry.manifest.plaintext_blake3 == hash
                    && p.entry.manifest.total_plaintext_len == len
                    && Some(p.entry.id) != replacing.map(|current| current.id)
            })
        {
            return Err(EngineError::Duplicate(
                "The same file is already in the queue; it was not uploaded again".into(),
            ));
        }
        // A queued upload already owns its folder+name even though it
        // is not in the index yet; checking only the index lets two
        // same-name uploads race and the loser fail at finalize.
        if self.pending.values().any(|p| {
            p.entry.folder == folder
                && names_collide(&p.entry.name, name)
                && Some(p.entry.id) != replacing.map(|current| current.id)
        }) {
            return Err(EngineError::AlreadyExists(
                "A file with that name is already in the upload queue".into(),
            ));
        }
        Ok(())
    }

    fn enqueue_inner<R: Read>(
        &mut self,
        folder: FolderId,
        name: &str,
        reader: R,
        now: i64,
        replacing: Option<FileEntry>,
        known: Option<([u8; 32], u64)>,
    ) -> Result<u64> {
        let dmk = self.require_unlocked()?.clone();
        self.check_folder_usable(&folder)?;
        if replacing.is_none() {
            self.check_name_available(&folder, name, None, None)?;
        } else {
            validate_name(name)
                .map_err(|_| EngineError::InvalidName("That name cannot be used".into()))?;
        }
        self.authorize_self_transfer(
            DeviceAction::Upload,
            Some(&folder),
            now,
            known.map(|(_, len)| len).unwrap_or(0),
        )?;
        let descriptor = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("No vault"))?;
        let file_id = replacing.as_ref().map(|e| e.id).unwrap_or_else(random_id);
        if self.pending.values().any(|p| p.entry.id == file_id)
            || self
                .queue
                .jobs
                .iter()
                .any(|j| j.file_id == file_id && !j.is_finished())
        {
            return Err(EngineError::Duplicate(
                "An upload of this file is already in the queue".into(),
            ));
        }
        if let Some((hash, len)) = known {
            self.check_content_duplicate(folder, name, replacing.as_ref(), &hash, len)?;
        }
        let spool_dir = create_spool_dir(&self.spool_root())?;
        sync_dir(&self.spool_root())?;
        if let Some(parent) = self.spool_root().parent() {
            sync_dir(parent)?;
        }
        let result = self.enqueue_spooled(
            folder,
            name,
            reader,
            now,
            replacing,
            &dmk,
            &descriptor,
            file_id,
            &spool_dir,
        );
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&spool_dir);
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_spooled<R: Read>(
        &mut self,
        folder: FolderId,
        name: &str,
        reader: R,
        now: i64,
        replacing: Option<FileEntry>,
        dmk: &MasterKey,
        descriptor: &VaultDescriptor,
        file_id: FileId,
        spool_dir: &Path,
    ) -> Result<u64> {
        let file_key = FileKey::try_generate()?;
        let mut spooled: Vec<(PartMeta, PathBuf)> = Vec::new();
        let mut current_part: Option<(u32, std::fs::File, PathBuf)> = None;
        let manifest = split_and_encrypt_streaming(
            reader,
            file_id,
            &file_key,
            self.part_size,
            td_core::crypto::CHUNK_SIZE.min(self.part_size as usize),
            |event| {
                use std::io::Write as _;
                match event {
                    PartSinkEvent::Record { part_index, bytes } => {
                        if current_part
                            .as_ref()
                            .is_none_or(|(index, _, _)| *index != part_index)
                        {
                            let path = spool_dir.join(format!("part-{part_index}.bin"));
                            let file = create_private_file(&path)?;
                            current_part = Some((part_index, file, path));
                        }
                        let (_, file, _) = current_part.as_mut().unwrap();
                        file.write_all(bytes)?;
                        Ok(())
                    }
                    PartSinkEvent::Finished(meta) => {
                        let (_, file, path) = current_part
                            .take()
                            .ok_or(td_core::Error::Malformed("spool part missing"))?;
                        file.sync_all()?;
                        drop(file);
                        spooled.push((meta.clone(), path));
                        Ok(())
                    }
                }
            },
        )?;
        self.check_content_duplicate(
            folder,
            name,
            replacing.as_ref(),
            &manifest.plaintext_blake3,
            manifest.total_plaintext_len,
        )?;
        let total_len = manifest.total_plaintext_len;
        let entry = FileEntry {
            id: file_id,
            folder,
            name: name.to_string(),
            manifest,
            wrapped_file_key: wrap_file_key(dmk, &file_key)?,
            revision: replacing
                .as_ref()
                .map(|e| e.revision.saturating_add(1))
                .unwrap_or(1),
            trashed: false,
            trashed_unix: None,
            part_addresses: Vec::new(),
            missing_parts: Vec::new(),
        };
        let mut parts = Vec::new();
        for (meta, path) in spooled {
            let caption = make_caption(
                dmk,
                &PartCaption::from_entry(descriptor.drive_id, &entry, &meta),
            )?;
            parts.push(PendingPart {
                meta,
                caption,
                path,
            });
        }
        sync_dir(spool_dir)?;
        let parts_total = parts.len() as u32;
        let job_id = self
            .queue
            .enqueue(file_id, name.to_string(), total_len, parts_total, now);
        self.pending.insert(
            job_id,
            PendingUpload {
                entry,
                parts,
                addresses: Vec::new(),
                spool_dir: spool_dir.to_path_buf(),
                base: replacing
                    .as_ref()
                    .map(|old| (old.manifest.plaintext_blake3, old.revision)),
            },
        );
        Ok(job_id)
    }

    pub fn enqueue_upload_file(&mut self, folder: FolderId, path: &Path, now: i64) -> Result<u64> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .ok_or_else(|| state_err("The file name is not UTF-8; it was not uploaded"))?;
        self.enqueue_upload_file_as(folder, path, &name, now)
    }

    pub fn enqueue_upload_file_as(
        &mut self,
        folder: FolderId,
        path: &Path,
        name: &str,
        now: i64,
    ) -> Result<u64> {
        let prepared = self.prepare_enqueue_upload_file_as(folder, path, name, now)?;
        let known = prepared.hash_source()?;
        self.check_prepared_enqueue(&prepared, known, now)?;
        let spool = prepared.execute()?;
        self.finish_enqueue(spool, now)
    }

    pub fn prepare_enqueue_upload_file_as(
        &mut self,
        folder: FolderId,
        path: &Path,
        name: &str,
        now: i64,
    ) -> Result<PreparedEnqueue> {
        self.prepare_enqueue_inner(folder, name, path, None, now, None)
    }

    pub fn prepare_enqueue_upload_file_as_nofollow(
        &mut self,
        folder: FolderId,
        path: &Path,
        name: &str,
        now: i64,
    ) -> Result<PreparedEnqueue> {
        self.prepare_enqueue_inner(
            folder,
            name,
            path,
            None,
            now,
            Some(open_regular_nofollow(path)?),
        )
    }

    pub fn prepare_enqueue_upload_file_as_handle(
        &mut self,
        folder: FolderId,
        file: std::fs::File,
        name: &str,
        now: i64,
    ) -> Result<PreparedEnqueue> {
        self.prepare_enqueue_inner(folder, name, Path::new(name), None, now, Some(file))
    }

    /// hash/encrypt/finish.
    pub fn enqueue_upload_file_handle(
        &mut self,
        folder: FolderId,
        file: std::fs::File,
        name: &str,
        now: i64,
    ) -> Result<u64> {
        let prepared = self.prepare_enqueue_upload_file_as_handle(folder, file, name, now)?;
        let known = prepared.hash_source()?;
        self.check_prepared_enqueue(&prepared, known, now)?;
        let spool = prepared.execute()?;
        self.finish_enqueue(spool, now)
    }

    pub fn enqueue_replace_upload_file_handle(
        &mut self,
        file_id: FileId,
        file: std::fs::File,
        now: i64,
    ) -> Result<u64> {
        let prepared = self.prepare_enqueue_replace_upload_file_handle(file_id, file, now)?;
        let known = prepared.hash_source()?;
        self.check_prepared_enqueue(&prepared, known, now)?;
        let spool = prepared.execute()?;
        self.finish_enqueue(spool, now)
    }

    pub fn enqueue_upload_file_nofollow(
        &mut self,
        folder: FolderId,
        path: &Path,
        now: i64,
    ) -> Result<u64> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .ok_or_else(|| state_err("The file name is not UTF-8; it was not uploaded"))?;
        let prepared = self.prepare_enqueue_upload_file_as_nofollow(folder, path, &name, now)?;
        let known = prepared.hash_source()?;
        self.check_prepared_enqueue(&prepared, known, now)?;
        let spool = prepared.execute()?;
        self.finish_enqueue(spool, now)
    }

    pub fn enqueue_replace_upload_file_nofollow(
        &mut self,
        file_id: FileId,
        path: &Path,
        now: i64,
    ) -> Result<u64> {
        let prepared = self.prepare_enqueue_replace_upload_file_nofollow(file_id, path, now)?;
        let known = prepared.hash_source()?;
        self.check_prepared_enqueue(&prepared, known, now)?;
        let spool = prepared.execute()?;
        self.finish_enqueue(spool, now)
    }

    pub fn pending_file_id(&self, job_id: u64) -> Option<FileId> {
        self.pending.get(&job_id).map(|p| p.entry.id)
    }

    pub fn cancel_upload(&mut self, job_id: u64) -> bool {
        let cancelled = self.queue.cancel_job(job_id);
        if cancelled {
            if let Some(pending) = self.pending.remove(&job_id) {
                pending.cleanup_spool();
            }
        }
        cancelled
    }

    fn fail_queue_job(&mut self, job_id: u64, now: i64, error: EngineError) -> QueueStep<T> {
        self.last_error = Some(error.to_string());
        self.queue.mark_failed(job_id, now, error.to_string());
        QueueStep::Progressed
    }

    pub fn prepare_queue_step(&mut self, now: i64) -> Result<QueueStep<T>> {
        self.require_unlocked()?;
        if let Err(e) = self.authorize_self(DeviceAction::Upload, None, now) {
            self.last_error = Some(e.to_string());
            return Err(e);
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Channel not found"))?;
        if self.snapshot_pending {
            self.snapshot_pending = false;
            match self.prepare_snapshot(now) {
                Ok(Some(prepared)) => return Ok(QueueStep::Snapshot(Box::new(prepared))),
                Ok(None) => {}
                Err(e) => self.last_error = Some(format!("Could not upload the snapshot: {e}")),
            }
        }
        let unfinalized = self
            .queue
            .jobs
            .iter()
            .find(|j| {
                j.state == td_core::queue::JobState::Done
                    && self.pending.contains_key(&j.id)
                    && j.next_retry_unix.is_none_or(|t| now >= t)
            })
            .map(|j| j.id);
        if let Some(job_id) = unfinalized {
            if let Err(e) = self.finalize_upload(job_id, now) {
                self.last_error = Some(e.to_string());
                self.queue.mark_finalize_failed(job_id, now, e.to_string());
            }
            return Ok(QueueStep::Progressed);
        }
        if self.queue.paused_all || self.queue.metered_pause {
            return Ok(QueueStep::Idle);
        }
        let active = self
            .queue
            .jobs
            .iter()
            .find(|j| j.state == td_core::queue::JobState::Active)
            .map(|j| j.id);
        let job_id = match active {
            Some(id) => id,
            None => match self.queue.next_ready(now) {
                Some(id) => {
                    if !self.queue.mark_active(id) {
                        return Ok(QueueStep::Idle);
                    }
                    id
                }
                None => return Ok(QueueStep::Idle),
            },
        };
        if !self.pending.contains_key(&job_id) {
            self.queue
                .mark_failed(job_id, now, "No pending data; add it again".into());
            return Ok(QueueStep::Progressed);
        }
        {
            let pending = self.pending.get(&job_id).unwrap();
            let entry_folder = pending.entry.folder;
            let old_folder = self.index.files.get(&pending.entry.id).map(|f| f.folder);
            let checked = (|| -> Result<()> {
                self.authorize_self(DeviceAction::Upload, Some(&entry_folder), now)?;
                self.check_folder_usable(&entry_folder)?;
                if let Some(old_folder) = old_folder {
                    if old_folder != entry_folder {
                        self.authorize_self(DeviceAction::Upload, Some(&old_folder), now)?;
                        self.check_folder_usable(&old_folder)?;
                    }
                }
                Ok(())
            })();
            if let Err(e) = checked {
                return Ok(self.fail_queue_job(job_id, now, e));
            }
        }
        let next_part = self.queue.job(job_id).and_then(|j| j.next_part());
        if let Some(part_index) = next_part {
            let (opaque, path, caption, meta, quota_bytes) = {
                let pending = self.pending.get(&job_id).unwrap();
                let Some(part) = pending
                    .parts
                    .iter()
                    .find(|part| part.meta.index == part_index)
                else {
                    return Ok(self.fail_queue_job(job_id, now, state_err("No pending part")));
                };
                let manifest = &pending.entry.manifest;
                let part_plain = |m: &td_core::parts::PartMeta| {
                    let start = m.first_chunk as u64 * manifest.chunk_size as u64;
                    (m.chunk_count as u64 * manifest.chunk_size as u64)
                        .min(manifest.total_plaintext_len.saturating_sub(start))
                };
                let uploaded_plain: u64 = pending
                    .addresses
                    .iter()
                    .filter_map(|(index, _)| manifest.parts.iter().find(|m| m.index == *index))
                    .map(part_plain)
                    .sum();
                let other_uploaded_plain: u64 = self
                    .pending
                    .iter()
                    .filter(|(id, _)| **id != job_id)
                    .map(|(_, other)| {
                        let other_manifest = &other.entry.manifest;
                        other
                            .addresses
                            .iter()
                            .filter_map(|(index, _)| {
                                other_manifest.parts.iter().find(|m| m.index == *index)
                            })
                            .map(|m| {
                                let start = m.first_chunk as u64 * other_manifest.chunk_size as u64;
                                (m.chunk_count as u64 * other_manifest.chunk_size as u64)
                                    .min(other_manifest.total_plaintext_len.saturating_sub(start))
                            })
                            .sum::<u64>()
                    })
                    .sum();
                (
                    format!("part-{}-{}", hex8(&pending.entry.id), part.meta.index),
                    part.path.clone(),
                    part.caption.clone(),
                    part.meta.clone(),
                    uploaded_plain
                        .saturating_add(other_uploaded_plain)
                        .saturating_add(part_plain(&part.meta)),
                )
            };
            let upload_folder = self.pending.get(&job_id).map(|p| p.entry.folder);
            if let Err(e) = self.authorize_self_transfer(
                DeviceAction::Upload,
                upload_folder.as_ref(),
                now,
                quota_bytes,
            ) {
                return Ok(self.fail_queue_job(job_id, now, e));
            }
            return Ok(QueueStep::CheckSpool(Box::new(SpoolCheck {
                upload: PreparedUpload {
                    job_id,
                    part_index,
                    channel_id: channel.id,
                    opaque_name: opaque,
                    path,
                    caption,
                    dmk: self.dmk.clone().unwrap(),
                    drive_id: self.descriptor.as_ref().map(|d| d.drive_id),
                },
                expected_hash: meta.blake3,
                expected_len: meta.ciphertext_len,
                quota_bytes,
            })));
        }
        if let Some(job) = self.queue.jobs.iter_mut().find(|j| j.id == job_id) {
            job.state = td_core::queue::JobState::Done;
            job.next_retry_unix = None;
        }
        if let Err(e) = self.finalize_upload(job_id, now) {
            self.last_error = Some(e.to_string());
            self.queue.mark_finalize_failed(job_id, now, e.to_string());
        }
        Ok(QueueStep::Progressed)
    }

    pub fn finish_prepare(
        &mut self,
        check: SpoolCheck,
        verified: bool,
        now: i64,
    ) -> Result<QueueStep<T>> {
        let prepared = check.upload;
        if !self.upload_identity_matches(&prepared) {
            return Ok(QueueStep::Progressed);
        }
        if !self.is_unlocked() || self.queue.paused_all || self.queue.metered_pause {
            return Ok(QueueStep::Idle);
        }
        let job_id = prepared.job_id;
        let still_same_part = self.pending.get(&job_id).is_some_and(|pending| {
            pending.parts.iter().any(|part| {
                part.meta.index == prepared.part_index
                    && part.path == prepared.path
                    && part.caption == prepared.caption
            })
        }) && self.queue.job(job_id).is_some_and(|job| {
            job.state == td_core::queue::JobState::Active
                && !job.parts_done.contains(&prepared.part_index)
        });
        if !still_same_part {
            return Ok(QueueStep::Progressed);
        }
        if !verified {
            self.queue.mark_failed(
                job_id,
                now,
                "The spool file is lost or corrupt; add the file again".into(),
            );
            return Ok(QueueStep::Progressed);
        }
        let (entry_folder, old_folder) = {
            let pending = self.pending.get(&job_id).unwrap();
            (
                pending.entry.folder,
                self.index.files.get(&pending.entry.id).map(|f| f.folder),
            )
        };
        let checked = (|| -> Result<()> {
            self.authorize_self(DeviceAction::Upload, None, now)?;
            self.authorize_self(DeviceAction::Upload, Some(&entry_folder), now)?;
            self.check_folder_usable(&entry_folder)?;
            if let Some(old_folder) = old_folder {
                if old_folder != entry_folder {
                    self.authorize_self(DeviceAction::Upload, Some(&old_folder), now)?;
                    self.check_folder_usable(&old_folder)?;
                }
            }
            self.authorize_self_transfer(
                DeviceAction::Upload,
                Some(&entry_folder),
                now,
                check.quota_bytes,
            )
        })();
        if let Err(e) = checked {
            return Ok(self.fail_queue_job(job_id, now, e));
        }
        Ok(QueueStep::Upload(prepared))
    }

    pub fn commit_upload(
        &mut self,
        prepared: &PreparedUpload,
        result: Result<i64>,
        now: i64,
    ) -> Result<bool> {
        if !self.upload_identity_matches(prepared) {
            return Ok(self.queue.has_unfinished_work());
        }
        let job_id = prepared.job_id;
        let part_index = prepared.part_index;
        if !self.pending.contains_key(&job_id) || self.queue.job(job_id).is_none() {
            return Ok(self.queue.has_unfinished_work());
        }
        match result {
            Ok(message_id) if message_id <= 0 => {
                self.queue.mark_failed(
                    job_id,
                    now,
                    "The upload response is not valid; it will be retried".into(),
                );
                Ok(self.queue.has_unfinished_work())
            }
            Ok(message_id) => {
                if let Some(pending) = self.pending.get_mut(&job_id) {
                    pending.addresses.retain(|(index, _)| *index != part_index);
                    pending.addresses.push((part_index, message_id));
                }
                self.queue.mark_part_done(job_id, part_index);
                let done = self
                    .queue
                    .job(job_id)
                    .map(|j| j.state == td_core::queue::JobState::Done)
                    .unwrap_or(false);
                if done && self.is_unlocked() {
                    if let Err(e) = self.finalize_upload(job_id, now) {
                        self.last_error = Some(e.to_string());
                        self.queue.mark_finalize_failed(job_id, now, e.to_string());
                    }
                }
                Ok(true)
            }
            Err(e) => {
                self.queue.mark_failed(job_id, now, e.to_string());
                Ok(self.queue.has_unfinished_work())
            }
        }
    }

    pub fn run_queue_step(&mut self, now: i64) -> Result<bool> {
        let step = match self.prepare_queue_step(now)? {
            QueueStep::CheckSpool(check) => {
                let verified = check.verify();
                self.finish_prepare(*check, verified, now)?
            }
            step => step,
        };
        match step {
            QueueStep::Idle => Ok(false),
            QueueStep::Progressed => Ok(true),
            QueueStep::CheckSpool(_) => Ok(true),
            QueueStep::Upload(prepared) => {
                let result = self.transport().upload_part_file(
                    prepared.channel_id,
                    &prepared.opaque_name,
                    &prepared.path,
                    &prepared.caption,
                );
                self.commit_upload(&prepared, result, now)
            }
            QueueStep::Snapshot(prepared) => {
                let result = prepared.execute();
                if let Err(e) = self.commit_snapshot(&prepared, result, now) {
                    self.last_error = Some(format!("Could not upload the snapshot: {e}"));
                }
                Ok(true)
            }
        }
    }

    fn clear_finalize_retry(&mut self, job_id: u64) {
        if let Some(job) = self.queue.jobs.iter_mut().find(|j| j.id == job_id) {
            job.next_retry_unix = None;
        }
    }

    fn fail_finalize(&mut self, job_id: u64, message: &str) {
        if let Some(job) = self.queue.jobs.iter_mut().find(|j| j.id == job_id) {
            job.state = td_core::queue::JobState::Failed;
            job.next_retry_unix = None;
            job.last_error = Some(message.to_string());
        }
        self.last_error = Some(message.to_string());
    }

    fn finalize_upload(&mut self, job_id: u64, now: i64) -> Result<()> {
        if let Some(pending) = self.pending.get(&job_id) {
            if self.purged_file_ids.contains(&pending.entry.id)
                || self.pending_purges.contains_key(&pending.entry.id)
            {
                let message = "The file has been purged; the upload was not applied";
                self.fail_finalize(job_id, message);
                return Err(state_err(message));
            }
        }
        let addresses_complete = self.pending.get(&job_id).is_some_and(|pending| {
            let mut by_index: std::collections::BTreeMap<u32, i64> =
                std::collections::BTreeMap::new();
            for (index, message_id) in &pending.addresses {
                if *message_id <= 0 || *message_id > i32::MAX as i64 {
                    return false;
                }
                match by_index.get(index) {
                    Some(existing) if existing != message_id => return false,
                    Some(_) => {}
                    None => {
                        by_index.insert(*index, *message_id);
                    }
                }
            }
            let mut message_ids: Vec<i64> = by_index.values().copied().collect();
            message_ids.sort_unstable();
            message_ids.dedup();
            if message_ids.len() != by_index.len() {
                return false;
            }
            let got: Vec<u32> = by_index.keys().copied().collect();
            got == pending
                .entry
                .manifest
                .parts
                .iter()
                .map(|m| m.index)
                .collect::<Vec<_>>()
        });
        if !addresses_complete {
            let message = "Not all part addresses are available; the upload must be tried again";
            self.fail_finalize(job_id, message);
            return Err(state_err(message));
        }
        let (mut entry, base) = {
            let pending = self
                .pending
                .get(&job_id)
                .ok_or_else(|| state_err("No pending upload"))?;
            let mut entry = pending.entry.clone();
            let base = pending.base;
            let mut addresses = pending.addresses.clone();
            addresses.sort_by_key(|(index, _)| *index);
            addresses.dedup_by_key(|(index, _)| *index);
            let expected: Vec<u32> = entry.manifest.parts.iter().map(|m| m.index).collect();
            let got: Vec<u32> = addresses.iter().map(|(index, _)| *index).collect();
            if got != expected {
                return Err(state_err(
                    "Not all part addresses are available; the upload must be tried again",
                ));
            }
            entry.part_addresses = addresses;
            (entry, base)
        };
        {
            let effective_folder = self
                .index
                .files
                .get(&entry.id)
                .map(|f| f.folder)
                .unwrap_or(entry.folder);
            self.authorize_self(DeviceAction::Upload, Some(&effective_folder), now)?;
            self.check_folder_usable(&effective_folder)?;
            if entry.folder != effective_folder {
                self.authorize_self(DeviceAction::Upload, Some(&entry.folder), now)?;
            }
        }
        entry.missing_parts.clear();
        let bytes = entry.manifest.total_plaintext_len;
        let file_id = entry.id;
        if let Some(old) = self.index.files.get(&file_id) {
            let same_content = old.manifest == entry.manifest
                && old.part_addresses == entry.part_addresses
                && !old.trashed;
            let already_final = same_content
                && (old.revision == entry.revision
                    || base.is_some_and(|(_, base_revision)| {
                        old.revision == base_revision.saturating_add(1)
                    }));
            if already_final {
                if let Some(pending) = self.pending.remove(&job_id) {
                    pending.cleanup_spool();
                }
                self.clear_finalize_retry(job_id);
                self.snapshot_pending = true;
                return Ok(());
            }
        }
        if !self.index.files.contains_key(&file_id) {
            // The index may have gained the same name/content from
            // another device while this upload was queued.
            let name_taken = self.index.files.values().any(|f| {
                !f.trashed && f.folder == entry.folder && names_collide(&f.name, &entry.name)
            }) || self.index.folders.values().any(|f| {
                !f.trashed && f.parent == Some(entry.folder) && names_collide(&f.name, &entry.name)
            });
            if name_taken {
                let message = "A file with that name already exists; the upload was not applied";
                self.fail_finalize(job_id, message);
                return Err(EngineError::AlreadyExists(message.into()));
            }
            if entry.manifest.total_plaintext_len > 0
                && self.index.files.values().any(|f| {
                    !f.trashed
                        && entry_is_complete(f)
                        && f.manifest.plaintext_blake3 == entry.manifest.plaintext_blake3
                        && f.manifest.total_plaintext_len == entry.manifest.total_plaintext_len
                })
            {
                let message = "The same file already exists; the upload was not applied again";
                self.fail_finalize(job_id, message);
                return Err(EngineError::Duplicate(message.into()));
            }
        }
        let journal_result = if let Some(old) = self.index.files.get(&file_id).cloned() {
            if old.trashed {
                let message = "The file went to the trash; the upload was not applied";
                self.fail_finalize(job_id, message);
                return Err(state_err(message));
            }
            if let Some((base_hash, _)) = base {
                if old.manifest.plaintext_blake3 != base_hash {
                    let message = "A new version of the file was uploaded in the meantime; the upload was not applied";
                    self.fail_finalize(job_id, message);
                    return Err(state_err(message));
                }
            } else if entry.revision != old.revision.saturating_add(1) {
                let message = "The version revision does not match; please try again";
                self.fail_finalize(job_id, message);
                return Err(state_err(message));
            }
            entry.name = old.name.clone();
            entry.folder = old.folder;
            entry.revision = old.revision.saturating_add(1);
            let result = self.journal(
                JournalRecord::FileUpdated {
                    entry: Box::new(entry.clone()),
                    base_revision: old.revision,
                },
                now,
            );
            if result.is_ok() && entry_is_complete(&old) {
                self.versions.record_current(&old, now, now, self.device_id);
            }
            result
        } else {
            self.journal(
                JournalRecord::FileAdded {
                    entry: Box::new(entry.clone()),
                },
                now,
            )
        };
        if let Err(e) = journal_result {
            if matches!(e, EngineError::State(_)) {
                self.fail_finalize(job_id, &e.to_string());
            }
            return Err(e);
        }
        let name = entry.name.clone();
        if let Some(pending) = self.pending.remove(&job_id) {
            pending.cleanup_spool();
        }
        self.clear_finalize_retry(job_id);
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::Upload,
            file_id: Some(file_id),
            name: Some(name),
            bytes,
            success: true,
        });
        self.snapshot_pending = true;
        Ok(())
    }

    pub fn run_queue(&mut self, now: i64) -> Result<usize> {
        let before = self
            .queue
            .jobs
            .iter()
            .filter(|j| j.state == td_core::queue::JobState::Done)
            .count();
        while self.run_queue_step(now)? {}
        let after = self
            .queue
            .jobs
            .iter()
            .filter(|j| j.state == td_core::queue::JobState::Done)
            .count();
        Ok(after.saturating_sub(before))
    }

    pub fn pause_queue(&mut self) {
        if self.is_unlocked() {
            self.queue.paused_all = true;
        }
    }

    pub fn resume_queue(&mut self) {
        if self.is_unlocked() {
            self.queue.paused_all = false;
        }
    }

    pub fn download_file(&mut self, id: FileId, now: i64) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.download_to_writer(id, &mut out, now)?;
        Ok(out)
    }

    pub fn download_to_writer<W: std::io::Write>(
        &mut self,
        id: FileId,
        writer: &mut W,
        now: i64,
    ) -> Result<u64> {
        let dmk = self.require_unlocked()?.clone();
        let entry = self
            .index
            .files
            .get(&id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("File not found".into()))?;
        self.authorize_self_transfer(
            DeviceAction::Download,
            Some(&entry.folder),
            now,
            entry.manifest.total_plaintext_len,
        )?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Channel not found"))?;
        let written = download_entry_to_writer(
            &self.transport,
            channel.id,
            &entry,
            &dmk,
            &self.spool_root(),
            writer,
        )?;
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::Download,
            file_id: Some(id),
            name: Some(entry.name.clone()),
            bytes: written,
            success: true,
        });
        Ok(written)
    }

    // ---- Trash purge, version, health, cache, auto sync ----

    pub fn trash_rows(&self, now: i64) -> Vec<(FileId, String, i64)> {
        if !self.is_unlocked() {
            return Vec::new();
        }
        let mut rows: Vec<(FileId, String, i64)> = self
            .index
            .files
            .values()
            .filter(|f| f.trashed && self.device_can_access_folder(&f.folder, now))
            .map(|f| {
                let left = f
                    .trashed_unix
                    .map(|t| (td_core::index::TRASH_GRACE_SECS - (now - t)).max(0) / 86_400)
                    .unwrap_or(30);
                (f.id, f.name.clone(), left)
            })
            .collect();
        rows.sort_by(|a, b| a.1.cmp(&b.1));
        rows
    }

    pub fn purge_trash(&mut self, now: i64, owner_confirmed: bool) -> Result<usize> {
        self.require_unlocked()?;
        self.authorize_self(DeviceAction::Modify, None, now)?;
        if !owner_confirmed {
            return Err(state_err(
                "The owner's explicit permission is required before permanent deletion",
            ));
        }
        let mut candidates = self.index.purge_candidates(now);
        for id in self.pending_purges.keys() {
            if !candidates.contains(id) {
                candidates.push(*id);
            }
        }
        candidates.retain(|id| match self.index.files.get(id) {
            Some(file) => {
                file.trashed
                    && file.trashed_unix.is_some_and(|at| {
                        now >= at.saturating_add(td_core::index::TRASH_GRACE_SECS)
                    })
                    && self
                        .authorize_self(DeviceAction::Modify, Some(&file.folder), now)
                        .is_ok()
            }
            None => self.index.purging.contains(id) && self.authorize_owner_self().is_ok(),
        });
        if candidates.is_empty() {
            return Ok(0);
        }
        let admins = self.refresh_admins()?;
        let self_id = self.transport().self_user_id()?;
        let is_owner = self_id.is_some()
            && admins
                .iter()
                .any(|a| a.creator && Some(a.user_id) == self_id);
        if !is_owner {
            return Err(state_err(
                "Only the channel owner can delete the actual parts; this account is not the owner",
            ));
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("Channel not found"))?;
        let dmk = self.require_unlocked()?.clone();
        let candidate_set: std::collections::BTreeSet<FileId> =
            candidates.iter().copied().collect();
        let mut keep: std::collections::BTreeSet<i64> = Default::default();
        for file in self.index.files.values() {
            if candidate_set.contains(&file.id) {
                continue;
            }
            keep.extend(file.part_addresses.iter().map(|(_, m)| *m));
        }
        keep.extend(self.versions.part_addresses_except(&candidate_set));
        let mut caption_parts: std::collections::BTreeMap<FileId, Vec<(u64, i64)>> =
            Default::default();
        let messages = self.transport().scan_channel(channel.id)?;
        if messages.iter().any(|m| {
            m.caption == format!("{RECORD_CAPTION_PREFIX}truncated-scan")
                || m.caption == format!("{RECORD_CAPTION_PREFIX}truncated-descriptor")
                || m.caption == format!("{RECORD_CAPTION_PREFIX}truncated-snapshot")
        }) {
            return Err(state_err(
                "The channel scan is incomplete; purge did not run. Sync and try again",
            ));
        }
        let drive_id = self.descriptor.as_ref().map(|d| d.drive_id);
        let scanned_ids: std::collections::BTreeSet<i64> =
            messages.iter().map(|m| m.message_id).collect();
        let mut verified_parts: std::collections::BTreeMap<i64, (FileId, u64, u32)> =
            Default::default();
        for m in messages.iter().filter(|m| m.caption.starts_with("TD1.")) {
            if m.message_id <= 0 || m.message_id > i64::from(i32::MAX) {
                continue;
            }
            if let Ok(caption) = parse_caption(&dmk, &m.caption) {
                if drive_id.is_some_and(|drive| caption.drive_id != drive) {
                    continue;
                }
                verified_parts.insert(
                    m.message_id,
                    (caption.file_id, caption.revision, caption.part.index),
                );
                if candidate_set.contains(&caption.file_id) {
                    caption_parts
                        .entry(caption.file_id)
                        .or_default()
                        .push((caption.revision, m.message_id));
                }
            }
        }
        let mut purged = 0;
        let mut deleted: std::collections::BTreeSet<i64> = Default::default();
        let mut errors: Vec<String> = Vec::new();
        for id in candidates {
            let entry = self.index.files.get(&id).cloned();
            let pending_base = self.pending_purges.get(&id).copied();
            let (name, base_revision, bytes) = match &entry {
                Some(e) => (
                    e.name.clone(),
                    pending_base.filter(|base| *base > 0).unwrap_or(e.revision),
                    e.manifest.total_plaintext_len,
                ),
                None => (String::new(), pending_base.unwrap_or(0), 0),
            };
            if base_revision == 0 {
                errors.push(
                    "The purge base revision is unknown; parts were not deleted. Sync and try again"
                        .to_string(),
                );
                continue;
            }
            if entry.as_ref().is_some_and(|e| e.revision != base_revision) {
                errors.push(
                    "The revision changed after the purge started; purge stopped. Sync and try again".to_string(),
                );
                continue;
            }
            if caption_parts
                .get(&id)
                .is_some_and(|parts| parts.iter().any(|(rev, _)| *rev > base_revision))
            {
                errors.push(
                    "A new revision was found; purge stopped. Sync and try again".to_string(),
                );
                continue;
            }
            let mut claimed: Vec<(u64, u32, i64)> = Vec::new();
            if let Some(e) = &entry {
                claimed.extend(
                    e.part_addresses
                        .iter()
                        .map(|(index, m)| (e.revision, *index, *m)),
                );
            }
            for v in self.versions.versions_of(&id) {
                if v.revision <= base_revision {
                    claimed.extend(
                        v.part_addresses
                            .iter()
                            .map(|(index, m)| (v.revision, *index, *m)),
                    );
                }
            }
            let unverified_claim = claimed.iter().any(|(revision, index, m)| {
                scanned_ids.contains(m)
                    && verified_parts.get(m) != Some(&(id, *revision, *index))
                    && !verified_parts
                        .get(m)
                        .is_some_and(|(file, rev, _)| *file == id && *rev <= base_revision)
            });
            if unverified_claim {
                errors.push(
                    "Part address verification failed; purge did not run. Sync and try again"
                        .to_string(),
                );
                continue;
            }
            if entry.is_some() && !self.pending_purges.contains_key(&id) {
                if let Err(e) =
                    self.journal(JournalRecord::FilePurgeStarted { id, base_revision }, now)
                {
                    errors.push(e.to_string());
                    continue;
                }
                self.pending_purges.insert(id, base_revision);
                self.index.files.remove(&id);
            }
            let mut message_ids: Vec<i64> = Vec::new();
            if let Some(parts) = caption_parts.get(&id) {
                message_ids.extend(
                    parts
                        .iter()
                        .filter(|(rev, _)| *rev <= base_revision)
                        .map(|(_, m)| *m),
                );
            }
            message_ids.retain(|m| !keep.contains(m) && !deleted.contains(m));
            message_ids.sort_unstable();
            message_ids.dedup();
            if !message_ids.is_empty() {
                let delete_result = self.transport().delete_messages(channel.id, &message_ids);
                match delete_result {
                    Err(e) => {
                        errors.push(e.to_string());
                        continue;
                    }
                    Ok(count) if count < message_ids.len() => {
                        let scan_result = self.transport().scan_channel(channel.id);
                        match scan_result {
                            Ok(messages) => {
                                if messages.iter().any(|m| {
                                    m.caption == format!("{RECORD_CAPTION_PREFIX}truncated-scan")
                                        || m.caption
                                            == format!(
                                                "{RECORD_CAPTION_PREFIX}truncated-descriptor"
                                            )
                                        || m.caption
                                            == format!("{RECORD_CAPTION_PREFIX}truncated-snapshot")
                                }) {
                                    errors.push(
                                        "The channel scan is incomplete; deletion could not be verified and will be retried"
                                            .to_string(),
                                    );
                                    continue;
                                }
                                let remaining =
                                    messages.iter().any(|m| message_ids.contains(&m.message_id));
                                if remaining {
                                    errors.push(
                                        "Not all parts could be deleted; it will be retried"
                                            .to_string(),
                                    );
                                    continue;
                                }
                            }
                            Err(e) => {
                                errors.push(format!("Deletion could not be verified: {e}"));
                                continue;
                            }
                        }
                        deleted.extend(message_ids.iter().copied());
                    }
                    Ok(_) => {
                        deleted.extend(message_ids.iter().copied());
                    }
                }
            }
            if let Err(e) = self.journal(JournalRecord::FilePurged { id, base_revision }, now) {
                errors.push(e.to_string());
                continue;
            }
            self.pending_purges.remove(&id);
            self.purged_file_ids.insert(id);
            self.versions.remove_file(&id);
            self.remove_cache_for_file(&id);
            self.log.push(LogEntry {
                at_unix: now,
                device_id: self.device_id,
                kind: LogKind::TrashEmpty,
                file_id: Some(id),
                name: if name.is_empty() { None } else { Some(name) },
                bytes,
                success: true,
            });
            purged += 1;
        }
        if purged > 0 {
            self.post_snapshot_best_effort(now);
        }
        if !errors.is_empty() {
            let mut unique: Vec<String> = Vec::new();
            for error in errors {
                if !unique.contains(&error) {
                    unique.push(error);
                }
            }
            self.last_error = Some(format!("Purge problem: {}", unique.join("; ")));
        }
        Ok(purged)
    }

    pub fn version_rows(&self) -> Vec<(FileId, u64, String)> {
        let mut rows = Vec::new();
        if !self.is_unlocked() {
            return rows;
        }
        let now = now_unix();
        for file in self
            .index
            .files
            .values()
            .filter(|f| !f.trashed && self.device_can_access_folder(&f.folder, now))
        {
            for v in self.versions.versions_of(&file.id) {
                rows.push((
                    file.id,
                    v.revision,
                    format!(
                        "{} — version {} · {}",
                        file.name,
                        v.revision,
                        format_bytes(v.manifest.total_plaintext_len)
                    ),
                ));
            }
        }
        rows.sort_by(|a, b| a.2.cmp(&b.2));
        rows
    }

    pub fn restore_version(&mut self, file_id: FileId, revision: u64, now: i64) -> Result<()> {
        self.require_unlocked()?;
        let current = self
            .index
            .files
            .get(&file_id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("File not found".into()))?;
        self.authorize_self(DeviceAction::Modify, Some(&current.folder), now)?;
        if current.trashed {
            return Err(state_err(
                "The file is in the trash; restore it first, then restore the version",
            ));
        }
        self.check_folder_usable(&current.folder)?;
        let restored = self
            .versions
            .restore_entry(&current, revision)
            .ok_or_else(|| state_err("That version does not exist"))?;
        if !restored.missing_parts.is_empty() || restored.manifest.validate().is_err() {
            return Err(state_err(
                "That version is incomplete and cannot be restored",
            ));
        }
        self.journal(
            JournalRecord::FileUpdated {
                entry: Box::new(restored),
                base_revision: current.revision,
            },
            now,
        )?;
        if entry_is_complete(&current) {
            self.versions
                .record_current(&current, now, now, self.device_id);
        }
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::Restore,
            file_id: Some(file_id),
            name: Some(current.name.clone()),
            bytes: 0,
            success: true,
        });
        self.post_snapshot_best_effort(now);
        Ok(())
    }

    pub fn health_check(&mut self, now: i64) -> (String, Vec<(String, String)>) {
        let Some(snapshot) = self.health_snapshot() else {
            return (
                "Locked".to_string(),
                vec![("Drive".into(), "Locked".into())],
            );
        };
        let (scan, admins) = Self::health_network(&snapshot);
        if let Ok(admins) = &admins {
            self.admins = admins.clone();
        }
        Self::health_rows(&snapshot, scan, admins, now)
    }

    pub fn health_check_shared(
        engine: &Arc<Mutex<Self>>,
        now: i64,
    ) -> (String, Vec<(String, String)>) {
        let snapshot = {
            let engine = engine.lock().unwrap_or_else(|e| e.into_inner());
            engine.health_snapshot()
        };
        let Some(snapshot) = snapshot else {
            return (
                "Locked".to_string(),
                vec![("Drive".into(), "Locked".into())],
            );
        };
        let (scan, admins) = Self::health_network(&snapshot);
        let mut engine = engine.lock().unwrap_or_else(|e| e.into_inner());
        let same_session = engine.is_unlocked()
            && engine.lock_generation == snapshot.lock_generation
            && engine.channel.as_ref().map(|c| c.id) == snapshot.channel.as_ref().map(|c| c.id);
        if !same_session {
            return (
                "Locked".to_string(),
                vec![("Drive".into(), "Locked".into())],
            );
        }
        if let Ok(admins) = &admins {
            engine.admins = admins.clone();
        }
        Self::health_rows(&snapshot, scan, admins, now)
    }

    pub fn refresh_admins_shared(engine: &Arc<Mutex<Self>>) -> Result<Vec<AdminRef>> {
        let (channel, transport, lock_generation) = {
            let engine = engine.lock().unwrap_or_else(|e| e.into_inner());
            if !engine.is_unlocked() {
                return Err(state_err("Unlock first"));
            }
            let channel = engine
                .channel
                .clone()
                .ok_or_else(|| state_err("Channel not found"))?;
            (channel, engine.transport.clone(), engine.lock_generation)
        };
        let admins = transport
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .list_admins(channel.id)?;
        let mut engine = engine.lock().unwrap_or_else(|e| e.into_inner());
        if !engine.is_unlocked()
            || engine.lock_generation != lock_generation
            || engine.channel.as_ref().map(|c| c.id) != Some(channel.id)
        {
            return Err(state_err("The session changed during refresh"));
        }
        engine.admins = admins;
        Ok(engine.admins.clone())
    }

    fn health_snapshot(&self) -> Option<HealthSnapshot<T>> {
        if !self.is_unlocked() {
            return None;
        }
        Some(HealthSnapshot {
            transport: self.transport.clone(),
            channel: self.channel.clone(),
            lock_generation: self.lock_generation,
            part_addresses: self
                .index
                .files
                .values()
                .flat_map(|f| f.part_addresses.iter().map(|(_, id)| *id))
                .collect(),
            file_count: self.index.files.len(),
            snapshot_created_unix: self.snapshot_created_unix,
            snapshot_sequence: self.snapshot_sequence,
            recovery_used: self.recovery_status(),
            failed_jobs: self
                .queue
                .jobs
                .iter()
                .filter(|j| j.state == td_core::queue::JobState::Failed)
                .count(),
        })
    }

    fn health_network(
        snapshot: &HealthSnapshot<T>,
    ) -> (Option<Result<Vec<ScannedMessage>>>, Result<Vec<AdminRef>>) {
        let mut transport = snapshot.transport.lock().unwrap_or_else(|e| e.into_inner());
        let scan = snapshot
            .channel
            .as_ref()
            .map(|ch| transport.scan_channel(ch.id));
        let admins = match &snapshot.channel {
            Some(ch) => transport.list_admins(ch.id),
            None => Err(state_err("Channel not found")),
        };
        (scan, admins)
    }

    fn health_rows(
        snapshot: &HealthSnapshot<T>,
        scan: Option<Result<Vec<ScannedMessage>>>,
        admins: Result<Vec<AdminRef>>,
        now: i64,
    ) -> (String, Vec<(String, String)>) {
        let mut rows: Vec<(String, String)> = Vec::new();
        let mut worst = 0;
        let mut mark = |level: i32| {
            if level > worst {
                worst = level;
            }
        };
        let mut present: std::collections::BTreeSet<i64> = Default::default();
        let mut descriptor_seen = false;
        let mut scan_ok = false;
        let mut scan_incomplete = false;
        match (&snapshot.channel, scan) {
            (Some(ch), Some(Ok(messages))) => {
                scan_ok = true;
                for m in &messages {
                    present.insert(m.message_id);
                    if m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor") {
                        descriptor_seen = true;
                    }
                    if matches!(
                        m.caption.strip_prefix(RECORD_CAPTION_PREFIX),
                        Some("truncated-scan" | "truncated-descriptor" | "truncated-snapshot")
                    ) {
                        scan_incomplete = true;
                    }
                }
                if scan_incomplete {
                    mark(1);
                }
                rows.push((
                    "Channel".into(),
                    if scan_incomplete {
                        format!(
                            "Incomplete scan · {} · {} messages scanned, history not fully checked",
                            ch.title,
                            messages.len()
                        )
                    } else {
                        format!("OK · {} · {} messages", ch.title, messages.len())
                    },
                ));
            }
            (Some(_), Some(Err(e))) => {
                mark(2);
                rows.push(("Channel".into(), format!("Problem · {e}")));
            }
            _ => {
                mark(2);
                rows.push(("Channel".into(), "No channel".into()));
            }
        }
        if descriptor_seen {
            rows.push(("Vault descriptor".into(), "OK · in channel".into()));
        } else if scan_incomplete || !scan_ok {
            mark(1);
            rows.push((
                "Vault descriptor".into(),
                if scan_incomplete {
                    "Could not check · scan incomplete".into()
                } else {
                    "Could not check · channel scan failed".into()
                },
            ));
        } else {
            mark(1);
            rows.push((
                "Vault descriptor".into(),
                "Not found in scan · snapshot header copy may still work".into(),
            ));
        }
        match admins {
            Ok(admins) => {
                let creator = admins.iter().find(|a| a.creator);
                let post_only = admins
                    .iter()
                    .filter(|a| a.can_post && !a.can_delete)
                    .count();
                if admins.len() < 2 {
                    mark(1);
                }
                rows.push((
                    "Admins".into(),
                    format!(
                        "{} admins · owner {} · {} post-only{}",
                        admins.len(),
                        creator.map(|a| a.name.as_str()).unwrap_or("unknown"),
                        post_only,
                        if admins.len() < 2 {
                            " · add a recovery admin"
                        } else {
                            ""
                        }
                    ),
                ));
            }
            Err(e) => {
                mark(1);
                rows.push(("Admins".into(), format!("Could not check · {e}")));
            }
        }
        let total_parts = snapshot.part_addresses.len();
        let missing = snapshot
            .part_addresses
            .iter()
            .filter(|id| scan_ok && !present.contains(id))
            .count();
        if scan_incomplete {
            mark(1);
            rows.push((
                "Index".into(),
                format!(
                    "Could not fully check · scan incomplete · {missing} of {total_parts} parts not in scanned history"
                ),
            ));
        } else if missing > 0 {
            mark(2);
            rows.push((
                "Index".into(),
                format!("Problem · {missing} of {total_parts} parts missing from channel"),
            ));
        } else if !scan_ok {
            mark(1);
            rows.push((
                "Index".into(),
                "Could not check · channel scan failed".into(),
            ));
        } else {
            rows.push((
                "Index".into(),
                format!(
                    "OK · {} files · {} parts present",
                    snapshot.file_count, total_parts
                ),
            ));
        }
        match snapshot.snapshot_created_unix {
            Some(created) => {
                let age_days = (now - created).max(0) / 86_400;
                if age_days > 7 {
                    mark(1);
                }
                rows.push((
                    "Last backup snapshot".into(),
                    format!(
                        "#{} · {}",
                        snapshot.snapshot_sequence,
                        if age_days == 0 {
                            "today".to_string()
                        } else {
                            format!("{age_days} days ago")
                        }
                    ),
                ));
            }
            None => {
                mark(1);
                rows.push(("Last backup snapshot".into(), "Never".into()));
            }
        }
        let codes = &snapshot.recovery_used;
        let left = codes.iter().filter(|u| !**u).count();
        if left == 0 {
            mark(2);
        } else if left <= 2 {
            mark(1);
        }
        rows.push((
            "Recovery codes".into(),
            format!("{left} of {} left", codes.len()),
        ));
        if snapshot.failed_jobs > 0 {
            mark(1);
            rows.push((
                "Upload queue".into(),
                format!("{} failed", snapshot.failed_jobs),
            ));
        } else {
            rows.push(("Upload queue".into(), "OK".into()));
        }
        let summary = match worst {
            0 => "All good".to_string(),
            1 => "Needs attention".to_string(),
            _ => "Problem found".to_string(),
        };
        (summary, rows)
    }

    fn cache_path(&self, file_id: &FileId, revision: u64) -> Option<PathBuf> {
        self.cache_dir
            .as_ref()
            .map(|d| d.join(format!("{}-r{revision}.bin", hex(file_id))))
    }

    fn is_cache_file_name(name: &str) -> bool {
        let stem = match name.strip_suffix(".bin") {
            Some(stem) => stem,
            None => match name.split_once(".part-") {
                Some((stem, suffix))
                    if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_hexdigit()) =>
                {
                    stem
                }
                _ => return false,
            },
        };
        let Some((id, revision)) = stem.split_once("-r") else {
            return false;
        };
        id.len() == 32
            && id.chars().all(|c| c.is_ascii_hexdigit())
            && !revision.is_empty()
            && revision.chars().all(|c| c.is_ascii_digit())
    }

    pub fn cache_used_bytes(&self) -> u64 {
        let Some(dir) = &self.cache_dir else {
            return 0;
        };
        std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|e| Self::is_cache_file_name(&e.file_name().to_string_lossy()))
                    .filter_map(|e| e.metadata().ok())
                    .filter(|m| m.is_file())
                    .map(|m| m.len())
                    .sum()
            })
            .unwrap_or(0)
    }

    pub fn prune_cache(&self) -> Result<u64> {
        self.prune_cache_except(None)
    }

    fn prune_cache_except(&self, keep: Option<&Path>) -> Result<u64> {
        let Some(dir) = &self.cache_dir else {
            return Ok(0);
        };
        let limit = self.settings.cache_limit_mb.saturating_mul(1024 * 1024);
        let mut files: Vec<(std::time::SystemTime, PathBuf, u64)> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                if !Self::is_cache_file_name(&entry.file_name().to_string_lossy()) {
                    continue;
                }
                if let Ok(meta) = entry.metadata() {
                    if meta.is_file() {
                        files.push((
                            meta.modified().unwrap_or(std::time::UNIX_EPOCH),
                            entry.path(),
                            meta.len(),
                        ));
                    }
                }
            }
        }
        files.sort_by_key(|(t, _, _)| *t);
        let mut total: u64 = files.iter().map(|(_, _, len)| *len).sum();
        let mut removed = 0u64;
        for (_, path, len) in files {
            if total <= limit {
                break;
            }
            if Some(path.as_path()) == keep {
                continue;
            }
            if matches!(
                self.try_delete_cache_file(&path),
                CacheDeleteOutcome::Deleted
            ) {
                total -= len;
                removed += len;
            }
        }
        Ok(removed)
    }

    fn remove_cache_for_file(&self, id: &FileId) {
        let Some(dir) = &self.cache_dir else {
            return;
        };
        let prefix = format!("{}-r", hex(id));
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with(&prefix) && Self::is_cache_file_name(&name) {
                    let path = entry.path();
                    let _ = self.try_delete_cache_file(&path);
                }
            }
        }
    }

    pub fn clear_cache(&self) -> Result<u64> {
        self.verified_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let Some(dir) = &self.cache_dir else {
            return Ok(0);
        };
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let mut removed = 0u64;
        let mut first_error: Option<std::io::Error> = None;
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    first_error.get_or_insert(e);
                    continue;
                }
            };
            if !Self::is_cache_file_name(&entry.file_name().to_string_lossy()) {
                continue;
            }
            match entry.file_type() {
                Ok(kind) if kind.is_file() => {}
                Ok(_) => {
                    first_error.get_or_insert_with(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "An unknown entry remains in the cache folder",
                        )
                    });
                    continue;
                }
                Err(e) => {
                    first_error.get_or_insert(e);
                    continue;
                }
            }
            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
            match self.try_delete_cache_file(&entry.path()) {
                CacheDeleteOutcome::Deleted => removed = removed.saturating_add(len),
                CacheDeleteOutcome::Missing => {}
                CacheDeleteOutcome::Pinned => {
                    first_error.get_or_insert_with(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::WouldBlock,
                            "The cache is being read; it will be deleted later",
                        )
                    });
                }
                CacheDeleteOutcome::Failed(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        match first_error {
            Some(e) => Err(e.into()),
            None => Ok(removed),
        }
    }

    pub fn download_to_cache(&mut self, id: FileId, now: i64) -> Result<PathBuf> {
        let mut step = self.prepare_cache_download(id, now)?;
        for _ in 0..2 {
            match step {
                CacheDownloadStep::Ready(path) => {
                    self.release_cache_file(&path);
                    return Ok(path);
                }
                CacheDownloadStep::Work(work) => {
                    let (work, outcome) = work.execute();
                    step = self.finish_cache_download(work, outcome, now)?;
                }
            }
        }
        match step {
            CacheDownloadStep::Ready(path) => {
                self.release_cache_file(&path);
                Ok(path)
            }
            CacheDownloadStep::Work(_) => Err(state_err("The cache download has not finished")),
        }
    }

    pub fn prepare_cache_download(&mut self, id: FileId, now: i64) -> Result<CacheDownloadStep<T>> {
        let dmk = self.require_unlocked()?.clone();
        let entry = self
            .index
            .files
            .get(&id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("File not found".into()))?;
        self.authorize_self(DeviceAction::View, Some(&entry.folder), now)?;
        let path = self
            .cache_path(&id, entry.revision)
            .ok_or_else(|| state_err("No cache folder is set"))?;
        if std::fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            let _ = std::fs::remove_file(&path);
            self.verified_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&path);
        }
        let channel_id = self
            .channel
            .as_ref()
            .map(|c| c.id)
            .ok_or_else(|| state_err("Channel not found"))?;
        if path.exists() {
            if let Some(stamp) = cache_stamp(&path) {
                let memo = self
                    .verified_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&path)
                    .copied();
                if let Some(memo) = memo {
                    if memo.same_stamp(&stamp)
                        && memo.hash == entry.manifest.plaintext_blake3
                        && memo.len == entry.manifest.total_plaintext_len
                    {
                        // Serving the plaintext from cache is still
                        // a download; recheck the device's download
                        // authorization (quota state included), not
                        // just View. Zero bytes: the original
                        // download already counted against the quota.
                        self.authorize_self_transfer(
                            DeviceAction::Download,
                            Some(&entry.folder),
                            now,
                            0,
                        )?;
                        if now.saturating_sub(self.last_cache_prune_unix) >= 60 {
                            self.last_cache_prune_unix = now;
                            let _ = self.prune_cache_except(Some(&path));
                        }
                        self.pin_cache_file(&path);
                        return Ok(CacheDownloadStep::Ready(path));
                    }
                }
            }
            #[cfg(test)]
            {
                self.cache_hash_checks += 1;
            }
            return Ok(CacheDownloadStep::Work(Box::new(PreparedCacheDownload {
                entry,
                dmk,
                channel_id,
                transport: self.transport.clone(),
                spool_root: self.spool_root(),
                cache_path: path.clone(),
                kind: CacheWorkKind::Verify {
                    before: cache_stamp(&path),
                },
                armed: false,
            })));
        }
        self.authorize_self_transfer(
            DeviceAction::Download,
            Some(&entry.folder),
            now,
            entry.manifest.total_plaintext_len,
        )?;
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let mut tmp = None;
        for _ in 0..16 {
            let mut suffix = [0u8; 12];
            if getrandom::fill(&mut suffix).is_err() {
                return Err(state_err(
                    "Could not create a name for the cache temporary file",
                ));
            }
            let candidate = path.with_extension(format!("part-{}", hex(&suffix)));
            match create_private_file(&candidate) {
                Ok(file) => {
                    tmp = Some((candidate, file));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        let Some((tmp, tmp_file)) = tmp else {
            return Err(state_err("Could not create the cache temporary file"));
        };
        Ok(CacheDownloadStep::Work(Box::new(PreparedCacheDownload {
            entry,
            dmk,
            channel_id,
            transport: self.transport.clone(),
            spool_root: self.spool_root(),
            cache_path: path,
            kind: CacheWorkKind::Download {
                tmp,
                file: Some(tmp_file),
            },
            armed: true,
        })))
    }

    pub fn finish_cache_download(
        &mut self,
        mut work: PreparedCacheDownload<T>,
        outcome: CacheDownloadOutcome,
        now: i64,
    ) -> Result<CacheDownloadStep<T>> {
        let entry = work.entry.clone();
        let validate = |engine: &Self| -> Result<()> {
            let dmk = engine.require_unlocked()?;
            if dmk.0 != work.dmk.0 || engine.channel.as_ref().map(|c| c.id) != Some(work.channel_id)
            {
                return Err(state_err("The session changed during download"));
            }
            let current = engine
                .index
                .files
                .get(&entry.id)
                .ok_or_else(|| EngineError::NotFound("File not found".into()))?;
            if current.trashed
                || current.revision != entry.revision
                || current.folder != entry.folder
                || current.manifest.plaintext_blake3 != entry.manifest.plaintext_blake3
            {
                return Err(state_err(
                    "The file changed in the meantime; please try again",
                ));
            }
            Ok(())
        };
        match outcome {
            CacheDownloadOutcome::Verified(verified) => {
                validate(self)?;
                self.authorize_self(DeviceAction::View, Some(&entry.folder), now)?;
                self.authorize_self_transfer(DeviceAction::Download, Some(&entry.folder), now, 0)?;
                let path = work.cache_path.clone();
                if !verified {
                    let _ = std::fs::remove_file(&path);
                    self.verified_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&path);
                    return self.prepare_cache_download(entry.id, now);
                }
                if let CacheWorkKind::Verify { before } = work.kind {
                    if let (Some(before), Some(after)) = (before, cache_stamp(&path)) {
                        if before.same_stamp(&after) {
                            self.remember_verified_cache(
                                &path,
                                VerifiedCacheFile {
                                    hash: entry.manifest.plaintext_blake3,
                                    ..after
                                },
                            );
                        }
                    }
                }
                self.last_cache_prune_unix = now;
                let _ = self.prune_cache_except(Some(&path));
                self.pin_cache_file(&path);
                Ok(CacheDownloadStep::Ready(path))
            }
            CacheDownloadOutcome::Downloaded(result) => {
                let written = result?;
                validate(self)?;
                self.authorize_self_transfer(
                    DeviceAction::Download,
                    Some(&entry.folder),
                    now,
                    entry.manifest.total_plaintext_len,
                )?;
                let CacheWorkKind::Download { tmp, .. } = &work.kind else {
                    return Err(state_err("The cache download stage does not match"));
                };
                let path = work.cache_path.clone();
                std::fs::rename(tmp, &path)?;
                work.armed = false;
                self.last_cache_prune_unix = now;
                self.prune_cache_except(Some(&path))?;
                if let Some(stamp) = cache_stamp(&path) {
                    if stamp.len == entry.manifest.total_plaintext_len {
                        self.remember_verified_cache(
                            &path,
                            VerifiedCacheFile {
                                hash: entry.manifest.plaintext_blake3,
                                ..stamp
                            },
                        );
                    }
                }
                self.log.push(LogEntry {
                    at_unix: now,
                    device_id: self.device_id,
                    kind: LogKind::Download,
                    file_id: Some(entry.id),
                    name: Some(entry.name.clone()),
                    bytes: written,
                    success: true,
                });
                self.pin_cache_file(&path);
                Ok(CacheDownloadStep::Ready(path))
            }
        }
    }

    fn remember_verified_cache(&self, path: &Path, verified: VerifiedCacheFile) {
        let mut memo = self
            .verified_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if memo.len() >= 512 && !memo.contains_key(path) {
            memo.clear();
        }
        memo.insert(path.to_path_buf(), verified);
    }

    pub fn pin_cache_file(&self, path: &Path) {
        *self
            .cache_pins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .counts
            .entry(path.to_path_buf())
            .or_insert(0) += 1;
    }

    /// Delete a cache file unless a reader has it pinned, in which
    /// case the deletion is recorded and runs on the last release.
    /// The pin check, the pending record and the delete itself all
    /// happen under the pin lock, so a concurrent pin/release
    /// cannot slip between them.
    fn try_delete_cache_file(&self, path: &Path) -> CacheDeleteOutcome {
        let outcome = {
            let mut pins = self.cache_pins.lock().unwrap_or_else(|e| e.into_inner());
            if pins.counts.get(path).is_some_and(|n| *n > 0) {
                pins.delete_pending.insert(path.to_path_buf());
                CacheDeleteOutcome::Pinned
            } else {
                pins.delete_pending.remove(path);
                match std::fs::remove_file(path) {
                    Ok(()) => CacheDeleteOutcome::Deleted,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        CacheDeleteOutcome::Missing
                    }
                    Err(e) => CacheDeleteOutcome::Failed(e),
                }
            }
        };
        if matches!(
            outcome,
            CacheDeleteOutcome::Deleted | CacheDeleteOutcome::Missing
        ) {
            self.verified_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(path);
        }
        outcome
    }

    pub fn release_cache_file(&self, path: &Path) {
        let deleted = {
            let mut pins = self.cache_pins.lock().unwrap_or_else(|e| e.into_inner());
            match pins.counts.get_mut(path) {
                Some(n) if *n > 1 => {
                    *n -= 1;
                    false
                }
                Some(_) => {
                    pins.counts.remove(path);
                    if pins.delete_pending.remove(path) {
                        match std::fs::remove_file(path) {
                            Ok(()) => true,
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                            Err(_) => {
                                pins.delete_pending.insert(path.to_path_buf());
                                false
                            }
                        }
                    } else {
                        false
                    }
                }
                None => false,
            }
        };
        if deleted {
            self.verified_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(path);
        }
    }

    fn sync_lookup_maps(&self) -> (SyncFileLookup, SyncNameLookup, SyncFolderLookup) {
        let mut files = SyncFileLookup::new();
        for f in self.index.files.values() {
            if !f.trashed {
                files.entry((f.folder, name_key(&f.name))).or_insert((
                    f.id,
                    f.manifest.plaintext_blake3,
                    f.manifest.total_plaintext_len,
                    entry_is_complete(f),
                ));
            }
        }
        let pending = self
            .pending
            .values()
            .map(|p| (p.entry.folder, name_key(&p.entry.name)))
            .collect();
        let mut folders = SyncFolderLookup::new();
        for f in self.index.folders.values() {
            if !f.trashed {
                if let Some(parent) = f.parent {
                    folders.entry((parent, name_key(&f.name))).or_insert(f.id);
                }
            }
        }
        (files, pending, folders)
    }

    fn sync_subfolder_cached(
        &mut self,
        folders: &mut SyncFolderLookup,
        parent: FolderId,
        name: &str,
        now: i64,
    ) -> Result<FolderId> {
        let key = (parent, name_key(name));
        if let Some(id) = folders.get(&key) {
            return Ok(*id);
        }
        let id = match self.create_folder(parent, name, now) {
            Ok(id) => id,
            Err(EngineError::AlreadyExists(_)) => self.sync_subfolder(parent, name, now)?,
            Err(e) => return Err(e),
        };
        folders.insert(key, id);
        Ok(id)
    }

    pub fn sync_folder_once(&mut self, folder: FolderId, dir: &Path, now: i64) -> Result<usize> {
        self.require_unlocked()?;
        self.check_folder_usable(&folder)?;
        let mut queued = 0;
        let mut errors: Vec<String> = Vec::new();
        let root = SyncDir::open_root(dir)?;
        let (existing_files, mut pending_names, mut folder_names) = self.sync_lookup_maps();
        let mut stack: Vec<(FolderId, SyncDirSource, Option<String>, usize)> =
            vec![(folder, SyncDirSource::Open(Arc::new(root)), None, 0)];
        while let Some((parent, source, sub_name, depth)) = stack.pop() {
            let dir = match source.resolve() {
                Ok(dir) => dir,
                Err(e) => {
                    errors.push(format!("Subfolder sync failed: {e}"));
                    continue;
                }
            };
            let folder = match &sub_name {
                Some(name) => {
                    match self.sync_subfolder_cached(&mut folder_names, parent, name, now) {
                        Ok(child) => child,
                        Err(e) => {
                            errors.push(format!("Subfolder sync failed: {e}"));
                            continue;
                        }
                    }
                }
                None => parent,
            };
            let entries = match dir.entries() {
                Ok(entries) => entries,
                Err(e) if depth == 0 => return Err(e.into()),
                Err(e) => {
                    errors.push(format!("Could not read the folder: {e}"));
                    continue;
                }
            };
            let mut subdirs: Vec<(std::ffi::OsString, String)> = Vec::new();
            for (entry_name, is_dir) in entries {
                if entry_name.to_string_lossy().starts_with('.') {
                    continue;
                }
                let Some(name) = entry_name.to_str().map(str::to_string) else {
                    errors.push("The file name is not UTF-8; it was not synced".to_string());
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                if is_dir {
                    subdirs.push((entry_name, name));
                    continue;
                }
                let key = (folder, name_key(&name));
                let existing = existing_files.get(&key).copied();
                let file = match dir.open_file(&entry_name) {
                    Ok(file) => file,
                    Err(e) => {
                        errors.push(format!("Could not read the file: {e}"));
                        continue;
                    }
                };
                if let Some((_, hash, len, complete)) = existing {
                    match file
                        .try_clone()
                        .map_err(EngineError::from)
                        .and_then(hash_reader)
                    {
                        Ok((file_hash, file_len))
                            if complete && file_hash == hash && file_len == len =>
                        {
                            continue;
                        }
                        Ok(_) => {}
                        Err(e) => {
                            errors.push(format!("Could not read the file: {e}"));
                            continue;
                        }
                    }
                }
                if pending_names.contains(&key) {
                    continue;
                }
                let result = match existing {
                    Some((id, _, _, _)) => self.enqueue_replace_upload_file_handle(id, file, now),
                    None => self.enqueue_upload_file_handle(folder, file, &name, now),
                };
                match result {
                    Ok(_) => {
                        queued += 1;
                        pending_names.insert(key);
                    }
                    Err(EngineError::Duplicate(_)) => {
                        pending_names.insert(key);
                    }
                    Err(e) => errors.push(format!("The file could not be queued: {e}")),
                }
            }
            for (entry_name, name) in subdirs.into_iter().rev() {
                if depth >= 32 {
                    errors.push("The folder is too deep; it was not synced".to_string());
                    continue;
                }
                stack.push((
                    folder,
                    SyncDirSource::Child(dir.clone(), entry_name),
                    Some(name),
                    depth + 1,
                ));
            }
        }
        if !errors.is_empty() {
            let mut unique: Vec<String> = Vec::new();
            for error in errors {
                if !unique.contains(&error) {
                    unique.push(error);
                }
            }
            self.last_error = Some(format!("Sync problem: {}", unique.join("; ")));
        } else {
            self.clear_sync_error();
        }
        Ok(queued)
    }

    fn sync_subfolder(&mut self, parent: FolderId, name: &str, now: i64) -> Result<FolderId> {
        if let Some(existing) = self
            .index
            .folders
            .values()
            .find(|f| !f.trashed && f.parent == Some(parent) && names_collide(&f.name, name))
        {
            return Ok(existing.id);
        }
        self.create_folder(parent, name, now)
    }

    pub fn auto_sync_once(&mut self, now: i64) -> Result<usize> {
        if !self.settings.sync_enabled {
            return Ok(0);
        }
        let Some(dir) = self.settings.sync_folder.clone() else {
            return Ok(0);
        };
        let result = self.sync_folder_once(td_core::index::ROOT_FOLDER_ID, Path::new(&dir), now);
        if let Err(error) = &result {
            self.last_error = Some(format!("Sync problem: {error}"));
        }
        result
    }

    pub fn auto_sync_once_shared(engine: &Arc<Mutex<Self>>, now: i64) -> Result<usize> {
        let dir = {
            let engine = engine.lock().unwrap_or_else(|e| e.into_inner());
            if !engine.settings.sync_enabled {
                return Ok(0);
            }
            match engine.settings.sync_folder.clone() {
                Some(dir) => dir,
                None => return Ok(0),
            }
        };
        let result = Self::sync_folder_once_shared(engine, ROOT_FOLDER_ID, Path::new(&dir), now);
        if let Err(error) = &result {
            let mut engine = engine.lock().unwrap_or_else(|e| e.into_inner());
            engine.last_error = Some(format!("Sync problem: {error}"));
        }
        result
    }

    pub fn sync_folder_once_shared(
        engine: &Arc<Mutex<Self>>,
        folder: FolderId,
        dir: &Path,
        now: i64,
    ) -> Result<usize> {
        let (existing_files, mut pending_names, mut folder_names) = {
            let engine = engine.lock().unwrap_or_else(|e| e.into_inner());
            engine.require_unlocked()?;
            engine.check_folder_usable(&folder)?;
            engine.sync_lookup_maps()
        };
        let mut queued = 0;
        let mut errors: Vec<String> = Vec::new();
        let root = SyncDir::open_root(dir)?;
        let mut stack: Vec<(FolderId, SyncDirSource, Option<String>, usize)> =
            vec![(folder, SyncDirSource::Open(Arc::new(root)), None, 0)];
        while let Some((parent, source, sub_name, depth)) = stack.pop() {
            let dir = match source.resolve() {
                Ok(dir) => dir,
                Err(e) => {
                    errors.push(format!("Subfolder sync failed: {e}"));
                    continue;
                }
            };
            let folder = match &sub_name {
                Some(name) => {
                    let child = {
                        let mut engine = engine.lock().unwrap_or_else(|e| e.into_inner());
                        engine.sync_subfolder_cached(&mut folder_names, parent, name, now)
                    };
                    match child {
                        Ok(child) => child,
                        Err(e) => {
                            errors.push(format!("Subfolder sync failed: {e}"));
                            continue;
                        }
                    }
                }
                None => parent,
            };
            let entries = match dir.entries() {
                Ok(entries) => entries,
                Err(e) if depth == 0 => return Err(e.into()),
                Err(e) => {
                    errors.push(format!("Could not read the folder: {e}"));
                    continue;
                }
            };
            let mut subdirs: Vec<(std::ffi::OsString, String)> = Vec::new();
            for (entry_name, is_dir) in entries {
                if entry_name.to_string_lossy().starts_with('.') {
                    continue;
                }
                let Some(name) = entry_name.to_str().map(str::to_string) else {
                    errors.push("The file name is not UTF-8; it was not synced".to_string());
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                if is_dir {
                    subdirs.push((entry_name, name));
                    continue;
                }
                let key = (folder, name_key(&name));
                let existing = existing_files.get(&key).copied();
                let pending_same = pending_names.contains(&key);
                let file = match dir.open_file(&entry_name) {
                    Ok(file) => file,
                    Err(e) => {
                        errors.push(format!("Could not read the file: {e}"));
                        continue;
                    }
                };
                if let Some((_, hash, len, complete)) = existing {
                    match file
                        .try_clone()
                        .map_err(EngineError::from)
                        .and_then(hash_reader)
                    {
                        Ok((file_hash, file_len))
                            if complete && file_hash == hash && file_len == len =>
                        {
                            continue;
                        }
                        Ok(_) => {}
                        Err(e) => {
                            errors.push(format!("Could not read the file: {e}"));
                            continue;
                        }
                    }
                }
                if pending_same {
                    continue;
                }
                let result = (|| -> Result<u64> {
                    let prepared = {
                        let mut engine = engine.lock().unwrap_or_else(|e| e.into_inner());
                        match existing {
                            Some((id, _, _, _)) => {
                                engine.prepare_enqueue_replace_upload_file_handle(id, file, now)?
                            }
                            None => engine
                                .prepare_enqueue_upload_file_as_handle(folder, file, &name, now)?,
                        }
                    };
                    let known = prepared.hash_source()?;
                    {
                        let engine = engine.lock().unwrap_or_else(|e| e.into_inner());
                        engine.check_prepared_enqueue(&prepared, known, now)?;
                    }
                    let spool = prepared.execute()?;
                    let mut engine = engine.lock().unwrap_or_else(|e| e.into_inner());
                    engine.finish_enqueue(spool, now)
                })();
                match result {
                    Ok(_) => {
                        queued += 1;
                        pending_names.insert(key);
                    }
                    Err(EngineError::Duplicate(_)) | Err(EngineError::Unchanged(_)) => {
                        pending_names.insert(key);
                    }
                    Err(e) => errors.push(format!("The file could not be queued: {e}")),
                }
            }
            for (entry_name, name) in subdirs.into_iter().rev() {
                if depth >= 32 {
                    errors.push("The folder is too deep; it was not synced".to_string());
                    continue;
                }
                stack.push((
                    folder,
                    SyncDirSource::Child(dir.clone(), entry_name),
                    Some(name),
                    depth + 1,
                ));
            }
        }
        if !errors.is_empty() {
            let mut unique: Vec<String> = Vec::new();
            for error in errors {
                if !unique.contains(&error) {
                    unique.push(error);
                }
            }
            let mut engine = engine.lock().unwrap_or_else(|e| e.into_inner());
            engine.last_error = Some(format!("Sync problem: {}", unique.join("; ")));
        } else {
            let mut engine = engine.lock().unwrap_or_else(|e| e.into_inner());
            engine.clear_sync_error();
        }
        Ok(queued)
    }

    pub fn stats(&self, now: i64) -> StorageStats {
        if self.authorize_self(DeviceAction::View, None, now).is_err() {
            return storage_stats(&DriveIndex::new(), &[], now, &local_tz_offset_secs);
        }
        storage_stats(&self.index, &self.log, now, &local_tz_offset_secs)
    }

    pub fn recent_files(&self, limit: usize) -> Vec<String> {
        if !self.is_unlocked() {
            return Vec::new();
        }
        let now = now_unix();
        let mut files: Vec<&FileEntry> = self
            .index
            .files
            .values()
            .filter(|f| !f.trashed && self.device_can_access_folder(&f.folder, now))
            .collect();
        files.sort_by_key(|f| std::cmp::Reverse(f.revision));
        files.iter().take(limit).map(|f| f.name.clone()).collect()
    }

    pub fn active_job(&self) -> Option<(String, u32)> {
        if !self.is_unlocked() {
            return None;
        }
        self.queue
            .jobs
            .iter()
            .find(|j| {
                matches!(
                    j.state,
                    td_core::queue::JobState::Active | td_core::queue::JobState::Queued
                )
            })
            .map(|j| (j.name.clone(), j.progress_percent()))
    }

    pub fn queue_summary(&self) -> String {
        if !self.is_unlocked() || self.queue.jobs.is_empty() {
            return "Queue is empty".to_string();
        }
        self.queue
            .jobs
            .iter()
            .map(|j| format!("{} — {:?} {}%", j.name, j.state, j.progress_percent()))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn encode_pending(&self) -> Result<Option<Vec<u8>>> {
        let Some(dmk) = self.dmk.as_ref() else {
            return Ok(None);
        };
        if self.pending.is_empty() {
            return Ok(None);
        }
        let mut plain = Vec::new();
        let put_u32 = |out: &mut Vec<u8>, v: u32| out.extend_from_slice(&v.to_be_bytes());
        let put_u64 = |out: &mut Vec<u8>, v: u64| out.extend_from_slice(&v.to_be_bytes());
        let put_bytes = |out: &mut Vec<u8>, b: &[u8]| {
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            out.extend_from_slice(b);
        };
        plain.extend_from_slice(b"TDP3");
        put_u32(&mut plain, self.pending.len() as u32);
        for (job_id, pending) in &self.pending {
            put_u64(&mut plain, *job_id);
            let e = &pending.entry;
            plain.extend_from_slice(&e.id);
            plain.extend_from_slice(&e.folder);
            put_bytes(&mut plain, e.name.as_bytes());
            let m = &e.manifest;
            plain.extend_from_slice(&m.file_id);
            put_u64(&mut plain, m.total_plaintext_len);
            put_u64(&mut plain, m.part_size);
            put_u32(&mut plain, m.chunk_size);
            plain.extend_from_slice(&m.nonce_prefix);
            plain.extend_from_slice(&m.plaintext_blake3);
            put_u32(&mut plain, m.parts.len() as u32);
            for part in &m.parts {
                put_u32(&mut plain, part.index);
                put_u64(&mut plain, part.ciphertext_len);
                plain.extend_from_slice(&part.blake3);
                put_u32(&mut plain, part.first_chunk);
                put_u32(&mut plain, part.chunk_count);
            }
            plain.extend_from_slice(&e.wrapped_file_key.0);
            put_bytes(&mut plain, &e.wrapped_file_key.1);
            put_u64(&mut plain, e.revision);
            match &pending.base {
                Some((hash, revision)) => {
                    plain.push(1);
                    plain.extend_from_slice(hash);
                    put_u64(&mut plain, *revision);
                }
                None => plain.push(0),
            }
            put_u32(&mut plain, pending.addresses.len() as u32);
            for (index, message_id) in &pending.addresses {
                put_u32(&mut plain, *index);
                plain.extend_from_slice(&message_id.to_be_bytes());
            }
            put_bytes(&mut plain, pending.spool_dir.to_string_lossy().as_bytes());
            put_u32(&mut plain, pending.parts.len() as u32);
            for part in &pending.parts {
                put_u32(&mut plain, part.meta.index);
                put_bytes(&mut plain, part.path.to_string_lossy().as_bytes());
                put_bytes(&mut plain, part.caption.as_bytes());
            }
        }
        let (nonce, ciphertext) =
            seal_with_master_key(dmk, b"telegram-drive/pending-upload/v1", &plain)?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ciphertext);
        Ok(Some(out))
    }

    fn cleanup_orphan_spool(&self) {
        if self.spool_dir.is_none() {
            return;
        }
        let root = self.spool_root();
        let Ok(entries) = std::fs::read_dir(&root) else {
            return;
        };
        let live: std::collections::BTreeSet<PathBuf> = self
            .pending
            .values()
            .map(|pending| pending.spool_dir.clone())
            .collect();
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                if !live.contains(&path) {
                    let _ = std::fs::remove_dir_all(&path);
                }
            } else {
                // Loose files and symlinks (never followed).
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    fn backfill_queue_names(&mut self) {
        for job in &mut self.queue.jobs {
            if !job.name.is_empty() {
                continue;
            }
            if let Some(pending) = self.pending.get(&job.id) {
                job.name = pending.entry.name.clone();
            } else if let Some(file) = self.index.files.get(&job.file_id) {
                job.name = file.name.clone();
            }
        }
    }

    fn restore_pending(&mut self) {
        let (Some(sealed), Some(dmk)) = (self.pending_sealed.clone(), self.dmk.clone()) else {
            if self.pending_sealed.is_none() && self.dmk.is_some() && self.pending.is_empty() {
                self.cleanup_orphan_spool();
            }
            self.backfill_queue_names();
            return;
        };
        if sealed.len() < 24 || !self.pending.is_empty() {
            return;
        }
        let nonce: [u8; 24] = sealed[..24].try_into().unwrap();
        let Ok(plain) = open_with_master_key(
            &dmk,
            b"telegram-drive/pending-upload/v1",
            &nonce,
            &sealed[24..],
        ) else {
            return;
        };
        let v3 = plain.starts_with(b"TDP3");
        let v2 = v3 || plain.starts_with(b"TDP2");
        let mut off = if v2 { 4 } else { 0 };
        let mut take = |n: usize| -> Option<&[u8]> {
            let slice = plain.get(off..off + n)?;
            off += n;
            Some(slice)
        };
        macro_rules! u32_at {
            () => {
                match take(4) {
                    Some(b) => u32::from_be_bytes(b.try_into().unwrap()),
                    None => return,
                }
            };
        }
        macro_rules! u64_at {
            () => {
                match take(8) {
                    Some(b) => u64::from_be_bytes(b.try_into().unwrap()),
                    None => return,
                }
            };
        }
        macro_rules! bytes_at {
            () => {{
                let len = u32_at!() as usize;
                match take(len) {
                    Some(b) => b.to_vec(),
                    None => return,
                }
            }};
        }
        macro_rules! arr16 {
            () => {
                match take(16) {
                    Some(b) => {
                        let mut a = [0u8; 16];
                        a.copy_from_slice(b);
                        a
                    }
                    None => return,
                }
            };
        }
        macro_rules! arr32 {
            () => {
                match take(32) {
                    Some(b) => {
                        let mut a = [0u8; 32];
                        a.copy_from_slice(b);
                        a
                    }
                    None => return,
                }
            };
        }
        let count = u32_at!();
        let mut restored: HashMap<u64, PendingUpload> = HashMap::new();
        for _ in 0..count {
            let job_id = u64_at!();
            let id = arr16!();
            let folder = arr16!();
            let name = String::from_utf8_lossy(&bytes_at!()).to_string();
            let file_id = arr16!();
            let total_plaintext_len = u64_at!();
            let part_size = u64_at!();
            let chunk_size = u32_at!();
            let nonce_prefix = arr16!();
            let plaintext_blake3 = arr32!();
            let part_count = u32_at!();
            let mut manifest_parts = Vec::new();
            for _ in 0..part_count {
                let index = u32_at!();
                let ciphertext_len = u64_at!();
                let blake3 = arr32!();
                let first_chunk = u32_at!();
                let chunk_count = u32_at!();
                manifest_parts.push(PartMeta {
                    index,
                    ciphertext_len,
                    blake3,
                    first_chunk,
                    chunk_count,
                });
            }
            let wrapped_nonce: [u8; 24] = match take(24) {
                Some(b) => b.try_into().unwrap(),
                None => return,
            };
            let wrapped_ct = bytes_at!();
            let revision = u64_at!();
            let base = if v3 {
                match take(1) {
                    Some([1]) => {
                        let hash = arr32!();
                        let base_revision = u64_at!();
                        Some((hash, base_revision))
                    }
                    Some([0]) => None,
                    _ => return,
                }
            } else {
                None
            };
            let address_count = u32_at!();
            let mut addresses = Vec::new();
            for _ in 0..address_count {
                let index = u32_at!();
                let message_id = match take(8) {
                    Some(b) => i64::from_be_bytes(b.try_into().unwrap()),
                    None => return,
                };
                addresses.push((index, message_id));
            }
            let spool_dir = if v2 {
                PathBuf::from(String::from_utf8_lossy(&bytes_at!()).to_string())
            } else {
                self.spool_root().join(format!("restored-{job_id}"))
            };
            let stored_count = u32_at!();
            let mut parts = Vec::new();
            for _ in 0..stored_count {
                let index = u32_at!();
                let stored = bytes_at!();
                let caption = String::from_utf8_lossy(&bytes_at!()).to_string();
                let Some(meta) = manifest_parts.iter().find(|m| m.index == index).cloned() else {
                    return;
                };
                let path = if v2 {
                    PathBuf::from(String::from_utf8_lossy(&stored).to_string())
                } else {
                    if ensure_private_dir(&spool_dir).is_err() {
                        self.last_error = Some(
                            "Could not create the temporary folder for the previous upload".into(),
                        );
                        return;
                    }
                    let path = spool_dir.join(format!("part-{index}.bin"));
                    let written = create_private_file(&path).and_then(|mut file| {
                        use std::io::Write as _;
                        file.write_all(&stored)?;
                        file.sync_all()
                    });
                    if written.is_err() {
                        self.last_error =
                            Some("Could not restore part of the previous upload".into());
                        return;
                    }
                    path
                };
                parts.push(PendingPart {
                    meta,
                    caption,
                    path,
                });
            }
            let manifest = td_core::parts::Manifest {
                file_id,
                total_plaintext_len,
                part_size,
                chunk_size,
                nonce_prefix,
                plaintext_blake3,
                parts: manifest_parts,
            };
            let mut address_indexes = std::collections::BTreeSet::new();
            let mut part_indexes = std::collections::BTreeSet::new();
            if file_id != id
                || validate_name(&name).is_err()
                || manifest.validate().is_err()
                || wrapped_ct.len() != 48
                || parts.len() != manifest.parts.len()
                || addresses.iter().any(|(index, message_id)| {
                    *message_id <= 0
                        || *index as usize >= manifest.parts.len()
                        || !address_indexes.insert(*index)
                })
                || parts.iter().any(|part| {
                    !part_indexes.insert(part.meta.index)
                        || part.path.parent() != Some(spool_dir.as_path())
                })
                || restored.contains_key(&job_id)
                || restored.values().any(|p: &PendingUpload| p.entry.id == id)
            {
                self.last_error =
                    Some("The pending upload record is corrupt and could not be restored".into());
                return;
            }
            restored.insert(
                job_id,
                PendingUpload {
                    entry: FileEntry {
                        id,
                        folder,
                        name,
                        manifest,
                        wrapped_file_key: (wrapped_nonce, wrapped_ct),
                        revision,
                        trashed: false,
                        trashed_unix: None,
                        part_addresses: Vec::new(),
                        missing_parts: Vec::new(),
                    },
                    parts,
                    addresses,
                    spool_dir,
                    base,
                },
            );
        }
        let missing_spool: Vec<String> = restored
            .values()
            .filter(|pending| {
                pending.parts.iter().any(|part| {
                    !pending
                        .addresses
                        .iter()
                        .any(|(index, _)| *index == part.meta.index)
                        && !part.path.exists()
                })
            })
            .map(|pending| pending.entry.name.clone())
            .collect();
        if !missing_spool.is_empty() {
            self.last_error = Some(format!(
                "The spool file for an unfinished upload was not found ({}); add the file again",
                missing_spool.join(", ")
            ));
        }
        self.pending = restored;
        self.pending_sealed = None;
        let pending_jobs: Vec<(
            u64,
            FileId,
            u32,
            std::collections::BTreeSet<u32>,
            String,
            u64,
        )> = self
            .pending
            .iter()
            .map(|(job_id, pending)| {
                (
                    *job_id,
                    pending.entry.id,
                    pending.entry.manifest.parts.len() as u32,
                    pending.addresses.iter().map(|(i, _)| *i).collect(),
                    pending.entry.name.clone(),
                    pending.entry.manifest.total_plaintext_len,
                )
            })
            .collect();
        for (job_id, file_id, parts_total, done, name, total) in pending_jobs {
            let complete = done.len() as u32 >= parts_total;
            match self.queue.jobs.iter_mut().find(|j| j.id == job_id) {
                Some(job) => {
                    job.file_id = file_id;
                    job.parts_total = parts_total;
                    job.parts_done = done;
                    if complete
                        && matches!(
                            job.state,
                            td_core::queue::JobState::Queued
                                | td_core::queue::JobState::Active
                                | td_core::queue::JobState::WaitingRetry
                        )
                    {
                        job.state = td_core::queue::JobState::Done;
                        job.next_retry_unix = None;
                    } else if !complete && job.state == td_core::queue::JobState::Done {
                        job.state = td_core::queue::JobState::Queued;
                    }
                }
                None => {
                    let mut job = td_core::queue::UploadJob::new(
                        job_id,
                        file_id,
                        name,
                        total,
                        parts_total,
                        now_unix(),
                    );
                    job.parts_done = done;
                    if complete {
                        job.state = td_core::queue::JobState::Done;
                    }
                    self.queue.jobs.push(job);
                }
            }
        }
        self.backfill_queue_names();
        self.cleanup_orphan_spool();
    }

    pub fn save_local_state(&mut self, dir: &Path) -> Result<()> {
        self.state_dir = Some(dir.to_path_buf());
        match self.save_local_state_inner(dir) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.last_error = Some(format!("Could not save local state: {e}"));
                Err(e)
            }
        }
    }

    fn prune_queue_and_log(&mut self) {
        self.queue.prune_finished(50);
        let now = now_unix();
        let cutoff = now.saturating_sub(400 * 86_400);
        let future_limit = now.saturating_add(7 * 86_400);
        self.log
            .retain(|entry| entry.at_unix >= cutoff && entry.at_unix <= future_limit);
        if self.log.len() > td_core::activity::MAX_LOG_ENTRIES {
            let excess = self.log.len() - td_core::activity::MAX_LOG_ENTRIES;
            self.log.drain(..excess);
        }
    }

    fn save_local_state_inner(&mut self, dir: &Path) -> Result<()> {
        self.prune_queue_and_log();
        std::fs::create_dir_all(dir)?;
        self.settings.save(&dir.join("settings.txt"))?;
        write_atomic(&dir.join("queue.bin"), &self.queue.encode())?;
        write_atomic(
            &dir.join("log.bin"),
            &td_core::activity::encode_log(&self.log),
        )?;
        if let Some(channel) = &self.channel {
            write_atomic(
                &dir.join("channel.txt"),
                format!(
                    "{}\n{}\n",
                    channel.id,
                    channel.title.replace(['\n', '\r'], " ")
                )
                .as_bytes(),
            )?;
        }
        if !self.device_id_persisted {
            match read_capped(&dir.join("device-id.txt"), 128) {
                Ok(Some(bytes)) => {
                    match std::str::from_utf8(&bytes)
                        .ok()
                        .and_then(|text| unhex16(text.trim()))
                    {
                        Some(id) => self.device_id = id,
                        None => {
                            return Err(state_err(
                                "The device identity file is corrupt; it was not saved",
                            ))
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => return Err(e.into()),
            }
        }
        write_atomic(&dir.join("device-id.txt"), hex(&self.device_id).as_bytes())?;
        self.device_id_persisted = true;
        if self.session_wrap_key.is_none() && !self.rotate_session_wrap_key() {
            let _ = std::fs::remove_file(dir.join(SESSION_WRAP_KEY_FILE));
            return Err(state_err("Could not create the session wrap key"));
        }
        if let Some(key) = &self.session_wrap_key {
            let key = **key;
            match write_atomic(&dir.join(SESSION_WRAP_KEY_FILE), &key) {
                Ok(()) => {
                    let was_unpersisted = !self.session_wrap_key_persisted;
                    self.session_wrap_key_persisted = true;
                    if was_unpersisted && self.dmk.is_some() {
                        self.save_session();
                    }
                }
                Err(e) => {
                    self.session_wrap_key_persisted = false;
                    let _ = std::fs::remove_file(dir.join(SESSION_WRAP_KEY_FILE));
                    self.session_error = Some(format!("Could not save the session wrap key: {e}"));
                    return Err(e);
                }
            }
        }
        self.remember_known_head();
        let mut heads: Vec<_> = self.known_heads.iter().collect();
        heads.sort_by_key(|(drive_id, _)| **drive_id);
        let mut head_text = String::new();
        for (drive_id, head) in heads {
            head_text.push_str(&format!(
                "{} {} {} {}{}\n",
                hex(drive_id),
                head.snapshot_sequence,
                hex(&head.snapshot_hash),
                head.descriptor_generation,
                if self.legacy_claim_ineligible.contains(drive_id) {
                    " no-legacy-claim"
                } else {
                    ""
                }
            ));
        }
        let mut orphan_marks: Vec<_> = self
            .legacy_claim_ineligible
            .iter()
            .filter(|drive_id| !self.known_heads.contains_key(*drive_id))
            .collect();
        orphan_marks.sort();
        for drive_id in orphan_marks {
            head_text.push_str(&format!(
                "{} 0 {} 0 no-legacy-claim\n",
                hex(drive_id),
                hex(&[0u8; 32])
            ));
        }
        if !self.known_head_unreadable {
            write_atomic(&dir.join("snapshot-head.txt"), head_text.as_bytes())?;
        }
        let mut devices_text = String::new();
        for d in self.devices.devices.values() {
            devices_text.push_str(&format!(
                "{}|{}|{:?}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                hex(&d.id),
                d.name.replace(['|', '\n', '\r'], " "),
                d.state,
                d.read_only,
                d.first_seen_unix,
                d.last_active_unix,
                d.upload_limit_bytes_per_sec
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
                d.download_limit_bytes_per_sec
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
                d.monthly_limit_bytes
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
                d.allowed_folders
                    .as_ref()
                    .map(|folders| folders.iter().map(|f| hex(f)).collect::<Vec<_>>().join(","))
                    .unwrap_or_else(|| "*".to_string()),
                d.recovery_codes_allowed,
                self.devices
                    .recovery_folder_id
                    .map(|f| hex(&f))
                    .unwrap_or_default(),
            ));
        }
        for id in &self.devices.removed {
            devices_text.push_str(&format!("#removed:{}\n", hex(id)));
        }
        if !self.restrictions_unknown {
            write_atomic(&dir.join("devices.txt"), devices_text.as_bytes())?;
        }
        if self.dmk.is_some() {
            match self.encode_pending()? {
                Some(sealed) => write_atomic(&dir.join("pending.bin"), &sealed)?,
                None if self.pending_sealed.is_none() => {
                    let _ = std::fs::remove_file(dir.join("pending.bin"));
                }
                None => {}
            }
        }
        let generation = read_capped_text(&dir.join("state-commit.txt"), MAX_STATE_COMMIT_BYTES)
            .and_then(|text| {
                text.lines()
                    .next()?
                    .strip_prefix("generation=")?
                    .parse::<u64>()
                    .ok()
            })
            .unwrap_or(0)
            .saturating_add(1);
        let mut commit = format!("generation={generation}\n");
        for name in [
            "settings.txt",
            "queue.bin",
            "log.bin",
            "channel.txt",
            "device-id.txt",
            "snapshot-head.txt",
            "devices.txt",
            "pending.bin",
        ] {
            if name == "snapshot-head.txt" && self.known_head_unreadable {
                if let Some(expected) = &self.expected_snapshot_head_hash {
                    commit.push_str(&format!("{name}={expected}\n"));
                    continue;
                }
            }
            match hash_file_hex(&dir.join(name)) {
                Some(hash) => commit.push_str(&format!("{name}={hash}\n")),
                None => commit.push_str(&format!("{name}=-\n")),
            }
        }
        let checksum = hex(blake3::hash(commit.as_bytes()).as_bytes());
        commit.push_str(&format!("checksum={checksum}\n"));
        write_atomic(&dir.join("state-commit.txt"), commit.as_bytes())?;
        Ok(())
    }

    pub fn load_local_state(&mut self, dir: &Path) {
        self.state_dir = Some(dir.to_path_buf());
        let mut expected_snapshot_head: Option<String> = None;
        if let Some(commit) =
            read_capped_text(&dir.join("state-commit.txt"), MAX_STATE_COMMIT_BYTES)
        {
            let mut mismatched = Vec::new();
            let mut commit_trusted = true;
            if let Some(pos) = commit.rfind("checksum=") {
                let (body, tail) = commit.split_at(pos);
                let expected = tail.trim().strip_prefix("checksum=").unwrap_or("");
                if hex(blake3::hash(body.as_bytes()).as_bytes()) != expected {
                    mismatched.push("state-commit.txt".to_string());
                    commit_trusted = false;
                }
            }
            for line in commit.lines().skip(1) {
                if !commit_trusted {
                    break;
                }
                if line.starts_with("checksum=") {
                    continue;
                }
                let Some((name, expected)) = line.split_once('=') else {
                    continue;
                };
                if name.contains('/') || name.contains('\\') {
                    continue;
                }
                if name == "snapshot-head.txt" {
                    expected_snapshot_head = Some(expected.to_string());
                }
                let actual = hash_file_hex(&dir.join(name)).unwrap_or_else(|| "-".to_string());
                if actual != expected {
                    mismatched.push(name.to_string());
                }
            }
            if !mismatched.is_empty() {
                self.last_error = Some(format!(
                    "Local state was found half-written ({}); it will be reconciled from the channel",
                    mismatched.join(", ")
                ));
            }
        }
        let (settings, settings_error) = Settings::load_reported(&dir.join("settings.txt"));
        self.settings = settings;
        if let Some(error) = settings_error {
            self.last_error = Some(match self.last_error.take() {
                Some(previous) => format!("{previous}; {error}"),
                None => error,
            });
        }
        match read_capped(&dir.join("queue.bin"), td_core::queue::MAX_QUEUE_FILE_BYTES) {
            Ok(Some(bytes)) => {
                if let Some(queue) = UploadQueue::decode(&bytes) {
                    self.queue = queue;
                } else {
                    self.last_error =
                        Some("The queue record could not be read; it will be reconciled from the channel".into());
                }
            }
            Ok(None) => {}
            Err(e) => {
                self.last_error = Some(format!("Could not read the queue record: {e}"));
            }
        }
        let log_bytes =
            match read_capped(&dir.join("log.bin"), td_core::activity::MAX_LOG_FILE_BYTES) {
                Ok(bytes) => bytes,
                Err(e) => {
                    self.last_error = Some(format!("Could not read the activity log: {e}"));
                    None
                }
            };
        if let Some(bytes) = log_bytes {
            if let Some(mut log) = td_core::activity::decode_log(&bytes) {
                for entry in &mut log {
                    entry.name = None;
                }
                self.log = log;
            }
        }
        self.prune_queue_and_log();
        match read_capped(&dir.join("device-id.txt"), 128) {
            Ok(Some(bytes)) => {
                match std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(|text| unhex16(text.trim()))
                {
                    Some(id) => {
                        self.device_id = id;
                        self.device_id_persisted = true;
                    }
                    None => {
                        self.last_error =
                            Some("The device identity file is corrupt; this PC will appear as a new device".into());
                        self.device_id_persisted = true;
                    }
                }
            }
            Ok(None) => {}
            Err(e) => {
                self.last_error = Some(format!("Could not read the device identity: {e}"));
                self.device_id_persisted = true;
            }
        }
        let wrap_path = dir.join(SESSION_WRAP_KEY_FILE);
        let is_symlink = std::fs::symlink_metadata(&wrap_path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        let loaded = if is_symlink {
            None
        } else {
            read_capped(&wrap_path, 64)
                .ok()
                .flatten()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
        };
        match loaded {
            Some(key) => {
                self.session_wrap_key = Some(zeroize::Zeroizing::new(key));
                self.session_wrap_key_persisted = true;
            }
            None => {
                if self.session_wrap_key.is_none() {
                    self.rotate_session_wrap_key();
                }
                let written = match &self.session_wrap_key {
                    Some(key) => write_atomic(&wrap_path, &**key),
                    None => Err(state_err("OS random unavailable")),
                };
                match written {
                    Ok(()) => self.session_wrap_key_persisted = true,
                    Err(e) => {
                        self.session_wrap_key_persisted = false;
                        self.session_error =
                            Some(format!("Could not save the session wrap key: {e}"));
                        self.last_error = Some(format!("Could not save the session wrap key: {e}"));
                    }
                }
            }
        }
        let head_expected = expected_snapshot_head
            .as_deref()
            .is_some_and(|hash| hash != "-");
        if head_expected {
            self.expected_snapshot_head_hash = expected_snapshot_head.clone();
        }
        let head_text = match read_capped(&dir.join("snapshot-head.txt"), MAX_SNAPSHOT_HEAD_BYTES) {
            Ok(Some(bytes)) => match String::from_utf8(bytes) {
                Ok(text) => Some(text),
                Err(_) => {
                    self.known_head_unreadable = true;
                    None
                }
            },
            Ok(None) => {
                if head_expected {
                    self.known_head_unreadable = true;
                }
                None
            }
            Err(_) => {
                self.known_head_unreadable = true;
                None
            }
        };
        if let Some(text) = head_text {
            if head_expected
                && text.trim().is_empty()
                && self.expected_snapshot_head_hash.as_deref()
                    != Some(hex(blake3::hash(text.as_bytes()).as_bytes()).as_str())
            {
                self.known_head_unreadable = true;
            }
            let lines: Vec<&str> = text.lines().collect();
            let legacy = lines.len() == 2
                && lines[0].trim().parse::<u64>().is_ok()
                && unhex32(lines[1].trim()).is_some();
            if legacy {
                match (lines[0].trim().parse::<u64>(), unhex32(lines[1].trim())) {
                    (Ok(sequence), Some(hash)) => {
                        self.known_heads.insert(
                            [0u8; 16],
                            KnownHead {
                                snapshot_sequence: sequence,
                                snapshot_hash: hash,
                                descriptor_generation: 0,
                            },
                        );
                    }
                    _ => self.known_head_unreadable = true,
                }
            } else {
                for line in lines {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let f: Vec<&str> = line.split_whitespace().collect();
                    let parsed = if f.len() == 4 || (f.len() == 5 && f[4] == "no-legacy-claim") {
                        match (
                            unhex16(f[0]),
                            f[1].parse::<u64>(),
                            unhex32(f[2]),
                            f[3].parse::<u64>(),
                        ) {
                            (Some(drive_id), Ok(sequence), Some(hash), Ok(generation)) => {
                                Some((drive_id, sequence, hash, generation))
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };
                    let Some((drive_id, sequence, hash, generation)) = parsed else {
                        self.known_head_unreadable = true;
                        continue;
                    };
                    let head = self.known_heads.entry(drive_id).or_default();
                    if sequence > head.snapshot_sequence {
                        head.snapshot_sequence = sequence;
                        head.snapshot_hash = hash;
                    }
                    head.descriptor_generation = head.descriptor_generation.max(generation);
                    if f.len() == 5 {
                        self.legacy_claim_ineligible.insert(drive_id);
                    }
                }
            }
            if let Some(descriptor) = self.descriptor.clone() {
                self.apply_known_head(descriptor.drive_id);
            }
        }
        if self.known_head_unreadable {
            self.restrictions_unknown = true;
            self.index_incomplete = true;
            let error = "Could not read the snapshot rollback anchor (snapshot-head.txt); unlocking and writing are disabled for safety";
            self.last_error = Some(match self.last_error.take() {
                Some(previous) => format!("{previous}; {error}"),
                None => error.to_string(),
            });
        }
        if let Some(text) = read_capped_text(&dir.join("devices.txt"), MAX_DEVICES_FILE_BYTES) {
            for line in text.lines() {
                if let Some(hex_id) = line.strip_prefix("#removed:") {
                    if let Some(id) = unhex16(hex_id.trim()) {
                        self.devices.devices.remove(&id);
                        self.devices.removed.insert(id);
                    }
                    continue;
                }
                let f: Vec<&str> = line.split('|').collect();
                if f.len() < 9 {
                    continue;
                }
                let Some(id) = unhex16(f[0]) else { continue };
                let first_seen: Option<i64> = f[4].parse().ok();
                let last_active: Option<i64> = f[5].parse().ok();
                if first_seen.is_none() || last_active.is_none() {
                    let error = "The time of one device in devices.txt could not be read";
                    self.last_error = Some(match self.last_error.take() {
                        Some(previous) if !previous.contains(error) => {
                            format!("{previous}; {error}")
                        }
                        Some(previous) => previous,
                        None => error.to_string(),
                    });
                }
                self.devices
                    .register(id, f[1].to_string(), last_active.unwrap_or(0));
                if let Some(d) = self.devices.devices.get_mut(&id) {
                    d.state = match f[2] {
                        "Revoked" => DeviceState::Revoked,
                        "Blocked" => DeviceState::Blocked,
                        "Paused" => DeviceState::Paused,
                        _ => DeviceState::Active,
                    };
                    d.read_only = f[3] == "true";
                    d.first_seen_unix = first_seen.unwrap_or(0);
                    d.last_active_unix = last_active.unwrap_or(0);
                    d.upload_limit_bytes_per_sec = f[6].parse().ok();
                    d.download_limit_bytes_per_sec = f[7].parse().ok();
                    d.monthly_limit_bytes = f[8].parse().ok();
                    if f.len() > 9 && f[9] != "*" {
                        d.allowed_folders = Some(f[9].split(',').filter_map(unhex16).collect());
                    }
                    if f.len() > 10 {
                        d.recovery_codes_allowed = f[10] == "true";
                    }
                    if f.len() > 11 {
                        if let Some(folder) = unhex16(f[11]) {
                            self.devices.recovery_folder_id = Some(folder);
                        }
                    }
                }
            }
        }
        match read_capped(&dir.join("pending.bin"), MAX_PENDING_FILE_BYTES) {
            Ok(Some(bytes)) => self.pending_sealed = Some(bytes),
            Ok(None) => {}
            Err(e) => {
                self.last_error = Some(format!("Could not read the pending upload record: {e}"));
            }
        }
    }
}

fn hex8(id: &[u8; 16]) -> String {
    id[..4].iter().map(|b| format!("{b:02x}")).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex16(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn unhex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn unhex_vec(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok())
        .collect()
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn state_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("TD_HOME") {
        let path = PathBuf::from(dir.trim());
        if path.is_absolute() {
            return path;
        }
    }
    #[cfg(windows)]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                return PathBuf::from(profile).join(".telegram-drive");
            }
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.trim().is_empty() {
                return PathBuf::from(local).join("TeleStash");
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home).join(".telegram-drive");
            }
        }
    }
    let who = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .ok()
        .map(|name| {
            name.chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                .collect::<String>()
        })
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("pid-{}", std::process::id()));
    std::env::temp_dir().join(format!("telegram-drive-state-{who}"))
}

pub fn ensure_state_dir(dir: &Path) -> std::io::Result<()> {
    if !dir.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "The state folder path must be absolute",
        ));
    }
    let own_name = matches!(
        dir.file_name().and_then(|name| name.to_str()),
        Some(".telegram-drive") | Some("TeleStash")
    );
    if !own_name {
        if let Some(parent) = dir.parent() {
            if std::fs::symlink_metadata(parent).is_ok_and(|meta| meta.file_type().is_symlink()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "The state folder's parent is a symlink and cannot be used",
                ));
            }
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "The state folder is a symlink and cannot be used",
            ));
        }
    }
    std::fs::create_dir_all(dir)?;
    if std::fs::symlink_metadata(dir)?.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "The state folder is a symlink and cannot be used",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    restrict_state_dir_acl_windows(dir)?;
    Ok(())
}

#[cfg(windows)]
fn restrict_state_dir_acl_windows(dir: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };
    let sid = current_user_sid_string().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Could not get the current user SID",
        )
    })?;
    let sddl: Vec<u16> = format!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;{sid})\0")
        .encode_utf16()
        .collect();
    let wide: Vec<u16> = dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let mut descriptor: *mut std::ffi::c_void = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
        let ok = GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted);
        let status = if ok != 0 && present != 0 && !dacl.is_null() {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        } else {
            u32::MAX
        };
        LocalFree(descriptor as _);
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use td_core::index::ROOT_FOLDER_ID;

    #[test]
    fn unix_seconds_before_epoch_is_negative_not_zero() {
        use std::time::{Duration, UNIX_EPOCH};
        assert_eq!(unix_seconds(UNIX_EPOCH), 0);
        assert_eq!(unix_seconds(UNIX_EPOCH + Duration::from_secs(90)), 90);
        assert_eq!(unix_seconds(UNIX_EPOCH - Duration::from_secs(90)), -90);
        assert_eq!(unix_seconds(UNIX_EPOCH - Duration::from_millis(500)), -1);
    }

    #[derive(Default)]
    struct FakeTransport {
        authorized: bool,
        channels: Vec<ChannelRef>,
        next_channel: i64,
        next_message: i64,
        messages: Vec<(i64, i64, String, Vec<u8>)>, // channel, id, caption, bytes
        fail_uploads: bool,
        fail_records: bool,
        password_wrong_ok: bool,
        password_state_changed: bool,
        fail_deletes: bool,
        fail_snapshot_after_post: bool,
        fail_sign_out: bool,
        scan_failures_remaining: usize,
        fail_scans_after_descriptor_post: usize,
        admins: Vec<AdminRef>,
    }

    impl FakeTransport {
        fn post(&mut self, channel_id: i64, caption: String, bytes: Vec<u8>) -> i64 {
            self.next_message += 1;
            let id = self.next_message;
            self.messages.push((channel_id, id, caption, bytes));
            id
        }
        fn contains_plaintext(&self, needle: &[u8]) -> bool {
            self.messages.iter().any(|(_, _, caption, bytes)| {
                bytes.windows(needle.len()).any(|w| w == needle)
                    || caption
                        .as_bytes()
                        .windows(needle.len())
                        .any(|w| w == needle)
            })
        }
    }

    impl ChannelTransport for FakeTransport {
        fn is_authorized(&mut self) -> Result<bool> {
            Ok(self.authorized)
        }
        fn request_code(&mut self, _phone: &str) -> Result<LoginStep> {
            Ok(LoginStep::NeedsCode)
        }
        fn submit_code(&mut self, code: &str) -> Result<LoginStep> {
            if code == "12345" {
                Ok(LoginStep::NeedsPassword { hint: None })
            } else {
                Err(EngineError::Transport("Wrong code".into()))
            }
        }
        fn sign_out(&mut self) -> Result<()> {
            if self.fail_sign_out {
                return Err(EngineError::Transport("Sign-out failed".into()));
            }
            self.authorized = false;
            Ok(())
        }
        fn submit_password(&mut self, password: &str) -> Result<LoginStep> {
            if self.password_state_changed {
                Ok(LoginStep::NeedsLogin)
            } else if password == "hunter2" {
                self.authorized = true;
                Ok(LoginStep::Authorized {
                    name: "Test User".into(),
                })
            } else if self.password_wrong_ok {
                Ok(LoginStep::NeedsPassword { hint: None })
            } else {
                Err(EngineError::Transport("Wrong password".into()))
            }
        }
        fn create_private_channel(&mut self, title: &str) -> Result<ChannelRef> {
            if !self.admins.iter().any(|a| a.creator) {
                self.admins.push(AdminRef {
                    user_id: 42,
                    name: "Test User".into(),
                    username: None,
                    creator: true,
                    can_post: true,
                    can_delete: true,
                    can_add_admins: true,
                });
            }
            self.next_channel += 1;
            let channel = ChannelRef {
                id: 100 + self.next_channel,
                title: title.to_string(),
            };
            self.channels.push(channel.clone());
            Ok(channel)
        }
        fn list_channels(&mut self) -> Result<Vec<ChannelRef>> {
            Ok(self.channels.clone())
        }
        fn upload_part(
            &mut self,
            channel_id: i64,
            _name: &str,
            bytes: &[u8],
            caption: &str,
        ) -> Result<i64> {
            if self.fail_uploads {
                return Err(EngineError::Transport("No network".into()));
            }
            assert!(caption.len() <= 1024);
            Ok(self.post(channel_id, caption.to_string(), bytes.to_vec()))
        }
        fn download_part(&mut self, channel_id: i64, message_id: i64) -> Result<Vec<u8>> {
            self.messages
                .iter()
                .find(|(c, id, _, _)| *c == channel_id && *id == message_id)
                .map(|(_, _, _, bytes)| bytes.clone())
                .ok_or_else(|| EngineError::Transport("Message not found".into()))
        }
        fn upload_part_file(
            &mut self,
            channel_id: i64,
            name: &str,
            path: &std::path::Path,
            caption: &str,
        ) -> Result<i64> {
            let bytes = std::fs::read(path)?;
            self.upload_part(channel_id, name, &bytes, caption)
        }
        fn download_part_to_writer(
            &mut self,
            channel_id: i64,
            message_id: i64,
            writer: &mut dyn std::io::Write,
        ) -> Result<u64> {
            let bytes = self.download_part(channel_id, message_id)?;
            writer.write_all(&bytes)?;
            Ok(bytes.len() as u64)
        }
        fn post_record(&mut self, channel_id: i64, kind: &str, bytes: &[u8]) -> Result<i64> {
            if self.fail_records {
                return Err(EngineError::Transport("The record was not sent".into()));
            }
            if kind == "snapshot" && self.fail_snapshot_after_post {
                self.fail_snapshot_after_post = false;
                self.post(
                    channel_id,
                    format!("{RECORD_CAPTION_PREFIX}{kind}"),
                    bytes.to_vec(),
                );
                return Err(EngineError::Transport("The response was lost".into()));
            }
            let id = self.post(
                channel_id,
                format!("{RECORD_CAPTION_PREFIX}{kind}"),
                bytes.to_vec(),
            );
            if kind == "descriptor" && self.fail_scans_after_descriptor_post > 0 {
                self.scan_failures_remaining = self.fail_scans_after_descriptor_post;
                self.fail_scans_after_descriptor_post = 0;
            }
            Ok(id)
        }
        fn list_admins(&mut self, _channel_id: i64) -> Result<Vec<AdminRef>> {
            Ok(self.admins.clone())
        }
        fn add_admin(
            &mut self,
            _channel_id: i64,
            username: &str,
            preset: AdminPreset,
        ) -> Result<()> {
            self.admins.push(AdminRef {
                user_id: 1000 + self.admins.len() as i64,
                name: username.to_string(),
                username: Some(username.to_string()),
                creator: false,
                can_post: true,
                can_delete: preset == AdminPreset::Full,
                can_add_admins: preset == AdminPreset::Full,
            });
            Ok(())
        }
        fn self_user_id(&mut self) -> Result<Option<i64>> {
            Ok(Some(42))
        }
        fn delete_messages(&mut self, channel_id: i64, ids: &[i64]) -> Result<usize> {
            if self.fail_deletes {
                return Err(EngineError::Transport("Could not delete".into()));
            }
            let before = self.messages.len();
            self.messages
                .retain(|(c, id, _, _)| !(*c == channel_id && ids.contains(id)));
            Ok(before - self.messages.len())
        }
        fn scan_channel(&mut self, channel_id: i64) -> Result<Vec<ScannedMessage>> {
            if self.scan_failures_remaining > 0 {
                self.scan_failures_remaining -= 1;
                return Err(EngineError::Transport("Scan failed".into()));
            }
            Ok(self
                .messages
                .iter()
                .filter(|(c, _, _, _)| *c == channel_id)
                .map(|(_, id, caption, bytes)| ScannedMessage {
                    message_id: *id,
                    date_unix: 0,
                    caption: caption.clone(),
                    document: if caption.starts_with(RECORD_CAPTION_PREFIX) && !bytes.is_empty() {
                        Some(bytes.clone())
                    } else {
                        None
                    },
                })
                .collect())
        }
    }

    fn setup_engine() -> (Engine<FakeTransport>, Vec<String>) {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.spool_dir =
            Some(std::env::temp_dir().join(format!("td-spool-test-{}-{n}", std::process::id())));
        engine.login_phone("+8801000000000").unwrap();
        assert_eq!(engine.state, SetupState::NeedsCode);
        engine.login_code("12345").unwrap();
        assert_eq!(engine.state, SetupState::NeedsPassword);
        engine.login_password("hunter2").unwrap();
        assert_eq!(engine.state, SetupState::NeedsChannel);
        engine.create_channel("Tele Stash").unwrap();
        assert_eq!(
            engine.state,
            SetupState::NeedsPassphrase { existing: false }
        );
        let codes = engine
            .set_passphrase("river lantern mango bridge cloud")
            .unwrap();
        assert_eq!(codes.len(), 6);
        assert_eq!(engine.state, SetupState::ShowingRecoveryCodes);
        assert!(engine
            .confirm_codes_written("wrong wrong wrong wrong wrong")
            .is_err());
        engine.confirm_codes_written(&codes[0]).unwrap();
        assert_eq!(engine.state, SetupState::Ready);
        (engine, codes)
    }

    fn login_test_engine(engine: &mut Engine<FakeTransport>) {
        engine.login_phone("+8801000000000").unwrap();
        if engine.state == SetupState::NeedsCode {
            engine.login_code("12345").unwrap();
        }
        if engine.state == SetupState::NeedsPassword {
            engine.login_password("hunter2").unwrap();
        }
        assert_eq!(engine.state, SetupState::NeedsChannel);
    }

    fn fresh_engine(
        transport: Arc<Mutex<FakeTransport>>,
        channel: ChannelRef,
    ) -> Engine<FakeTransport> {
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        login_test_engine(&mut fresh);
        fresh.choose_existing_channel(channel).unwrap();
        fresh
    }

    #[test]
    fn logout_failure_still_locks_locally() {
        let (mut engine, _codes) = setup_engine();
        assert!(engine.is_unlocked());
        engine.transport().fail_sign_out = true;
        let result = engine.log_out();
        assert!(result.is_err());
        assert!(!engine.is_unlocked());
        assert_eq!(engine.state, SetupState::NeedsLogin);
        assert!(engine.account_name.is_none());
        assert!(engine.passphrase_memory.is_none());
        assert!(engine.pending_codes().is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn nofollow_opener_rejects_symlink_and_directory() {
        let dir = std::env::temp_dir().join(format!("td-nofollow-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let outside = dir.join("outside.txt");
        std::fs::write(&outside, b"secret").unwrap();
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(open_regular_nofollow(&link).is_err());
        assert!(open_regular_nofollow(&dir).is_err());
        let plain = dir.join("plain.txt");
        std::fs::write(&plain, b"data").unwrap();
        assert!(open_regular_nofollow(&plain).is_ok());
        let (mut engine, _codes) = setup_engine();
        assert!(engine
            .enqueue_upload_file_nofollow(ROOT_FOLDER_ID, &link, 1_700_000_000)
            .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn descriptor_flood_cannot_evict_oldest_or_anchor_and_flag_resets() {
        let (mut engine, _codes) = setup_engine();
        let genuine = engine.descriptor.clone().unwrap();
        let mut messages = vec![ScannedMessage {
            message_id: 1,
            date_unix: 0,
            caption: format!("{RECORD_CAPTION_PREFIX}descriptor"),
            document: Some(genuine.encode()),
        }];
        for i in 0..400i64 {
            let mut fake = genuine.clone();
            fake.generation = 1_000 + i as u64;
            messages.push(ScannedMessage {
                message_id: 2 + i,
                date_unix: 0,
                caption: format!("{RECORD_CAPTION_PREFIX}descriptor"),
                document: Some(fake.encode()),
            });
        }
        let candidates = engine.collect_descriptor_candidates(&messages, false);
        assert_eq!(candidates.len(), 288);
        assert!(
            candidates
                .iter()
                .any(|(_, _, d)| d.encode() == genuine.encode()),
            "The flood pushed out the real old descriptor"
        );
        assert!(engine.descriptor_scan_truncated);
        let clean = engine.collect_descriptor_candidates(&messages[..1], false);
        assert_eq!(clean.len(), 1);
        assert!(!engine.descriptor_scan_truncated);
        engine.descriptor = None;
        engine.descriptor_candidates = candidates.into_iter().map(|(_, _, d)| d).collect();
        let order = engine.descriptor_candidate_list();
        assert_eq!(order[0].encode(), genuine.encode());
        assert!(order[1].generation > 1_000);
        engine.descriptor = Some(genuine.clone());
        engine
            .transport()
            .post_record(999, "descriptor", &genuine.encode())
            .unwrap();
        for i in 0..400u64 {
            let mut fake = genuine.clone();
            fake.generation = 2_000 + i;
            engine
                .transport()
                .post_record(999, "descriptor", &fake.encode())
                .unwrap();
        }
        engine
            .choose_existing_channel(ChannelRef {
                id: 999,
                title: "Other".into(),
            })
            .unwrap();
        assert!(engine.descriptor_scan_truncated);
    }

    #[test]
    fn login_resend_and_back_to_phone() {
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.login_phone("+8801000000000").unwrap();
        assert_eq!(engine.state, SetupState::NeedsCode);
        engine.resend_login_code().unwrap();
        assert_eq!(engine.state, SetupState::NeedsCode);
        engine.back_to_phone_login();
        assert_eq!(engine.state, SetupState::NeedsLogin);
        assert!(engine.resend_login_code().is_err());
    }

    #[test]
    fn login_calls_do_not_clobber_ready_state() {
        let (mut engine, _codes) = setup_engine();
        assert_eq!(engine.state, SetupState::Ready);
        assert!(engine.login_phone("+8801000000000").is_err());
        assert!(engine.login_code("12345").is_err());
        assert!(engine.login_password("hunter2").is_err());
        assert_eq!(engine.state, SetupState::Ready);
        assert!(engine.is_unlocked());
    }

    #[test]
    fn positional_hash_and_shrink_detection() {
        let dir = std::env::temp_dir().join(format!("td-positional-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("source.bin");
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &data).unwrap();
        let file = open_regular_nofollow(&path).unwrap();
        let expected = hash_reader(file.try_clone().unwrap()).unwrap();
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let clone = file.try_clone().unwrap();
                std::thread::spawn(move || hash_reader(clone).unwrap())
            })
            .collect();
        for handle in handles {
            assert_eq!(handle.join().unwrap(), expected);
        }
        let (mut engine, _codes) = setup_engine();
        engine.spool_dir = Some(dir.join("spool"));
        let prepared = engine
            .prepare_enqueue_upload_file_as_nofollow(ROOT_FOLDER_ID, &path, "source.bin", 100)
            .unwrap();
        std::fs::write(&path, &data[..1_000]).unwrap();
        assert!(prepared.execute().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_clear_failure_and_read_capped_reasons_surface() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-cache-err-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let not_a_dir = dir.join("cache");
        std::fs::write(&not_a_dir, b"x").unwrap();
        engine.cache_dir = Some(not_a_dir);
        assert!(engine.clear_cache().is_err());
        engine.reset_drive_state();
        assert!(
            engine
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("Could not delete the previous drive cache")),
            "{:?}",
            engine.last_error
        );
        assert_eq!(read_capped(&dir.join("missing.bin"), 10).unwrap(), None);
        let big = dir.join("big.bin");
        std::fs::write(&big, vec![7u8; 100]).unwrap();
        assert!(read_capped(&big, 10).is_err());
        assert_eq!(read_capped(&big, 100).unwrap().unwrap().len(), 100);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_and_symlinked_state_files_are_not_loaded() {
        let dir = std::env::temp_dir().join(format!("td-state-cap-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("settings.txt"),
            vec![b'x'; (MAX_SETTINGS_FILE_BYTES + 1) as usize],
        )
        .unwrap();
        assert_eq!(
            Settings::load(&dir.join("settings.txt")).drive_letter,
            Settings::default().drive_letter
        );
        assert!(read_capped_text(&dir.join("settings.txt"), MAX_SETTINGS_FILE_BYTES).is_none());
        let (_, error) = Settings::load_reported(&dir.join("settings.txt"));
        assert!(
            error.is_some(),
            "Oversized settings did not report an error"
        );
        let (_, error) = Settings::load_reported(&dir.join("no-settings.txt"));
        assert!(error.is_none());
        let (settings, invalid) = Settings::decode_reported(
            "dark=banana\ncache_limit_mb=abc\ndrive_letter=1\nautostart=false\n",
        );
        assert_eq!(invalid, vec!["dark", "cache_limit_mb", "drive_letter"]);
        assert!(!settings.autostart);
        assert_eq!(settings.cache_limit_mb, Settings::default().cache_limit_mb);
        let big = std::fs::File::create(dir.join("big-state.bin")).unwrap();
        big.set_len(MAX_PENDING_FILE_BYTES + 1).unwrap();
        drop(big);
        assert!(hash_file_hex(&dir.join("big-state.bin")).is_none());
        #[cfg(unix)]
        {
            let outside = dir.join("outside.bin");
            std::fs::write(&outside, vec![1u8; 64]).unwrap();
            std::os::unix::fs::symlink(&outside, dir.join("pending.bin")).unwrap();
            let mut engine =
                Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
            engine.load_local_state(&dir);
            assert!(engine.pending_sealed.is_none());
            assert!(
                engine
                    .last_error
                    .as_deref()
                    .is_some_and(|e| e.contains("pending")),
                "{:?}",
                engine.last_error
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_numeric_ranges_and_sync_folder_round_trip() {
        let (settings, invalid) = Settings::decode_reported(
            "cache_limit_mb=18446744073709551615\nlock_timeout_min=999999999\nupload_limit_kib_per_sec=0\ndownload_limit_kib_per_sec=99999999999\n",
        );
        assert_eq!(
            invalid,
            vec![
                "cache_limit_mb",
                "lock_timeout_min",
                "upload_limit_kib_per_sec",
                "download_limit_kib_per_sec"
            ]
        );
        assert_eq!(settings.cache_limit_mb, Settings::default().cache_limit_mb);
        assert_eq!(settings.lock_timeout_min, 0);
        assert_eq!(settings.upload_limit_kib_per_sec, None);
        let (settings, invalid) = Settings::decode_reported(
            "cache_limit_mb=1048576\nlock_timeout_min=1440\nupload_limit_kib_per_sec=1\n",
        );
        assert!(invalid.is_empty(), "{invalid:?}");
        assert_eq!(settings.cache_limit_mb, 1_048_576);
        assert_eq!(settings.lock_timeout_min, 1_440);
        assert_eq!(settings.upload_limit_kib_per_sec, Some(1));
        let settings = Settings {
            sync_folder: Some("/tmp/my folder\nline2\r100%".to_string()),
            ..Settings::default()
        };
        let (decoded, invalid) = Settings::decode_reported(&settings.encode());
        assert!(invalid.is_empty(), "{invalid:?}");
        assert_eq!(decoded.sync_folder, settings.sync_folder);
        let (decoded, _) = Settings::decode_reported("sync_folder=/tmp/old folder\n");
        assert_eq!(decoded.sync_folder.as_deref(), Some("/tmp/old folder"));
        let (decoded, invalid) =
            Settings::decode_reported("sync_folder=/tmp/old\nsync_folder_escaped=%zz\n");
        assert_eq!(invalid, vec!["sync_folder"]);
        assert_eq!(decoded.sync_folder.as_deref(), Some("/tmp/old"));
    }

    #[test]
    fn save_before_load_keeps_existing_device_id() {
        let dir = std::env::temp_dir().join(format!("td-device-id-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let known = [9u8; 16];
        std::fs::write(dir.join("device-id.txt"), hex(&known)).unwrap();
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        assert_ne!(engine.device_id, known);
        engine.save_local_state(&dir).unwrap();
        assert_eq!(engine.device_id, known);
        assert_eq!(
            std::fs::read_to_string(dir.join("device-id.txt")).unwrap(),
            hex(&known)
        );
        std::fs::write(dir.join("device-id.txt"), "garbage").unwrap();
        let mut engine2 =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        assert!(engine2.save_local_state(&dir).is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join("device-id.txt")).unwrap(),
            "garbage"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn descriptor_mac_truncation_does_not_block_or_resurrect() {
        let (engine, codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh = fresh_engine(transport.clone(), channel.clone());
        fresh.unlock_with_recovery_code(&codes[0]).unwrap();
        assert!(fresh.recovery_status()[0]);
        let current = fresh.descriptor.clone().unwrap();
        let mut flag_zero = current.clone();
        flag_zero.mac = None;
        assert!(VaultDescriptor::decode(&flag_zero.encode()).is_err());
        let mut flag_zero_bytes = flag_zero.encode();
        flag_zero_bytes.push(0);
        assert!(VaultDescriptor::decode(&flag_zero_bytes).is_err());
        let mut downgraded = current.clone();
        downgraded.mac = None;
        downgraded.generation = 0;
        assert!(VaultDescriptor::decode(&downgraded.encode()).is_err());
        downgraded.generation = 1;
        downgraded.verifier = None;
        assert!(VaultDescriptor::decode(&downgraded.encode()).is_err());
        let encoded = current.encode();
        let truncated = &encoded[..encoded.len() - (1 + 24 + 4 + 48)];
        assert!(VaultDescriptor::decode(truncated).is_err());
        fresh
            .transport()
            .post_record(channel.id, "descriptor", truncated)
            .unwrap();
        let mut tampered = current.clone();
        tampered.recovery.entries[0].used = false;
        tampered.generation = 1;
        tampered.verifier = None;
        tampered.mac = None;
        let legacy_bytes = tampered.encode();
        fresh
            .transport()
            .post_record(channel.id, "descriptor", &legacy_bytes)
            .unwrap();

        let dmk = fresh.dmk.clone().unwrap();
        assert!(!tampered.is_authentic_among(&dmk, std::slice::from_ref(&tampered)));
        assert!(!flag_zero.is_authentic_among(&dmk, std::slice::from_ref(&flag_zero)));

        let mut fresh2 = fresh_engine(transport, channel);
        fresh2.unlock("river lantern mango bridge cloud").unwrap();
        fresh2.lock();
        assert!(fresh2.unlock_with_recovery_code(&codes[0]).is_err());
        fresh2.unlock_with_recovery_code(&codes[1]).unwrap();
    }

    #[test]
    fn legacy_descriptor_without_mac_still_unlocks_and_upgrades() {
        let (engine, _codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let mut legacy = engine.descriptor.clone().unwrap();
        legacy.verifier = None;
        legacy.generation = 0;
        legacy.mac = None;
        let legacy_bytes = legacy.encode();
        {
            let mut transport = engine.transport();
            transport.messages.retain(|(_, _, caption, _)| {
                caption != &format!("{RECORD_CAPTION_PREFIX}descriptor")
                    && caption != &format!("{RECORD_CAPTION_PREFIX}snapshot")
            });
            transport
                .post_record(channel.id, "descriptor", &legacy_bytes)
                .unwrap();
        }
        let transport = engine.transport_handle();
        let mut fresh = fresh_engine(transport, channel);
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        let dmk = fresh.dmk.clone().unwrap();
        assert!(fresh.descriptor.as_ref().unwrap().verify_metadata(&dmk));
    }

    #[test]
    fn recovery_code_not_burned_on_transient_post_failure() {
        let (engine, codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh = fresh_engine(transport, channel);
        fresh.transport().fail_records = true;
        assert!(fresh.unlock_with_recovery_code(&codes[0]).is_err());
        fresh.transport().fail_records = false;
        fresh.unlock_with_recovery_code(&codes[0]).unwrap();
        assert!(fresh.recovery_status()[0]);
    }

    #[test]
    fn recovery_race_scan_failure_delete_decides_burn() {
        let (engine, codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh = fresh_engine(transport.clone(), channel.clone());
        fresh.transport().fail_scans_after_descriptor_post = 10;
        assert!(fresh.unlock_with_recovery_code(&codes[0]).is_err());
        fresh.transport().scan_failures_remaining = 0;
        fresh.unlock_with_recovery_code(&codes[0]).unwrap();

        let (engine, codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh = fresh_engine(transport, channel);
        fresh.transport().fail_scans_after_descriptor_post = 10;
        fresh.transport().fail_deletes = true;
        fresh.unlock_with_recovery_code(&codes[0]).unwrap();
        assert_eq!(fresh.state, SetupState::Ready);
        assert!(fresh.recovery_status()[0]);
        fresh.transport().scan_failures_remaining = 0;
        fresh.transport().fail_deletes = false;
        fresh.lock();
        assert!(fresh.unlock_with_recovery_code(&codes[0]).is_err());
        fresh.unlock_with_recovery_code(&codes[1]).unwrap();
    }

    #[test]
    fn journal_and_snapshot_prune_keeps_device_and_version_state() {
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "doc.txt", b"version one", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        engine
            .enqueue_replace_upload(file_id, b"version two", 101)
            .unwrap();
        engine.run_queue(101).unwrap();
        assert_eq!(engine.version_rows().len(), 1);
        let allowed = engine
            .create_folder(ROOT_FOLDER_ID, "Allowed", 102)
            .unwrap();
        let other = [9u8; 16];
        engine.devices.register(other, "Other".into(), 102);
        engine
            .set_device_folder_access(other, Some([allowed].into_iter().collect()), false, 103)
            .unwrap();
        for i in 0..500 {
            engine
                .create_folder(ROOT_FOLDER_ID, &format!("Folder{i:03}"), 104 + i)
                .unwrap();
        }
        let count_kind = |engine: &Engine<FakeTransport>, kind: &str| {
            engine
                .transport()
                .messages
                .iter()
                .filter(|(_, _, caption, _)| caption == &format!("{RECORD_CAPTION_PREFIX}{kind}"))
                .count()
        };
        let journals_before = count_kind(&engine, "journal");
        assert!(journals_before >= 500, "{journals_before}");
        for _ in 0..4 {
            engine.sync_from_channel().unwrap();
            assert!(!engine.index_incomplete);
        }
        let journals_after = count_kind(&engine, "journal");
        let snapshots_after = count_kind(&engine, "snapshot");
        assert!(
            journals_after < 50,
            "journal {journals_before} -> {journals_after}"
        );
        assert!(snapshots_after <= 3, "snapshot {snapshots_after}");

        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh = fresh_engine(transport, channel);
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        assert!(!fresh.index_incomplete);
        assert!(fresh.index.folders.len() >= 502);
        assert_eq!(fresh.download_file(file_id, 1000).unwrap(), b"version two");
        assert_eq!(fresh.version_rows().len(), 1);
        assert_eq!(
            fresh.devices.devices[&other].allowed_folders,
            Some([allowed].into_iter().collect())
        );
        fresh.restore_version(file_id, 1, 1001).unwrap();
        assert_eq!(fresh.download_file(file_id, 1002).unwrap(), b"version one");
    }

    #[test]
    fn undecodable_checkpoint_fails_closed() {
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "doc.txt", b"secret", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let channel_id = engine.channel.clone().unwrap().id;
        let descriptor = engine.descriptor.clone().unwrap();
        let dmk = engine.dmk.clone().unwrap();
        let valid_checkpoint = encode_checkpoint(
            &engine.devices,
            &engine.versions,
            &engine.index,
            &engine.pending_purges,
        );
        let self_id = engine.device_id;
        engine.devices.devices.get_mut(&self_id).unwrap().read_only = true;
        let bad_sequence = engine.snapshot_sequence + 1;
        let (bad_meta, bad_blob) = make_snapshot_with_checkpoint(
            &engine.index,
            descriptor.drive_id,
            &dmk,
            bad_sequence,
            engine.snapshot_hash,
            200,
            &descriptor.encode(),
            &[9, 9, 9],
        )
        .unwrap();
        engine
            .transport()
            .post_record(channel_id, "snapshot", &bad_blob)
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(engine.restrictions_unknown);
        assert!(engine.index_incomplete);
        assert!(
            engine.devices.devices[&self_id].read_only,
            "The local limit was reset"
        );
        assert!(engine
            .authorize_self(DeviceAction::View, None, 201)
            .is_err());
        assert!(engine.download_file(file_id, 201).is_err());
        assert!(engine.create_folder(ROOT_FOLDER_ID, "Nope", 201).is_err());
        assert!(!engine.journal_gap_pending());
        assert!(engine.accept_journal_gap_and_repair(201).is_err());
        assert!(engine.add_recovery_code().is_err());

        let (_meta, blob) = make_snapshot_with_checkpoint(
            &engine.index,
            descriptor.drive_id,
            &dmk,
            bad_sequence + 1,
            bad_meta.hash,
            202,
            &descriptor.encode(),
            &valid_checkpoint,
        )
        .unwrap();
        engine
            .transport()
            .post_record(channel_id, "snapshot", &blob)
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(!engine.restrictions_unknown);
        assert!(!engine.index_incomplete);
        assert_eq!(engine.download_file(file_id, 203).unwrap(), b"secret");
    }

    #[test]
    fn newer_snapshot_format_blocks_writes_until_update() {
        let (mut engine, _codes) = setup_engine();
        let channel_id = engine.channel.clone().unwrap().id;
        let descriptor = engine.descriptor.clone().unwrap();
        let dmk = engine.dmk.clone().unwrap();
        let (_meta, mut blob) = make_snapshot_with_checkpoint(
            &engine.index,
            descriptor.drive_id,
            &dmk,
            engine.snapshot_sequence + 1,
            engine.snapshot_hash,
            200,
            &descriptor.encode(),
            b"checkpoint",
        )
        .unwrap();
        blob[8] = MAX_SNAPSHOT_VERSION + 1;
        let body_len = blob.len() - 32;
        let hash = *blake3::hash(&blob[..body_len]).as_bytes();
        blob[body_len..].copy_from_slice(&hash);
        engine
            .transport()
            .post_record(channel_id, "snapshot", &blob)
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(engine.restrictions_unknown);
        assert!(engine.index_incomplete);
        assert!(engine.create_folder(ROOT_FOLDER_ID, "Nope", 201).is_err());
        assert!(engine
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("update")));

        let gap_env = JournalEnvelope {
            sequence: 99,
            device_id: engine.device_id,
            timestamp_unix: 202,
            lamport: 99,
            record: JournalRecord::FolderCreated {
                entry: FolderEntry {
                    id: [42; 16],
                    parent: Some(ROOT_FOLDER_ID),
                    name: "Gap".into(),
                    revision: 1,
                    trashed: false,
                    trashed_unix: None,
                },
            },
        };
        let journal_blob = seal_journal_batch(&dmk, &descriptor.drive_id, &[gap_env]).unwrap();
        engine
            .load_index_from_messages(vec![
                ScannedMessage {
                    message_id: 900,
                    date_unix: 202,
                    caption: format!("{RECORD_CAPTION_PREFIX}snapshot"),
                    document: Some(blob),
                },
                ScannedMessage {
                    message_id: 901,
                    date_unix: 202,
                    caption: format!("{RECORD_CAPTION_PREFIX}journal"),
                    document: Some(journal_blob),
                },
            ])
            .unwrap();
        assert!(engine.index_incomplete);
        assert!(!engine.journal_gap_pending());
        assert!(engine.accept_journal_gap_and_repair(203).is_err());
    }

    #[test]
    fn corrupted_journal_repair_unblocks_writes() {
        let (mut engine, _codes) = setup_engine();
        let channel_id = engine.channel.clone().unwrap().id;
        let mut corrupted = b"TDJRNL03".to_vec();
        corrupted.extend_from_slice(&[7u8; 64]);
        engine
            .transport()
            .post_record(channel_id, "journal", &corrupted)
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(engine.index_incomplete);
        assert!(engine.journal_gap_pending());
        assert!(engine
            .create_folder(ROOT_FOLDER_ID, "Blocked", 100)
            .is_err());
        engine.accept_journal_gap_and_repair(101).unwrap();
        assert!(!engine.index_incomplete);
        assert!(!engine.journal_gap_pending());
        engine
            .create_folder(ROOT_FOLDER_ID, "Writable", 102)
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(!engine.index_incomplete);
    }

    #[test]
    fn repair_not_offered_for_missing_snapshot_and_not_looped() {
        let (mut engine, _codes) = setup_engine();
        let channel_id = engine.channel.clone().unwrap().id;
        let missing_id = engine
            .transport()
            .post_record(channel_id, "snapshot", b"")
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(engine.index_incomplete);
        assert!(!engine.journal_gap_pending());
        assert!(engine.accept_journal_gap_and_repair(200).is_err());
        engine
            .transport()
            .delete_messages(channel_id, &[missing_id])
            .unwrap();
        engine
            .transport()
            .post_record(channel_id, "truncated-scan", b"")
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(engine.index_incomplete);
        assert!(engine.journal_gap_pending());
        engine.accept_journal_gap_and_repair(201).unwrap();
        assert!(engine.index_incomplete);
        assert!(!engine.journal_gap_pending());
        assert!(engine.accept_journal_gap_and_repair(202).is_err());
    }

    #[test]
    fn checkpoint_merge_removed_device_wins_both_ways() {
        let (mut engine, _codes) = setup_engine();
        let removed_in_seed = [21u8; 16];
        let removed_locally = [22u8; 16];
        engine
            .devices
            .register(removed_in_seed, "Ghost".into(), 100);
        engine.devices.removed.insert(removed_locally);
        let mut seed_devices = DeviceRegistry::new();
        seed_devices.removed.insert(removed_in_seed);
        seed_devices.register(removed_locally, "Other".into(), 100);
        engine.scan_journal_incomplete = true;
        let seed = CheckpointSeed {
            devices: seed_devices,
            versions: Vec::new(),
            pending_purges: std::collections::BTreeMap::new(),
        };
        engine.rebuild_versions_and_devices(&[], Some((seed, DriveIndex::new(), 0)));
        assert!(!engine.devices.devices.contains_key(&removed_in_seed));
        assert!(engine.devices.removed.contains(&removed_in_seed));
        assert!(!engine.devices.devices.contains_key(&removed_locally));
        assert!(engine.devices.removed.contains(&removed_locally));
    }

    #[test]
    fn prune_removes_snapshot_flood_duplicates_and_old_format() {
        let (mut engine, _codes) = setup_engine();
        let channel_id = engine.channel.clone().unwrap().id;
        let drive_id = engine.descriptor.as_ref().unwrap().drive_id;
        let parent_hash = [77u8; 32];
        let make = |sequence: u64, version: u8, hash_byte: u8, previous_hash: [u8; 32]| Snapshot {
            meta: td_core::index::SnapshotMeta {
                sequence,
                previous_hash,
                hash: [hash_byte; 32],
                version,
            },
            drive_id,
            journal_sequence: 0,
            created_unix: 0,
            descriptor: Vec::new(),
            index: DriveIndex::new(),
            checkpoint: Vec::new(),
        };
        let mut snapshots: SnapshotList = Vec::new();
        let mut add = |engine: &mut Engine<FakeTransport>, snap: Snapshot| {
            let id = engine
                .transport()
                .post_record(channel_id, "snapshot", b"dummy")
                .unwrap();
            snapshots.push((id, snap));
            id
        };
        let mut doomed = vec![add(&mut engine, make(10, 6, 10, [9u8; 32]))];
        let keep9 = add(&mut engine, make(9, 6, 9, [8u8; 32]));
        let keep8 = add(&mut engine, make(8, 6, 8, parent_hash));
        let mut keep10 = 0;
        for _ in 0..5 {
            doomed.push(keep10);
            keep10 = add(&mut engine, make(10, 6, 10, [9u8; 32]));
        }
        doomed.retain(|id| *id != 0);
        for i in 0..5u8 {
            doomed.push(add(&mut engine, make(8, 6, 40 + i, parent_hash)));
        }
        doomed.push(add(&mut engine, make(7, 5, 7, [6u8; 32])));
        doomed.push(add(&mut engine, make(6, 5, 6, [5u8; 32])));
        doomed.push(add(&mut engine, make(6, 5, 6, [5u8; 32])));
        let parent = add(
            &mut engine,
            Snapshot {
                meta: td_core::index::SnapshotMeta {
                    sequence: 7,
                    previous_hash: [6u8; 32],
                    hash: parent_hash,
                    version: 5,
                },
                drive_id,
                journal_sequence: 0,
                created_unix: 0,
                descriptor: Vec::new(),
                index: DriveIndex::new(),
                checkpoint: Vec::new(),
            },
        );
        engine.snapshot_sequence = 10;
        engine.snapshot_hash = [10u8; 32];
        engine.prune_channel_history(&snapshots, &Vec::new());
        let remaining: Vec<i64> = engine
            .transport()
            .messages
            .iter()
            .map(|(_, id, _, _)| *id)
            .collect();
        for id in [keep10, keep9, keep8, parent] {
            assert!(remaining.contains(&id), "Kept snapshot {id} was deleted");
        }
        for id in doomed {
            assert!(!remaining.contains(&id), "Extra snapshot {id} remains");
        }
    }

    #[test]
    fn recovery_truncated_scan_and_delete_failure() {
        let (engine, codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh = fresh_engine(transport.clone(), channel.clone());
        fresh
            .transport()
            .post_record(channel.id, "truncated-descriptor", b"")
            .unwrap();
        assert!(fresh.unlock_with_recovery_code(&codes[0]).is_err());
        assert!(!fresh.is_unlocked());
        fresh.transport().messages.retain(|(_, _, caption, _)| {
            caption != &format!("{RECORD_CAPTION_PREFIX}truncated-descriptor")
        });
        fresh.unlock_with_recovery_code(&codes[0]).unwrap();
        assert!(fresh.recovery_status()[0]);
        let mut second = fresh_engine(transport, channel.clone());
        second
            .transport()
            .post_record(channel.id, "truncated-descriptor", b"")
            .unwrap();
        second.transport().fail_deletes = true;
        assert!(second.unlock_with_recovery_code(&codes[1]).is_err());
        assert!(!second.is_unlocked());
        second.transport().fail_deletes = false;
        second.transport().messages.retain(|(_, _, caption, _)| {
            caption != &format!("{RECORD_CAPTION_PREFIX}truncated-descriptor")
        });
        second.unlock_with_recovery_code(&codes[1]).unwrap();
        assert!(second.recovery_status()[1]);
    }

    #[test]
    fn checkpointless_snapshot_prune_does_not_delete_journal() {
        let (mut engine, _codes) = setup_engine();
        engine.create_folder(ROOT_FOLDER_ID, "Docs", 100).unwrap();
        let channel_id = engine.channel.clone().unwrap().id;
        let journal_id = engine
            .transport()
            .messages
            .iter()
            .filter(|(_, _, caption, _)| caption == &format!("{RECORD_CAPTION_PREFIX}journal"))
            .map(|(_, id, _, _)| *id)
            .max()
            .unwrap();
        assert!(engine.index.journal_applied(&engine.device_id, 1));
        let identities = vec![(journal_id, vec![(engine.device_id, 1)])];
        let drive_id = engine.descriptor.as_ref().unwrap().drive_id;
        let checkpointless_id = engine
            .transport()
            .post_record(channel_id, "snapshot", b"dummy")
            .unwrap();
        let snapshots = vec![(
            checkpointless_id,
            Snapshot {
                meta: td_core::index::SnapshotMeta {
                    sequence: 98,
                    previous_hash: [0u8; 32],
                    hash: [98u8; 32],
                    version: 6,
                },
                drive_id,
                journal_sequence: 0,
                created_unix: 0,
                descriptor: Vec::new(),
                index: engine.index.clone(),
                checkpoint: Vec::new(),
            },
        )];
        engine.snapshot_sequence = 99;
        engine.snapshot_hash = [99u8; 32];
        engine.prune_channel_history(&snapshots, &identities);
        assert!(
            engine
                .transport()
                .messages
                .iter()
                .any(|(_, id, _, _)| *id == journal_id),
            "Journal deleted without a checkpoint"
        );
    }

    #[test]
    fn repair_needs_channel_creator_not_just_registry() {
        let (mut engine, _codes) = setup_engine();
        let channel_id = engine.channel.clone().unwrap().id;
        let mut corrupted = b"TDJRNL03".to_vec();
        corrupted.extend_from_slice(&[7u8; 64]);
        engine
            .transport()
            .post_record(channel_id, "journal", &corrupted)
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(engine.journal_gap_pending());
        for admin in engine.transport().admins.iter_mut() {
            admin.creator = false;
        }
        let snapshots_before = engine
            .transport()
            .messages
            .iter()
            .filter(|(_, _, caption, _)| caption == &format!("{RECORD_CAPTION_PREFIX}snapshot"))
            .count();
        assert!(engine.accept_journal_gap_and_repair(101).is_err());
        assert!(engine.index_incomplete);
        let snapshots_after = engine
            .transport()
            .messages
            .iter()
            .filter(|(_, _, caption, _)| caption == &format!("{RECORD_CAPTION_PREFIX}snapshot"))
            .count();
        assert_eq!(snapshots_before, snapshots_after);
        for admin in engine.transport().admins.iter_mut() {
            admin.creator = admin.user_id == 42;
        }
        engine.accept_journal_gap_and_repair(102).unwrap();
        assert!(!engine.index_incomplete);
    }

    #[test]
    fn journal_gap_keeps_local_restriction() {
        let (mut engine, _codes) = setup_engine();
        let folder = engine
            .create_folder(ROOT_FOLDER_ID, "Allowed", 100)
            .unwrap();
        engine.transport().fail_records = true;
        let _ = engine.create_folder(ROOT_FOLDER_ID, "Lost", 101);
        engine.transport().fail_records = false;
        engine
            .create_folder(ROOT_FOLDER_ID, "AfterGap", 102)
            .unwrap();
        engine
            .devices
            .devices
            .get_mut(&engine.device_id)
            .unwrap()
            .allowed_folders = Some([folder].into_iter().collect());
        engine.sync_from_channel().unwrap();
        assert!(engine.index_incomplete);
        assert_eq!(
            engine.devices.devices[&engine.device_id].allowed_folders,
            Some([folder].into_iter().collect()),
            "The local limit was reset on gap load"
        );
        assert!(engine.accept_journal_gap_and_repair(103).is_err());
    }

    #[test]
    fn recovery_unreadable_newer_descriptor_blocks_before_burn() {
        let (engine, codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh = fresh_engine(transport, channel.clone());
        let unreadable_id = fresh
            .transport()
            .post_record(channel.id, "descriptor", b"")
            .unwrap();
        assert!(fresh.unlock_with_recovery_code(&codes[0]).is_err());
        assert!(!fresh.is_unlocked());
        fresh
            .transport()
            .delete_messages(channel.id, &[unreadable_id])
            .unwrap();
        fresh.unlock_with_recovery_code(&codes[0]).unwrap();
        assert!(fresh.recovery_status()[0]);
    }

    #[test]
    fn pending_purge_base_zero_does_not_delete_parts() {
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "doc.txt", b"hello", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let part_ids: Vec<i64> = engine.index.files[&file_id]
            .part_addresses
            .iter()
            .map(|(_, id)| *id)
            .collect();
        engine.trash_file(file_id, 101).unwrap();
        engine.index.files.remove(&file_id);
        engine.pending_purges.insert(file_id, 0);
        let purged = engine.purge_trash(101 + 31 * 86_400, true).unwrap();
        assert_eq!(purged, 0);
        assert!(engine.pending_purges.contains_key(&file_id));
        for id in &part_ids {
            assert!(
                engine
                    .transport()
                    .messages
                    .iter()
                    .any(|(_, message_id, _, _)| message_id == id),
                "Base 0 pending purge part was deleted"
            );
        }
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "new.txt", b"version one", 102)
            .unwrap();
        engine.run_queue(102).unwrap();
        let new_id = engine
            .index
            .files
            .values()
            .find(|f| f.name == "new.txt")
            .unwrap()
            .id;
        engine
            .enqueue_replace_upload(new_id, b"version two", 103)
            .unwrap();
        engine.run_queue(103).unwrap();
        assert_eq!(engine.index.files[&new_id].revision, 2);
        engine.trash_file(new_id, 104).unwrap();
        engine.pending_purges.insert(new_id, 1);
        let purged = engine.purge_trash(104 + 31 * 86_400, true).unwrap();
        assert_eq!(purged, 0);
        assert!(engine.index.files.contains_key(&new_id));
        assert!(engine.pending_purges.contains_key(&new_id));
        let last_error = engine.last_error.clone().unwrap_or_default();
        assert!(last_error.contains("revision changed"), "{last_error}");
        assert!(!last_error.contains("new.txt"), "{last_error}");
        assert!(
            !crate::diag::sanitize(&last_error).contains("new"),
            "{last_error}"
        );
    }

    #[test]
    fn purge_forged_part_address_does_not_delete_other_message() {
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "doc.txt", b"hello", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let real_part = engine.index.files[&file_id].part_addresses[0].1;
        let descriptor_id = engine
            .transport()
            .messages
            .iter()
            .filter(|(_, _, caption, _)| caption == &format!("{RECORD_CAPTION_PREFIX}descriptor"))
            .map(|(_, id, _, _)| *id)
            .max()
            .unwrap();
        engine.trash_file(file_id, 101).unwrap();
        engine.index.files.get_mut(&file_id).unwrap().part_addresses[0].1 = descriptor_id;
        let purged = engine.purge_trash(101 + 31 * 86_400, true).unwrap();
        assert_eq!(purged, 0);
        assert!(engine.index.files.contains_key(&file_id));
        assert!(!engine.pending_purges.contains_key(&file_id));
        for id in [descriptor_id, real_part] {
            assert!(
                engine
                    .transport()
                    .messages
                    .iter()
                    .any(|(_, message_id, _, _)| *message_id == id),
                "Purge with a fake address deleted another message"
            );
        }
        engine.index.files.get_mut(&file_id).unwrap().part_addresses[0].1 = real_part;
        let purged = engine.purge_trash(101 + 31 * 86_400, true).unwrap();
        assert_eq!(purged, 1);
        assert!(!engine
            .transport()
            .messages
            .iter()
            .any(|(_, message_id, _, _)| *message_id == real_part));
        assert!(engine
            .transport()
            .messages
            .iter()
            .any(|(_, message_id, _, _)| *message_id == descriptor_id));
    }

    #[test]
    fn old_passphrase_not_revived_when_descriptor_refresh_scan_fails() {
        let (mut engine, _codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh = fresh_engine(transport, channel);
        engine
            .change_passphrase(
                "river lantern mango bridge cloud",
                "ocean velvet harbor meadow stone",
            )
            .unwrap();
        fresh.transport().scan_failures_remaining = 1;
        assert!(fresh.unlock("river lantern mango bridge cloud").is_err());
        assert!(!fresh.is_unlocked());
        assert!(fresh.unlock("river lantern mango bridge cloud").is_err());
        assert!(!fresh.is_unlocked());
        fresh.unlock("ocean velvet harbor meadow stone").unwrap();
        assert!(fresh.is_unlocked());
    }

    #[cfg(unix)]
    #[test]
    fn sync_skips_symlinked_folder_and_file() {
        let (mut engine, _codes) = setup_engine();
        let base = std::env::temp_dir().join(format!("td-sync-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let sync_dir = base.join("sync");
        let outside = base.join("outside");
        std::fs::create_dir_all(&sync_dir).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(sync_dir.join("real.txt"), b"real").unwrap();
        std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
        std::os::unix::fs::symlink(&outside, sync_dir.join("linked-dir")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret.txt"), sync_dir.join("linked.txt"))
            .unwrap();
        let queued = engine
            .sync_folder_once(ROOT_FOLDER_ID, &sync_dir, 100)
            .unwrap();
        assert_eq!(queued, 1);
        assert!(engine.pending.values().all(|p| p.entry.name == "real.txt"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn sync_skips_non_utf8_names_instead_of_collapsing_them() {
        use std::os::unix::ffi::OsStrExt;
        let (mut engine, _codes) = setup_engine();
        let base = std::env::temp_dir().join(format!("td-sync-utf8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("real.txt"), b"real").unwrap();
        for raw in [&b"bad-\xff.txt"[..], &b"bad-\xfe.txt"[..]] {
            std::fs::write(base.join(std::ffi::OsStr::from_bytes(raw)), b"x").unwrap();
        }
        let queued = engine.sync_folder_once(ROOT_FOLDER_ID, &base, 100).unwrap();
        assert_eq!(queued, 1);
        assert!(engine.pending.values().all(|p| p.entry.name == "real.txt"));
        assert!(
            engine
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("UTF-8")),
            "{:?}",
            engine.last_error
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn health_check_reports_truncated_scan_as_incomplete() {
        let (mut engine, _codes) = setup_engine();
        let channel_id = engine.channel.as_ref().unwrap().id;
        engine.transport().post(
            channel_id,
            format!("{RECORD_CAPTION_PREFIX}truncated-scan"),
            Vec::new(),
        );
        let (summary, rows) = engine.health_check(100);
        assert_eq!(summary, "Needs attention", "{rows:?}");
        assert!(
            rows.iter()
                .any(|(l, v)| l == "Channel" && v.contains("Incomplete scan")),
            "{rows:?}"
        );
        assert!(
            rows.iter()
                .any(|(l, v)| l == "Index" && v.contains("Could not fully check")),
            "{rows:?}"
        );
        assert!(
            !rows.iter().any(|(_, v)| v.contains("parts present")),
            "{rows:?}"
        );
    }

    #[test]
    fn sync_error_has_no_filename() {
        let (mut engine, _codes) = setup_engine();
        engine
            .create_folder(ROOT_FOLDER_ID, "secretplans", 100)
            .unwrap();
        let base = std::env::temp_dir().join(format!("td-sync-name-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("secretplans"), b"secret").unwrap();
        std::fs::write(base.join("other secret notes"), b"secret").unwrap();
        engine
            .create_folder(ROOT_FOLDER_ID, "other secret notes", 100)
            .unwrap();
        let queued = engine.sync_folder_once(ROOT_FOLDER_ID, &base, 101).unwrap();
        assert_eq!(queued, 0);
        let last_error = engine.last_error.clone().unwrap_or_default();
        assert!(last_error.contains("Sync problem"), "{last_error}");
        assert!(!last_error.contains("secretplans"), "{last_error}");
        assert!(!last_error.contains("secret"), "{last_error}");
        assert!(
            !crate::diag::sanitize(&last_error).contains("secret"),
            "{last_error}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn auto_sync_hard_error_is_kept_and_cleared_after_success() {
        let (mut engine, _codes) = setup_engine();
        let base = std::env::temp_dir().join(format!("td-auto-sync-error-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        engine.settings.sync_enabled = true;
        engine.settings.sync_folder = Some(base.to_string_lossy().to_string());

        assert!(engine.auto_sync_once(100).is_err());
        assert!(
            engine
                .last_error
                .as_deref()
                .is_some_and(|error| error.starts_with("Sync problem:")),
            "{:?}",
            engine.last_error
        );

        std::fs::create_dir_all(&base).unwrap();
        assert_eq!(engine.auto_sync_once(101).unwrap(), 0);
        assert_eq!(engine.last_error, None);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn session_wrap_save_failure_blocks_session_save() {
        let (mut engine, _codes) = setup_engine();
        let blocker = std::env::temp_dir().join(format!("td-wrap-blocker-{}", std::process::id()));
        let _ = std::fs::remove_file(&blocker);
        std::fs::write(&blocker, b"x").unwrap();
        let mut fresh = Engine::new(FakeTransport::default(), Settings::default());
        fresh.load_local_state(&blocker);
        assert!(!fresh.session_wrap_key_persisted);
        assert!(fresh.session_error.is_some());
        engine.session_wrap_key_persisted = false;
        engine.save_session();
        let target = format!(
            "drive-{}",
            hex(&engine.descriptor.as_ref().unwrap().drive_id)
        );
        assert!(engine.session_store.load(&target).unwrap().is_none());
        assert!(engine.session_error.is_some());
        let _ = std::fs::remove_file(&blocker);
    }

    #[test]
    fn queue_and_log_prune_on_save() {
        let (mut engine, _codes) = setup_engine();
        for i in 0..60u8 {
            let job = engine.queue.enqueue([i; 16], format!("f{i}"), 10, 1, 100);
            engine.queue.mark_active(job);
            engine.queue.mark_part_done(job, 0);
        }
        let now = now_unix();
        engine.log.push(LogEntry {
            at_unix: now - 500 * 86_400,
            device_id: engine.device_id,
            kind: LogKind::Upload,
            file_id: None,
            name: None,
            bytes: 1,
            success: true,
        });
        engine.log.push(LogEntry {
            at_unix: now,
            device_id: engine.device_id,
            kind: LogKind::Upload,
            file_id: None,
            name: None,
            bytes: 1,
            success: true,
        });
        engine.log.push(LogEntry {
            at_unix: now + 10 * 365 * 86_400,
            device_id: engine.device_id,
            kind: LogKind::Upload,
            file_id: None,
            name: None,
            bytes: 1,
            success: true,
        });
        let dir = std::env::temp_dir().join(format!("td-prune-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.save_local_state(&dir).unwrap();
        assert!(engine.queue.recently_done(100).len() <= 50);
        assert!(engine
            .log
            .iter()
            .all(|entry| entry.at_unix >= now - 400 * 86_400));
        assert_eq!(engine.log.len(), 1);
        for i in 0..(td_core::activity::MAX_LOG_ENTRIES + 10) {
            engine.log.push(LogEntry {
                at_unix: now,
                device_id: engine.device_id,
                kind: LogKind::Upload,
                file_id: None,
                name: None,
                bytes: i as u64,
                success: true,
            });
        }
        engine.save_local_state(&dir).unwrap();
        assert_eq!(engine.log.len(), td_core::activity::MAX_LOG_ENTRIES);
        assert_eq!(
            engine.log.last().unwrap().bytes,
            (td_core::activity::MAX_LOG_ENTRIES + 9) as u64
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn setup_upload_download_lock_unlock() {
        let (mut engine, _codes) = setup_engine();
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let job = engine
            .enqueue_upload(ROOT_FOLDER_ID, "secret-photo.jpg", &data, 1_700_000_000)
            .unwrap();
        assert_eq!(engine.run_queue(1_700_000_000).unwrap(), 1);
        assert_eq!(
            engine.queue.job(job).unwrap().state,
            td_core::queue::JobState::Done
        );
        assert!(!engine.transport().contains_plaintext(b"secret-photo"));
        let stats = engine.stats(1_700_000_000);
        assert_eq!(stats.file_count, 1);
        assert!(stats.total_stored_bytes > 0);
        assert_eq!(engine.recent_files(3), vec!["secret-photo.jpg".to_string()]);

        let file_id = *engine.index.files.keys().next().unwrap();
        let back = engine.download_file(file_id, 1_700_000_100).unwrap();
        assert_eq!(back, data);

        engine.lock();
        assert_eq!(engine.state, SetupState::Locked);
        assert!(engine.reveal_passphrase().is_none());
        assert!(engine.enqueue_upload(ROOT_FOLDER_ID, "x", b"y", 0).is_err());
        assert!(engine.unlock("wrong passphrase here now").is_err());
        engine.unlock("river lantern mango bridge cloud").unwrap();
        assert_eq!(engine.state, SetupState::Ready);
        assert_eq!(engine.index.files.len(), 1);
        assert_eq!(
            engine.reveal_passphrase(),
            Some("river lantern mango bridge cloud")
        );
    }

    #[test]
    fn failed_download_writes_nothing_to_writer() {
        let (mut engine, _codes) = setup_engine();
        let data: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "corrupt.bin", &data, 1_700_000_000)
            .unwrap();
        engine.run_queue(1_700_000_000).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let message_id = engine.index.files[&file_id].part_addresses[0].1;
        {
            let mut transport = engine.transport();
            let message = transport
                .messages
                .iter_mut()
                .find(|(_, id, _, _)| *id == message_id)
                .unwrap();
            let last = message.3.len() - 1;
            message.3[last] ^= 0xff;
        }
        let mut out = b"keep".to_vec();
        assert!(engine
            .download_to_writer(file_id, &mut out, 1_700_000_100)
            .is_err());
        assert_eq!(out, b"keep");
    }

    #[test]
    fn oversized_download_part_is_capped_and_temp_is_private() {
        use std::io::Write as _;
        let mut capped = CappedWriter {
            inner: Vec::new(),
            remaining: 4,
        };
        capped.write_all(b"ab").unwrap();
        assert!(capped.write_all(b"cdef").is_err());
        assert_eq!(capped.inner, b"ab");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir().join(format!(
                "td-download-temp-test-{}-{}",
                std::process::id(),
                now_unix()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("download-plain-test");
            let file = create_private_file(&path).unwrap();
            drop(file);
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let _ = std::fs::remove_dir_all(&dir);
        }

        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "small.bin", b"small", 1_700_000_000)
            .unwrap();
        engine.run_queue(1_700_000_000).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let message_id = engine.index.files[&file_id].part_addresses[0].1;
        {
            let mut transport = engine.transport();
            let message = transport
                .messages
                .iter_mut()
                .find(|(_, id, _, _)| *id == message_id)
                .unwrap();
            message.3 = vec![0u8; 1_000_000];
        }
        let mut out = b"keep".to_vec();
        assert!(engine
            .download_to_writer(file_id, &mut out, 1_700_000_100)
            .is_err());
        assert_eq!(out, b"keep");
        let spool = engine.spool_root();
        let leftovers: Vec<_> = std::fs::read_dir(&spool)
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|e| e.file_name().to_string_lossy().starts_with("download-"))
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            leftovers.is_empty(),
            "Download temp files remain: {leftovers:?}"
        );
    }

    #[test]
    fn existing_channel_recovery_and_caption_rebuild() {
        let (mut engine, codes) = setup_engine();
        let data = b"hello telegram drive".to_vec();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "note.txt", &data, 1_700_000_000)
            .unwrap();
        engine.run_queue(1_700_000_000).unwrap();
        let channel = engine.channel.clone().unwrap();

        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        login_test_engine(&mut fresh);
        let existing = fresh.choose_existing_channel(channel).unwrap();
        assert!(existing);
        assert_eq!(fresh.state, SetupState::NeedsPassphrase { existing: true });
        fresh.unlock_with_recovery_code(&codes[1]).unwrap();
        assert_eq!(fresh.index.files.len(), 1);
        assert!(fresh.recovery_status()[1]);
        fresh.lock();
        assert!(fresh.unlock_with_recovery_code(&codes[1]).is_err());
        fresh.unlock_with_recovery_code(&codes[2]).unwrap();
        let file_id = *fresh.index.files.keys().next().unwrap();
        assert_eq!(fresh.download_file(file_id, 1_700_000_200).unwrap(), data);
    }

    #[test]
    fn wrong_2fa_password_is_an_error_not_silent_ok() {
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.transport().password_wrong_ok = true;
        engine.login_phone("+8801000000000").unwrap();
        engine.login_code("12345").unwrap();
        assert_eq!(engine.state, SetupState::NeedsPassword);
        let err = engine.login_password("wrong-password").unwrap_err();
        assert!(err.to_string().contains("Wrong 2FA password"), "{err}");
        assert_eq!(engine.state, SetupState::NeedsPassword);
        engine.login_password("hunter2").unwrap();
        assert_eq!(engine.state, SetupState::NeedsChannel);
    }

    #[test]
    fn changed_2fa_state_restarts_login_at_phone_step() {
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.login_phone("+8801000000000").unwrap();
        engine.login_code("12345").unwrap();
        assert_eq!(engine.state, SetupState::NeedsPassword);
        engine.transport().password_state_changed = true;
        let err = engine.login_password("hunter2").unwrap_err();
        assert!(err.to_string().contains("start sign-in again"), "{err}");
        // Back at the phone step, not stuck retrying a
        // password step that can never succeed.
        assert_eq!(engine.state, SetupState::NeedsLogin);
        engine.transport().password_state_changed = false;
        engine.login_phone("+8801000000000").unwrap();
        assert_eq!(engine.state, SetupState::NeedsCode);
    }

    #[test]
    fn queue_pause_and_failure_retry_state() {
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"abc", 100)
            .unwrap();
        engine.pause_queue();
        assert_eq!(engine.run_queue(100).unwrap(), 0);
        engine.resume_queue();
        engine.transport().fail_uploads = true;
        assert_eq!(engine.run_queue(100).unwrap(), 0);
        let job = &engine.queue.jobs[0];
        assert_eq!(job.state, td_core::queue::JobState::WaitingRetry);
        engine.transport().fail_uploads = false;
        assert_eq!(engine.run_queue(100 + 60).unwrap(), 1);
        assert_eq!(engine.index.files.len(), 1);
    }

    #[test]
    fn new_vault_does_not_claim_legacy_head_and_writes_still_work() {
        let dir = std::env::temp_dir().join(format!(
            "td-legacy-claim-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.spool_dir = Some(dir.join("spool"));
        engine.login_phone("+8801000000000").unwrap();
        engine.login_code("12345").unwrap();
        engine.login_password("hunter2").unwrap();
        engine.create_channel("Tele Stash").unwrap();
        engine.known_heads.insert(
            [0u8; 16],
            KnownHead {
                snapshot_sequence: 999,
                snapshot_hash: [7u8; 32],
                descriptor_generation: 0,
            },
        );
        let codes = engine
            .set_passphrase("river lantern mango bridge cloud")
            .unwrap();
        engine.confirm_codes_written(&codes[0]).unwrap();
        let drive_id = engine.descriptor.as_ref().unwrap().drive_id;
        assert!(engine.legacy_claim_ineligible.contains(&drive_id));
        assert!(
            engine.known_heads.contains_key(&[0u8; 16]),
            "A legacy marker took over the new drive"
        );
        assert!(engine.known_snapshot_sequence < 999);
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"abc", 100)
            .unwrap();
        assert_eq!(engine.run_queue(100).unwrap(), 1);
        assert_eq!(engine.index.files.len(), 1);

        engine.save_local_state(&dir).unwrap();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh = fresh_engine(transport, channel);
        fresh.spool_dir = Some(dir.join("spool2"));
        fresh.load_local_state(&dir);
        assert!(fresh.legacy_claim_ineligible.contains(&drive_id));
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        assert!(
            fresh.known_heads.contains_key(&[0u8; 16]),
            "The legacy marker was taken over on unlock"
        );
        assert!(fresh.known_snapshot_sequence < 999);
        fresh
            .enqueue_upload(ROOT_FOLDER_ID, "b.bin", b"def", 200)
            .unwrap();
        assert_eq!(fresh.run_queue(200).unwrap(), 1);
        assert_eq!(fresh.index.files.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn queue_pause_resume_need_unlock() {
        let (mut engine, _codes) = setup_engine();
        engine.pause_queue();
        assert!(engine.queue.paused_all);
        engine.resume_queue();
        assert!(!engine.queue.paused_all);
        engine.lock();
        engine.pause_queue();
        assert!(!engine.queue.paused_all, "Pause was set while locked");
        engine.queue.paused_all = true;
        engine.resume_queue();
        assert!(engine.queue.paused_all, "Resumed while locked");
    }

    #[test]
    fn quota_blocked_job_retries_with_backoff_then_fails_not_stalls_active() {
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "big.bin", &[7u8; 100], 100)
            .unwrap();
        engine
            .devices
            .devices
            .get_mut(&engine.device_id)
            .unwrap()
            .monthly_limit_bytes = Some(10);
        assert!(engine.run_queue_step(100).unwrap());
        let job = &engine.queue.jobs[0];
        assert_eq!(job.state, td_core::queue::JobState::WaitingRetry);
        assert_eq!(job.attempts, 1);
        assert!(job.next_retry_unix.is_some());
        assert!(
            job.last_error
                .as_deref()
                .is_some_and(|e| e.contains("MonthlyLimitReached")),
            "{:?}",
            job.last_error
        );
        let mut now = 100;
        for _ in 0..12 {
            now += 1000;
            let _ = engine.run_queue_step(now).unwrap();
            if engine.queue.jobs[0].state == td_core::queue::JobState::Failed {
                break;
            }
        }
        assert_eq!(engine.queue.jobs[0].state, td_core::queue::JobState::Failed);
        engine
            .devices
            .devices
            .get_mut(&engine.device_id)
            .unwrap()
            .monthly_limit_bytes = None;
        let job_id = engine.queue.jobs[0].id;
        assert!(engine.queue.retry_job(job_id));
        assert_eq!(engine.run_queue(now + 1000).unwrap(), 1);
        assert_eq!(engine.index.files.len(), 1);
    }

    #[test]
    fn folder_trash_restore_and_settings_roundtrip() {
        let (mut engine, _codes) = setup_engine();
        let folder = engine.create_folder(ROOT_FOLDER_ID, "Photos", 100).unwrap();
        engine
            .enqueue_upload(folder, "p.jpg", b"jpeg-bytes", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        engine.trash_file(file_id, 200).unwrap();
        assert_eq!(engine.stats(200).trash_count, 1);
        engine.restore_file(file_id, 300).unwrap();
        assert_eq!(engine.stats(300).trash_count, 0);

        let settings = Settings {
            dark: false,
            drive_letter: 'X',
            upload_limit_kib_per_sec: Some(256),
            ..Settings::default()
        };
        assert_eq!(Settings::decode(&settings.encode()), settings);
        assert_eq!(Settings::decode("drive_letter=X::\n").drive_letter, 'T');
        assert_eq!(Settings::decode("drive_letter=x:\n").drive_letter, 'X');
        assert_eq!(Settings::decode("drive_letter=XY\n").drive_letter, 'T');
        assert_eq!(
            Settings::decode("upload_limit_kbps=256\n").upload_limit_kib_per_sec,
            Some(256)
        );
        assert_eq!(
            Settings::decode("upload_limit_kib_per_sec=\nupload_limit_kbps=256\n")
                .upload_limit_kib_per_sec,
            None
        );
        assert_eq!(
            Settings::decode("upload_limit_kib_per_sec=abc\nupload_limit_kbps=256\n")
                .upload_limit_kib_per_sec,
            Some(256)
        );
        engine.settings.upload_limit_kib_per_sec = Some(256);
        assert_eq!(
            engine.effective_rate_limits_bytes_per_sec().0,
            Some(256 * 1024)
        );
        let self_id = engine.device_id;
        engine
            .devices
            .devices
            .get_mut(&self_id)
            .unwrap()
            .upload_limit_bytes_per_sec = Some(100_000);
        assert_eq!(
            engine.effective_rate_limits_bytes_per_sec().0,
            Some(100_000)
        );
    }

    #[test]
    fn existing_channel_list_choose_second() {
        let (mut engine, _codes) = setup_engine();
        engine.transport().create_private_channel("Other").unwrap();
        let list = engine.list_channels().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(engine.available_channels.len(), 2);
        let existing = engine.choose_channel_at(1).unwrap();
        assert!(!existing);
        assert_eq!(engine.channel.as_ref().unwrap().title, "Other");
        assert!(engine.choose_channel_at(9).is_err());
    }

    #[test]
    fn admin_add_and_list() {
        let (mut engine, _codes) = setup_engine();
        engine
            .add_admin("@uploader", AdminPreset::PostOnly)
            .unwrap();
        engine.add_admin("recovery", AdminPreset::Full).unwrap();
        let admins = engine.refresh_admins().unwrap();
        assert_eq!(admins.len(), 3);
        assert!(admins[0].creator);
        assert!(admins[1].can_post && !admins[1].can_delete && !admins[1].can_add_admins);
        assert!(admins[2].can_delete && admins[2].can_add_admins);
        assert!(engine.add_admin("  ", AdminPreset::Full).is_err());
        assert!(engine.add_admin("@@uploader", AdminPreset::Full).is_err());
        assert!(engine.add_admin("@up loader", AdminPreset::Full).is_err());
    }

    #[test]
    fn forged_newest_descriptor_does_not_block_unlock() {
        let (mut engine, _codes) = setup_engine();
        let channel_id = engine.channel.as_ref().unwrap().id;
        let old_descriptor = engine.descriptor.clone().unwrap().encode();
        engine
            .change_passphrase(
                "river lantern mango bridge cloud",
                "ocean velvet harbor meadow stone",
            )
            .unwrap();
        engine.transport().post(
            channel_id,
            format!("{RECORD_CAPTION_PREFIX}descriptor"),
            old_descriptor,
        );
        let mut forged = engine.descriptor.clone().unwrap();
        forged.generation += 100;
        forged.passphrase_wrapped = wrap_master_key(
            b"attacker guessed passphrase words",
            &MasterKey::generate(),
            engine.kdf,
        )
        .unwrap();
        engine.transport().post(
            channel_id,
            format!("{RECORD_CAPTION_PREFIX}descriptor"),
            forged.encode(),
        );
        engine.lock();
        assert!(engine.unlock("river lantern mango bridge cloud").is_err());
        engine.unlock("ocean velvet harbor meadow stone").unwrap();
        assert_eq!(engine.state, SetupState::Ready);
    }

    #[test]
    fn fake_descriptor_other_drive_copied_wrap_does_not_block_fresh_unlock() {
        let (engine, codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let mut fake = engine.descriptor.clone().unwrap();
        fake.drive_id = [9u8; 16];
        fake.generation += 100;
        engine.transport().post(
            channel.id,
            format!("{RECORD_CAPTION_PREFIX}descriptor"),
            fake.encode(),
        );
        engine.transport().post(
            channel.id,
            format!("{RECORD_CAPTION_PREFIX}descriptor"),
            vec![0u8; 40_000],
        );
        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        login_test_engine(&mut fresh);
        fresh.choose_existing_channel(channel).unwrap();
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        assert_eq!(fresh.state, SetupState::Ready);
        fresh.lock();
        assert!(fresh.recent_files(3).is_empty());
        assert!(fresh.active_job().is_none());
        assert_eq!(fresh.queue_summary(), "Queue is empty");
        fresh.unlock_with_recovery_code(&codes[0]).unwrap();
        assert_eq!(fresh.state, SetupState::Ready);
    }

    #[test]
    fn deleted_newest_descriptor_rollback_is_blocked() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-rollback-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let channel = engine.channel.clone().unwrap();
        let old_descriptor = engine.descriptor.clone().unwrap().encode();
        engine
            .change_passphrase(
                "river lantern mango bridge cloud",
                "ocean velvet harbor meadow stone",
            )
            .unwrap();
        engine.save_local_state(&dir).unwrap();
        engine
            .transport()
            .messages
            .retain(|(_, _, caption, _)| caption != &format!("{RECORD_CAPTION_PREFIX}descriptor"));
        engine.transport().post(
            channel.id,
            format!("{RECORD_CAPTION_PREFIX}descriptor"),
            old_descriptor,
        );
        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        fresh.load_local_state(&dir);
        login_test_engine(&mut fresh);
        fresh.choose_existing_channel(channel).unwrap();
        assert!(fresh.unlock("river lantern mango bridge cloud").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn folder_restricted_device_cannot_do_owner_actions() {
        let (mut engine, _codes) = setup_engine();
        let folder = engine.create_folder(ROOT_FOLDER_ID, "Photos", 100).unwrap();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "secret.bin", b"v1", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let secret_id = *engine.index.files.keys().next().unwrap();
        engine
            .enqueue_replace_upload(secret_id, b"v2", 101)
            .unwrap();
        engine.run_queue(101).unwrap();
        engine
            .enqueue_upload(folder, "keep.bin", b"keep", 102)
            .unwrap();
        engine.run_queue(102).unwrap();
        let keep_id = engine
            .index
            .files
            .values()
            .find(|f| f.name == "keep.bin")
            .unwrap()
            .id;
        let hidden = engine.create_folder(ROOT_FOLDER_ID, "Hidden", 103).unwrap();
        engine.trash_folder(hidden, 104).unwrap();
        engine.trash_file(secret_id, 105).unwrap();
        engine.trash_file(keep_id, 105).unwrap();
        engine.transport().admins.push(AdminRef {
            user_id: 42,
            name: "Owner".into(),
            username: None,
            creator: true,
            can_post: true,
            can_delete: true,
            can_add_admins: true,
        });
        engine
            .devices
            .devices
            .get_mut(&engine.device_id)
            .unwrap()
            .allowed_folders = Some([folder].into_iter().collect());
        assert!(engine.add_recovery_code().is_err());
        assert!(engine.add_admin("uploader", AdminPreset::Full).is_err());
        assert!(engine.reset_device_identity(200).is_err());
        engine.devices.register([9; 16], "Other".into(), 200);
        engine.selected_device = Some([9; 16]);
        assert!(engine.device_control("block").is_err());
        engine.selected_device = Some(engine.device_id);
        assert!(engine.device_control("read-only-off").is_err());
        let trash = engine.trash_rows(200);
        assert_eq!(trash.len(), 1);
        assert_eq!(trash[0].1, "keep.bin");
        assert!(engine.version_rows().is_empty());
        assert!(engine.restore_version(secret_id, 1, 200).is_err());
        assert!(engine.restore_folder(hidden, 200).is_err());
        let purged = engine.purge_trash(105 + 31 * 86_400, true).unwrap();
        assert_eq!(purged, 1);
        assert!(engine.index.files.contains_key(&secret_id));
        assert!(!engine.index.files.contains_key(&keep_id));
        assert!(engine
            .change_passphrase(
                "river lantern mango bridge cloud",
                "ocean velvet harbor meadow stone",
            )
            .is_err());
        assert!(engine.reveal_passphrase().is_none());
        engine
            .devices
            .devices
            .get_mut(&engine.device_id)
            .unwrap()
            .allowed_folders = None;
        assert!(engine.add_recovery_code().is_ok());
    }

    #[test]
    fn folder_rename_trash_restore_need_own_and_parent() {
        let (mut engine, _codes) = setup_engine();
        let parent = engine.create_folder(ROOT_FOLDER_ID, "Photos", 100).unwrap();
        let child = engine.create_folder(parent, "Child", 101).unwrap();
        let trashed = engine.create_folder(parent, "Old", 102).unwrap();
        engine.trash_folder(trashed, 103).unwrap();
        let set_allowed = |engine: &mut Engine<FakeTransport>, folders: &[FolderId]| {
            engine
                .devices
                .devices
                .get_mut(&engine.device_id)
                .unwrap()
                .allowed_folders = Some(folders.iter().copied().collect());
        };
        set_allowed(&mut engine, &[parent]);
        engine.rename_folder(child, "Kid", 200).unwrap();
        engine.trash_folder(child, 201).unwrap();
        engine.restore_folder(trashed, 202).unwrap();
        let child2 = engine.create_folder(parent, "Child2", 203).unwrap();
        set_allowed(&mut engine, &[child2]);
        assert!(engine.rename_folder(child2, "Kid2", 204).is_err());
        assert!(engine.trash_folder(child2, 204).is_err());
    }

    #[test]
    fn device_rows_sorted_and_selection_matches() {
        let (mut engine, _codes) = setup_engine();
        let b_id = [2u8; 16];
        let a_id = [1u8; 16];
        engine.devices.register(b_id, "Zebra".to_string(), 100);
        engine.devices.register(a_id, "apple".to_string(), 100);
        let rows = engine.device_rows();
        let apple_row = rows.iter().position(|r| r.starts_with("apple")).unwrap();
        let zebra_row = rows.iter().position(|r| r.starts_with("Zebra")).unwrap();
        assert!(apple_row < zebra_row);
        engine.select_device_at(apple_row).unwrap();
        assert_eq!(engine.selected_device, Some(a_id));
        engine.select_device_at(zebra_row).unwrap();
        assert_eq!(engine.selected_device, Some(b_id));
    }

    #[test]
    fn known_head_persists_per_drive() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-known-head-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.post_snapshot_best_effort(1_700_000_000);
        engine.save_local_state(&dir).unwrap();
        let drive_id = engine.descriptor.as_ref().unwrap().drive_id;
        let mut fresh = Engine::new(FakeTransport::default(), Settings::default());
        fresh.load_local_state(&dir);
        let head = fresh.known_heads.get(&drive_id).copied().unwrap();
        assert!(head.snapshot_sequence > 0);
        assert!(head.descriptor_generation > 0);
        fresh.reset_drive_state();
        assert!(fresh.known_heads.contains_key(&drive_id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_or_missing_snapshot_head_fails_closed() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-head-corrupt-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.post_snapshot_best_effort(1_700_000_000);
        engine.save_local_state(&dir).unwrap();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();

        std::fs::write(dir.join("snapshot-head.txt"), "garbage row\n").unwrap();
        let mut fresh = Engine::with_transport_handle(transport.clone(), Settings::default())
            .with_test_params();
        fresh.load_local_state(&dir);
        assert!(fresh.known_head_unreadable);
        assert!(fresh.restrictions_unknown);
        fresh.save_local_state(&dir).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("snapshot-head.txt")).unwrap(),
            "garbage row\n"
        );
        login_test_engine(&mut fresh);
        fresh.choose_existing_channel(channel.clone()).unwrap();
        assert!(fresh.unlock("river lantern mango bridge cloud").is_err());

        engine.save_local_state(&dir).unwrap();
        std::fs::remove_file(dir.join("snapshot-head.txt")).unwrap();
        let mut missing = Engine::with_transport_handle(transport.clone(), Settings::default())
            .with_test_params();
        missing.load_local_state(&dir);
        assert!(missing.known_head_unreadable);
        missing.save_local_state(&dir).unwrap();
        let mut again =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        again.load_local_state(&dir);
        assert!(again.known_head_unreadable);
        let _ = std::fs::remove_dir_all(&dir);

        let fresh_dir =
            std::env::temp_dir().join(format!("td-head-fresh-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&fresh_dir);
        let mut blank = Engine::new(FakeTransport::default(), Settings::default());
        blank.save_local_state(&fresh_dir).unwrap();
        let mut reloaded = Engine::new(FakeTransport::default(), Settings::default());
        reloaded.load_local_state(&fresh_dir);
        assert!(!reloaded.known_head_unreadable);
        let _ = std::fs::remove_dir_all(&fresh_dir);
    }

    #[test]
    fn corrupt_snapshot_head_repair_needs_passphrase() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-head-repair-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.post_snapshot_best_effort(1_700_000_000);
        engine.save_local_state(&dir).unwrap();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();

        std::fs::write(dir.join("snapshot-head.txt"), "garbage row\n").unwrap();
        let mut fresh = Engine::with_transport_handle(transport.clone(), Settings::default())
            .with_test_params();
        fresh.load_local_state(&dir);
        assert!(fresh.known_head_repair_pending());
        login_test_engine(&mut fresh);
        fresh.choose_existing_channel(channel).unwrap();
        assert!(fresh
            .repair_known_head_anchor("wrong words here now please")
            .is_err());
        assert!(fresh.known_head_repair_pending());
        assert!(!fresh.is_unlocked());
        fresh
            .repair_known_head_anchor("river lantern mango bridge cloud")
            .unwrap();
        assert!(!fresh.known_head_repair_pending());
        assert!(fresh.is_unlocked());
        let head_text = std::fs::read_to_string(dir.join("snapshot-head.txt")).unwrap();
        assert!(!head_text.contains("garbage"));
        let mut reloaded =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        reloaded.load_local_state(&dir);
        assert!(!reloaded.known_head_repair_pending());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_head_claimed_only_by_authentic_unlock() {
        let (mut engine, _codes) = setup_engine();
        engine.post_snapshot_best_effort(1_700_000_000);
        let drive_id = engine.descriptor.as_ref().unwrap().drive_id;
        let legacy = KnownHead {
            snapshot_sequence: engine.snapshot_sequence,
            snapshot_hash: engine.snapshot_hash,
            descriptor_generation: 0,
        };
        assert!(legacy.snapshot_sequence > 0);
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();

        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        fresh.known_heads.insert([0u8; 16], legacy);
        login_test_engine(&mut fresh);
        fresh.choose_existing_channel(channel).unwrap();
        assert!(fresh.known_heads.contains_key(&[0u8; 16]));
        assert_eq!(fresh.known_snapshot_sequence, 0);
        assert!(fresh.unlock("wrong passphrase here now").is_err());
        assert!(fresh.known_heads.contains_key(&[0u8; 16]));
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        assert!(!fresh.known_heads.contains_key(&[0u8; 16]));
        let head = fresh.known_heads.get(&drive_id).copied().unwrap();
        assert!(head.snapshot_sequence >= legacy.snapshot_sequence);

        let mut other =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        other.known_heads.insert([0u8; 16], legacy);
        login_test_engine(&mut other);
        other.create_channel("Other").unwrap();
        let codes = other
            .set_passphrase("river lantern mango bridge cloud")
            .unwrap();
        assert!(other.known_heads.contains_key(&[0u8; 16]));
        let new_id = other.descriptor.as_ref().unwrap().drive_id;
        assert_ne!(new_id, drive_id);
        assert!(other.known_snapshot_sequence < legacy.snapshot_sequence);
        other.confirm_codes_written(&codes[0]).unwrap();
        other.lock();
        other.unlock("river lantern mango bridge cloud").unwrap();
    }

    #[test]
    fn session_restore_and_lock_clears() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-session-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.save_local_state(&dir).unwrap();
        let channel = engine.channel.clone().unwrap();
        let store_secret = engine
            .session_store
            .load(&format!(
                "drive-{}",
                hex(&engine.descriptor.as_ref().unwrap().drive_id)
            ))
            .unwrap();
        assert!(
            store_secret.is_some(),
            "The session will remain after unlock"
        );
        let secret_text = store_secret.clone().unwrap();
        assert!(secret_text.starts_with("v3:"));
        assert!(!secret_text.contains(&hex(&engine.dmk.as_ref().unwrap().0)));
        let transport = engine.transport_handle();
        let mut store = MemorySessionStore::default();
        store
            .save(
                &format!(
                    "drive-{}",
                    hex(&engine.descriptor.as_ref().unwrap().drive_id)
                ),
                &store_secret.unwrap(),
            )
            .unwrap();
        let mut fresh = Engine::with_transport_handle(transport, Settings::default())
            .with_test_params()
            .with_session_store(Box::new(store));
        fresh.session_wrap_key = engine.session_wrap_key.clone();
        fresh.session_wrap_key_persisted = true;
        fresh.choose_existing_channel(channel).unwrap();
        assert!(!fresh.restore_session().unwrap());
        assert!(!fresh.is_unlocked());
        fresh.device_id = engine.device_id;
        assert!(fresh.restore_session().unwrap());
        assert_eq!(fresh.state, SetupState::Ready);
        fresh.lock();
        assert!(fresh
            .session_store
            .load(&format!(
                "drive-{}",
                hex(&fresh.descriptor.as_ref().unwrap().drive_id)
            ))
            .unwrap()
            .is_none());
        assert!(!fresh.restore_session().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_upload_survives_restart() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-pending-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data: Vec<u8> = (0..2_500_000u32).map(|i| (i % 241) as u8).collect();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "big.bin", &data, 1_700_000_000)
            .unwrap();
        assert!(engine.run_queue_step(1_700_000_000).unwrap());
        engine.save_local_state(&dir).unwrap();
        assert!(dir.join("pending.bin").exists());
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        fresh.load_local_state(&dir);
        fresh.choose_existing_channel(channel).unwrap();
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        let before = fresh.transport().messages.len();
        fresh.run_queue(1_700_000_100).unwrap();
        assert_eq!(fresh.index.files.len(), 1);
        let file_id = *fresh.index.files.keys().next().unwrap();
        assert_eq!(fresh.download_file(file_id, 1_700_000_200).unwrap(), data);
        assert!(fresh.transport().messages.len() > before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forged_journal_junk_warns_corrupted_journal_blocks_writes() {
        let (mut engine, _codes) = setup_engine();
        let channel_id = engine.channel.clone().unwrap().id;
        engine
            .transport()
            .post_record(channel_id, "journal", b"not a journal at all, forged junk")
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(!engine.index_incomplete);
        engine
            .create_folder(ROOT_FOLDER_ID, "StillWritable", 100)
            .unwrap();
        let mut corrupted = b"TDJRNL02".to_vec();
        corrupted.extend_from_slice(&[7u8; 64]);
        engine
            .transport()
            .post_record(channel_id, "journal", &corrupted)
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(engine.index_incomplete);
        assert!(engine
            .create_folder(ROOT_FOLDER_ID, "Blocked", 101)
            .is_err());
    }

    #[test]
    fn device_access_journal_authoritative_over_local_tamper() {
        let (mut engine, _codes) = setup_engine();
        let folder = engine
            .create_folder(ROOT_FOLDER_ID, "Allowed", 100)
            .unwrap();
        let other = [9u8; 16];
        engine.devices.register(other, "Other".into(), 100);
        engine
            .set_device_folder_access(other, Some([folder].into_iter().collect()), false, 101)
            .unwrap();
        // Local tamper: restriction lifted in memory/devices.txt.
        engine
            .devices
            .devices
            .get_mut(&other)
            .unwrap()
            .allowed_folders = None;
        engine
            .devices
            .devices
            .get_mut(&other)
            .unwrap()
            .recovery_codes_allowed = true;
        engine.sync_from_channel().unwrap();
        let d = engine.devices.devices.get(&other).unwrap();
        assert_eq!(d.allowed_folders, Some([folder].into_iter().collect()));
        assert!(!d.recovery_codes_allowed);
    }

    #[test]
    fn journal_gap_blocks_writes_until_owner_repair() {
        let (mut engine, _codes) = setup_engine();
        // Burn a counter: journal post fails after counter use,
        // next record leaves a gap other loads will see.
        engine.transport().fail_records = true;
        let _ = engine.create_folder(ROOT_FOLDER_ID, "Lost", 100);
        engine.transport().fail_records = false;
        engine
            .create_folder(ROOT_FOLDER_ID, "AfterGap", 101)
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(engine.index_incomplete);
        assert!(engine
            .create_folder(ROOT_FOLDER_ID, "Blocked", 102)
            .is_err());
        engine.accept_journal_gap_and_repair(103).unwrap();
        engine.sync_from_channel().unwrap();
        assert!(!engine.index_incomplete);
        engine
            .create_folder(ROOT_FOLDER_ID, "Writable", 104)
            .unwrap();
    }

    #[test]
    fn journal_failure_rolls_back_and_guards_hold() {
        let (mut engine, _codes) = setup_engine();
        assert!(engine
            .set_passphrase("another passphrase here now")
            .is_err());
        assert!(engine.create_folder(ROOT_FOLDER_ID, "CON", 100).is_err());
        assert!(engine.create_folder(ROOT_FOLDER_ID, "a/b", 100).is_err());
        assert!(engine.create_folder(ROOT_FOLDER_ID, "Photos", 100).is_ok());
        assert!(engine.create_folder(ROOT_FOLDER_ID, "photos", 100).is_err());
        assert!(engine.rename_folder(ROOT_FOLDER_ID, "Root", 100).is_err());
        let before = engine.index.folders.len();
        let counter_before = engine.index.next_journal_counter(&engine.device_id);
        engine.transport().fail_records = true;
        assert!(engine.create_folder(ROOT_FOLDER_ID, "Videos", 100).is_err());
        assert_eq!(engine.index.folders.len(), before);
        assert_eq!(
            engine.index.next_journal_counter(&engine.device_id),
            counter_before + 1
        );
        engine.transport().fail_records = false;
        assert!(engine.create_folder(ROOT_FOLDER_ID, "Videos", 100).is_ok());
        assert_eq!(
            engine.index.next_journal_counter(&engine.device_id),
            counter_before + 2
        );
    }

    #[test]
    fn reset_device_identity_needs_passphrase_and_rotates() {
        let (mut engine, _codes) = setup_engine();
        let old_id = engine.device_id;
        engine.reset_device_identity(1_700_000_000).unwrap();
        assert_ne!(engine.device_id, old_id);
        assert!(!engine.devices.devices.contains_key(&old_id));
        assert!(engine.devices.removed.contains(&old_id));
        assert!(engine.devices.devices.contains_key(&engine.device_id));
        engine.passphrase_memory = None;
        let current = engine.device_id;
        assert!(engine.reset_device_identity(1_700_000_100).is_err());
        assert_eq!(engine.device_id, current);
    }

    #[test]
    fn reset_device_identity_failure_rolls_back_everything() {
        let (mut engine, _codes) = setup_engine();
        let old_id = engine.device_id;
        let selected_before = engine.selected_device;
        let target = format!(
            "drive-{}",
            hex(&engine.descriptor.as_ref().unwrap().drive_id)
        );
        let session_before = engine.session_store.load(&target).unwrap();
        let journal_before = engine
            .transport()
            .messages
            .iter()
            .filter(|(_, _, caption, _)| caption.ends_with("journal"))
            .count();
        engine.transport().fail_records = true;
        assert!(engine.reset_device_identity(1_700_000_000).is_err());
        engine.transport().fail_records = false;
        assert_eq!(engine.device_id, old_id);
        assert!(engine.devices.devices.contains_key(&old_id));
        assert!(!engine.devices.removed.contains(&old_id));
        assert_eq!(engine.selected_device, selected_before);
        assert_eq!(engine.session_store.load(&target).unwrap(), session_before);
        engine.reset_device_identity(1_700_000_100).unwrap();
        assert_ne!(engine.device_id, old_id);
        assert!(engine.devices.removed.contains(&old_id));
        let journal_after = engine
            .transport()
            .messages
            .iter()
            .filter(|(_, _, caption, _)| caption.ends_with("journal"))
            .count();
        assert_eq!(journal_after, journal_before + 1);
    }

    #[test]
    fn trashed_without_time_is_stamped_and_persisted() {
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "old.bin", b"old data", 1_700_000_000)
            .unwrap();
        engine.run_queue(1_700_000_000).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        engine.trash_file(file_id, 1_700_000_000).unwrap();
        engine.index.files.get_mut(&file_id).unwrap().trashed_unix = None;
        engine.post_snapshot_best_effort(1_700_000_100);
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        login_test_engine(&mut fresh);
        fresh.choose_existing_channel(channel.clone()).unwrap();
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        let stamped = fresh.index.files[&file_id]
            .trashed_unix
            .expect("Trash time should be set on load");
        assert_eq!(
            fresh.index.purge_candidates(stamped + 31 * 86_400),
            vec![file_id]
        );
        let transport = fresh.transport_handle();
        let mut fresh2 =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        login_test_engine(&mut fresh2);
        fresh2.choose_existing_channel(channel).unwrap();
        fresh2.unlock("river lantern mango bridge cloud").unwrap();
        let stamped2 = fresh2.index.files[&file_id].trashed_unix.unwrap();
        assert!(
            stamped2 >= stamped && stamped2 - stamped <= 300,
            "{stamped2} vs {stamped}"
        );
    }

    #[test]
    fn pause_stops_active_job_too() {
        let (mut engine, _codes) = setup_engine();
        let data: Vec<u8> = (0..2_500_000u32).map(|i| (i % 241) as u8).collect();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "big.bin", &data, 100)
            .unwrap();
        assert!(engine.run_queue_step(100).unwrap());
        engine.pause_queue();
        assert!(!engine.run_queue_step(100).unwrap());
        engine.resume_queue();
        assert_eq!(engine.run_queue(100).unwrap(), 1);
    }

    #[test]
    fn cache_prune_keeps_fresh_download_and_foreign_files() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("keep-me.txt"), b"not cache").unwrap();
        engine.cache_dir = Some(dir.clone());
        engine.settings.cache_limit_mb = 0;
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello cache", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let path = engine.download_to_cache(file_id, 200).unwrap();
        assert!(
            path.exists(),
            "A freshly downloaded cache must not be pruned"
        );
        assert!(
            dir.join("keep-me.txt").exists(),
            "Another item's file must not be deleted"
        );
        engine.release_cache_file(&path);
        assert!(
            path.exists(),
            "An over-limit cache file must be kept so it is not downloaded again on every read"
        );
        assert_eq!(engine.download_to_cache(file_id, 200).unwrap(), path);
        engine.pin_cache_file(&path);
        engine.pin_cache_file(&path);
        assert!(engine.clear_cache().is_err());
        assert!(path.exists(), "A pinned cache file was deleted");
        engine.release_cache_file(&path);
        assert!(path.exists(), "Cache deleted while still pinned");
        engine.release_cache_file(&path);
        assert!(!path.exists(), "Pending cache deletion was lost");
        engine.clear_cache().unwrap();
        assert!(!path.exists());
        assert!(dir.join("keep-me.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_read_chunks_do_not_rehash_whole_file() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-cache-rehash-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.cache_dir = Some(dir.clone());
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello cache", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let path = engine.download_to_cache(file_id, 200).unwrap();
        let hashes_after_download = engine.cache_hash_checks;
        for _ in 0..8 {
            assert_eq!(engine.download_to_cache(file_id, 200).unwrap(), path);
        }
        assert_eq!(
            engine.cache_hash_checks, hashes_after_download,
            "Unchanged cache is being rehashed on every read chunk"
        );
        let corrupt = dir.join("corrupt.tmp");
        std::fs::write(&corrupt, b"HELLO CACHE").unwrap();
        std::fs::rename(&corrupt, &path).unwrap();
        let path = engine.download_to_cache(file_id, 200).unwrap();
        assert!(engine.cache_hash_checks > hashes_after_download);
        assert_eq!(std::fs::read(&path).unwrap(), b"hello cache");
        engine.clear_cache().unwrap();
        assert!(engine.verified_cache.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn cache_tamper_with_restored_mtime_is_repaired() {
        use std::io::{Seek, SeekFrom, Write};
        use std::os::unix::fs::MetadataExt;
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-cache-tamper-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.cache_dir = Some(dir.clone());
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello cache", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let path = engine.download_to_cache(file_id, 200).unwrap();
        let hashes_after_download = engine.cache_hash_checks;
        let before = std::fs::metadata(&path).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        {
            let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(b"HELLO CACHE").unwrap();
            file.sync_all().unwrap();
        }
        let times = [
            libc::timespec {
                tv_sec: before.atime(),
                tv_nsec: before.atime_nsec(),
            },
            libc::timespec {
                tv_sec: before.mtime(),
                tv_nsec: before.mtime_nsec(),
            },
        ];
        let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(rc, 0, "Could not restore the mtime");
        let after = std::fs::metadata(&path).unwrap();
        assert_eq!(after.len(), before.len());
        assert_eq!(after.mtime(), before.mtime());
        assert_eq!(after.ino(), before.ino());
        let path = engine.download_to_cache(file_id, 200).unwrap();
        assert!(
            engine.cache_hash_checks > hashes_after_download,
            "mtime-restored corrupt cache ran without a hash check"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"hello cache");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sid_string_strict_shape() {
        assert!(is_valid_sid_string("S-1-5-21-100-200-300-1001"));
        assert!(is_valid_sid_string("S-1-5-18"));
        assert!(!is_valid_sid_string("S-"));
        assert!(!is_valid_sid_string("S-1-5"));
        assert!(!is_valid_sid_string("S-2-5-18"));
        assert!(!is_valid_sid_string("S-1--18"));
        assert!(!is_valid_sid_string("S-1-5-18)(A;;GA;;;WD"));
        assert!(!is_valid_sid_string("S-1-5-4294967296"));
        assert!(!is_valid_sid_string("relative/path"));
        assert!(ensure_state_dir(Path::new("relative-state")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn sync_dir_refuses_symlink_subfolder_and_parent_swap() {
        use std::io::Read as _;
        let base = std::env::temp_dir().join(format!("td-sync-parent-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        std::fs::write(base.join("real").join("a.txt"), b"inside").unwrap();
        std::fs::write(base.join("outside").join("a.txt"), b"outside").unwrap();
        std::os::unix::fs::symlink(base.join("outside"), base.join("link")).unwrap();
        let root = SyncDir::open_root(&base).unwrap();
        assert!(root.open_child(std::ffi::OsStr::new("link")).is_err());
        let real = root.open_child(std::ffi::OsStr::new("real")).unwrap();
        assert_eq!(real.entries().unwrap().len(), 1);
        std::fs::rename(base.join("real"), base.join("real-moved")).unwrap();
        std::os::unix::fs::symlink(base.join("outside"), base.join("real")).unwrap();
        let mut content = String::new();
        real.open_file(std::ffi::OsStr::new("a.txt"))
            .unwrap()
            .read_to_string(&mut content)
            .unwrap();
        assert_eq!(content, "inside");
        assert!(root.open_child(std::ffi::OsStr::new("real")).is_err());
        assert!(ensure_state_dir(&base.join("link").join("state")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_state_dir_refuses_symlink() {
        let base = std::env::temp_dir().join(format!("td-state-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        assert!(ensure_state_dir(&base.join("link")).is_err());
        assert!(ensure_state_dir(&base.join("fresh")).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn legacy_raw_session_is_cleared_not_used() {
        let (engine, _codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let target = format!(
            "drive-{}",
            hex(&engine.descriptor.as_ref().unwrap().drive_id)
        );
        let mut store = MemorySessionStore::default();
        store
            .save(
                &target,
                &format!(
                    "v2:{}:{}:{}:{}",
                    channel.id,
                    hex(&engine.descriptor.as_ref().unwrap().drive_id),
                    hex(&engine.device_id),
                    hex(&engine.dmk.as_ref().unwrap().0)
                ),
            )
            .unwrap();
        let mut fresh = Engine::with_transport_handle(transport, Settings::default())
            .with_test_params()
            .with_session_store(Box::new(store));
        fresh.session_wrap_key = engine.session_wrap_key.clone();
        fresh.device_id = engine.device_id;
        fresh.choose_existing_channel(channel).unwrap();
        assert!(!fresh.restore_session().unwrap());
        assert!(!fresh.is_unlocked());
        assert!(fresh.session_store.load(&target).unwrap().is_none());
    }

    #[test]
    fn session_wrap_key_persists_in_state_dir() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-wrap-key-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.save_local_state(&dir).unwrap();
        let key_file = dir.join(SESSION_WRAP_KEY_FILE);
        assert_eq!(std::fs::read(&key_file).unwrap().len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let mut fresh = Engine::new(FakeTransport::default(), Settings::default());
        fresh.load_local_state(&dir);
        assert_eq!(
            fresh.session_wrap_key.as_deref(),
            engine.session_wrap_key.as_deref()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_dmk_session_does_not_unlock() {
        let (engine, _codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut store = MemorySessionStore::default();
        store
            .save(
                &format!(
                    "drive-{}",
                    hex(&engine.descriptor.as_ref().unwrap().drive_id)
                ),
                &hex(&[9u8; 32]),
            )
            .unwrap();
        let mut fresh = Engine::with_transport_handle(transport, Settings::default())
            .with_test_params()
            .with_session_store(Box::new(store));
        fresh.choose_existing_channel(channel).unwrap();
        assert!(!fresh.restore_session().unwrap());
        assert!(!fresh.is_unlocked());
    }

    #[test]
    fn heatmap_future_day_not_selected_and_diag_code() {
        let (mut engine, _codes) = setup_engine();
        // 2026-12-21 12:00 UTC; in any timezone the local
        // day is 21 or 22, so day 28 is in the future.
        let now = 1_797_854_400;
        engine.activity_selected_day = Some(28);
        let (_month, _levels, _totals, _busiest, selected, _day) = engine.heatmap(now);
        assert!(
            !selected.contains(" 28 "),
            "future day selected: {selected}"
        );
        assert_eq!(
            EngineError::State("the code for +880 is wrong".into()).diag_code(),
            "state"
        );
        assert_eq!(
            EngineError::Io(std::io::Error::from(std::io::ErrorKind::PermissionDenied)).diag_code(),
            "io-permissiondenied"
        );
    }

    #[test]
    fn device_control_blocks_self_and_heatmap_real_data() {
        let (mut engine, _codes) = setup_engine();
        let now = 1_700_000_000;
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello", now)
            .unwrap();
        engine.run_queue(now).unwrap();
        let (_month, levels, totals, busiest, _selected, _day) = engine.heatmap(now);
        assert!(levels.iter().any(|l| *l > 0));
        assert!(totals.contains("up"));
        assert_ne!(busiest, "—");
        assert_eq!(engine.device_rows().len(), 1);
        engine.select_device_at(0).unwrap();
        // Only-device self-lockout guard refuses tightening.
        assert!(engine.device_control("read-only-on").is_err());
        assert!(engine.device_control("pause").is_err());
        assert!(engine
            .enqueue_upload(ROOT_FOLDER_ID, "b.bin", b"x", now)
            .is_ok());
        engine.run_queue(now).unwrap();
        engine.select_device_at(0).unwrap();
        assert!(engine.device_control("revoke").is_err());
        assert!(engine.is_unlocked());
        assert!(engine.device_control("block").is_err());
        assert!(engine.device_control("remove").is_err());
        assert!(engine.is_unlocked());
    }

    #[test]
    fn finalize_upload_is_idempotent() {
        let (mut engine, _codes) = setup_engine();
        let job = engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello idempotent", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let revision = engine.index.files[&file_id].revision;
        let messages_before = engine.transport().messages.len();
        let entry = engine.index.files[&file_id].clone();
        engine
            .queue
            .jobs
            .iter_mut()
            .find(|j| j.id == job)
            .unwrap()
            .next_retry_unix = Some(999);
        engine.pending.insert(
            job,
            PendingUpload {
                addresses: entry.part_addresses.clone(),
                entry,
                parts: Vec::new(),
                spool_dir: engine.spool_root().join("idempotent-test"),
                base: None,
            },
        );
        engine.finalize_upload(job, 200).unwrap();
        assert_eq!(
            engine.queue.job(job).unwrap().next_retry_unix,
            None,
            "A stale finalize retry would make the next replacement reuse this job"
        );
        assert!(!engine.queue.has_unfinished_work());
        assert_eq!(engine.index.files[&file_id].revision, revision);
        assert!(!engine.pending.contains_key(&job));
        let journals = engine.transport().messages[messages_before..]
            .iter()
            .filter(|(_, _, caption, _)| caption.ends_with("journal"))
            .count();
        assert_eq!(journals, 0);
    }

    #[test]
    fn orphan_channel_refuses_new_vault() {
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"data", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let channel = engine.channel.clone().unwrap();
        engine
            .transport()
            .messages
            .retain(|(_, _, caption, _)| !caption.ends_with("descriptor"));
        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        assert!(fresh.choose_existing_channel(channel.clone()).unwrap());
        assert_eq!(fresh.state, SetupState::NeedsPassphrase { existing: true });
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        assert_eq!(fresh.index.files.len(), 1);
        fresh
            .transport()
            .messages
            .retain(|(_, _, caption, _)| !caption.ends_with("snapshot"));
        let transport = fresh.transport_handle();
        let mut orphan =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        let err = orphan.choose_existing_channel(channel).unwrap_err();
        assert!(err.to_string().contains("descriptor"), "{err}");
    }

    #[test]
    fn passphrase_strength_and_recovery_reset() {
        assert!(!passphrase_strong_enough("aaaaaaaaaaaaaaaaaaaa"));
        assert!(!passphrase_strong_enough("wrong wrong wrong wrong"));
        assert!(!passphrase_strong_enough("password123456789012"));
        assert!(!passphrase_strong_enough("three word phrase"));
        assert!(passphrase_strong_enough("river lantern mango bridge cloud"));
        assert!(!passphrase_strong_enough("another passphrase here now"));
        assert!(passphrase_strong_enough("Xk9!mQ2#vL8$pR4&nW7z"));
        for weak in [
            "word word. word, word! word?",
            "aaaaa bbbbb ccccc ddddd eeeee",
            "one two three four five six",
            "a b c d e f g h i j k l m",
            "Abcdefghij1!Abcdefghij1!",
            "alpha bravo charlie delta echo",
            "january february march april may",
            "monday tuesday wednesday thursday friday",
            "red orange yellow green blue purple",
            "aaaab bbbbc ccccd dddde eeeef",
            "abc1 abc2 abc3 abc4 abc5 abc6",
            "asdf ghjk lzxc vbnm poiuy",
            "the quick brown fox jumps",
            "correct horse battery staple extra",
            "Abcdefghij234567890!x",
            "P@ssw0rd!23456789012",
            "Abc123!XyzAbc123!XyzAbc123!Xyz",
            "Abc123!XyzAbc123!XyzAb",
        ] {
            assert!(!passphrase_strong_enough(weak), "{weak}");
        }

        let (engine, codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        fresh.choose_existing_channel(channel).unwrap();
        assert!(fresh
            .reset_passphrase_after_recovery("new river lantern mango cloud")
            .is_err());
        fresh.unlock_with_recovery_code(&codes[1]).unwrap();
        assert!(fresh.needs_passphrase_reset());
        fresh
            .reset_passphrase_after_recovery("new river lantern mango cloud")
            .unwrap();
        assert!(!fresh.needs_passphrase_reset());
        fresh.lock();
        assert!(fresh.unlock("river lantern mango bridge cloud").is_err());
        fresh.unlock("new river lantern mango cloud").unwrap();
    }

    #[test]
    fn device_seen_does_not_undo_revoke() {
        let (mut engine, _codes) = setup_engine();
        let other = [42u8; 16];
        let env = |sequence: u64, record: JournalRecord| JournalEnvelope {
            sequence,
            device_id: other,
            timestamp_unix: 100 + sequence as i64,
            lamport: sequence,
            record,
        };
        engine.rebuild_versions_and_devices(
            &[
                env(
                    1,
                    JournalRecord::DeviceSeen {
                        id: other,
                        name: "Other".into(),
                        at_unix: 100,
                    },
                ),
                env(
                    2,
                    JournalRecord::DeviceChanged {
                        id: other,
                        state_code: 1,
                        read_only: false,
                        upload_limit_bytes_per_sec: None,
                        download_limit_bytes_per_sec: None,
                        monthly_limit_bytes: None,
                        at_unix: 101,
                    },
                ),
                env(
                    3,
                    JournalRecord::DeviceSeen {
                        id: other,
                        name: "Other".into(),
                        at_unix: 102,
                    },
                ),
            ],
            None,
        );
        assert_eq!(engine.devices.devices[&other].state, DeviceState::Revoked);
        engine.rebuild_versions_and_devices(
            &[
                env(
                    1,
                    JournalRecord::DeviceSeen {
                        id: [43u8; 16],
                        name: "Other".into(),
                        at_unix: 100,
                    },
                ),
                env(
                    2,
                    JournalRecord::DeviceChanged {
                        id: [43u8; 16],
                        state_code: 2,
                        read_only: true,
                        upload_limit_bytes_per_sec: Some(100),
                        download_limit_bytes_per_sec: None,
                        monthly_limit_bytes: None,
                        at_unix: 101,
                    },
                ),
                env(
                    2,
                    JournalRecord::DeviceChanged {
                        id: [43u8; 16],
                        state_code: 0,
                        read_only: true,
                        upload_limit_bytes_per_sec: None,
                        download_limit_bytes_per_sec: None,
                        monthly_limit_bytes: None,
                        at_unix: 102,
                    },
                ),
            ],
            None,
        );
        assert_eq!(
            engine.devices.devices[&[43u8; 16]].state,
            DeviceState::Blocked
        );
        assert_eq!(
            engine.devices.devices[&[43u8; 16]].upload_limit_bytes_per_sec,
            Some(100)
        );
        engine.rebuild_versions_and_devices(
            &[env(
                4,
                JournalRecord::DeviceRejoined {
                    id: other,
                    name: "Other".into(),
                    at_unix: 103,
                },
            )],
            None,
        );
        assert_eq!(engine.devices.devices[&other].state, DeviceState::Active);
        engine.rebuild_versions_and_devices(
            &[
                env(5, JournalRecord::DeviceRemoved { id: other }),
                env(
                    6,
                    JournalRecord::DeviceSeen {
                        id: other,
                        name: "Other".into(),
                        at_unix: 104,
                    },
                ),
            ],
            None,
        );
        assert!(!engine.devices.devices.contains_key(&other));
        assert!(engine.devices.removed.contains(&other));
    }

    #[test]
    fn removed_device_rejoining_with_passphrase_returns_everywhere() {
        let (mut engine, _codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut other = fresh_engine(transport, channel);
        other.unlock("river lantern mango bridge cloud").unwrap();
        let self_id = engine.device_id;
        other.selected_device = Some(self_id);
        other.device_control("remove").unwrap();
        assert!(engine.sync_from_channel().is_err());
        assert!(engine.devices.removed.contains(&self_id));
        engine.unlock("river lantern mango bridge cloud").unwrap();
        assert_eq!(engine.devices.devices[&self_id].state, DeviceState::Active);
        other.sync_from_channel().unwrap();
        assert!(
            other.devices.devices.contains_key(&self_id),
            "Must also be restored on another device"
        );
        assert!(!other.devices.removed.contains(&self_id));
        assert_eq!(other.devices.devices[&self_id].state, DeviceState::Active);
    }

    #[test]
    fn rejected_records_do_not_rebuild_versions_or_purge() {
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "live.bin", b"live data", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let entry = engine.index.files.values().next().unwrap().clone();
        let env = |sequence: u64, record: JournalRecord| JournalEnvelope {
            sequence,
            device_id: [9u8; 16],
            timestamp_unix: 100 + sequence as i64,
            lamport: sequence,
            record,
        };
        engine.rebuild_versions_and_devices(
            &[
                env(
                    1,
                    JournalRecord::FileAdded {
                        entry: Box::new(entry.clone()),
                    },
                ),
                env(
                    2,
                    JournalRecord::FilePurged {
                        id: entry.id,
                        base_revision: entry.revision,
                    },
                ),
            ],
            None,
        );
        assert!(!engine.purged_file_ids.contains(&entry.id));
        assert!(engine.pending_purges.is_empty());
    }

    #[test]
    fn lock_clears_plaintext_cache() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-lock-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.cache_dir = Some(dir.clone());
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello cache", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let path = engine.download_to_cache(file_id, 200).unwrap();
        assert!(path.exists());
        let tmp = path.with_extension("part-abcd1234");
        std::fs::write(&tmp, b"half plaintext").unwrap();
        engine.lock();
        assert!(!path.exists(), "No plaintext cache must remain after lock");
        assert!(!tmp.exists(), "No cache tmp must remain after lock either");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_does_not_follow_planted_tmp_symlink() {
        let dir = std::env::temp_dir().join(format!("td-atomic-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"original").unwrap();
        for n in 0..4 {
            let planted = dir.join(format!("state.txt.tmp-{}-{n}", std::process::id()));
            std::os::unix::fs::symlink(&victim, &planted).unwrap();
        }
        let target = dir.join("state.txt");
        write_atomic(&target, b"new state").unwrap();
        write_atomic(&target, b"secret state").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"original");
        assert_eq!(std::fs::read(&target).unwrap(), b"secret state");
        assert!(!std::fs::symlink_metadata(&target)
            .unwrap()
            .file_type()
            .is_symlink());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn channel_sync_scan_outside_lock_rejects_stale_session() {
        let (mut engine, _codes) = setup_engine();
        let scan = engine.begin_channel_sync().unwrap();
        let messages = scan.scan().unwrap();
        assert!(engine.finish_channel_sync(&scan, messages).unwrap());
        assert!(engine.stats(now_unix()).last_sync_unix.is_some());
        let scan = engine.begin_channel_sync().unwrap();
        let messages = scan.scan().unwrap();
        assert!(engine.finish_channel_sync(&scan, messages).unwrap());
        assert_eq!(
            engine
                .log
                .iter()
                .filter(|entry| entry.kind == LogKind::Sync)
                .count(),
            1
        );
        let scan = engine.begin_channel_sync().unwrap();
        let messages = scan.scan().unwrap();
        engine.lock();
        assert!(engine.finish_channel_sync(&scan, messages).is_err());
        assert!(!engine.is_unlocked());
    }

    #[test]
    fn commit_upload_rejects_stale_drive_identity() {
        let (mut engine, _codes) = setup_engine();
        let job = engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello stale", 100)
            .unwrap();
        let prepared = match engine.prepare_queue_step(100).unwrap() {
            QueueStep::CheckSpool(check) => {
                assert!(check.verify());
                match engine.finish_prepare(*check, true, 100).unwrap() {
                    QueueStep::Upload(prepared) => prepared,
                    _ => panic!("The Upload stage must come after spool verification"),
                }
            }
            _ => panic!("The spool verification stage must come during prepare"),
        };
        assert_eq!(prepared.job_id, job);
        engine.channel = Some(ChannelRef {
            id: prepared.channel_id + 1,
            title: "Other".into(),
        });
        if let Some(descriptor) = &mut engine.descriptor {
            descriptor.drive_id = [9; 16];
        }
        engine.dmk = Some(MasterKey([7; 32]));
        let _ = engine.commit_upload(&prepared, Ok(4242), 101).unwrap();
        assert!(
            engine.pending[&job].addresses.is_empty(),
            "An old address must not be set on another drive"
        );
        assert_ne!(
            engine.queue.job(job).unwrap().state,
            td_core::queue::JobState::Done
        );
        assert!(
            engine.index.files.is_empty(),
            "Finalize must not happen either"
        );
        let _ = engine
            .commit_upload(
                &prepared,
                Err(EngineError::Transport("old error".into())),
                102,
            )
            .unwrap();
        assert_eq!(engine.queue.job(job).unwrap().last_error, None);
        assert_eq!(engine.queue.job(job).unwrap().attempts, 0);
    }

    #[test]
    fn commit_upload_after_lock_same_drive_still_records() {
        let (mut engine, _codes) = setup_engine();
        let job = engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello lock", 100)
            .unwrap();
        let prepared = match engine.prepare_queue_step(100).unwrap() {
            QueueStep::CheckSpool(check) => {
                let verified = check.verify();
                match engine.finish_prepare(*check, verified, 100).unwrap() {
                    QueueStep::Upload(prepared) => prepared,
                    _ => panic!("The Upload stage must come"),
                }
            }
            _ => panic!("The spool verification stage must come"),
        };
        engine.lock();
        let _ = engine.commit_upload(&prepared, Ok(4242), 101).unwrap();
        assert_eq!(engine.pending[&job].addresses.len(), 1);
        assert!(engine.index.files.is_empty(), "No finalize while locked");
    }

    #[cfg(unix)]
    #[test]
    fn cache_download_does_not_follow_planted_symlink() {
        let (mut engine, _codes) = setup_engine();
        let dir =
            std::env::temp_dir().join(format!("td-cache-symlink-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        engine.cache_dir = Some(dir.clone());
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello cache", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let path = engine.download_to_cache(file_id, 200).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"original").unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&victim, &path).unwrap();
        let path = engine.download_to_cache(file_id, 201).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"original");
        assert_eq!(std::fs::read(&path).unwrap(), b"hello cache");
        assert!(!std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn descriptor_metadata_tamper_breaks_mac() {
        let (engine, _codes) = setup_engine();
        let descriptor = engine.descriptor.clone().unwrap();
        let dmk = engine.dmk.clone().unwrap();
        assert!(descriptor.verify_metadata(&dmk));
        assert!(descriptor.verify_dmk(&dmk));
        let mut tampered = descriptor.clone();
        tampered.generation = 999;
        assert!(!tampered.verify_metadata(&dmk));
        let mut tampered = descriptor.clone();
        tampered.recovery.entries[0].used = !tampered.recovery.entries[0].used;
        assert!(!tampered.verify_metadata(&dmk));
        let mut tampered = descriptor.clone();
        tampered.verifier = None;
        assert!(!tampered.verify_dmk(&dmk));
        assert!(!tampered.verify_metadata(&dmk));
        let decoded = VaultDescriptor::decode(&descriptor.encode()).unwrap();
        assert!(decoded.verify_metadata(&dmk));
    }

    #[test]
    fn journal_duplicate_rename_is_idempotent() {
        let (mut engine, _codes) = setup_engine();
        let folder = engine.create_folder(ROOT_FOLDER_ID, "Docs", 100).unwrap();
        engine.rename_folder(folder, "Papers", 101).unwrap();
        let mut index = engine.index.clone();
        let env = td_core::index::JournalEnvelope {
            sequence: 4,
            device_id: engine.device_id,
            timestamp_unix: 102,
            lamport: 4,
            record: JournalRecord::FolderRenamed {
                id: folder,
                name: "Papers".into(),
                base_revision: 1,
            },
        };
        index.apply_journal(&env).unwrap();
        assert_eq!(index.folders[&folder].name, "Papers");
    }

    #[test]
    fn restricted_device_does_not_post_snapshots() {
        let (mut engine, _codes) = setup_engine();
        let folder = engine.create_folder(ROOT_FOLDER_ID, "Photos", 100).unwrap();
        let snapshot_count = |engine: &Engine<FakeTransport>| {
            engine
                .transport()
                .messages
                .iter()
                .filter(|(_, _, caption, _)| caption == &format!("{RECORD_CAPTION_PREFIX}snapshot"))
                .count()
        };
        let before = snapshot_count(&engine);
        engine
            .devices
            .devices
            .get_mut(&engine.device_id)
            .unwrap()
            .allowed_folders = Some([folder].into_iter().collect());
        engine
            .enqueue_upload(folder, "a.bin", b"data", 101)
            .unwrap();
        engine.run_queue(101).unwrap();
        engine.post_snapshot_best_effort(102);
        assert_eq!(snapshot_count(&engine), before);
        engine
            .devices
            .devices
            .get_mut(&engine.device_id)
            .unwrap()
            .allowed_folders = None;
        engine.post_snapshot_best_effort(103);
        assert_eq!(snapshot_count(&engine), before + 1);
    }

    #[test]
    fn restricted_device_syncs_nested_subfolder() {
        let (mut engine, _codes) = setup_engine();
        let folder = engine.create_folder(ROOT_FOLDER_ID, "Photos", 100).unwrap();
        engine
            .devices
            .devices
            .get_mut(&engine.device_id)
            .unwrap()
            .allowed_folders = Some([folder].into_iter().collect());
        let base = std::env::temp_dir().join(format!("td-sync-restricted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let nested = base.join("2026").join("jan");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("a.txt"), b"nested").unwrap();
        let queued = engine.sync_folder_once(folder, &base, 101).unwrap();
        assert_eq!(queued, 1, "The subfolder file must be queued");
        engine.run_queue(102).unwrap();
        let file = engine
            .index
            .files
            .values()
            .find(|f| f.name == "a.txt")
            .unwrap();
        assert_ne!(file.folder, folder);
        assert!(engine.device_can_access_folder(&file.folder, 103));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn lock_persists_rotated_wrap_key_immediately() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-lock-wrap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.save_local_state(&dir).unwrap();
        let key_file = dir.join(SESSION_WRAP_KEY_FILE);
        let before = std::fs::read(&key_file).unwrap();
        engine.lock();
        let after = std::fs::read(&key_file).unwrap();
        assert_ne!(before, after);
        assert!(engine.session_wrap_key_persisted);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_hit_prunes_over_limit_cache() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-cache-hit-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.cache_dir = Some(dir.clone());
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello cache", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let path = engine.download_to_cache(file_id, 200).unwrap();
        engine.settings.cache_limit_mb = 0;
        let stale = dir.join(format!("{}-r1.bin", "a".repeat(32)));
        std::fs::write(&stale, b"stale").unwrap();
        assert_eq!(engine.download_to_cache(file_id, 201).unwrap(), path);
        assert!(stale.exists());
        assert_eq!(engine.download_to_cache(file_id, 300).unwrap(), path);
        assert!(!stale.exists(), "Pruning did not happen on the hit path");
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn older_missing_snapshot_does_not_block_writes() {
        let (mut engine, _codes) = setup_engine();
        engine.post_snapshot_best_effort(1_700_000_000);
        let channel_id = engine.channel.clone().unwrap().id;
        engine.transport().messages.insert(
            0,
            (
                channel_id,
                1,
                format!("{RECORD_CAPTION_PREFIX}snapshot"),
                Vec::new(),
            ),
        );
        engine.sync_from_channel().unwrap();
        assert!(
            !engine.index_incomplete,
            "Writing was disabled for an old missing snapshot: {:?}",
            engine.last_error
        );
        engine
            .create_folder(ROOT_FOLDER_ID, "StillWritable", 100)
            .unwrap();
    }

    #[test]
    fn trash_folder_cascades_in_one_atomic_batch() {
        let (mut engine, _codes) = setup_engine();
        let photos = engine.create_folder(ROOT_FOLDER_ID, "Photos", 100).unwrap();
        let child = engine.create_folder(photos, "Child", 101).unwrap();
        engine
            .enqueue_upload(child, "a.bin", b"child data", 102)
            .unwrap();
        engine
            .enqueue_upload(photos, "b.bin", b"parent data", 102)
            .unwrap();
        engine.run_queue(103).unwrap();
        let journals_before = engine
            .transport()
            .messages
            .iter()
            .filter(|(_, _, caption, _)| caption.ends_with("journal"))
            .count();
        engine.trash_folder(photos, 200).unwrap();
        assert!(engine.index.folders[&photos].trashed);
        assert!(engine.index.folders[&child].trashed);
        assert!(engine.index.files.values().all(|f| f.trashed));
        let journals_after = engine
            .transport()
            .messages
            .iter()
            .filter(|(_, _, caption, _)| caption.ends_with("journal"))
            .count();
        assert_eq!(journals_after, journals_before + 1);

        // A journal failure leaves the whole tree untouched.
        let docs = engine.create_folder(ROOT_FOLDER_ID, "Docs", 300).unwrap();
        let inner = engine.create_folder(docs, "Inner", 301).unwrap();
        engine
            .enqueue_upload(inner, "c.bin", b"inner data", 302)
            .unwrap();
        engine.run_queue(303).unwrap();
        engine.transport().fail_records = true;
        assert!(engine.trash_folder(docs, 400).is_err());
        engine.transport().fail_records = false;
        assert!(!engine.index.folders[&docs].trashed);
        assert!(!engine.index.folders[&inner].trashed);
        assert!(engine
            .index
            .files
            .values()
            .filter(|f| f.folder == inner)
            .all(|f| !f.trashed));
        engine.trash_folder(docs, 401).unwrap();
        assert!(engine.index.folders[&docs].trashed);
        assert!(engine.index.folders[&inner].trashed);
    }

    #[test]
    fn restore_from_trashed_parent_lands_at_root() {
        let (mut engine, _codes) = setup_engine();
        let photos = engine.create_folder(ROOT_FOLDER_ID, "Photos", 100).unwrap();
        engine
            .enqueue_upload(photos, "a.bin", b"photo data", 101)
            .unwrap();
        engine.run_queue(102).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        engine.trash_file(file_id, 200).unwrap();
        engine.trash_folder(photos, 201).unwrap();
        engine.restore_file(file_id, 202).unwrap();
        let file = &engine.index.files[&file_id];
        assert!(!file.trashed);
        assert_eq!(file.folder, ROOT_FOLDER_ID);

        let parent = engine.create_folder(ROOT_FOLDER_ID, "Parent", 300).unwrap();
        let child = engine.create_folder(parent, "Child", 301).unwrap();
        let _root_child = engine.create_folder(ROOT_FOLDER_ID, "Child", 302).unwrap();
        engine.trash_folder(child, 303).unwrap();
        engine.trash_folder(parent, 304).unwrap();
        engine.restore_folder(child, 305).unwrap();
        let restored = &engine.index.folders[&child];
        assert!(!restored.trashed);
        assert_eq!(restored.parent, Some(ROOT_FOLDER_ID));
        assert_eq!(restored.name, "Child (restored)");
    }

    #[test]
    fn rename_folder_case_only_and_sibling_collision() {
        let (mut engine, _codes) = setup_engine();
        let photos = engine.create_folder(ROOT_FOLDER_ID, "Photos", 100).unwrap();
        let videos = engine.create_folder(ROOT_FOLDER_ID, "Videos", 101).unwrap();
        engine.rename_folder(photos, "PHOTOS", 102).unwrap();
        assert_eq!(engine.index.folders[&photos].name, "PHOTOS");
        assert!(engine.rename_folder(photos, "videos", 103).is_err());
        assert!(engine.rename_folder(videos, "PHOTOS", 103).is_err());
        engine.rename_folder(videos, "VIDEOS", 104).unwrap();
        assert_eq!(engine.index.folders[&videos].name, "VIDEOS");
    }

    #[test]
    fn duplicate_pending_name_and_finalize_recheck() {
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"first data", 100)
            .unwrap();
        // Same folder+name (case-insensitive) already queued, even
        // though neither upload is in the index yet.
        assert!(matches!(
            engine.enqueue_upload(ROOT_FOLDER_ID, "A.BIN", b"second data", 101),
            Err(EngineError::AlreadyExists(_))
        ));
        engine.run_queue(102).unwrap();
        assert_eq!(engine.index.files.len(), 1);

        // Same content arriving from elsewhere while queued is
        // caught at finalize, and the staged upload is retained.
        let job = engine
            .enqueue_upload(ROOT_FOLDER_ID, "b.bin", b"shared data", 200)
            .unwrap();
        let mut other = engine.pending[&job].entry.clone();
        other.id = [7u8; 16];
        other.name = "other.bin".to_string();
        other.part_addresses = vec![(0, 999)];
        engine.index.files.insert(other.id, other);
        engine.run_queue(201).unwrap();
        assert_eq!(engine.index.files.len(), 2);
        assert!(engine.pending.contains_key(&job));
        assert_eq!(
            engine.queue.job(job).unwrap().state,
            td_core::queue::JobState::Failed
        );
    }

    #[test]
    fn same_content_replace_and_sync_repair_incomplete() {
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"repair me please", 100)
            .unwrap();
        engine.run_queue(101).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        // Complete same-content replace is still "unchanged".
        assert!(matches!(
            engine.enqueue_replace_upload(file_id, b"repair me please", 102),
            Err(EngineError::Unchanged(_))
        ));
        // Incomplete stored copy: same content must repair it.
        {
            let entry = engine.index.files.get_mut(&file_id).unwrap();
            entry.missing_parts = vec![0];
            entry.part_addresses.clear();
        }
        engine
            .enqueue_replace_upload(file_id, b"repair me please", 103)
            .unwrap();
        engine.run_queue(104).unwrap();
        assert!(entry_is_complete(&engine.index.files[&file_id]));

        // Sync also re-queues same-content files whose stored copy
        // is incomplete instead of skipping them as unchanged.
        {
            let entry = engine.index.files.get_mut(&file_id).unwrap();
            entry.missing_parts = vec![0];
            entry.part_addresses.clear();
        }
        let dir = std::env::temp_dir().join(format!("td-sync-repair-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.bin"), b"repair me please").unwrap();
        let queued = engine.sync_folder_once(ROOT_FOLDER_ID, &dir, 200).unwrap();
        assert_eq!(queued, 1);
        engine.run_queue(201).unwrap();
        assert!(entry_is_complete(&engine.index.files[&file_id]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn incomplete_versions_are_not_checkpointed_or_seeded() {
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"version one", 100)
            .unwrap();
        engine.run_queue(101).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        engine
            .enqueue_replace_upload(file_id, b"version two", 102)
            .unwrap();
        engine.run_queue(103).unwrap();
        assert_eq!(engine.versions.versions_of(&file_id).len(), 1);

        let entry = engine.index.files[&file_id].clone();
        let incomplete = FileVersion {
            file_id,
            revision: 50,
            manifest: entry.manifest.clone(),
            wrapped_file_key: entry.wrapped_file_key.clone(),
            part_addresses: Vec::new(),
            created_unix: 104,
            superseded_unix: 105,
            device_id: engine.device_id,
        };
        let mut dummy = entry.clone();
        dummy.revision = 50;
        dummy.part_addresses.clear();
        dummy.missing_parts = vec![0];
        engine
            .versions
            .record_current(&dummy, 104, 105, engine.device_id);
        let checkpoint = encode_checkpoint(
            &engine.devices,
            &engine.versions,
            &engine.index,
            &engine.pending_purges,
        );
        let seed = decode_checkpoint(&checkpoint).unwrap();
        assert!(seed.versions.iter().all(version_is_complete));
        assert!(seed.versions.iter().all(|v| v.revision != 50));
        assert_eq!(seed.versions.len(), 1);

        // A poisoned seed from an older checkpoint does not block
        // the version store either.
        let poisoned = CheckpointSeed {
            devices: engine.devices.clone(),
            versions: vec![incomplete],
            pending_purges: Default::default(),
        };
        let sim_index = engine.index.clone();
        engine.rebuild_versions_and_devices(&[], Some((poisoned, sim_index, 200)));
        assert!(engine.versions.versions_of(&file_id).is_empty());
    }

    #[test]
    fn snapshot_lost_response_is_verified_not_reused() {
        let (mut engine, _codes) = setup_engine();
        engine.create_folder(ROOT_FOLDER_ID, "Photos", 100).unwrap();
        let sequence_before = engine.snapshot_sequence;
        engine.transport().fail_snapshot_after_post = true;
        engine.post_snapshot(1_700_000_000).unwrap();
        assert_eq!(engine.snapshot_sequence, sequence_before + 1);
        engine.post_snapshot(1_700_000_100).unwrap();
        assert_eq!(engine.snapshot_sequence, sequence_before + 2);
        engine.sync_from_channel().unwrap();
        assert!(!engine.index_incomplete, "{:?}", engine.last_error);
    }

    #[test]
    fn session_restore_refreshes_ttl_when_half_spent() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-session-ttl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.save_local_state(&dir).unwrap();
        let channel = engine.channel.clone().unwrap();
        let descriptor = engine.descriptor.clone().unwrap();
        let wrap_key = MasterKey(**engine.session_wrap_key.as_ref().unwrap());
        let aad = format!(
            "td-session-v3:{}:{}:{}",
            channel.id,
            hex(&descriptor.drive_id),
            hex(&engine.device_id)
        );
        let mut plain = Vec::new();
        plain.extend_from_slice(&(now_unix() + 3600).to_be_bytes());
        plain.extend_from_slice(&engine.dmk.as_ref().unwrap().0);
        let (nonce, ct) = seal_with_master_key(&wrap_key, aad.as_bytes(), &plain).unwrap();
        let secret = format!(
            "v3:{}:{}:{}:{}:{}",
            channel.id,
            hex(&descriptor.drive_id),
            hex(&engine.device_id),
            hex(&nonce),
            hex(&ct)
        );
        let target = format!("drive-{}", hex(&descriptor.drive_id));
        let mut store = MemorySessionStore::default();
        store.save(&target, &secret).unwrap();
        let transport = engine.transport_handle();
        let mut fresh = Engine::with_transport_handle(transport, Settings::default())
            .with_test_params()
            .with_session_store(Box::new(store));
        fresh.session_wrap_key = engine.session_wrap_key.clone();
        fresh.session_wrap_key_persisted = true;
        fresh.device_id = engine.device_id;
        fresh.choose_existing_channel(channel).unwrap();
        assert!(fresh.restore_session().unwrap());
        let refreshed = fresh.session_store.load(&target).unwrap().unwrap();
        assert_ne!(refreshed, secret);
        let parts: Vec<&str> = refreshed.split(':').collect();
        let nonce: [u8; 24] = unhex_vec(parts[4]).unwrap().try_into().unwrap();
        let ct = unhex_vec(parts[5]).unwrap();
        let plain = open_with_master_key(&wrap_key, aad.as_bytes(), &nonce, &ct).unwrap();
        let expiry = i64::from_be_bytes(plain[..8].try_into().unwrap());
        assert!(expiry > now_unix() + SESSION_TTL_SECS / 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remember_known_head_does_not_promote_observed_fork() {
        let (mut engine, _codes) = setup_engine();
        let drive_id = engine.descriptor.as_ref().unwrap().drive_id;
        engine.known_snapshot_sequence = 5;
        engine.known_snapshot_hash = [5u8; 32];
        engine.snapshot_sequence = 9;
        engine.snapshot_hash = [9u8; 32];
        engine.remember_known_head();
        let head = engine.known_heads[&drive_id];
        assert_eq!(head.snapshot_sequence, 5);
        assert_eq!(head.snapshot_hash, [5u8; 32]);
        engine.known_snapshot_sequence = 0;
        engine.known_snapshot_hash = [0u8; 32];
        engine.remember_known_head();
        let head = engine.known_heads[&drive_id];
        assert_eq!(head.snapshot_sequence, 5);
        assert_eq!(head.snapshot_hash, [5u8; 32]);
    }

    #[test]
    fn truncated_snapshot_scan_does_not_promote_chosen_snapshot() {
        let (mut engine, _codes) = setup_engine();
        let channel_id = engine.channel.clone().unwrap().id;
        let descriptor = engine.descriptor.clone().unwrap();
        let dmk = engine.dmk.clone().unwrap();
        let checkpoint = encode_checkpoint(
            &engine.devices,
            &engine.versions,
            &engine.index,
            &engine.pending_purges,
        );
        let known_before = engine.known_snapshot_sequence;
        let (_meta, blob) = make_snapshot_with_checkpoint(
            &engine.index,
            descriptor.drive_id,
            &dmk,
            known_before + 1,
            engine.snapshot_hash,
            200,
            &descriptor.encode(),
            &checkpoint,
        )
        .unwrap();
        engine
            .transport()
            .post_record(channel_id, "snapshot", &blob)
            .unwrap();
        engine
            .transport()
            .post_record(channel_id, "truncated-snapshot", b"")
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(engine.restrictions_unknown);
        assert!(engine.index_incomplete);
        assert_eq!(engine.snapshot_sequence, known_before + 1);
        assert_eq!(engine.known_snapshot_sequence, known_before);
        // Not permanent read-only: the creator repair path is open.
        assert!(engine.journal_gap_pending());
        // A second load (restart) must not clear itself by
        // matching a head promoted from the truncated scan.
        engine.sync_from_channel().unwrap();
        assert!(engine.index_incomplete);
        assert_eq!(engine.known_snapshot_sequence, known_before);
        engine.accept_journal_gap_and_repair(201).unwrap();
        assert!(!engine.index_incomplete, "{:?}", engine.last_error);
        assert!(!engine.restrictions_unknown);
        engine.sync_from_channel().unwrap();
        assert!(!engine.index_incomplete, "{:?}", engine.last_error);
    }

    #[test]
    fn journal_repair_anchors_snapshot_before_deleting_journals_when_restricted() {
        let (mut engine, _codes) = setup_engine();
        let channel_id = engine.channel.clone().unwrap().id;
        let mut corrupted = b"TDJRNL03".to_vec();
        corrupted.extend_from_slice(&[7u8; 64]);
        engine
            .transport()
            .post_record(channel_id, "journal", &corrupted)
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(engine.journal_gap_pending());
        let self_id = engine.device_id;
        engine.devices.devices.get_mut(&self_id).unwrap().read_only = true;
        engine.restrictions_unknown = true;
        let count_snapshots = |engine: &Engine<FakeTransport>| {
            engine
                .transport()
                .messages
                .iter()
                .filter(|(_, _, caption, _)| caption == &format!("{RECORD_CAPTION_PREFIX}snapshot"))
                .count()
        };
        let snapshots_before = count_snapshots(&engine);
        engine.accept_journal_gap_and_repair(101).unwrap();
        assert_eq!(count_snapshots(&engine), snapshots_before + 1);
        assert!(!engine
            .transport()
            .messages
            .iter()
            .any(|(_, _, _, bytes)| bytes == &corrupted));
        assert!(!engine.index_incomplete, "{:?}", engine.last_error);
        assert!(engine.devices.devices[&self_id].read_only);
        engine.sync_from_channel().unwrap();
        assert!(!engine.index_incomplete, "{:?}", engine.last_error);
        assert!(engine.devices.devices[&self_id].read_only);
    }

    #[test]
    fn empty_checkpoint_snapshot_fails_closed_and_repairs() {
        let (mut engine, _codes) = setup_engine();
        let channel_id = engine.channel.clone().unwrap().id;
        let descriptor = engine.descriptor.clone().unwrap();
        let dmk = engine.dmk.clone().unwrap();
        let self_id = engine.device_id;
        engine.devices.devices.get_mut(&self_id).unwrap().read_only = true;
        let (_meta, blob) = make_snapshot_with_checkpoint(
            &engine.index,
            descriptor.drive_id,
            &dmk,
            engine.snapshot_sequence + 1,
            engine.snapshot_hash,
            200,
            &descriptor.encode(),
            &[],
        )
        .unwrap();
        engine
            .transport()
            .post_record(channel_id, "snapshot", &blob)
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(engine.restrictions_unknown);
        assert!(engine.index_incomplete);
        assert!(
            engine.devices.devices[&self_id].read_only,
            "The empty checkpoint wiped the local restriction"
        );
        assert!(engine.journal_gap_pending());
        engine.accept_journal_gap_and_repair(201).unwrap();
        assert!(!engine.index_incomplete, "{:?}", engine.last_error);
        assert!(engine.devices.devices[&self_id].read_only);
        engine.sync_from_channel().unwrap();
        assert!(!engine.index_incomplete, "{:?}", engine.last_error);
        assert!(engine.devices.devices[&self_id].read_only);
    }

    #[test]
    fn journal_repair_delete_failure_restores_restrictions_state() {
        let (mut engine, _codes) = setup_engine();
        let channel_id = engine.channel.clone().unwrap().id;
        let mut corrupted = b"TDJRNL03".to_vec();
        corrupted.extend_from_slice(&[7u8; 64]);
        engine
            .transport()
            .post_record(channel_id, "journal", &corrupted)
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(engine.journal_gap_pending());
        engine.restrictions_unknown = true;
        engine.transport().fail_deletes = true;
        assert!(engine.accept_journal_gap_and_repair(101).is_err());
        assert!(
            engine.restrictions_unknown,
            "Failed repair cleared unknown restrictions"
        );
        assert!(engine.journal_gap_pending());
        assert!(!engine.journal_repair_delete_ids.is_empty());
        engine.transport().fail_deletes = false;
        engine.accept_journal_gap_and_repair(102).unwrap();
        assert!(!engine.index_incomplete, "{:?}", engine.last_error);
    }

    #[test]
    fn repair_anchor_save_failure_locks_again() {
        let (mut engine, _codes) = setup_engine();
        let dir =
            std::env::temp_dir().join(format!("td-repair-anchor-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::write(&dir, b"not a directory").unwrap();
        engine.state_dir = Some(dir.clone());
        engine.known_head_unreadable = true;
        assert!(engine
            .repair_known_head_anchor("river lantern mango bridge cloud")
            .is_err());
        assert!(
            !engine.is_unlocked(),
            "Failed anchor repair left the drive unlocked"
        );
        assert!(engine.known_head_unreadable);
        assert!(engine.restrictions_unknown);
        let _ = std::fs::remove_file(&dir);
    }

    #[test]
    fn device_control_self_block_locks_even_if_anchor_fails() {
        let (mut engine, _codes) = setup_engine();
        {
            let mut other = engine.devices.devices[&engine.device_id].clone();
            other.id = [7u8; 16];
            engine.devices.devices.insert(other.id, other);
        }
        engine.selected_device = Some(engine.device_id);
        engine.descriptor.as_mut().unwrap().generation = td_core::index::MAX_REVISION;
        assert!(engine.device_control("block").is_err());
        assert!(
            !engine.is_unlocked(),
            "Self-block left the session unlocked when anchoring failed"
        );
    }

    #[test]
    fn known_superseded_descriptor_does_not_hide_recreated_vault() {
        let (mut engine, _codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let mut superseded = engine.descriptor.clone().unwrap();
        superseded.drive_id = [9u8; 16];
        superseded.generation = 99;
        engine.known_heads.insert([9u8; 16], KnownHead::default());
        engine
            .transport()
            .post_record(channel.id, "descriptor", &superseded.encode())
            .unwrap();
        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        fresh.known_heads.insert([9u8; 16], KnownHead::default());
        login_test_engine(&mut fresh);
        assert!(fresh.choose_existing_channel(channel).unwrap());
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        assert!(fresh.is_unlocked());
        assert_ne!(
            fresh.descriptor.as_ref().unwrap().drive_id,
            [9u8; 16],
            "The superseded descriptor hid the real vault"
        );
    }

    #[test]
    fn repeated_failed_unlocks_are_throttled() {
        let (engine, _codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh = fresh_engine(transport, channel);
        for _ in 0..5 {
            assert!(fresh.unlock("wrong passphrase here now").is_err());
        }
        let err = fresh
            .unlock("river lantern mango bridge cloud")
            .unwrap_err()
            .to_string();
        assert!(err.contains("Too many failed unlock attempts"), "{err}");
        fresh.unlock_not_before_unix = 0;
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        assert_eq!(fresh.unlock_failures, 0);
    }

    #[test]
    fn device_anchor_does_not_snapshot_unknown_restrictions() {
        let (mut engine, _codes) = setup_engine();
        {
            let mut other = engine.devices.devices[&engine.device_id].clone();
            other.id = [7u8; 16];
            engine.devices.devices.insert(other.id, other);
        }
        engine.selected_device = Some(engine.device_id);
        let generation_before = engine.descriptor.as_ref().unwrap().generation;
        let snapshots_before = engine
            .transport()
            .messages
            .iter()
            .filter(|(_, _, caption, _)| caption == &format!("{RECORD_CAPTION_PREFIX}snapshot"))
            .count();
        engine.restrictions_unknown = true;
        engine.device_control("read-only-on").unwrap();
        let self_id = engine.device_id;
        assert!(engine.devices.devices[&self_id].read_only);
        assert!(engine.descriptor.as_ref().unwrap().generation > generation_before);
        assert_eq!(
            engine
                .transport()
                .messages
                .iter()
                .filter(|(_, _, caption, _)| {
                    caption == &format!("{RECORD_CAPTION_PREFIX}snapshot")
                })
                .count(),
            snapshots_before,
            "anchor snapshot cemented an unknown registry"
        );
        engine.sync_from_channel().unwrap();
        assert!(engine.restrictions_unknown);
        assert!(engine.index_incomplete);
        assert!(engine.devices.devices[&self_id].read_only);
    }

    #[test]
    fn choose_existing_channel_locks_drive_and_resets_on_drive_switch() {
        let (mut engine, _codes) = setup_engine();
        let folder = engine.create_folder(ROOT_FOLDER_ID, "Docs", 100).unwrap();
        let channel = engine.channel.clone().unwrap();
        let generation_before = engine.lock_generation;
        assert!(engine.choose_existing_channel(channel.clone()).unwrap());
        assert!(!engine.is_unlocked());
        assert!(engine.dmk.is_none());
        assert!(engine.passphrase_memory.is_none());
        assert_ne!(engine.lock_generation, generation_before);
        assert_eq!(engine.state, SetupState::NeedsPassphrase { existing: true });
        assert!(engine.index.folders.contains_key(&folder));
        engine.unlock("river lantern mango bridge cloud").unwrap();
        assert!(engine.index.folders.contains_key(&folder));

        let drive_id = engine.descriptor.as_ref().unwrap().drive_id;
        engine.descriptor.as_mut().unwrap().drive_id = [9u8; 16];
        assert!(engine.choose_existing_channel(channel).unwrap());
        assert!(!engine.is_unlocked());
        assert_eq!(engine.descriptor.as_ref().unwrap().drive_id, drive_id);
        assert!(!engine.index.folders.contains_key(&folder));
    }

    #[test]
    fn cleanup_orphan_spool_removes_orphan_dirs_keeps_live() {
        let (mut engine, _codes) = setup_engine();
        let job = engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello", 100)
            .unwrap();
        let live = engine.pending[&job].spool_dir.clone();
        assert!(live.is_dir());
        let root = engine.spool_root();
        let orphan = root.join("orphan-test");
        std::fs::create_dir_all(&orphan).unwrap();
        std::fs::write(orphan.join("part-0.bin"), b"orphan").unwrap();
        let loose = root.join("loose.bin");
        std::fs::write(&loose, b"loose").unwrap();
        engine.cleanup_orphan_spool();
        assert!(!orphan.exists(), "orphan spool dir leaked");
        assert!(!loose.exists());
        assert!(live.is_dir(), "live spool dir was removed");
        engine.cancel_upload(job);
    }
}
