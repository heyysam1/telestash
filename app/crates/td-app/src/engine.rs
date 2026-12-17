//! App engine: UI, td-core আর Telegram transport এর জোড়া।
//!
//! UI শুধু এই engine কে ডাকে, engine অবস্থা রাখে (setup ধাপ, lock,
//! index, queue, log, settings) আর আসল কাজ core দিয়ে করে channel এ
//! পাঠায় transport দিয়ে। Transport sync trait, আসল grammers adapter
//! async বলে তার wrapper ভিতরে block_on করে, test এ নকল transport
//! একই trait মেনে চলে, তাই setup থেকে upload পর্যন্ত পুরো পথ
//! আসল account ছাড়াই পরীক্ষা হয়।
//!
//! Dummy data নেই: data না থাকলে হিসাব শূন্য, তালিকা খালি।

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
/// Keyring session এর মেয়াদ: এর পর passphrase লাগবে।
const SESSION_TTL_SECS: i64 = 30 * 24 * 3600;
/// Session wrap key এর file, state folder এ। Keyring এ মোড়ানো
/// DMK, এখানে মোড়কের চাবি: একটা জায়গা ফাঁস হলে DMK মেলে না।
const SESSION_WRAP_KEY_FILE: &str = "session-wrap-key.bin";
const DESCRIPTOR_MAGIC: &[u8; 8] = b"TDVAULT1";
/// ওই timestamp এ system local timezone এর UTC offset সেকেন্ডে।
/// স্থির কোনো শহরের offset নয়: DST বদল আর ভ্রমণে মাস/দিনের
/// সীমানা ব্যবহারকারীর আসল local সময় অনুযায়ী হবে। Local
/// timezone পড়া না গেলে UTC (0), ভুল শহর ধরে নেওয়া নয়।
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
    // ধরন জানা error: mount backend এগুলো দেখে VfsError ঠিক
    // করে, লেখার ভিতরে substring খুঁজে নয় (লেখা বদলালেই
    // ভুল ধরন হয়ে যেত)।
    #[error("{0}")]
    AlreadyExists(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    InvalidName(String),
    #[error("{0}")]
    Locked(String),
    /// একই content আগেই আছে/queue তে আছে।
    #[error("{0}")]
    Duplicate(String),
    /// Replace এ content হুবহু আগেরটাই: ওঠার কিছু নেই,
    /// staged ফেলে দেওয়া নিরাপদ। Duplicate থেকে আলাদা,
    /// ওখানে staged ফেললে সম্পাদনা/নতুন নাম হারাত।
    #[error("{0}")]
    Unchanged(String),
}

pub type Result<T> = std::result::Result<T, EngineError>;

/// Auto sync এর একবারের lookup map: প্রতি file এ পুরো index
/// ঘাঁটলে বড় folder এ খরচ বর্গহারে বাড়ত (n file × n entry,
/// প্রতিবার নাম folding সহ)। Sync শুরুর আগে একবার map
/// বানিয়ে তারপর প্রতি lookup ধ্রুবক সময়ে।
type SyncFileLookup = HashMap<(FolderId, String), (FileId, [u8; 32], u64)>;
type SyncNameLookup = std::collections::HashSet<(FolderId, String)>;
type SyncFolderLookup = HashMap<(FolderId, String), FolderId>;

fn state_err(msg: &str) -> EngineError {
    EngineError::State(msg.to_string())
}

/// File এর BLAKE3 hash আর মাপ, টুকরো করে পড়ে।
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

/// Symlink না ধরে regular file খোলা (L2 autosync race):
/// enumeration এর পর file বদলে symlink/junction বসালে
/// বাইরের file এর content sync নামে উঠে যেত। খোলা
/// handle টাই পরে hash/encrypt এ ব্যবহার হয়, path আবার
/// খোলা নয়, তাই মাঝের বদল কাজে আসে না। FIFO/device
/// ও বাতিল: খুলতে গিয়ে আটকে থাকা বা অনন্ত পড়া নয়।
fn open_regular_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // মান platform ভেদে আলাদা (Linux/macOS/BSD), তাই
        // হাতে লেখা সংখ্যা নয়, libc র নিজের constant।
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: junction/symlink
        // নিজেই খুলবে, লক্ষ্য নয়; নিচে reparse যাচাইয়ে বাতিল।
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
                "symlink/junction sync হয় না",
            ));
        }
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "এটা regular file নয়",
        ));
    }
    #[cfg(unix)]
    {
        // O_NONBLOCK শুধু FIFO/device খুলতে গিয়ে আটকে
        // না থাকার জন্য; regular file নিশ্চিত হলে caller
        // এর blocking read semantics ফেরত দেওয়া।
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(file)
}

/// Sync traversal এর খোলা folder handle: root একবার খুলে
/// তারপর প্রতিটা subfolder/file ওই handle এর সাপেক্ষে
/// (openat / NtCreateFile RootDirectory) খোলা হয়, পুরো
/// path ধরে নয়। Enumeration এর পর মাঝের কোনো parent
/// বদলে symlink/junction বসালেও খোলা handle টা আসল
/// folder এই থাকে, বাইরের content sync নামে উঠতে পারে
/// না। শুধু শেষ component এ O_NOFOLLOW দিলে parent
/// বদলের race ধরা পড়ত না।
struct SyncDir {
    #[cfg(any(unix, windows))]
    handle: std::fs::File,
    /// Windows এ নামের তালিকা path দিয়ে পড়া হয় (handle
    /// দিয়ে enumeration এর বদলে); নাম শুধু প্রার্থী, আসল
    /// খোলা সবসময় handle-সাপেক্ষে, তাই তালিকা বাইরের
    /// folder এর হলেও বাইরের file খুলবে না, ভিতরে ওই
    /// নাম না থাকলে error। অন্য platform এ এটাই পথ।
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
    /// Root ব্যবহারকারীর বাছা folder: symlink হলেও চলবে,
    /// খোলার পর handle টাই পরিচয়, পরে path বদলালে
    /// sync আগের folder এই থাকে।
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
                    "sync folder টা folder নয়",
                ));
            }
            Ok(Self { handle })
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            // FILE_FLAG_BACKUP_SEMANTICS: folder handle খুলতে
            // লাগে। OPEN_REPARSE_POINT নেই: root junction
            // হলে লক্ষ্য folder টাই খুলবে, বাছাই ব্যবহারকারীর।
            let handle = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(0x0200_0000)
                .open(path)?;
            if !handle.metadata()?.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "sync folder টা folder নয়",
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
                    "sync folder টা folder নয়",
                ));
            }
            Ok(Self {
                path: path.to_path_buf(),
            })
        }
    }

    /// ভিতরের নামগুলো (নাম, folder কিনা), symlink আর
    /// অন্য ধরন বাদ, সাজানো ক্রমে।
    fn entries(&self) -> std::io::Result<Vec<(std::ffi::OsString, bool)>> {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            use std::os::unix::io::AsRawFd as _;
            // fdopendir handle এর মালিকানা নেয়, তাই dup করে
            // আলাদা fd: আসল handle টা openat এর জন্য থাকে।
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
                // readdir শেষে null দেয়, error হলেও null:
                // errno আগে 0 করে তবেই আলাদা করা যায়।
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
                    // কিছু filesystem ধরন দেয় না: handle-
                    // সাপেক্ষে lstat করে জানা, symlink বাদ।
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
                    // Symlink সহ বাকি সব বাদ।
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

    /// Subfolder খোলা, symlink/junction ধরে নয়: মাঝে
    /// বদলে গেলে error, বাইরে যাওয়া নয়।
    fn open_child(&self, name: &std::ffi::OsStr) -> std::io::Result<Self> {
        if !sync_name_ok(name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "subfolder এর নাম ঠিক নয়",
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
                    "subfolder বদলে গেছে",
                ));
            }
            Ok(Self { path })
        }
    }

    /// File খোলা handle-সাপেক্ষে, symlink ধরে নয়।
    /// খোলা handle টাই hash/encrypt এ যায়।
    fn open_file(&self, name: &std::ffi::OsStr) -> std::io::Result<std::fs::File> {
        if !sync_name_ok(name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "file এর নাম ঠিক নয়",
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
        let cname = std::ffi::CString::new(name.as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "নামে NUL আছে"))?;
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
                "sync entry বদলে গেছে",
            ));
        }
        Ok(file)
    }

    /// Windows: NtCreateFile, RootDirectory এই folder এর
    /// handle, OBJ_DONT_REPARSE দিয়ে কোনো component ই
    /// symlink/junction ধরে বাইরে যাবে না।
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
        let byte_len = u16::try_from(wide.len().saturating_mul(2))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "নাম অনেক লম্বা"))?;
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
        // FILE_SHARE_READ | WRITE | DELETE: খোলা থাকলেও
        // অন্য app file টা বদলাতে/মুছতে পারবে, sync আটকাবে না।
        let share_access = 0x1 | 0x2 | 0x4;
        // FILE_OPEN, FILE_DIRECTORY_FILE বা
        // FILE_NON_DIRECTORY_FILE, সাথে synchronous IO।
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
        // FILE_ATTRIBUTE_REPARSE_POINT থাকলে বাতিল, যদিও
        // OBJ_DONT_REPARSE আগেই আটকানোর কথা।
        if meta.file_attributes() & 0x400 != 0 || dir != meta.is_dir() || (!dir && !meta.is_file())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "sync entry বদলে গেছে",
            ));
        }
        Ok(file)
    }
}

/// Stack এ অপেক্ষমাণ subfolder: handle এখনই খোলা নয়,
/// parent handle আর নাম ধরে রাখা, পালা এলে খুলবে।
/// সব sibling একসাথে খুলে রাখলে চওড়া গাছে fd সীমা
/// পেরিয়ে sync বাদ পড়ত; এভাবে খোলা handle গভীরতার
/// সমানই থাকে। Parent handle Arc বলে বদলের race ও
/// আগের মতোই আটকায়।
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

/// খোলা handle এর নির্দিষ্ট জায়গা থেকে পড়া, handle এর
/// নিজের offset না নাড়িয়ে। try_clone করা handle আসলটার
/// offset ভাগ করে: seek+read দিয়ে hash করলে একই
/// PreparedEnqueue থেকে সমান্তরাল hash/encrypt একে
/// অন্যের জায়গা সরিয়ে ভুল hash বা আধা content দিত।
/// Positional read (pread/seek_read) সেই ভাগাভাগিই করে না।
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

/// খোলা handle থেকে hash, positional পড়ে (offset অক্ষত)।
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

/// একবার hash মিলিয়ে দেখা cache file এর চিহ্ন। Mount read
/// প্রতি chunk এ `download_to_cache` ডাকে; প্রতিবার পুরো file
/// আবার hash করলে বড় file পড়া O(n²) হয়ে যেত (F01)। তাই
/// যাচাই করা file টা হুবহু একই আছে কিনা শুধু stat চিহ্নে
/// (মাপ, mtime, ctime/change-time, creation time,
/// inode/file-index) দেখা হয়, বদলালেই আবার পুরো hash।
/// শুধু মাপ+mtime যথেষ্ট নয়: একই মাপে content বদলে mtime
/// আগেরটায় ফিরিয়ে বসানো যায়। ctime/change-time ব্যবহারকারী
/// ফিরিয়ে বসাতে পারে না, লেখা বা mtime বসানো দুটোতেই সেটা
/// এগিয়ে যায়, তাই ওই কারসাজিও চিহ্ন বদলে ধরা পড়ে।
/// চিহ্নের কোনো অংশ পড়া না গেলে memo hit নয়, সরাসরি পুরো
/// hash যাচাই (fail-closed)। Lock এ cache মোছার সাথে এই
/// হিসাবও মুছে যায়, unlock এর পর প্রথম পড়ায় আবার পুরো
/// hash হয়।
#[derive(Clone, Copy, PartialEq, Eq)]
struct VerifiedCacheFile {
    len: u64,
    modified: Option<std::time::SystemTime>,
    /// Unix ctime / Windows ChangeTime, nanosecond বা
    /// 100ns এককে হুবহু মান। 0 মানে জানা যায়নি।
    changed: i128,
    /// Creation/birth time, একই এককে। 0 মানে জানা যায়নি,
    /// তখন শুধু এই অংশটা তুলনায় ধরা হয় না।
    created: i128,
    identity: u128,
    hash: [u8; 32],
}

impl VerifiedCacheFile {
    /// দুটো stat চিহ্ন একই অপরিবর্তিত file এর কিনা। Hash
    /// এখানে তুলনা হয় না, সেটা caller manifest এর সাথে
    /// মেলায়। Identity বা changed জানা না থাকলে (0) মিল
    /// ধরা হয় না: দুর্বল চিহ্নে ভরসা করে hash বাদ নয়।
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
        // std এর volume_serial_number/file_index unstable
        // (windows_by_handle), stable build এ চলবে না। একই
        // তথ্য GetFileInformationByHandle দিয়ে: volume
        // serial আর file index মিলে file এর পরিচয়।
        // ChangeTime/CreationTime GetFileInformationByHandleEx
        // (FileBasicInfo) দিয়ে। পড়া না গেলে 0, আর তখন
        // same_stamp মিল ধরবে না, পুরো hash যাচাই হবে।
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

/// Folder entry fsync (Unix): file বানানো/মোছা/rename এর
/// পর না করলে power loss এ entry টাই ফিরে আসতে বা হারাতে
/// পারে, file এর নিজের fsync যথেষ্ট নয়। Windows এ folder
/// handle এভাবে খোলা যায় না, NTFS journal এর ওপর ভরসা।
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

/// File লেখা atomic ভাবে: পাশে অস্থায়ী file এ লিখে rename।
/// মাঝপথে PC বন্ধ হলে আগের ভালো file টাই থাকে, অর্ধেক লেখা
/// queue/settings/pending দিয়ে app আটকায় না।
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    // State file গুলোতে device/drive পরিচয়, queue আর sealed
    // pending থাকে। Default umask/inherited ACL দিয়ে tmp
    // বানিয়ে rename করলে আগের private অধিকারও নেমে যেত
    // আর অন্য local user metadata পড়তে পারত। তাই সব
    // atomic state write জন্ম থেকেই private।
    write_atomic_inner(path, bytes)
}

/// File পড়া সীমা মেনে, কারণ আলাদা করে: না থাকলে
/// Ok(None), সীমার বেশি বা পড়ার ভুল হলে Err। দুটোকে
/// এক None বানালে নষ্ট/বসানো বিশাল queue.bin চুপচাপ
/// খালি queue হয়ে যেত, সতর্কতাই থাকত না। Symlink
/// অনুসরণ নয়: state file অন্য জায়গা থেকে আসবে না।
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
            "state file সীমার চেয়ে বড়",
        ));
    }
    Ok(Some(bytes))
}

/// State text file এর মাপের সীমা: settings/commit ছোট,
/// snapshot-head/devices এ অনেক সারি থাকতে পারে তবু
/// সীমিত। সীমা ছাড়া পড়লে বসানো বিশাল file পুরোটা
/// memory তে উঠে startup আটকে দিত, symlink হলে অন্য
/// জায়গার file state হিসেবে বিশ্বাস হতো।
const MAX_SETTINGS_FILE_BYTES: u64 = 64 * 1024;
const MAX_STATE_COMMIT_BYTES: u64 = 64 * 1024;
const MAX_SNAPSHOT_HEAD_BYTES: u64 = 1024 * 1024;
const MAX_DEVICES_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Pending sealed blob queue এর মতোই বড় হতে পারে
/// (অনেক job, প্রতিটার part তালিকা), queue এর সীমাই
/// এখানেও: তার বেশি মানে নষ্ট/বসানো file।
const MAX_PENDING_FILE_BYTES: u64 = td_core::queue::MAX_QUEUE_FILE_BYTES;

fn read_capped_text(path: &Path, cap: u64) -> Option<String> {
    let bytes = read_capped(path, cap).ok()??;
    String::from_utf8(bytes).ok()
}

/// লেখা নির্দিষ্ট মাপে আটকানো: সীমা পেরোনো chunk পুরোটাই
/// বাতিল, আংশিক লিখে disk ভরানো নয়। Download এ part এর
/// প্রত্যাশিত মাপই সীমা: বদলানো/ভুয়া বড় document এলে
/// মাপ মেলানোর আগেই পুরোটা temp file এ নামবে না।
struct CappedWriter<W: std::io::Write> {
    inner: W,
    remaining: u64,
}

impl<W: std::io::Write> std::io::Write for CappedWriter<W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.len() as u64 > self.remaining {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "download part প্রত্যাশিত মাপের চেয়ে বড়",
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

/// File এর BLAKE3 hash টুকরো করে পড়ে: state commit যাচাইয়ে
/// pending.bin/queue.bin যত বড়ই হোক পুরোটা memory তে নয়।
fn hash_file_hex(path: &Path) -> Option<String> {
    // Symlink অনুসরণ নয়: commit hash অন্য জায়গার file
    // এর হলে অর্ধেক-লেখা যাচাইই অর্থহীন হয়ে যেত। সবচেয়ে
    // বড় বৈধ state file এর সীমার বেশি হলে hash ই নয়:
    // বসানো বিশাল file পড়তে পড়তে startup আটকাবে না,
    // commit যাচাইয়ে mismatch হিসেবেই ধরা পড়বে।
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

/// SID লেখার কড়া আকার যাচাই: `S-1-<authority>(-<sub>)+`,
/// সব অংশ সংখ্যা, সীমার ভিতরে। SDDL এ বসানোর আগে শুধু
/// `S-` prefix দেখলে ভেজাল লেখা DACL এর গঠনই বদলে
/// দিতে পারত, তাই pipe/ACL এর সব জায়গায় এটাই যাচাই।
#[cfg_attr(not(windows), allow(dead_code))]
#[cfg(any(windows, test))]
pub(crate) fn is_valid_sid_string(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    // Revision, authority, অন্তত একটা subauthority; Windows
    // SID এ subauthority সর্বোচ্চ 15টা।
    if parts.len() < 3 || parts.len() > 17 {
        return false;
    }
    let number = |part: &str, max: u64| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
            && part.parse::<u64>().is_ok_and(|value| value <= max)
    };
    parts[0] == "1"
        && number(parts[1], (1 << 48) - 1)
        && parts[2..].iter().all(|part| number(part, u32::MAX as u64))
}

/// চলমান user এর SID লেখা আকারে। OW (owner) ব্যবহার নয়:
/// folder/file elevated অবস্থায় তৈরি হলে owner হয়
/// Administrators, তখন OW DACL আসল user কেই বের করে দিত।
/// telegram.rs এর session ACL ও এই একই পদ্ধতি ব্যবহার করে।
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

/// Windows: গোপন tmp file তৈরি এক ধাপে protected DACL সহ
/// (শুধু SYSTEM আর চলমান user)। আগে file বানিয়ে পরে
/// SetFileSecurity দিলে মাঝের ফাঁকে উত্তরাধিকার পাওয়া
/// ACL ধরে অন্য user handle খুলে রাখতে পারত, DACL বদলের
/// পরও ওই handle দিয়ে গোপন bytes পড়া যেত (access যাচাই
/// open এর সময়ই হয়)। CreateFileW এর security descriptor
/// দিলে file জন্ম থেকেই আটকানো, ফাঁকটাই নেই। CREATE_NEW:
/// আগে থেকে থাকা tmp/symlink বিশ্বাস নয়।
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
    // D:P = protected DACL, SY = LocalSystem, আর চলমান
    // user এর নিজের SID (OW নয়: elevated তৈরি হলে owner
    // Administrators হয়ে আসল user বের হয়ে যেত)। SID না
    // পেলে OW তে ফেরা নয়, fail-closed।
    let sid = current_user_sid_string().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "current user SID পাওয়া যায়নি",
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
        // Share শুধু DELETE: অন্য কেউ পড়া/লেখার জন্য
        // খুলতে পারবে না (DACL ও শুধু SYSTEM+নিজের user),
        // কিন্তু handle খোলা থাকা অবস্থায় নিজের user এর
        // delete/rename আটকাবে না। Share 0 হলে staged
        // handle ধরে রাখা অবস্থায় clear/remove OS error 32
        // (file in use) দিয়ে ব্যর্থ হতো। Delete অধিকার
        // DACL দিয়েই যাচাই হয়, share mode অধিকার দেয় না।
        let handle = CreateFileW(
            wide.as_ptr(),
            // Read ও: download spool এর handle দিয়েই পরে
            // positional পড়া হয়, path আবার খোলা নয়।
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

/// গোপন file CREATE_NEW দিয়ে জন্ম থেকেই আটকানো অধিকারে:
/// Windows এ protected DACL (SYSTEM + চলমান user), Unix এ
/// 0600। খোলা handle ফেরে, যাতে caller path আবার না খুলে
/// ওই handle দিয়েই লিখতে পারে (path বদলে symlink বসানো
/// বা copy তে permission বদলে যাওয়ার ফাঁক নেই)।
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

/// গোপন folder: symlink হলে চলবে না, Unix এ 0700।
/// Spool/cache folder default অধিকারে বানালে অন্য local
/// user ভিতরের encrypted part এর নাম/মাপ, এমনকি cache
/// plaintext এর নাম পর্যন্ত দেখতে পেত, আর symlink বসিয়ে
/// লেখা অন্য জায়গায় টানতে পারত।
fn ensure_private_dir(path: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(state_err("গোপন folder টা আসল folder নয়"));
        }
    }
    std::fs::create_dir_all(path)?;
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(state_err("গোপন folder টা আসল folder নয়"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // Path ধরে chmod নয়: যাচাই আর chmod এর মাঝে
        // symlink বসালে লক্ষ্যের অধিকার বদলে যেত। Nofollow
        // handle খুলে সেই handle এই অধিকার।
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(path)?;
        dir.set_permissions(std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Spool এর নতুন subfolder: root private, নাম বড় random,
/// তৈরি create_new ধাঁচে (আগে থেকে বসানো folder/symlink
/// বিশ্বাস নয়, সংঘর্ষ হলে নতুন নাম)।
fn create_spool_dir(root: &Path) -> Result<PathBuf> {
    ensure_private_dir(root)?;
    for _ in 0..16 {
        let mut suffix = [0u8; 12];
        if getrandom::fill(&mut suffix).is_err() {
            return Err(state_err("spool folder এর নাম বানানো যায়নি"));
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
    Err(state_err("spool folder বানানো যায়নি"))
}

fn write_atomic_inner(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    // Tmp নাম অনুমানযোগ্য নয় আর তৈরি create_new দিয়ে:
    // আগে থেকে বসানো symlink/file থাকলে সেটা অনুসরণ করে
    // অন্য file এ লেখা হবে না, নতুন নামে আবার চেষ্টা হবে।
    // Predictable নাম + truncate হলে state folder এ লিখতে
    // পারা কেউ symlink বসিয়ে যেকোনো file overwrite
    // করাতে পারত।
    let mut last_error = None;
    for _ in 0..16 {
        let mut suffix = [0u8; 12];
        if getrandom::fill(&mut suffix).is_err() {
            // Random না পেলে অনুমানযোগ্য নামে ফেরা নয়।
            return Err(state_err("অস্থায়ী file এর নাম বানানো যায়নি"));
        }
        let tmp = path.with_extension(format!(
            "{}.tmp-{}",
            path.extension().and_then(|e| e.to_str()).unwrap_or(""),
            hex(&suffix)
        ));
        // সব atomic state write ই private (write_atomic এর
        // মন্তব্য): আলাদা non-private পথ রাখলে ভুল করে
        // সেটা দিয়ে গোপন state লেখা যেত।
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
            // Rename এর আগে fsync: power গেলে অর্ধেক লেখা file
            // আসল নামে বসে থাকবে না।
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
        .unwrap_or_else(|| state_err("অস্থায়ী file বানানো যায়নি")))
}

/// Passphrase শক্তি যাচাই (M3/L1)। নীতি পাঁচ-সাত শব্দের
/// বাক্য; একটানা লেখা হলে অন্তত 20 অক্ষর আর তিন ধরনের
/// অক্ষর (password manager এর জন্য)। শুধু লম্বা/আলাদা
/// গুনলে চেনা বাক্য, ক্রম, keyboard ধাঁচ আর সাজানো
/// token পেরিয়ে যেত, তাই সেগুলো স্পষ্ট বাতিল। তবু
/// মানুষের বাছা বাক্যের আসল entropy এই যাচাই মাপতে
/// পারে না, Argon2id ধীর করে মাত্র; এলোমেলো শব্দই
/// আসল শক্তি।
pub fn passphrase_strong_enough(passphrase: &str) -> bool {
    // Leet সাজ (p@ssw0rd) খুলে তারপর দুর্বল তালিকা মেলানো,
    // নইলে এক অক্ষর বদলেই blocklist ফাঁকি হতো।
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
        // Space/punctuation সরিয়ে মেলানো: "the quick brown
        // fox" আর "thequickbrownfox" একই চেনা বাক্য।
        let compact: String = leet.chars().filter(|c| c.is_alphanumeric()).collect();
        if compact.contains(weak) {
            return false;
        }
    }
    // Edge punctuation আর শেষের সংখ্যা সরিয়ে আসল শব্দ:
    // "abc1 abc2 abc3" আলাদা শব্দ নয়, একই শব্দে সংখ্যা
    // বসানো। ছোট/একই অক্ষরের/প্রায়-একই অক্ষরের token
    // (aaaab) ও শব্দ হিসেবে গোনা হয় না।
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
    // চেনা ক্রম/শ্রেণি (সংখ্যা, মাস, বার, রঙ, NATO) শক্ত নয়:
    // তিনটা বা বেশি একই শ্রেণির শব্দ মানেই আন্দাজের বাক্য।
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
    // Keyboard ধাঁচ: একটানা সারির টুকরো শব্দে থাকলেই বাতিল।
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
        // একই টুকরো বারবার বসানো (অর্ধেক, তৃতীয়াংশ, যেকোনো
        // period) দুর্বল: Abc123!Xyz তিনবার বসালেও শক্ত নয়।
        for period in 1..=chars.len() / 2 {
            // কাটা repeat ও ধরা: শেষের অংশ অর্ধেক হলেও
            // পুরোটা একই period এর পুনরাবৃত্তি হলে দুর্বল।
            if chars
                .iter()
                .enumerate()
                .all(|(i, c)| *c == chars[i % period])
            {
                return false;
            }
        }
        // অক্ষর/সংখ্যার একটানা ক্রম (Abcdefghij2345...) বাতিল।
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
    Authorized { name: String },
    NeedsCode,
    NeedsPassword { hint: Option<String> },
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
    /// Telegram server সময়, 0 মানে জানা নেই (mock/marker)।
    pub date_unix: i64,
    pub caption: String,
    /// Record message হলে document এর byte, part হলে None
    /// (part এর byte দরকার হলে download_part দিয়ে আসবে)।
    pub document: Option<Vec<u8>>,
}

/// Channel এর সাথে কথা বলার চুক্তি। আসল রূপ grammers wrapper,
/// test এ নকল channel। সব byte encrypted, আসল নাম এখানে আসে না।
/// নতুন channel এর default নাম। User Telegram থেকে যেকোনো
/// সময় বদলাতে পারবে, app বাধা দেয় না।
pub const DEFAULT_CHANNEL_NAME: &str = "Tele Stash Cloud";
/// App এর logo, channel এর ছবি হিসেবে বসে। Repository র
/// assets/logo.png থেকে সরাসরি নেওয়া।
pub const CHANNEL_LOGO_PNG: &[u8] = include_bytes!("../../../../assets/logo.png");

pub trait ChannelTransport {
    fn is_authorized(&mut self) -> Result<bool>;
    fn request_code(&mut self, phone: &str) -> Result<LoginStep>;
    fn submit_code(&mut self, code: &str) -> Result<LoginStep>;
    fn submit_password(&mut self, password: &str) -> Result<LoginStep>;
    fn sign_out(&mut self) -> Result<()> {
        Ok(())
    }
    /// App বন্ধের সময়: connection বন্ধ আর session file
    /// মোড়ানো (Windows এ DPAPI)। Default কিছু করে না।
    fn shutdown(&mut self) -> Result<()> {
        Ok(())
    }
    fn create_private_channel(&mut self, title: &str) -> Result<ChannelRef>;
    fn list_channels(&mut self) -> Result<Vec<ChannelRef>>;
    /// Channel এর ছবি বসানো। অধিকার না থাকলে error আসবে,
    /// engine সেটা channel বাছা আটকাতে ব্যবহার করে না।
    fn set_channel_photo(&mut self, _channel_id: i64, _photo_png: &[u8]) -> Result<()> {
        Err(state_err("channel ছবি বসানো এই transport এ নেই"))
    }
    /// Channel পুরোপুরি মোছা, শুধু cleanup এর জন্য। Owner
    /// অধিকার লাগে, ভুল channel এ ডাকা যাবে না।
    fn delete_channel(&mut self, _channel_id: i64) -> Result<()> {
        Err(state_err("channel মোছা এই transport এ নেই"))
    }
    fn upload_part(
        &mut self,
        channel_id: i64,
        opaque_name: &str,
        bytes: &[u8],
        caption: &str,
    ) -> Result<i64>;
    /// Disk এ থাকা part তোলা। আসল transport file stream করে
    /// পাঠাবে, পুরো part RAM এ উঠবে না। Default রূপটা ছোট
    /// test transport এর জন্য পড়ে নেয়।
    fn upload_part_file(
        &mut self,
        channel_id: i64,
        opaque_name: &str,
        path: &Path,
        caption: &str,
    ) -> Result<i64>;
    fn download_part(&mut self, channel_id: i64, message_id: i64) -> Result<Vec<u8>>;
    /// Part সরাসরি writer এ নামানো, RAM এ পুরোটা নয়। আসল
    /// transport stream করে, test transport default পথে যায়।
    fn download_part_to_writer(
        &mut self,
        channel_id: i64,
        message_id: i64,
        writer: &mut dyn std::io::Write,
    ) -> Result<u64>;
    /// ছোট record (descriptor/journal/snapshot) document হিসেবে,
    /// caption এ শুধু ধরন চেনার চিহ্ন, ভিতরের byte encrypted বা
    /// মোড়ানো।
    fn post_record(&mut self, channel_id: i64, kind: &str, bytes: &[u8]) -> Result<i64>;
    fn scan_channel(&mut self, channel_id: i64) -> Result<Vec<ScannedMessage>>;
    fn list_admins(&mut self, _channel_id: i64) -> Result<Vec<AdminRef>> {
        Err(state_err("admin তালিকা এই transport এ নেই"))
    }
    fn add_admin(&mut self, _channel_id: i64, _username: &str, _preset: AdminPreset) -> Result<()> {
        Err(state_err("admin যোগ করা এই transport এ নেই"))
    }
    /// Grace period শেষে আসল part message মোছা। Owner অধিকার
    /// লাগে, engine আগে যাচাই করে তবেই এটা ডাকে।
    /// Login করা account এর user id, owner যাচাইয়ের জন্য।
    fn self_user_id(&mut self) -> Result<Option<i64>> {
        Ok(None)
    }
    fn delete_messages(&mut self, _channel_id: i64, _message_ids: &[i64]) -> Result<usize> {
        Err(state_err("message মোছা এই transport এ নেই"))
    }
}

/// Session secret কোথায় থাকবে। আসল app এ OS keyring, test এ
/// memory। ভিতরে DMK মোড়ানো অবস্থায় থাকে, কাঁচা নয়: মোড়কের
/// চাবি state folder এর আলাদা file এ, তাই keyring entry একা
/// পড়তে পারলেও DMK মেলে না।
pub trait SessionStore: Send {
    /// Target drive অনুযায়ী আলাদা: এক drive এর session অন্য
    /// drive এর জায়গা দখল/মুছে দেবে না।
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

/// OS keyring: Windows Credential Manager (DPAPI দিয়ে মোড়ানো),
/// Mac Keychain, Linux Secret Service।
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

/// Config না থাকলে এই transport, সব কাজে পরিষ্কার error দেয়,
/// ভুয়া সাফল্য দেখায় না।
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

/// Settings এর সংখ্যার বৈধ সীমা: file হাতে বদলে বা নষ্ট
/// হয়ে বিশাল মান বসলে cache সীমা কার্যত অসীম বা lock
/// timeout overflow হয়ে সঙ্গে সঙ্গে lock হয়ে যেত।
/// সীমার বাইরের মান নষ্ট ধরে default + জানানো হয়।
const MAX_CACHE_LIMIT_MB: u64 = 1_048_576; // 1 TiB
const MAX_LOCK_TIMEOUT_MIN: u64 = 1_440; // 24 ঘণ্টা
const MAX_SPEED_LIMIT_KIB_PER_SEC: u64 = 10_000_000;

/// Sync folder পথ settings file এ রাখার রূপ: newline/CR
/// থাকা পথ আগের মতো space হয়ে নষ্ট হবে না। %, space,
/// control অক্ষর percent-encode, বাকি হুবহু।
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
    /// KiB/second এ (পর্দায় KB/s, app এর KB মানেই 1024 byte)।
    /// আগে field এর নাম kbps ছিল অথচ পর্দায় KB/s দেখাত, আর
    /// transport এ bits ধরে ভাগ হয়ে আসল গতি দেখানোর আট
    /// ভাগের এক ভাগ হতো।
    pub upload_limit_kib_per_sec: Option<u64>,
    pub download_limit_kib_per_sec: Option<u64>,
    /// Auto sync এর একটা folder, বেছে না দিলে None।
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
            // পুরনো app এর জন্য একই মান legacy নামেও: ওটা
            // bits ধরে পড়ত, তবু সীমাটা হারিয়ে যাবে না।
            self.upload_limit_kib_per_sec
                .map(|v| v.to_string())
                .unwrap_or_default(),
            self.download_limit_kib_per_sec
                .map(|v| v.to_string())
                .unwrap_or_default(),
            // পুরনো app এর জন্য আগের রূপটাও থাকে (newline
            // থাকলে ওটা space দেখবে), নতুন app নিচের
            // escaped রূপটাই পড়ে, পথ হুবহু ফেরে।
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

    /// Decode, সাথে কোন known key এর মান নষ্ট ছিল তার
    /// তালিকা। নষ্ট মান চুপচাপ default হয়ে গেলে user
    /// বুঝতেই পারত না তার সেটিং কেন বদলে গেছে (যেমন
    /// lock timeout বা speed limit হারানো)।
    pub fn decode_reported(text: &str) -> (Self, Vec<&'static str>) {
        let mut s = Self::default();
        let mut invalid: Vec<&'static str> = Vec::new();
        let parse_bool = |value: &str| match value.trim() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        };
        // নতুন key থাকলে সেটাই, না থাকলে legacy kbps key:
        // পুরনো file এর মান পর্দায় KB/s হিসেবেই দেখানো হতো,
        // তাই মানটা KiB/s হিসেবেই পড়া হয়, bits হিসেবে নয়।
        let mut upload_new: Option<Option<u64>> = None;
        let mut download_new: Option<Option<u64>> = None;
        let mut upload_legacy: Option<u64> = None;
        let mut download_legacy: Option<u64> = None;
        // Escaped রূপ থাকলে সেটাই আসল পথ, পুরনো
        // sync_folder লাইনটা শুধু পুরনো app এর জন্য।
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
                    // "XYZ" জাতীয় নষ্ট মান থেকে প্রথম অক্ষর ধরে
                    // নিলে app/service/installer আলাদা letter
                    // ভাবত। শুধু "X" বা "X:" আকারই চলবে।
                    // শুধু "X" বা "X:"। "X::" জাতীয় মান
                    // trim করে X বানালে service/installer এর
                    // কঠোর পড়ার সাথে letter অমিল হতো।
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

    /// Settings পড়া, ব্যর্থতা জানিয়ে: file না থাকা স্বাভাবিক
    /// (প্রথম চালু, default), কিন্তু পড়া না গেলে/বড় হলে/
    /// UTF-8 নষ্ট হলে/মান নষ্ট থাকলে default বসার পাশাপাশি
    /// কারণটা ফেরে, চুপচাপ সেটিং হারানো নয়।
    pub fn load_reported(path: &Path) -> (Self, Option<String>) {
        match read_capped(path, MAX_SETTINGS_FILE_BYTES) {
            Ok(None) => (Self::default(), None),
            Ok(Some(bytes)) => match String::from_utf8(bytes) {
                Ok(text) => {
                    let (settings, invalid) = Self::decode_reported(&text);
                    let error = (!invalid.is_empty()).then(|| {
                        format!(
                            "settings এর কিছু মান পড়া যায়নি ({}), সেগুলো default ধরা হয়েছে",
                            invalid.join(", ")
                        )
                    });
                    (settings, error)
                }
                Err(_) => (
                    Self::default(),
                    Some("settings file নষ্ট (UTF-8 নয়), default settings ধরা হয়েছে".into()),
                ),
            },
            Err(e) => (
                Self::default(),
                Some(format!("settings পড়া যায়নি ({e}), default settings ধরা হয়েছে")),
            ),
        }
    }
}

/// Vault descriptor: drive পরিচয়, passphrase দিয়ে মোড়ানো DMK,
/// recovery code গুলোর মোড়ক আর Used চিহ্ন। Channel এ রাখা নিরাপদ,
/// খুলতে passphrase বা code লাগে। শূন্য PC থেকে এটাই প্রথম দরকার।
#[derive(Clone, Debug)]
pub struct VaultDescriptor {
    pub drive_id: DriveId,
    pub passphrase_wrapped: WrappedKey,
    pub recovery: RecoveryCodeSet,
    /// DMK দিয়ে মোড়ানো drive_id। Keyring session থেকে পাওয়া
    /// DMK আসল কিনা যাচাইয়ে লাগে: নষ্ট/বদলানো session secret
    /// দিয়ে খালি drive খুলে তার ওপর snapshot বসানো যাবে না।
    /// পুরনো descriptor এ নেই, unlock এর পর যোগ হয়ে যায়।
    pub verifier: Option<([u8; 24], Vec<u8>)>,
    /// প্রতিবার বদলে বাড়ে। পুরনো descriptor আবার post করে
    /// (replay) পুরনো passphrase/code ফিরিয়ে আনা ঠেকাতে:
    /// বাছাই generation ধরে, message id ধরে নয়।
    pub generation: u64,
    /// DMK দিয়ে মোড়ানো metadata hash: generation, Used চিহ্ন,
    /// wrapped key, verifier সব বাঁধা। Channel এ লিখতে পারা
    /// কেউ generation বাড়িয়ে বা Used উল্টে descriptor বসালে
    /// unlock এর সময় MAC মিলবে না, ওই copy বাদ যাবে। পুরনো
    /// descriptor এ নেই।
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
        .ok_or_else(|| state_err("descriptor নষ্ট"))?;
    let slice = data
        .get(*off..end)
        .ok_or_else(|| state_err("descriptor নষ্ট"))?;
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
    kdf.validate().map_err(|_| state_err("descriptor নষ্ট"))?;
    let len = u32_at(data, off)? as usize;
    if len != 48 {
        return Err(state_err("descriptor নষ্ট"));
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
    /// Post/snapshot এ রাখার আগে decode এর সব শর্ত যাচাই:
    /// encode এমন byte বানাতে পারবে না যা নিজেই পড়তে পারে না।
    pub fn try_encode(&self) -> Result<Vec<u8>> {
        let encoded = self.encode();
        Self::decode(&encoded)?;
        Ok(encoded)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_body();
        // MAC না থাকলে flag টাই বসে না (আসল পুরনো আকার)।
        // শুধু generation 0 আর verifier-ছাড়া সত্যিকারের
        // legacy descriptor ই MAC ছাড়া পড়া যায়; তার বেশি
        // কিছু থাকলে decode বাতিল করে, তাই post/snapshot
        // এ রাখার আগে seal_metadata বাধ্যতামূলক।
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

    /// Verifier না থাকলে বসানো, থাকলে যেমন আছে।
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

    /// Metadata বদলের পর MAC নতুন করে বসানো। Generation
    /// বাড়ানোর পরেই ডাকতে হবে, নইলে MAC পুরনো generation
    /// ধরে থাকবে আর নিজের descriptor ই বাতিল হবে।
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

    /// MAC যাচাই: generation/Used/wrapped/verifier একটাও
    /// বদলালে মিলবে না। MAC না থাকলে (পুরনো descriptor)
    /// false, যাচাই হয়নি বলে ধরা হয়।
    pub fn verify_metadata(&self, dmk: &MasterKey) -> bool {
        match &self.mac {
            None => false,
            Some((nonce, ct)) => open_with_master_key(dmk, DESCRIPTOR_MAC_AAD, nonce, ct)
                .is_ok_and(|plain| plain == blake3::hash(&self.encode_body()).as_bytes()),
        }
    }

    /// এই DMK এই descriptor এরই কিনা। Verifier না থাকলে
    /// false: যাচাই ছাড়া সত্যি বলা যাবে না। পুরনো descriptor
    /// passphrase/code খুলে যাচাই হয়, তারপর MAC বসে যায়।
    pub fn verify_dmk(&self, dmk: &MasterKey) -> bool {
        match &self.verifier {
            None => false,
            Some((nonce, ct)) => open_with_master_key(dmk, DESCRIPTOR_VERIFIER_AAD, nonce, ct)
                .is_ok_and(|plain| plain == self.drive_id),
        }
    }

    /// এই copy টা আসল বলে ধরা যাবে কিনা। MAC মিললে আসল।
    /// MAC ছাড়া শুধু সত্যিকারের পুরনো descriptor: generation
    /// 0 আর verifier নেই, আর একই drive এর MAC-মেলা copy
    /// কোথাও থাকলে MAC-ছাড়া copy কখনোই আসল নয়।
    /// Generation বা verifier থাকা মানেই descriptor টা MAC
    /// যুগের, তখন MAC কেটে ফেলা copy legacy সাজিয়ে খরচ
    /// হওয়া code বা পুরনো passphrase ফেরাতে পারবে না,
    /// আসল copy channel এ না থাকলেও নয়।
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

    /// Generation বাড়ানো checked: সীমায় saturating হলে একই
    /// generation আবার ব্যবহার হয়ে পুরনো passphrase/code এর
    /// copy নতুনটার সমান দাবি করত।
    pub fn bump_generation(&mut self) -> Result<()> {
        self.generation = self
            .generation
            .checked_add(1)
            .filter(|g| *g <= td_core::index::MAX_REVISION)
            .ok_or_else(|| state_err("vault descriptor generation সীমায় পৌঁছেছে"))?;
        Ok(())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        if !data.starts_with(DESCRIPTOR_MAGIC) {
            return Err(state_err("vault descriptor নয়"));
        }
        let mut off = DESCRIPTOR_MAGIC.len();
        let drive_id: DriveId = data
            .get(off..off + 16)
            .ok_or_else(|| state_err("descriptor নষ্ট"))?
            .try_into()
            .unwrap();
        off += 16;
        let passphrase_wrapped = read_wrapped(data, &mut off)?;
        let count = u32::from_be_bytes(
            data.get(off..off + 4)
                .ok_or_else(|| state_err("descriptor নষ্ট"))?
                .try_into()
                .unwrap(),
        ) as usize;
        off += 4;
        if count > 64 {
            return Err(state_err("descriptor নষ্ট"));
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let used_byte = *data.get(off).ok_or_else(|| state_err("descriptor নষ্ট"))?;
            if used_byte > 1 {
                return Err(state_err("descriptor নষ্ট"));
            }
            off += 1;
            let wrapped = read_wrapped(data, &mut off)?;
            entries.push(RecoveryEntry {
                wrapped,
                used: used_byte == 1,
            });
        }
        // Verifier অংশ: পুরনো descriptor এ থাকেই না।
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
                    return Err(state_err("descriptor নষ্ট"));
                }
                Some((nonce, take(data, &mut off, len)?.to_vec()))
            }
            Some(_) => return Err(state_err("descriptor নষ্ট")),
        };
        // Generation: পুরনো descriptor এ নেই (0)।
        let generation = if off == data.len() {
            0
        } else {
            u64::from_be_bytes(take(data, &mut off, 8)?.try_into().unwrap())
        };
        // MAC: generation এর পরের অংশ, পুরনো descriptor এ নেই।
        // Flag আছে অথচ 0 মানে MAC কেটে ফেলা হয়েছে: আসল
        // পুরনো descriptor এ flag টাই ছিল না, আর নতুন code
        // সবসময় MAC বসিয়ে post করে। Flag-0 আকারটা তাই
        // legacy নয়, নষ্ট/বদলানো বলে বাতিল।
        let mac = match data.get(off) {
            None => None,
            Some(0) => return Err(state_err("descriptor নষ্ট")),
            Some(1) => {
                off += 1;
                let nonce: [u8; 24] = take(data, &mut off, 24)?.try_into().unwrap();
                let len = u32::from_be_bytes(take(data, &mut off, 4)?.try_into().unwrap()) as usize;
                if len > 1024 {
                    return Err(state_err("descriptor নষ্ট"));
                }
                Some((nonce, take(data, &mut off, len)?.to_vec()))
            }
            Some(_) => return Err(state_err("descriptor নষ্ট")),
        };
        if off != data.len() {
            return Err(state_err("descriptor নষ্ট"));
        }
        // MAC কেটে ফেলা downgrade: generation বা verifier
        // থাকলে descriptor টা MAC যুগের, MAC ছাড়া সেটা
        // legacy নয়। শুধু generation 0 + verifier-ছাড়া
        // আসল পুরনো আকারটাই MAC ছাড়া চলবে, unlock এর
        // পর seal হয়ে upgrade হবে।
        if generation > td_core::index::MAX_REVISION {
            return Err(state_err("descriptor নষ্ট"));
        }
        if mac.is_none() && (generation > 0 || verifier.is_some()) {
            return Err(state_err("descriptor নষ্ট"));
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
    /// Passphrase বসাতে হবে। existing হলে channel এ আগের vault
    /// আছে, passphrase দিয়ে খুলতে হবে, নতুন বানানো নয়।
    NeedsPassphrase {
        existing: bool,
    },
    /// Code গুলো দেখানো হচ্ছে, লিখে মিলিয়ে নিলে Ready।
    ShowingRecoveryCodes,
    Locked,
    Ready,
}

struct PendingPart {
    meta: PartMeta,
    caption: String,
    /// Encrypted part এর অস্থায়ী file। Part RAM এ থাকে না,
    /// 512MiB part ও নয়, পুরো file তো নয়ই।
    path: PathBuf,
}

struct PendingUpload {
    entry: FileEntry,
    parts: Vec<PendingPart>,
    addresses: Vec<(u32, i64)>,
    spool_dir: PathBuf,
    /// Replace হলে যেই রূপের ওপর ভিত্তি করে লেখা: (content
    /// hash, revision)। Finalize এ অন্য কেউ content বদলে
    /// থাকলে চুপচাপ overwrite নয়, শুধু rename/move হলে
    /// সেটা বাঁচিয়ে নতুন version বসবে।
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
// Snapshot checkpoint: journal ইতিহাস থেকে তৈরি device আর
// version হিসাবের copy। Snapshot payload এর ভিতরে AEAD দিয়ে
// বাঁধা থাকে। এটা থাকলেই snapshot এ ঢাকা journal message
// মোছা যায়, নইলে device সীমা/revoke আর পুরনো version
// journal মুছলেই হারিয়ে যেত (সীমা হারানো মানে fail-open)।
// ---------------------------------------------------------------------

/// Prune এর জন্য message id সহ বৈধ snapshot তালিকা।
type SnapshotList = Vec<(i64, Snapshot)>;
/// Prune এর জন্য কোন journal message এ কোন record পরিচয়।
type JournalIdentities = Vec<(i64, Vec<(DeviceId, u64)>)>;

struct CheckpointSeed {
    devices: DeviceRegistry,
    versions: Vec<FileVersion>,
    pending_purges: std::collections::BTreeMap<FileId, u64>,
}

/// Checkpoint byte deterministic: সব collection BTree
/// (devices, removed, allowed_folders, index files,
/// pending_purges), HashMap iteration order এখানে নেই,
/// তাই একই অবস্থায় snapshot hash প্রতিবার একই।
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
    // Version শুধু index এ থাকা file এর: purge হওয়া file এর
    // version হিসাব আগেই সরানো হয়েছে, ফেরানোর কিছু নেই।
    let version_files: Vec<(&FileId, Vec<&FileVersion>)> = index
        .files
        .keys()
        .map(|id| (id, versions.versions_of(id)))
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
    // চলমান purge এর base_revision: journal মুছে গেলে এটা
    // না থাকলে resumed purge নতুন revision এর part ও
    // মুছে ফেলতে পারত।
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
        // সরানো device তালিকাতেও থাকা মানে হিসাব গুলিয়েছে।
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
            versions.push(FileVersion {
                file_id,
                revision,
                manifest,
                wrapped_file_key: (wrapped_nonce, wrapped_ct),
                part_addresses,
                created_unix: r.i64()?,
                superseded_unix: r.i64()?,
                device_id: r.arr16()?,
            });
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

/// Health check এর snapshot: network চলার সময় engine
/// lock ধরা থাকে না, দরকারি অবস্থা এখানে কপি থাকে।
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
    pub channel: Option<ChannelRef>,
    /// Existing channel বাছার আসল তালিকা, UI এখান থেকে দেখায়।
    pub available_channels: Vec<ChannelRef>,
    /// Logo বসাতে ব্যর্থ হলে কারণ, channel কাজ আটকায় না।
    pub channel_photo_error: Option<String>,
    pub admins: Vec<AdminRef>,
    pub devices: DeviceRegistry,
    pub selected_device: Option<[u8; 16]>,
    pub activity_filter: ActivityFilter,
    pub activity_month_offset: i32,
    pub activity_selected_day: Option<u32>,
    pub session_error: Option<String>,
    /// Lock এর সময় keyring session মোছা ব্যর্থ হলে session
    /// দিয়ে আবার খোলা এই চলতি অবস্থায় বন্ধ, passphrase লাগবে।
    session_clear_failed: bool,
    session_store: Box<dyn SessionStore>,
    /// Keyring session মোড়ানোর চাবি। State folder এর
    /// session-wrap-key.bin এ থাকে (0600), load_local_state
    /// পড়ে/বানায়। Lock এ বদলে যায়, যাতে keyring থেকে session
    /// মোছা ব্যর্থ হলেও পুরনো মোড়ক আর খোলে না।
    session_wrap_key: Option<zeroize::Zeroizing<[u8; 32]>>,
    /// Wrap key টা file এ সত্যিই বসেছে কিনা। Save ব্যর্থ হলে
    /// (read-only state folder, Windows ACL বাধা) memory র
    /// চাবি দিয়ে keyring session মোড়ানো নয়: restart এ নতুন
    /// চাবি বসত আর session চুপচাপ মরে থাকত, error টাও
    /// অন্য last_error এর নিচে চাপা পড়ত। File এ বসলেই
    /// session আবার save হয়।
    session_wrap_key_persisted: bool,
    /// load/save_local_state যে folder ব্যবহার করেছে। Lock এর
    /// সময় ঘোরানো wrap key সঙ্গে সঙ্গে ওখানেই বসাতে লাগে,
    /// পরের save পর্যন্ত অপেক্ষা করলে crash/restart এ পুরনো
    /// চাবি file থেকে ফিরে পুরনো session আবার খুলত।
    state_dir: Option<PathBuf>,
    /// Cache hit পথে শেষ prune এর সময়: প্রতি mount read
    /// chunk এ folder ঘাঁটা নয়, কিন্তু সীমা কমানো/বাইরে থেকে
    /// cache বড় হলে hit পথেই মাঝে মাঝে prune হবে।
    last_cache_prune_unix: i64,
    pub index: DriveIndex,
    pub queue: UploadQueue,
    pub log: Vec<LogEntry>,
    descriptor: Option<VaultDescriptor>,
    /// Channel এর সব descriptor copy, generation অনুযায়ী
    /// সাজানো। সবচেয়ে নতুনটা ভুয়া/বদলানো (MAC মেলে না) হলে
    /// পরের আসলটা দিয়ে unlock হবে, ভুয়া generation দিয়ে
    /// আসলটা আটকানো যাবে না।
    descriptor_candidates: Vec<VaultDescriptor>,
    dmk: Option<MasterKey>,
    /// Zeroizing: lock/reset এ drop হলেই memory মুছে যায় (H5)।
    passphrase_memory: Option<zeroize::Zeroizing<String>>,
    /// Recovery code দিয়ে ঢোকা হয়েছে, নতুন passphrase
    /// বসানোর পথ খোলা আছে (M3)।
    unlocked_via_recovery: bool,
    pending_codes: Vec<String>,
    pending: HashMap<u64, PendingUpload>,
    /// DMK দিয়ে মোড়ানো pending upload, unlock এর আগে খোলা যায় না।
    pending_sealed: Option<Vec<u8>>,
    device_id: [u8; 16],
    /// Device id local state থেকে এসেছে বা সেখানে বসেছে
    /// কিনা। Constructor এর random id শুধু জায়গা ধরা:
    /// load না করে save করলে আগের আসল পরিচয় random
    /// দিয়ে মুছে যেত, device তালিকা বাড়ত আর revoke এর
    /// ধারাবাহিকতা হারাত।
    device_id_persisted: bool,
    kdf: KdfParams,
    part_size: u64,
    snapshot_sequence: u64,
    snapshot_hash: [u8; 32],
    /// এই PC তে আগে দেখা সবচেয়ে নতুন snapshot। Channel থেকে
    /// নতুন snapshot মুছে পুরনোটা ফিরিয়ে আনলে (rollback)
    /// sequence পিছিয়ে যাওয়া ধরা পড়বে, লেখা বন্ধ থাকবে।
    known_snapshot_sequence: u64,
    known_snapshot_hash: [u8; 32],
    /// এই PC তে আগে দেখা সবচেয়ে নতুন আসল descriptor
    /// generation। Channel থেকে নতুন descriptor মুছে পুরনোটা
    /// ফিরিয়ে আনলে (rollback) পুরনো passphrase/code আবার
    /// জীবন্ত হবে না, unlock আটকাবে।
    known_descriptor_generation: u64,
    /// Drive অনুযায়ী মনে রাখা snapshot/descriptor মাথা।
    /// Channel বদলালে আগের drive এর চিহ্ন মুছে যাবে না,
    /// ফিরে এলে rollback আবার ধরা পড়বে। Local state এ থাকে।
    known_heads: HashMap<[u8; 16], KnownHead>,
    /// এই PC তে বানানো নতুন drive: legacy (drive পরিচয়হীন)
    /// head দখলের অযোগ্য, স্থায়ীভাবে। Legacy চিহ্নটা আগের
    /// কোনো drive এর, নতুন vault সেটা পেলে snapshot
    /// sequence উত্তরাধিকার পেয়ে নিজের লেখাই rollback বলে
    /// আটকাত, আসল drive ও সুরক্ষা হারাত। Local state এ
    /// snapshot-head এর সারিতেই চিহ্নটা থাকে।
    legacy_claim_ineligible: std::collections::HashSet<[u8; 16]>,
    /// DeviceSeen/DeviceRejoined journal ব্যর্থ হলে আবার
    /// চেষ্টা বাকি আছে, sync এর সময় আবার যাবে।
    device_journal_pending: bool,
    /// বাকি খবরটা DeviceRejoined হতে হবে (revoked/removed
    /// থেকে passphrase দিয়ে ফেরা)। শুধু pending মনে রাখলে
    /// পরের চেষ্টায় DeviceSeen যেত, অন্য device এ
    /// revoke/remove চিহ্ন রয়েই যেত।
    device_rejoin_pending: bool,
    snapshot_created_unix: Option<i64>,
    /// Finalize এর পর snapshot বাকি (L4): worker পরের ধাপে
    /// lock এর বাইরে পাঠাবে। Persist হয় না, journal ই
    /// আসল হিসাব, snapshot শুধু তাড়াতাড়ি ফেরার জন্য।
    snapshot_pending: bool,
    /// একটা prepared snapshot lock এর বাইরে পাঠানো হচ্ছে
    /// (Watcher): এই সময় synchronous post_snapshot একই
    /// sequence এ দ্বিতীয় snapshot বসালে channel এ fork
    /// হতো। In-flight থাকলে synchronous পথ pending
    /// বসিয়ে ফিরে যায়, worker পরে পাঠায়।
    snapshot_in_flight: bool,
    /// Device সীমা anchor snapshot এর জন্য owner যাচাই ছাড়:
    /// নিজেকে revoke/block করা device ও anchor snapshot
    /// তুলতে পারবে, নইলে পরের load stale ধরে আটকাত।
    snapshot_anchor_bypass: bool,
    /// আগের version গুলো, journal ইতিহাস থেকে তৈরি হয়।
    pub versions: VersionStore,
    /// FilePurgeStarted গেছে কিন্তু FilePurged এখনো যায়নি এমন
    /// file: part মোছা মাঝপথে আটকেছে। পরের purge এ শেষ হবে।
    pending_purges: std::collections::BTreeMap<FileId, u64>,
    /// Journal/snapshot পড়া না গেলে index অসম্পূর্ণ: লেখা বন্ধ,
    /// নইলে অসম্পূর্ণ তালিকা snapshot হয়ে আসলটা ঢেকে দিত।
    index_incomplete: bool,
    /// Incomplete শুধু journal gap এর জন্য: owner মেনে নিলে
    /// snapshot বসিয়ে repair করা যাবে, অন্য কারণ থাকলে নয়।
    journal_gap_only: bool,
    /// এই session এ gap/scan-truncated repair একবার হয়েছে:
    /// তবু অসম্পূর্ণ থাকলে আবার repair নয়, শুধু snapshot
    /// বেড়ে ঘুরত। সম্পূর্ণ load হলে আবার সুযোগ ফেরে।
    repair_attempted: bool,
    /// Descriptor scan cap এ কাটা পড়েছে: unlock ব্যর্থ হলে
    /// "passphrase ভুল" নয়, আসলটা scan এর বাইরে থাকতে পারে।
    descriptor_scan_truncated: bool,
    scan_journal_incomplete: bool,
    /// বাছাই করা snapshot এ checkpoint আছে অথচ decode হয়নি
    /// (নষ্ট বা এই build এর অচেনা format): device সীমা/
    /// revoke ওই checkpoint এই থাকতে পারে, journal prune
    /// হয়ে গেলে আর কোথাও নেই। তখন সীমা অজানা ধরে সব
    /// অনুমতি বন্ধ (fail-closed), অনিয়ন্ত্রিত ধরে এগোনো
    /// নয়। বৈধ checkpoint সহ নতুন snapshot এলে কাটবে।
    restrictions_unknown: bool,
    /// snapshot-head.txt ছিল অথচ পড়া/parse হয়নি, বা
    /// state-commit অনুযায়ী থাকার কথা অথচ নেই: rollback
    /// anchor হারিয়েছে। চুপচাপ খালি anchor ধরে এগোলে
    /// পুরনো snapshot/descriptor replay ধরা পড়ত না, তাই
    /// unlock/লেখা fail-closed আর save এ file টা overwrite
    /// নয়, যাতে হাতে সারানোর সুযোগ থাকে।
    known_head_unreadable: bool,
    /// Load এর সময় commit এ থাকা snapshot-head hash।
    /// Anchor missing অবস্থায় save হলে commit এ এটাই
    /// ফেরত যাবে, নইলে "-" বসে পরের restart এ missing
    /// টা স্বাভাবিক হয়ে fail-closed উঠে যেত।
    expected_snapshot_head_hash: Option<String>,
    /// শেষ load এ পড়া না যাওয়া journal message (নষ্ট বা
    /// download ব্যর্থ)। Owner repair মেনে নিলে এগুলো মোছা
    /// হয়, নইলে প্রতিবার load এই একই কারণে লেখা বন্ধ
    /// থাকত আর repair কোনোদিন শেষ হতো না।
    journal_repair_delete_ids: Vec<i64>,
    /// Journal এ FilePurged হয়ে যাওয়া file। Caption rebuild এ
    /// পড়ে থাকা orphan part থেকে file ফিরে এলেও তালিকায়
    /// উঠবে না, purge শেষ মানেই শেষ।
    purged_file_ids: std::collections::BTreeSet<FileId>,
    /// অস্থায়ী cache folder, main বসায়। না থাকলে cache হয় না।
    pub cache_dir: Option<PathBuf>,
    /// Hash যাচাই হয়ে যাওয়া cache file এর stat চিহ্ন (F01):
    /// mount এর প্রতি read chunk এ পুরো file আবার hash নয়।
    /// Cache মোছা/prune/release এ সংশ্লিষ্ট entry ও সরে।
    verified_cache: Mutex<HashMap<PathBuf, VerifiedCacheFile>>,
    cache_pins: Mutex<HashMap<PathBuf, usize>>,
    cache_delete_pending: Mutex<std::collections::HashSet<PathBuf>>,
    /// Test এ প্রমাণের জন্য: আসলে কয়বার cache hash হয়েছে।
    #[cfg(test)]
    cache_hash_checks: usize,
    /// Upload এর encrypted part অস্থায়ীভাবে যেখানে থাকে।
    /// না বসালে state dir এর ভিতরে।
    pub spool_dir: Option<PathBuf>,
    pub last_error: Option<String>,
    /// Mount (Explorer/FUSE) দিয়ে শেষ কাজের সময়। Lock timeout
    /// শুধু UI ছোঁয়া দেখলে drive ব্যবহারের মাঝপথেই lock হয়ে
    /// flush আটকে যেত, তাই mount এর কাজও activity।
    pub mount_activity_unix: i64,
    /// প্রতিবার lock হলে বাড়ে: ধীর UI IO (drive/letter)
    /// শুরুর মান ধরে রেখে শেষে মিলিয়ে দেখে মাঝপথে lock
    /// হয়েছে কিনা, হলে ফলাফল commit হয় না।
    pub lock_generation: u64,
}

/// OS RNG ব্যর্থ হলে দুর্বল/আন্দাজের id নয়, fail-closed panic
/// (td-core random_bytes এর মতোই): ভুয়া id নিরাপত্তা ভাঙত।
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

/// Epoch এর আগের clock (ভুল বসানো system time) 0 হয়ে
/// যাবে না: ঋণাত্মক সেকেন্ড ফিরবে, নইলে ordering আর
/// idle/trash হিসাব epoch এর মুহূর্তের সাথে গুলিয়ে যেত।
/// দুই দিকেই saturate, wrap নয়।
fn unix_seconds(now: std::time::SystemTime) -> i64 {
    match now.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => {
            let d = e.duration();
            // Floor: epoch এর 0.5s আগে মানে -1, 0 নয়।
            let secs = d.as_secs().saturating_add(u64::from(d.subsec_nanos() > 0));
            i64::try_from(secs).map(|s| -s).unwrap_or(i64::MIN)
        }
    }
}

/// Channel sync এর প্রস্তুত scan: engine lock ছেড়ে শুধু
/// transport lock ধরে scan চালানো যায়। Session পরিচয়
/// (DMK/channel/drive) ধরা থাকে, finish এ মিলিয়ে দেখা হয়।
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

/// Upload এর প্রস্তুত ধাপ: engine lock ছেড়ে শুধু transport
/// lock ধরে part পাঠানো যায়, বড় part এর সময় UI/mount
/// আটকায় না। ফলাফল commit_upload দিয়ে ফেরত আসে।
/// Session পরিচয় (DMK/channel/drive) ধরা থাকে: পাঠানোর
/// মাঝে অন্য drive/channel খুললে পুরনো part এর ঠিকানা
/// নতুন drive এর একই নম্বরের job এ বসবে না, commit বাতিল।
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

/// Spool file এর hash যাচাই engine lock এর বাইরে: part
/// শত শত MB হতে পারে, lock ধরে hash করলে UI/mount
/// আটকে থাকত। যাচাই শেষে finish_prepare আবার lock এর
/// ভিতরে পরিচয়/অনুমতি মিলিয়ে Upload ধাপ দেয়।
pub struct SpoolCheck {
    upload: PreparedUpload,
    expected_hash: [u8; 32],
    expected_len: u64,
    quota_bytes: u64,
}

impl SpoolCheck {
    /// Spool file টা manifest এর hash আর মাপের সাথে মেলে
    /// কিনা। Lock ছাড়া ডাকার জন্যই আলাদা ধাপ।
    pub fn verify(&self) -> bool {
        match hash_file(&self.upload.path) {
            Ok((hash, len)) => hash == self.expected_hash && len == self.expected_len,
            Err(_) => false,
        }
    }
}

/// Snapshot post এর প্রস্তুত ধাপ (L4): blob বানানো lock এ,
/// network post lock এর বাইরে শুধু transport lock ধরে,
/// commit আবার lock এ পরিচয়/sequence মিলিয়ে। আগে
/// finalize এর ভিতরেই পুরো snapshot upload হতো engine
/// lock ধরে, বড় index এ UI/mount আটকে থাকত।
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
        self.transport
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .post_record(self.channel_id, "snapshot", &self.blob)
    }
}

pub enum QueueStep<T: ChannelTransport> {
    /// আর কাজ নেই।
    Idle,
    /// এক ধাপ এগিয়েছে, আবার ডাকলে পরেরটা।
    Progressed,
    /// Spool hash lock এর বাইরে যাচাই করে finish_prepare।
    CheckSpool(Box<SpoolCheck>),
    /// এই part টা পাঠাতে হবে, তারপর commit।
    Upload(PreparedUpload),
    /// Snapshot blob পাঠাতে হবে lock এর বাইরে, তারপর
    /// commit_snapshot।
    Snapshot(Box<PreparedSnapshot<T>>),
}

/// File queue তে দেওয়ার প্রস্তুত ধাপ: hash আর encrypt/spool
/// engine lock এর বাইরে হবে, বড় file এর flush এ UI/mount
/// আটকাবে না। Prepare এ অনুমতি/নাম/folder যাচাই, execute
/// এ শুধু disk কাজ, finish_enqueue তে session/অনুমতি/
/// duplicate আবার যাচাই করে তবেই queue তে ঢোকে: মাঝখানে
/// lock, restriction বদল বা গন্তব্য বদল হলে পুরনো
/// প্রস্তুতি দিয়ে upload হবে না, spool মুছে যাবে।
pub struct PreparedEnqueue {
    folder: FolderId,
    name: String,
    source: PathBuf,
    /// Autosync এর no-follow খোলা handle: hash/encrypt
    /// এই handle থেকেই, path বদলে symlink বসালেও বাইরের
    /// content যাবে না। Manual upload এ None, path খোলে।
    source_file: Option<std::fs::File>,
    /// Prepare এর সময়ের মাপ: execute এ এর বেশি পড়া নয়,
    /// বাড়তে থাকা/device source spool ভরাতে পারবে না।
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
    /// Source এর hash/মাপ, lock ছাড়া। Duplicate/unchanged
    /// আগেই ধরতে, নইলে প্রতিটা flush retry পুরো file
    /// আবার encrypt করত।
    pub fn hash_source(&self) -> Result<([u8; 32], u64)> {
        match &self.source_file {
            Some(file) => hash_reader(file.try_clone()?),
            None => hash_file(&self.source),
        }
    }

    /// Encrypt করে spool বানানো, lock ছাড়া। ব্যর্থ হলে
    /// spool মুছে error।
    pub fn execute(self) -> Result<EnqueuedSpool> {
        let spool_dir = create_spool_dir(&self.spool_root)?;
        let result = self.execute_into(&spool_dir);
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&spool_dir);
        }
        result
    }

    fn execute_into(self, spool_dir: &Path) -> Result<EnqueuedSpool> {
        // Spool folder create_spool_dir এ private ভাবে তৈরি।
        // Root নতুন হলে তার entry parent এ টেকসই করা।
        sync_dir(&self.spool_root)?;
        if let Some(parent) = self.spool_root.parent() {
            sync_dir(parent)?;
        }
        let file_key = FileKey::try_generate()?;
        let mut spooled: Vec<(PartMeta, PathBuf)> = Vec::new();
        let mut current_part: Option<(u32, std::fs::File, PathBuf)> = None;
        // Positional: clone করা handle এর offset hash এর
        // সাথে ভাগ হয় না, সমান্তরাল hash_source encrypt
        // এর পড়ার জায়গা সরাতে পারে না।
        let reader: Box<dyn std::io::Read> = match &self.source_file {
            Some(file) => Box::new(PositionalReader {
                file: file.try_clone()?,
                offset: 0,
            }),
            None => Box::new(std::fs::File::open(&self.source)?),
        };
        // Prepare এর মাপের এক byte বেশি পর্যন্ত পড়া: file
        // মাঝখানে বেড়ে গেলে manifest মাপ ছাড়াবে আর নিচে
        // বাতিল হবে, অনন্ত spool নয়।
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
        // বাড়া বা কমা দুটোই বাতিল: কমে গেলে আধা লেখা
        // file এর কাটা রূপটাই নতুন version হয়ে উঠে যেত,
        // hash যাচাইয়ে দেখা content আর ওঠা content এক নয়।
        if manifest.total_plaintext_len != self.source_len {
            return Err(state_err("file টা মাঝখানে বদলে গেছে, আবার চেষ্টা করুন"));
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

/// Encrypt শেষ, finish_enqueue র অপেক্ষায়। Finish না হলে
/// (caller ফেলে দিলে) spool মুছে যায়, encrypted part
/// orphan পড়ে থাকে না।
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

/// Cache download এর ধাপ: হয় cache তৈরি, নয়তো lock এর
/// বাইরে করার কাজ (hash যাচাই বা network download)।
pub enum CacheDownloadStep<T> {
    Ready(PathBuf),
    Work(Box<PreparedCacheDownload<T>>),
}

enum CacheWorkKind {
    /// Cache file এর পুরো hash যাচাই, lock এর বাইরে।
    Verify { before: Option<VerifiedCacheFile> },
    /// Network থেকে নামিয়ে অস্থায়ী cache file এ, lock এর
    /// বাইরে। আসল cache path এ rename শুধু finish এ,
    /// অনুমতি আবার যাচাইয়ের পর: মাঝখানে lock হলে
    /// plaintext cache বসবে না, অস্থায়ীটা মুছে যাবে।
    /// Tmp file এর খোলা handle টাই থাকে: execute এ path
    /// আবার খুললে মাঝখানে symlink বসিয়ে plaintext অন্য
    /// file এ লেখানো যেত, আর পুরনো লেজের byte থেকে যেত।
    Download {
        tmp: PathBuf,
        file: Option<std::fs::File>,
    },
}

/// Cache download/যাচাইয়ের প্রস্তুত ধাপ, PreparedEnqueue র
/// একই ধাঁচে: বড় file নামার সময় engine lock ধরা থাকে
/// না, UI/mount আটকায় না। Transport lock শুধু part
/// নামানোর সময় থাকে (একটাই session)।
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
    /// Lock ছাড়া আসল কাজ: hash যাচাই বা part download +
    /// decrypt অস্থায়ী file এ।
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
                        .ok_or_else(|| state_err("cache এর অস্থায়ী file নেই"))?;
                    let written = download_entry_to_writer(
                        &self.transport,
                        self.channel_id,
                        &self.entry,
                        &self.dmk,
                        &self.spool_root,
                        &mut file,
                    )?;
                    file.sync_all()?;
                    // Handle এর নিজের মাপই শেষ কথা: লেজে
                    // বাড়তি byte থাকলে cache নষ্ট হতো।
                    if file.metadata()?.len() != written {
                        return Err(state_err("download copy অসম্পূর্ণ হয়েছে"));
                    }
                    Ok(written)
                })();
                CacheDownloadOutcome::Downloaded(result)
            }
        };
        // Verify তে মোছার কিছু নেই, Download এ tmp finish
        // পর্যন্ত armed থাকে।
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
                // Windows এ share-0 handle খোলা থাকলে মোছা
                // আটকায়: আগে handle, তারপর file।
                drop(file.take());
                let _ = std::fs::remove_file(tmp);
            }
        }
    }
}

/// একটা file এর সব part নামিয়ে decrypt করে writer এ,
/// engine অবস্থা ছাড়াই: transport lock শুধু part নামানোর
/// মুহূর্তে। Transactional: decrypt আগে spool এর অস্থায়ী
/// file এ, সব part আর পুরো file এর hash মিললেই writer এ
/// copy, আধা plaintext কখনোই writer এ যায় না।
fn download_entry_to_writer<T: ChannelTransport, W: std::io::Write>(
    transport: &Arc<Mutex<T>>,
    channel_id: i64,
    entry: &FileEntry,
    dmk: &MasterKey,
    spool: &Path,
    writer: &mut W,
) -> Result<u64> {
    if !entry.missing_parts.is_empty() {
        return Err(state_err("file এর কিছু part channel এ নেই"));
    }
    let file_key = unwrap_file_key(dmk, &entry.wrapped_file_key.0, &entry.wrapped_file_key.1)?;
    let mut addresses = entry.part_addresses.clone();
    addresses.sort_by_key(|(index, _)| *index);
    addresses.dedup_by_key(|(index, _)| *index);
    if addresses.len() != entry.manifest.parts.len() {
        return Err(state_err("file এর সব part এর ঠিকানা নেই"));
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
                    return Err(state_err("part এর মাপ মিলছে না, channel এর file নষ্ট হতে পারে"));
                }
                // একই handle থেকে positional পড়া: path আবার
                // খুললে মাঝখানে বদলানো file decrypt এ যেত।
                let reader = PositionalReader { file, offset: 0 };
                let mut capped = std::io::Read::take(reader, expected.saturating_add(1));
                decryptor.decrypt_part_reader(&mut capped, &mut plain)?;
                Ok(())
            })();
            // Ciphertext temp মোছা ব্যর্থ হলে চুপ নয়।
            match (part_result, std::fs::remove_file(&tmp)) {
                (Err(e), Err(cleanup)) if cleanup.kind() != std::io::ErrorKind::NotFound => {
                    return Err(state_err(&format!("{e}; অস্থায়ী file মোছাও যায়নি: {cleanup}")))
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
            return Err(state_err("download copy অসম্পূর্ণ হয়েছে"));
        }
        // Plaintext temp একই handle থেকে positional পড়া,
        // path আবার খুলে বদলানো file copy করা নয়।
        let reader = PositionalReader {
            file: plain,
            offset: 0,
        };
        let mut capped = std::io::Read::take(reader, written);
        let copied = std::io::copy(&mut capped, writer)?;
        if copied != written {
            return Err(state_err("download copy অসম্পূর্ণ হয়েছে"));
        }
        writer.flush()?;
        Ok(written)
    })();
    // Plaintext temp মোছা ব্যর্থ হলে সফল download বলে
    // চালানো নয়: plaintext spool এ পড়ে থাকত।
    match (result, std::fs::remove_file(&plain_tmp)) {
        (Err(e), Err(cleanup)) if cleanup.kind() != std::io::ErrorKind::NotFound => Err(state_err(
            &format!("{e}; plaintext অস্থায়ী file মোছাও যায়নি: {cleanup}"),
        )),
        (Err(e), _) => Err(e),
        (Ok(written), Ok(())) => Ok(written),
        (Ok(_), Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(state_err("download এর অস্থায়ী file পাওয়া যায়নি"))
        }
        (Ok(_), Err(e)) => Err(e.into()),
    }
}

impl<T: ChannelTransport> Engine<T> {
    pub fn new(transport: T, settings: Settings) -> Self {
        Self::with_transport_handle(Arc::new(Mutex::new(transport)), settings)
    }

    /// আগের engine এর transport handle দিয়েই নতুন engine
    /// (একই session/channel অবস্থা ভাগ করে)।
    pub fn with_transport_handle(transport: Arc<Mutex<T>>, settings: Settings) -> Self {
        Self {
            transport,
            state: SetupState::NeedsLogin,
            settings,
            account_name: None,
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
            cache_pins: Mutex::new(HashMap::new()),
            cache_delete_pending: Mutex::new(std::collections::HashSet::new()),
            #[cfg(test)]
            cache_hash_checks: 0,
            spool_dir: None,
            last_error: None,
            mount_activity_unix: 0,
            lock_generation: 0,
        }
    }

    /// Test এর জন্য দুর্বল KDF আর ছোট part, আসল app এ default।
    /// Production build এ এই পথই নেই।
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

    /// Transport এর lock। Upload এর বড় part পাঠানোর সময়
    /// engine lock ছেড়ে শুধু এই lock ধরা হয়, UI/mount
    /// আটকায় না। Transport দরকার এমন কাজ তখন অপেক্ষা করবে।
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
            return Err(EngineError::Locked("drive locked বা setup শেষ হয়নি".into()));
        }
        Ok(self.dmk.as_ref().unwrap())
    }

    /// Lock এর বাইরে চলা কাজ (upload commit, spool hash)
    /// এখনো এই session এরই কিনা: channel আর drive একই
    /// থাকতে হবে, আর unlock থাকলে DMK ও একই। Lock হয়ে
    /// থাকলে (DMK নেই) একই drive এর হিসাব তবু বসতে পারে,
    /// finalize unlock এর পর হবে; অন্য drive খুলে থাকলে
    /// পুরনো ফলাফল বাতিল।
    fn upload_identity_matches(&self, prepared: &PreparedUpload) -> bool {
        self.channel
            .as_ref()
            .is_some_and(|c| c.id == prepared.channel_id)
            && self.descriptor.as_ref().map(|d| d.drive_id) == prepared.drive_id
            && self.dmk.as_ref().is_none_or(|dmk| dmk.0 == prepared.dmk.0)
    }

    // ---- Login ধাপ ----

    pub fn check_authorized(&mut self) -> Result<bool> {
        let ok = self.transport().is_authorized()?;
        if ok && self.state == SetupState::NeedsLogin {
            self.state = SetupState::NeedsChannel;
        }
        Ok(ok)
    }

    pub fn login_phone(&mut self, phone: &str) -> Result<LoginStep> {
        // Login ধাপের বাইরে ডাকলে Ready/Locked অবস্থা
        // NeedsChannel দিয়ে মুছে যেত, DMK থাকলেও drive
        // locked দেখাত। Code আবার চাওয়া (NeedsCode) চলবে।
        if !matches!(
            self.state,
            SetupState::NeedsLogin | SetupState::NeedsCode | SetupState::NeedsPassword
        ) {
            return Err(state_err("আগেই sign in করা আছে"));
        }
        // Session আগেই থাকলে আবার code চাওয়া নয়। যাচাই
        // ব্যর্থ হলে সেটা "session নেই" নয়: error টাই ফেরে,
        // নইলে অকারণে নতুন code গিয়ে পুরনো session এর
        // ওপর আরেকটা login শুরু হতো।
        if self.transport().is_authorized()? {
            self.state = SetupState::NeedsChannel;
            return Ok(LoginStep::Authorized {
                name: self.account_name.clone().unwrap_or_default(),
            });
        }
        if phone.trim().is_empty() {
            return Err(state_err("phone নম্বর দিতে হবে"));
        }
        let step = self.transport().request_code(phone.trim())?;
        self.apply_login_step(&step);
        Ok(step)
    }

    pub fn login_code(&mut self, code: &str) -> Result<LoginStep> {
        if self.state != SetupState::NeedsCode {
            return Err(state_err("code দেওয়ার ধাপে নেই"));
        }
        let step = self.transport().submit_code(code.trim())?;
        self.apply_login_step(&step);
        Ok(step)
    }

    pub fn login_password(&mut self, password: &str) -> Result<LoginStep> {
        if self.state != SetupState::NeedsPassword {
            return Err(state_err("2FA password দেওয়ার ধাপে নেই"));
        }
        let step = self.transport().submit_password(password)?;
        self.apply_login_step(&step);
        // আসল transport ভুল password এ Ok(NeedsPassword)
        // ফেরত দেয় (নতুন token সহ, আবার চেষ্টার জন্য)।
        // সেটা সফল বলে চালালে UI নীরবে input মুছে দেয়,
        // ব্যবহারকারী বোঝেই না password ভুল হয়েছে। State
        // NeedsPassword ই থাকে, token transport এর কাছে
        // রয়ে যায়, কিন্তু ফলাফল error।
        if matches!(step, LoginStep::NeedsPassword { .. }) {
            return Err(EngineError::Transport("2FA password ভুল, আবার দিন".into()));
        }
        Ok(step)
    }

    fn apply_login_step(&mut self, step: &LoginStep) {
        // শেষ রক্ষা: login ধাপের বাইরে কোনো step এলেও
        // Ready/Locked অবস্থা বদলাবে না।
        if !matches!(
            self.state,
            SetupState::NeedsLogin | SetupState::NeedsCode | SetupState::NeedsPassword
        ) {
            return;
        }
        match step {
            LoginStep::Authorized { name } => {
                self.account_name = Some(name.clone());
                self.state = SetupState::NeedsChannel;
            }
            LoginStep::NeedsCode => self.state = SetupState::NeedsCode,
            LoginStep::NeedsPassword { .. } => self.state = SetupState::NeedsPassword,
        }
    }

    // ---- Channel বাছা ----

    /// অন্য drive এ গেলে আগের drive এর অবস্থা ফেলে দেওয়া।
    /// নইলে পুরনো index/queue/device নতুন drive এ গুলিয়ে যেত,
    /// snapshot এর sequence/hash ও আগের drive এর থেকে যেত।
    fn reset_drive_state(&mut self) {
        // Lock ছাড়া চলা কাজের (health/refresh) পুরনো
        // ফলাফল reset এর পর বসবে না।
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
        // আগের drive এর plaintext cache/memo নতুন drive এ
        // নয়। মোছা ব্যর্থ হলে error টাই থাকে, last_error
        // মুছে সফল বলে চালানো নয়: আগের drive এর plaintext
        // disk এ পড়ে আছে সেটা জানা দরকার।
        self.last_error = match self.clear_cache() {
            Ok(_) => None,
            Err(e) => Some(format!("আগের drive এর cache মোছা যায়নি: {e}")),
        };
    }

    /// Unlock চেষ্টার descriptor তালিকা: candidates থাকলে
    /// সেটাই, নইলে হাতে থাকা একটা।
    fn descriptor_candidate_list(&self) -> Vec<VaultDescriptor> {
        // Local descriptor আগে: Argon2 budget এর মধ্যে আসলটা
        // আগে চেষ্টা হবে, channel flood ভুয়া copy দিয়ে সেটা
        // budget এর বাইরে ঠেলতে পারবে না।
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
        // বাকিরা generation এর দুই প্রান্ত থেকে পালা করে:
        // শুধু বেশি generation আগে চেষ্টা করলে ভুয়া বেশি
        // generation এর flood Argon2 budget খেয়ে আসলটা
        // (সাধারণত কম generation এ) budget এর বাইরে
        // ঠেলে দিত। দুই প্রান্ত পালা করে এলে আসল পুরনো
        // আর আসল নতুন দুটোই শুরুতেই চেষ্টা হয়; কোনটা
        // আসল শেষ কথা MAC যাচাইয়েই ঠিক হয়, ক্রমে নয়।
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

    /// Channel scan থেকে descriptor candidate সব: descriptor
    /// message আর snapshot header এর anchor copy দুটোই।
    /// শুধু descriptor message দেখলে নতুনটা মুছে/ভুয়া বসিয়ে
    /// পুরনো passphrase ফেরানো বা আসলটা আড়াল করা যেত;
    /// snapshot এর ভিতরের copy তখনো আসল generation টা ধরে
    /// রাখে। Ranking unauthenticated generation দিয়ে নয়:
    /// এই PC তে আগে আসল বলে জানা drive_id থাকলে শুধু সেই
    /// drive এর candidate, ভুয়া অন্য drive বাদ। বাকি যাচাই
    /// unlock এ MAC দিয়ে, generation শুধু আসলদের মধ্যে।
    ///
    /// Cap পেরোলে বাছাইও generation দিয়ে নয়: snapshot
    /// anchor, সবচেয়ে পুরনো descriptor message আর
    /// সবচেয়ে নতুন, তিন দিক থেকে জায়গা রাখা হয়। ভুয়া
    /// বেশি generation এর flood আসল পুরনো copy আর anchor
    /// copy কে cap এর বাইরে ঠেলতে পারে না। তবু scan
    /// কাটা পড়লে truncated চিহ্ন থাকে আর unlock
    /// fail-closed থাকে: cap এর বাইরে আরও নতুন আসল
    /// descriptor থাকতে পারে, সেটা অনুমান করা যায় না।
    /// পরের পরিষ্কার scan এ চিহ্নটা আবার হিসাব হয়
    /// (`scan_truncated` marker সহ), আগের scan এর চিহ্ন
    /// চিরদিন আটকে থাকে না।
    fn collect_descriptor_candidates(
        &mut self,
        messages: &[ScannedMessage],
        scan_truncated: bool,
    ) -> Vec<(u64, i64, VaultDescriptor)> {
        // (generation, message_id, descriptor, snapshot anchor কিনা)
        let mut candidates: Vec<(u64, i64, VaultDescriptor, bool)> = Vec::new();
        for m in messages {
            // Caption তুলনায় প্রতি message এ format! নয়।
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
        if candidates
            .iter()
            .any(|(_, _, d, _)| self.known_heads.contains_key(&d.drive_id))
        {
            candidates.retain(|(_, _, d, _)| self.known_heads.contains_key(&d.drive_id));
        }
        // Dedup পুরো encode ধরে, MAC সহ: একই body তে ভুয়া
        // MAC বসানো নতুন copy আসল copy কে সরিয়ে দিতে পারবে
        // না। হুবহু একই copy অনেকবার থাকলে একটা থাকে,
        // সবচেয়ে পুরনো message id আর anchor চিহ্ন সহ।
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
        // Engine স্তরেই সীমা: transport যাই হোক, candidate
        // তালিকা সীমাহীন বাড়বে না (Argon2 খরচও বাঁধা থাকে)।
        const MAX_DESCRIPTOR_CANDIDATES: usize = 288;
        let over_cap = candidates.len() > MAX_DESCRIPTOR_CANDIDATES;
        if over_cap {
            let mut selected: std::collections::HashSet<Vec<u8>> = Default::default();
            let mut take = |pool: &mut Vec<&(u64, i64, VaultDescriptor, bool)>, quota: usize| {
                for candidate in pool.drain(..).take(quota) {
                    selected.insert(candidate.2.encode());
                }
            };
            // Snapshot anchor আগে: descriptor flood snapshot
            // এর ভিতরের আসল copy কে ঠেলতে পারবে না।
            let mut anchors: Vec<_> = candidates.iter().filter(|c| c.3).collect();
            anchors.sort_by_key(|c| std::cmp::Reverse(c.1));
            take(&mut anchors, 64);
            // সবচেয়ে পুরনো descriptor message: flood পরে
            // এলেও আসল প্রথম copy গুলো থাকে।
            let mut oldest: Vec<_> = candidates.iter().filter(|c| !c.3).collect();
            oldest.sort_by_key(|c| c.1);
            take(&mut oldest, 112);
            // সবচেয়ে নতুনও: আসল সাম্প্রতিক বদল flood এর
            // ঠিক আগে থাকলে সেটাও থাকে।
            let mut newest: Vec<_> = candidates.iter().filter(|c| !c.3).collect();
            newest.sort_by_key(|c| std::cmp::Reverse(c.1));
            take(&mut newest, 112);
            // বাকি জায়গা generation ধরে ভরা।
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

    /// বর্তমান drive এর মনে রাখা মাথা map এ তোলা। শুধু
    /// এগিয়ে যায়, পিছিয়ে নয়: rollback অবস্থায় save হলেও
    /// আগের নতুন চিহ্ন মুছবে না।
    fn remember_known_head(&mut self) {
        let Some(descriptor) = &self.descriptor else {
            return;
        };
        let drive_id = descriptor.drive_id;
        let sequence = self.known_snapshot_sequence.max(self.snapshot_sequence);
        let hash = if self.snapshot_sequence >= self.known_snapshot_sequence
            && self.snapshot_sequence > 0
        {
            self.snapshot_hash
        } else {
            self.known_snapshot_hash
        };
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

    /// Drive বাছার পর ওই drive এর মনে রাখা মাথা ফিরিয়ে আনা।
    /// Legacy (drive পরিচয়হীন) চিহ্ন এখানে কারো হয় না:
    /// বাছা descriptor টা তখনো যাচাই হয়নি, অন্য drive এর
    /// হলেও legacy চিহ্ন তার হয়ে গেলে আসল drive snapshot
    /// rollback যাচাই হারাত। Claim শুধু MAC মেলা আসল
    /// unlock এর পর, [`Self::claim_legacy_head`] দিয়ে।
    fn apply_known_head(&mut self, drive_id: [u8; 16]) {
        let head = self.known_heads.get(&drive_id).copied().unwrap_or_default();
        self.known_snapshot_sequence = head.snapshot_sequence;
        self.known_snapshot_hash = head.snapshot_hash;
        self.known_descriptor_generation = head.descriptor_generation;
    }

    /// Legacy head শুধু MAC মেলা আসল drive এই যাবে, আর
    /// ওই drive এর নিজের চিহ্ন থাকলেও দুটো মিলিয়ে সবচেয়ে
    /// নতুনটাই থাকবে: legacy পড়ে থাকলে পরে অন্য drive
    /// সেটা দখল করতে পারত। এই PC তে বানানো নতুন drive
    /// কখনোই দাবিদার নয়: legacy চিহ্নটা তার আগের অন্য
    /// drive এর, দখল করলে নিজের লেখা rollback বলে আটকাত।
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

    /// আসল (MAC মেলা) descriptor দেখা গেছে: generation মনে
    /// রাখা, যাতে পরে নতুনটা মুছে পুরনোটা ফেরালে ধরা পড়ে।
    fn note_authentic_descriptor(&mut self, descriptor: &VaultDescriptor) {
        self.known_descriptor_generation =
            self.known_descriptor_generation.max(descriptor.generation);
        let head = self.known_heads.entry(descriptor.drive_id).or_default();
        head.descriptor_generation = head.descriptor_generation.max(descriptor.generation);
    }

    /// এই drive এ আগে এর চেয়ে নতুন descriptor দেখা গেছে কিনা।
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
        // নতুন channel এ app এর logo default ছবি। ব্যর্থ হলে
        // channel তৈরি আটকায় না, কারণটা রেখে দেওয়া হয়।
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

    /// তালিকার index ধরে বাছা, UI তে ব্যবহারকারী যেটা ছুঁয়েছে।
    pub fn choose_channel_at(&mut self, index: usize) -> Result<bool> {
        let channel = self
            .available_channels
            .get(index)
            .cloned()
            .ok_or_else(|| state_err("ওই channel তালিকায় নেই"))?;
        self.choose_existing_channel(channel)
    }

    /// Existing channel এ user হ্যাঁ বললে logo বসানো। না বললে
    /// এই method ডাকাই হয় না, channel এর নিজের ছবি থাকে।
    pub fn apply_channel_logo(&mut self) -> Result<()> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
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
            .ok_or_else(|| state_err("channel নেই"))?;
        let admins = self.transport().list_admins(channel.id)?;
        self.admins = admins;
        Ok(self.admins.clone())
    }

    pub fn add_admin(&mut self, username: &str, preset: AdminPreset) -> Result<()> {
        // Admin যোগ মালিকের কাজ: folder সীমাবদ্ধ/read-only
        // device নিজের account কে admin বানিয়ে সীমা এড়াতে
        // পারবে না। Lock অবস্থায়ও নয়।
        self.require_unlocked()?;
        self.authorize_owner_self()?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        // শুধু একটা leading @ চলবে। "@@user" বা ভিতরে ফাঁক
        // থাকা নাম trim করে ঠিক বানানো হবে না, বাতিল হবে।
        let username = username.trim();
        let username = username.strip_prefix('@').unwrap_or(username);
        if username.is_empty()
            || username.starts_with('@')
            || username.chars().any(|c| c.is_whitespace())
        {
            return Err(state_err("admin এর username দিতে হবে"));
        }
        self.transport().add_admin(channel.id, username, preset)?;
        // Admin যোগ হয়েছে সত্যি, তাই Ok; কিন্তু তালিকা refresh
        // ব্যর্থ হলে চুপচাপ পুরনো তালিকা দেখানো নয়, জানানো হয়।
        if let Err(e) = self.refresh_admins() {
            self.last_error = Some(format!(
                "admin যোগ হয়েছে, কিন্তু admin তালিকা refresh হয়নি: {e}"
            ));
        }
        Ok(())
    }

    // ---- Session (keyring) আর device ----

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
        // সরানো device passphrase দিয়ে ফিরলে সেটা rejoin:
        // register এ নতুন বলে is_new হবে, কিন্তু খবরটা
        // DeviceSeen গেলে অন্য device এর সরানো-চিহ্ন সরবে
        // না, ওখানে device টা ফিরবেই না।
        let was_removed = via_passphrase && self.devices.removed.contains(&self.device_id);
        if via_passphrase {
            self.devices.allow_rejoin(&self.device_id);
        }
        let is_new = self.devices.register(self.device_id, name.clone(), now);
        // Revoked অবস্থা থেকে শুধু passphrase দিয়ে ঢুকলেই আবার
        // সক্রিয়। Keyring session দিয়ে ঢুকলে নয়, নইলে revoke
        // করেও session থাকা device নিজে নিজে ফিরে আসত।
        // Blocked হলে হবে না, আগে unblock লাগবে।
        let reactivated = via_passphrase && self.devices.reactivate(&self.device_id, now);
        if was_removed || reactivated {
            self.device_rejoin_pending = true;
        }
        if self.selected_device.is_none() {
            self.selected_device = Some(self.device_id);
        }
        // নতুন device বা ফিরে আসা device এর খবর journal দিয়ে
        // অন্য device গুলোতে যাবে। Blocked হলে খবর নয়, আটকানোই
        // শেষ কথা, unlock এর পরের যাচাইয়ে ধরা পড়বে।
        let blocked = self
            .devices
            .devices
            .get(&self.device_id)
            .map(|d| d.state == DeviceState::Blocked)
            .unwrap_or(false);
        // Paused device journal এ কিছু লিখবে না, DeviceSeen ও
        // নয়: pause মানে metadata লেখাও বন্ধ। Resume হলে
        // pending খবরটা তখন যাবে।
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
            // ফিরে আসা (reactivated/removed থেকে) হলে
            // DeviceRejoined, শুধু সেটাই অন্য device এ
            // revoke/remove তুলবে। নতুন device হলে
            // DeviceSeen, ওটা revoke উল্টায় না (H6)। Pending
            // পুনঃচেষ্টাতেও ধরনটা মনে থাকে। তবে মাঝখানে
            // আবার revoke/remove হয়ে গেলে পুরনো rejoin
            // খবর পাঠিয়ে সেটা উল্টানো নয়, pending থাকবে।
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
                    // চুপচাপ ফেলা নয়: অন্য device এই device কে
                    // চিনবে না, পরের sync এ আবার চেষ্টা হবে।
                    self.device_journal_pending = true;
                    self.last_error =
                        Some(format!("device এর খবর channel এ যায়নি, আবার চেষ্টা হবে: {e}"));
                }
            }
        } else if (is_new || reactivated || was_removed) && !blocked {
            // এখনো Ready নয় (recovery unlock এর মাঝপথ):
            // journal পরে যাবে, Ready হলে আবার register হবে।
            self.device_journal_pending = true;
        }
    }

    /// নিজের device blocked হলে drive খুলবে না, passphrase দিলেও
    /// নয়। Unlock এর শেষে এটা যাচাই হয়।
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
                "এই device block করা আছে, অন্য device থেকে unblock করতে হবে",
            ));
        }
        Ok(())
    }

    /// Channel থেকে আবার পড়া: index, version ইতিহাস, device
    /// তালিকা। অন্য device এর revoke/block এখানেই কার্যকর হয়,
    /// নিজের device আটকালে drive lock হয়ে যাবে।
    pub fn sync_from_channel(&mut self) -> Result<bool> {
        let scan = self.begin_channel_sync()?;
        let messages = scan.scan()?;
        self.finish_channel_sync(&scan, messages)
    }

    /// Sync এর network অংশ (channel scan) engine lock এর
    /// বাইরে চালানোর জন্য প্রস্তুত ধাপ। Scan চলার সময়
    /// UI/mount আটকাবে না; ফলাফল finish এ বসে, তখন
    /// session বদলে গিয়ে থাকলে (lock/অন্য vault) পুরনো
    /// scan এর ফল বাতিল হয়।
    pub fn begin_channel_sync(&self) -> Result<ChannelSync<T>> {
        let (Some(dmk), Some(channel)) = (self.dmk.clone(), self.channel.clone()) else {
            return Err(state_err("আগে unlock করতে হবে"));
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
        // Scan এর মাঝে lock হয়ে বা অন্য channel/vault
        // খুললে এই ফলাফল আর এই session এর নয়।
        let same_session = self.dmk.as_ref().is_some_and(|dmk| dmk.0 == scan.dmk.0)
            && self
                .channel
                .as_ref()
                .is_some_and(|c| c.id == scan.channel_id)
            && self.descriptor.as_ref().map(|d| d.drive_id) == scan.drive_id;
        if !same_session {
            return Err(state_err("sync এর মাঝে session বদলে গেছে"));
        }
        self.load_index_from_messages(messages)?;
        let result = match self.devices.devices.get(&self.device_id) {
            Some(d) if d.state == DeviceState::Blocked => {
                self.lock();
                Err(state_err("এই device block করা হয়েছে, drive lock"))
            }
            Some(d) if d.state == DeviceState::Revoked => {
                self.lock();
                Err(state_err(
                    "এই device এর session বাতিল হয়েছে, passphrase দিয়ে আবার ঢুকুন",
                ))
            }
            None if self.devices.removed.contains(&self.device_id) => {
                self.lock();
                Err(state_err("এই device তালিকা থেকে সরানো হয়েছে, drive lock"))
            }
            _ if self.device_journal_pending => {
                self.register_self_device(now_unix(), false);
                Ok(true)
            }
            None => {
                // তালিকায় নেই মানেই সরানো নয়: DeviceSeen
                // journal হারালে/পড়া না গেলে নিজের device
                // অনুপস্থিত থাকতে পারে। সরানোদের তালিকায়
                // থাকলেই শুধু lock, নইলে আবার নথিভুক্ত।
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

    /// Last sync indicator এর একমাত্র প্রমাণ: সফল channel
    /// sync। প্রতি পাঁচ মিনিটের sync এ log ভরানো নয়, আগের
    /// Sync চিহ্ন বদলে শুধু সর্বশেষটাই থাকে। Upload/download
    /// activity থেকে sync হয়েছে বলে ধরা হয় না।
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
            .is_some_and(|error| error.starts_with("sync এ সমস্যা:"))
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
        // Checkpoint decode ব্যর্থ: এই device এর সীমা/revoke
        // অজানা। Local হিসাব কড়া থাকলেও সেটা পুরনো হতে
        // পারে, আর local এ কিছু না থাকা মানেই অনিয়ন্ত্রিত
        // নয়। সব কাজ বন্ধ, বৈধ checkpoint এলে কাটবে।
        if self.restrictions_unknown {
            return Err(EngineError::Locked(
                "device সীমার হিসাব পড়া যায়নি, নিরাপত্তার জন্য কাজ বন্ধ রাখা হয়েছে".to_string(),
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
        // Recovery Codes এর ভিতরের folder ও লুকানো: শুধু
        // folder টা নিজে নয়, তার বংশধরও। Allowed তালিকায়
        // পূর্বপুরুষ থাকলেও আলাদা অনুমতি ছাড়া ঢোকা নয়।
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
                                "এই device এর অনুমতি নেই: RecoveryCodesHidden".to_string(),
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
            // Allowed folder মানে তার পুরো subtree: নইলে
            // সীমাবদ্ধ device allowed folder এর ভিতরে
            // subfolder বানিয়ে তাতে sync/upload ই করতে
            // পারত না (নতুন folder তালিকায় নেই বলে), অথচ
            // folder বানানো parent এর অনুমতিতেই হতো।
            // পূর্বপুরুষ allowed হলে ওই পূর্বপুরুষ ধরেই আবার
            // যাচাই: state/read-only/monthly সীমা একই থাকে।
            // মাঝের folder trash এ থাকলে inheritance নয়।
            Decision::Deny(DenyReason::FolderNotAllowed) => {
                let Some(folder) = folder else {
                    return Err(EngineError::Locked(
                        "এই device এর অনুমতি নেই: FolderNotAllowed".to_string(),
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
                                    "এই device এর অনুমতি নেই: {reason:?}"
                                ))),
                            };
                        }
                        cursor = entry.parent;
                    }
                }
                Err(EngineError::Locked(
                    "এই device এর অনুমতি নেই: FolderNotAllowed".to_string(),
                ))
            }
            Decision::Deny(reason) => Err(EngineError::Locked(format!(
                "এই device এর অনুমতি নেই: {reason:?}"
            ))),
        }
    }

    /// মালিকের কাজের অনুমতি: recovery code যোগ, passphrase
    /// বদল/reset, passphrase দেখা। Folder সীমাবদ্ধ বা
    /// read-only device এগুলো পারবে না: Modify folder ছাড়া
    /// ডাকলে সীমাবদ্ধ device ও পেরিয়ে যেত, নিজের recovery
    /// code বানিয়ে পুরো drive দখল বা passphrase বদলে
    /// মালিককে lock করা যেত।
    fn authorize_owner_self(&self) -> Result<()> {
        // অসম্পূর্ণ journal এ restriction record টাই হারিয়ে
        // থাকতে পারে: তখন মালিকের কাজ চললে সীমাবদ্ধ device
        // ওই ফাঁকে recovery code/passphrase বদলে ফেলত।
        if self.index_incomplete {
            return Err(state_err("তালিকা অসম্পূর্ণ, মালিকের কাজ বন্ধ রাখা হয়েছে"));
        }
        self.authorize_owner_self_allow_incomplete()
    }

    fn authorize_owner_self_allow_incomplete(&self) -> Result<()> {
        // Checkpoint decode ব্যর্থ হলে মালিক কিনা তাও অজানা:
        // repair/passphrase/recovery কোনোটাই নয়, নইলে
        // সীমাবদ্ধ device ওই ফাঁকে দখল নিত।
        if self.restrictions_unknown {
            return Err(state_err(
                "device সীমার হিসাব পড়া যায়নি, মালিকের কাজ বন্ধ রাখা হয়েছে",
            ));
        }
        match self.devices.authorize_owner(&self.device_id) {
            Decision::Allow => Ok(()),
            Decision::Deny(reason) => Err(EngineError::Locked(format!(
                "এই device এর অনুমতি নেই: {reason:?}"
            ))),
        }
    }

    /// Folder rename/trash/restore এ নিজের folder আর parent
    /// দুটোতেই Modify লাগবে। শুধু parent দেখলে allowed
    /// parent এর ভিতরের না-দেখা folder (Recovery Codes সহ)
    /// বদলানো যেত; শুধু নিজেরটা দেখলে allowed folder টা
    /// parent এর তালিকা থেকে সরানো/নাম বদলানো যেত, অথচ
    /// parent টা device এর নাগালের বাইরে। Parent না থাকলে
    /// (orphan folder) মালিক device ছাড়া নয়, folder ছাড়া
    /// Modify যাচাই সীমাবদ্ধ device কেও পেরিয়ে যেত।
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

    /// Mount এ folder টা সরাসরি ব্যবহার করা যাবে কিনা
    /// (ভিতরের file দেখা/পড়া)। Allowed folder তালিকা আর
    /// Recovery Codes লুকানো, দুটোই এখানে ধরা পড়ে।
    pub(crate) fn device_can_access_folder(&self, folder: &FolderId, now: i64) -> bool {
        self.authorize_self(DeviceAction::View, Some(folder), now)
            .is_ok()
    }

    /// Folder টা পেরিয়ে allowed folder এ যাওয়া যাবে কিনা।
    /// সরাসরি access থাকলে তো বটেই, allowed folder এর
    /// পূর্বপুরুষ হলেও পেরোনো যাবে, কিন্তু তখন ওই folder এর
    /// নিজের file দেখা যাবে না (সেটা access এর কাজ)।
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
        // Recovery Codes allowed তালিকায় থাকলেও আলাদা
        // অনুমতি ছাড়া তার দিকে পেরোনোও নয়, নইলে folder
        // টার নামই দেখা যেত।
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

    /// কার্যকর গতি সীমা byte/second এ: Settings (KiB/s) আর
    /// এই device এর সীমার (byte/second) মধ্যে যেটা ছোট।
    /// Device সীমা শুধু তালিকায় থাকলে চলবে না, transport এ
    /// বসাতে হবে। একক একটাই, bits/bytes গুলিয়ে যাবে না।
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

    /// নতুন session wrap key বানানো। OS random ব্যর্থ হলে
    /// panic নয়: চাবি নেই বলে ধরা হয়, session মোড়ানো হবে
    /// না, passphrase পথ থাকবে, কারণটা জানানো হয়।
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
                    Some("session wrap key বানানো যায়নি, passphrase ছাড়া আবার খুলবে না".into());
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
            self.session_error = Some("session save হয়নি, passphrase ছাড়া আবার খুলবে না".to_string());
            return;
        };
        // v3: DMK কাঁচা keyring এ নয়। State folder এর wrap key
        // দিয়ে মোড়ানো, channel/drive/device AAD তে বাঁধা, ভিতরে
        // মেয়াদ। device-id.txt হারালে নতুন random id হবে, তখন
        // session দিয়ে খুলবে না, passphrase লাগবে: নইলে
        // revoked/blocked device শুধু id file মুছেই নতুন device
        // সেজে session দিয়ে ঢুকে যেত। Keyring entry একা কেউ
        // পড়তে পারলেও (একই user এর অন্য app) DMK পাবে না,
        // wrap key file টাও লাগবে।
        if !self.session_wrap_key_persisted {
            // চাবি file এ বসেনি: এই মোড়ক restart এর পর
            // খুলবে না, ভাঙা session keyring এ বসানো নয়।
            // কারণটা session_error এ থাকে, চাপা পড়ে না।
            self.session_error =
                Some("session wrap key save হয়নি, passphrase ছাড়া আবার খুলবে না".to_string());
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

    /// Keyring এ session থাকলে passphrase ছাড়াই খোলা। Channel আর
    /// descriptor আগে বাছা থাকতে হবে, drive মিললেই খুলবে।
    pub fn restore_session(&mut self) -> Result<bool> {
        if self.session_clear_failed {
            return Ok(false);
        }
        let (Some(channel), Some(descriptor)) = (&self.channel, &self.descriptor) else {
            return Ok(false);
        };
        let channel_id = channel.id;
        // সবচেয়ে নতুন candidate টা ভুয়া অন্য drive এর হলে
        // শুধু তার drive_id দিয়ে keyring খুঁজলে আসল session
        // পাওয়া যেত না। Candidate দের প্রতিটা drive_id ধরে
        // session খোঁজা হয়, MAC মেলা আসলটাই শেষ কথা।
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
                    // এক drive এর keyring entry নষ্ট হলে বাকি
                    // candidate এর session চেষ্টা বন্ধ হবে না।
                    self.session_error = Some(e.to_string());
                    continue;
                }
            };
            let secret = zeroize::Zeroizing::new(secret);
            let parts: Vec<&str> = secret.split(':').collect();
            // পুরনো v2 তে কাঁচা DMK ছিল: চলবে না, মুছে ফেলা হয়
            // যাতে কাঁচা চাবি keyring এ পড়ে না থাকে। একবার
            // passphrase দিয়ে ঢুকলেই v3 বসবে।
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
            // Wrap key না থাকলে (file হারিয়েছে) নতুন বানিয়ে
            // চেষ্টা নয়, passphrase পথই চলবে।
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
            // Session DMK দিয়ে MAC যাচাই: বদলানো copy session
            // দিয়ে খুলবে না, পরের আসল candidate নেওয়া হবে।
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
            // একই generation এ আলাদা আসল descriptor থাকলে
            // fork: session দিয়ে কোনো শাখাই বাছা যাবে না।
            // Scan কাটা পড়লে local descriptor হুবহু না মিললে
            // পুরনো copy replay হতে পারে, session নয়।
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
        // নতুন descriptor মুছে পুরনোটা ফেরানো হলে session
        // দিয়েও খুলবে না, passphrase পথেও একই বাধা।
        if self.descriptor_rolled_back(&authentic) {
            self.last_error = Some(
                "channel এর vault descriptor আগের দেখা descriptor এর চেয়ে পুরনো, unlock বন্ধ রাখা হয়েছে"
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
        // Revoked/সরানো device session দিয়ে ঢুকতে পারবে না,
        // passphrase দিয়ে আসতে হবে। Register করার আগেই যাচাই,
        // নইলে সরানো device নতুন বলে আবার ঢুকে যেত।
        if self.devices.removed.contains(&self.device_id) {
            self.lock();
            return Err(state_err("এই device তালিকা থেকে সরানো হয়েছে"));
        }
        if self
            .devices
            .devices
            .get(&self.device_id)
            .is_some_and(|d| d.state == DeviceState::Revoked)
        {
            self.lock();
            return Err(state_err(
                "এই device এর session বাতিল হয়েছে, passphrase দিয়ে আবার ঢুকুন",
            ));
        }
        self.state = SetupState::Ready;
        self.register_self_device(now_unix(), false);
        self.ensure_self_not_blocked()?;
        // সক্রিয় ব্যবহারে মেয়াদ এগিয়ে যায়: অর্ধেকের বেশি
        // পেরিয়ে থাকলে session আবার save করে TTL refresh,
        // নইলে প্রতিদিন ব্যবহার করলেও 30 দিনে হঠাৎ
        // passphrase চাইত। প্রতি restore এ নয়, keyring
        // লেখা/অনুমতি prompt অকারণে বারবার নয়।
        if expiry.saturating_sub(now_unix()) < SESSION_TTL_SECS / 2 {
            self.save_session();
        }
        self.restore_pending();
        Ok(true)
    }

    /// Device তালিকার স্থির ক্রম: নাম, তারপর পরিচয়। HashMap
    /// এর ক্রম প্রতিবার বদলাতে পারে, পর্দার সারি আর বাছাইয়ের
    /// index একই ক্রমে না থাকলে ভুল device বাছা হতো।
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
            .ok_or_else(|| state_err("ওই device নেই"))?;
        self.selected_device = Some(id);
        Ok(())
    }

    /// Device সীমা বদলের anchor: descriptor generation বাড়িয়ে
    /// channel এ তোলা। পরে কেউ নতুন snapshot/journal মুছে
    /// পুরনো snapshot ফেরালে ভিতরের descriptor generation
    /// বর্তমানের চেয়ে পুরনো দেখে load লেখা বন্ধ রাখবে, সীমা
    /// চুপচাপ উঠে যাবে না।
    fn anchor_descriptor_generation(&mut self) -> Result<()> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let dmk = self.require_unlocked()?.clone();
        let mut descriptor = self.ensure_descriptor_current(&dmk)?;
        descriptor.bump_generation()?;
        descriptor.seal_metadata(&dmk)?;
        self.post_record_verified(channel.id, "descriptor", &descriptor.encode())?;
        self.note_authentic_descriptor(&descriptor);
        self.descriptor = Some(descriptor);
        // Snapshot ও নতুন descriptor embed করে উঠবে, নইলে
        // পরের স্বাভাবিক load এই stale ধরে লেখা বন্ধ হতো।
        // Snapshot ব্যর্থ হলে anchor তবু থাকে: পরের load
        // fail-closed হয়ে owner repair চাইবে, সীমা উঠবে না।
        self.snapshot_anchor_bypass = true;
        self.post_snapshot_best_effort(now_unix());
        self.snapshot_anchor_bypass = false;
        Ok(())
    }

    /// Device নিয়ন্ত্রণ: revoke, block, unblock, pause, resume,
    /// read-only চালু/বন্ধ, remove। বেছে নেওয়া device এর ওপর।
    pub fn device_control(&mut self, control: &str) -> Result<()> {
        self.require_unlocked()?;
        let id = self
            .selected_device
            .ok_or_else(|| state_err("device বাছা হয়নি"))?;
        // Device নিয়ন্ত্রণ মালিকের কাজ। শুধু নিজেকে আরও
        // আটকানো (block/revoke/pause/read-only-on) সীমাবদ্ধ
        // device ও পারবে; অন্য device বদলানো বা নিজের সীমা
        // তোলা (unblock/resume/read-only-off/reactivate/remove)
        // অনিয়ন্ত্রিত মালিক device ছাড়া নয়, নইলে সীমাবদ্ধ
        // device মালিককে block করে বা নিজেকে ছাড়িয়ে নিত।
        let self_tightening = id == self.device_id
            && matches!(control, "block" | "revoke" | "pause" | "read-only-on");
        if !self_tightening {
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
            _ => return Err(state_err("অজানা device নিয়ন্ত্রণ")),
        };
        if !done {
            self.devices = before;
            return Err(state_err("device নিয়ন্ত্রণ করা যায়নি"));
        }
        // নিয়ন্ত্রণ journal দিয়ে অন্য device এ ছড়াবে। Journal
        // fail হলে স্থানীয় বদলও ফিরিয়ে নেওয়া হয়, দুই জায়গায়
        // দুই অবস্থা থাকবে না।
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
                    return Err(state_err("device নিয়ন্ত্রণ করা যায়নি"));
                }
            }
        };
        if let Err(e) = self.journal(record, now) {
            self.devices = before;
            return Err(e);
        }
        self.anchor_descriptor_generation()?;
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
        // নিজের device আটকালে সঙ্গে সঙ্গে lock।
        if id == self.device_id && matches!(control, "block" | "revoke" | "remove") {
            self.lock();
        }
        Ok(())
    }

    /// Device এর গতি/মাসের সীমা বসানো, journal দিয়ে ছড়ায়।
    /// শুধু মালিক device। Journal ব্যর্থ হলে স্থানীয় বদল ফেরত।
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
            return Err(state_err("device নেই"));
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

    /// Device কোন folder দেখতে পারবে তা বসানো, journal দিয়ে
    /// ছড়ায় (tag 18)। শুধু মালিক device। Local devices.txt
    /// বদলে এই সীমা তোলা যাবে না: sync এ journal ই আসল।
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
            return Err(state_err("device নেই"));
        }
        // Recovery Codes folder চেনা থাকলে তার পরিচয়ও
        // record এ যাবে, নইলে অন্য device নাম দেখে চিনতে
        // হতো আর নাম বদলালে gate ফাঁকি যেত।
        if self.devices.recovery_folder_id.is_none() {
            // নাম ধরে চেনা শুধু root এর একমাত্র "Recovery Codes"
            // হলেই: nested/decoy একই নামের folder ভুল করে
            // স্থায়ী gate হয়ে আসলটা খোলা রেখে দিত। একাধিক
            // বা শুধু nested থাকলে adopt নয়, error।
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
                _ => {
                    return Err(state_err(
                        "একাধিক Recovery Codes folder আছে, কোনটা আসল বোঝা যাচ্ছে না",
                    ))
                }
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

    /// Journal gap মেনে নিয়ে repair: শুধু মালিক, আর
    /// incomplete এর একমাত্র কারণ gap হলেই। Snapshot বসলে
    /// watermark/seen লেখা থাকে, পরের load এ gap আর ফেরে না।
    pub fn journal_gap_pending(&self) -> bool {
        self.index_incomplete && self.journal_gap_only
    }

    /// Rollback anchor (snapshot-head.txt) পড়া যায়নি বলে
    /// unlock বন্ধ আছে কিনা। UI তে repair এর পথ দেখানোর
    /// জন্য, নইলে এক byte নষ্ট হলেই vault চিরদিনের জন্য
    /// আটকে যেত, file হাতে সারানো ছাড়া পথ থাকত না।
    pub fn known_head_repair_pending(&self) -> bool {
        self.known_head_unreadable
    }

    /// নষ্ট anchor মেনে নিয়ে repair: ব্যবহারকারী নিজে
    /// passphrase দিয়ে নিশ্চিত করলেই কেবল। Passphrase দিয়ে
    /// আসল descriptor খুলে channel এর বর্তমান অবস্থাই নতুন
    /// anchor ধরা হয়, anchor file আবার লেখা হয়, তারপর
    /// স্বাভাবিক unlock অবস্থায় থাকে।
    ///
    /// সতর্কতা: anchor নষ্ট থাকা অবস্থায় channel এ পুরনো
    /// descriptor ফেরানো থাকলে এই repair সেটাই মেনে নেবে।
    /// তাই UI তে পরিষ্কার সতর্কতা দিয়ে ব্যবহারকারীর নিজের
    /// সিদ্ধান্তেই এই পথ। ভুল passphrase এ কিছুই বদলায়
    /// না, flag আগের মতোই থাকে। আংশিক পড়া anchor সারি
    /// থেকে জানা generation এর চেয়ে পুরনো descriptor হলে
    /// unlock নিজেই আটকাবে, repair ও হবে না।
    pub fn repair_known_head_anchor(&mut self, passphrase: &str) -> Result<()> {
        if !self.known_head_unreadable {
            return Err(state_err("anchor repair এর অবস্থা নেই"));
        }
        let dir = self
            .state_dir
            .clone()
            .ok_or_else(|| state_err("local state folder জানা নেই, anchor repair হবে না"))?;
        // সাময়িকভাবে flag তুলে স্বাভাবিক unlock পথেই যাচাই:
        // passphrase, descriptor MAC, generation, scan, সব
        // যাচাই হুবহু একই থাকে, আলাদা দুর্বল পথ বানানো নয়।
        self.known_head_unreadable = false;
        if let Err(e) = self.unlock(passphrase) {
            // ব্যর্থ হলে fail-closed অবস্থা ফিরিয়ে দেওয়া:
            // flag, restriction, incomplete সব আগের মতো।
            self.known_head_unreadable = true;
            self.restrictions_unknown = true;
            self.index_incomplete = true;
            return Err(e);
        }
        // Unlock সফল: channel এর বর্তমান অবস্থা মেনে নেওয়া
        // হয়েছে। পুরনো commit hash এর দাবি আর থাকবে না,
        // anchor file নতুন করে লেখা হবে যাতে পরের restart
        // এ আবার আটকায় না।
        self.expected_snapshot_head_hash = None;
        if let Err(e) = self.save_local_state(&dir) {
            // Anchor লেখা যায়নি: এই session খোলা থাকলেও
            // repair সম্পূর্ণ নয়, পরের restart এ আবার
            // আটকাবে। চুপচাপ সফল বলা নয়।
            self.known_head_unreadable = true;
            return Err(e);
        }
        Ok(())
    }

    pub fn accept_journal_gap_and_repair(&mut self, now: i64) -> Result<()> {
        self.require_unlocked()?;
        // Session-only unlock এ repair নয়: passphrase জানা
        // owner ই হারানো record মেনে checkpoint বসাবেন।
        if self.passphrase_memory.is_none() {
            return Err(state_err(
                "journal repair করতে passphrase দিয়ে unlock করে আবার চেষ্টা করুন",
            ));
        }
        if !self.index_incomplete || !self.journal_gap_only {
            return Err(state_err("journal gap repair এর অবস্থা নেই"));
        }
        // Snapshot descriptor stale হলে restrictions_unknown
        // থাকে বলে owner authorize নিজেই আটকাত; সেখানে
        // নিচের channel creator যাচাইই প্রমাণ। অন্য ক্ষেত্রে
        // আগের মতোই owner authorize লাগবে।
        if !self.restrictions_unknown {
            self.authorize_owner_self_allow_incomplete()?;
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        // Registry টাই অসম্পূর্ণ: restriction record টা
        // হারানো journal এই থাকতে পারে, তখন সীমাবদ্ধ device
        // নিজেকে অনিয়ন্ত্রিত দেখে repair মেনে নিলে snapshot
        // checkpoint এ ওই অবস্থাই স্থায়ী হয়ে সীমা উঠে যেত
        // (fail-open)। Registry র বাইরের প্রমাণ লাগবে:
        // এই Telegram account channel এর creator কিনা, purge
        // এর owner যাচাইয়ের মতোই। Snapshot বসানোর আগেই
        // যাচাই, নইলে ব্যর্থ repair ও checkpoint রেখে যেত।
        let admins = self.refresh_admins()?;
        let self_id = self.transport().self_user_id()?;
        let is_creator = self_id.is_some()
            && admins
                .iter()
                .any(|a| a.creator && Some(a.user_id) == self_id);
        if !is_creator {
            return Err(state_err(
                "journal repair শুধু channel owner account দিয়ে হবে, এই account owner নয়",
            ));
        }
        self.index_incomplete = false;
        let restrictions_were_unknown = self.restrictions_unknown;
        self.restrictions_unknown = false;
        if let Err(e) = self.post_snapshot(now) {
            self.index_incomplete = true;
            self.restrictions_unknown = restrictions_were_unknown;
            return Err(e);
        }
        // পড়া না যাওয়া journal গুলো না মুছলে পরের load এই
        // আবার একই কারণে লেখা বন্ধ হতো, repair শেষ হতো না
        // (F04)। Owner মেনে নিয়েছেন বলেই মোছা হচ্ছে।
        let delete_ids = std::mem::take(&mut self.journal_repair_delete_ids);
        if !delete_ids.is_empty() {
            let delete_result = self.transport().delete_messages(channel.id, &delete_ids);
            match delete_result {
                Ok(deleted) if deleted >= delete_ids.len() => {}
                Ok(_) => {
                    self.journal_repair_delete_ids = delete_ids;
                    self.index_incomplete = true;
                    return Err(state_err(
                        "নষ্ট journal সব মোছা যায়নি, owner account দিয়ে আবার চেষ্টা করুন",
                    ));
                }
                Err(e) => {
                    self.journal_repair_delete_ids = delete_ids;
                    self.index_incomplete = true;
                    return Err(e);
                }
            }
        }
        // ঢাকা পুরনো history ও prune, নইলে bloat এর কারণে
        // scan আবার কাটা পড়ে repair ঘুরতেই থাকত।
        if let Ok((valid_snapshots, identities)) = self.scan_history_for_prune(channel.id) {
            self.prune_channel_history(&valid_snapshots, &identities);
        }
        self.journal_gap_only = false;
        self.repair_attempted = true;
        // আসল অবস্থা আবার পড়ে যাচাই: তখনো অসম্পূর্ণ থাকলে
        // (যেমন scan এখনো কাটা) repair আবার দেখাবে, চুপচাপ
        // সম্পূর্ণ বলে দাবি নয়।
        match self.load_index_from_channel() {
            Ok(()) => Ok(()),
            Err(e) => {
                self.index_incomplete = true;
                Err(e)
            }
        }
    }

    /// এই device এর পরিচয় নতুন করে বানানো। PC/state clone
    /// হলে দুই জায়গায় একই device id চলে, journal counter
    /// সংঘর্ষে record হারায় আর revoke/block দুটোকেই ধরে।
    /// এক জায়গায় reset করলে ওটা আলাদা device হয়ে যায়।
    /// শুধু passphrase দিয়ে খোলা অবস্থায় চলবে: session মাত্র
    /// থাকা (revoked হতে পারে এমন) device পরিচয় বদলে
    /// নিয়ন্ত্রণ এড়াতে পারবে না।
    pub fn reset_device_identity(&mut self, now: i64) -> Result<()> {
        self.require_unlocked()?;
        // নতুন পরিচয় মানে নতুন অনিয়ন্ত্রিত device: folder
        // সীমাবদ্ধ/read-only/paused device পরিচয় বদলে সীমা
        // এড়াতে পারবে না।
        self.authorize_owner_self()?;
        if self.passphrase_memory.is_none() {
            return Err(state_err(
                "device identity reset করতে passphrase দিয়ে unlock করে আবার চেষ্টা করুন",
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
        // নতুন পরিচয়ের খবর আর পুরনোটা সরানোর খবর একটাই
        // journal message এ যাবে। আলাদা post হলে দ্বিতীয়টা
        // ব্যর্থ হলে স্থানীয়ভাবে পুরনো পরিচয় সরে গেলেও অন্য
        // device গুলো clone করা পুরনো id কে বিশ্বাস করতেই
        // থাকত, আর আবার reset চাপলে মাঝের পরিচয়টা সরত,
        // আসল পুরনোটা নয়। ব্যর্থ হলে সব আগের অবস্থায় ফেরে:
        // device id, তালিকা, বাছাই, session কোনোটাই বদলায় না।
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
        // Session নতুন id এর সাথে আবার বাঁধা, নইলে পরের
        // restart এ পুরনো id এর session মিলবে না। Session
        // বাঁধা ব্যর্থ হলে reset তবু হয়ে গেছে (journal গেছে),
        // পরের restart এ passphrase লাগবে, সেটা জানানো হয়।
        self.save_session();
        if let Some(e) = &self.session_error {
            self.last_error = Some(format!(
                "নতুন পরিচয় বসেছে, কিন্তু session বাঁধা যায়নি, পরেরবার passphrase লাগবে: {e}"
            ));
        }
        // নতুন পরিচয় সঙ্গে সঙ্গে local state এও: crash
        // হলে পুরনো id ফিরে journal এর remove এর সাথে
        // গুলিয়ে যেত। Journal ইতিমধ্যে গেছে, save ব্যর্থ
        // হলে reset ফেরানো নয়, জানানো হয়।
        // ইচ্ছাকৃত নতুন পরিচয়: save guard disk এর পুরনো
        // id ফিরিয়ে আনবে না।
        self.device_id_persisted = true;
        if let Some(dir) = self.state_dir.clone() {
            if let Err(e) = self.save_local_state(&dir) {
                self.last_error = Some(format!(
                    "নতুন পরিচয় বসেছে, কিন্তু local state এ save হয়নি: {e}"
                ));
            }
        }
        Ok(())
    }

    /// UI limit row click: সীমা ধাপে ধাপে বদলায়, journal
    /// দিয়ে ছড়ায় (set_device_limits পথে)।
    pub fn cycle_selected_device_limit(&mut self, kind: &str, now: i64) -> Result<()> {
        let id = self
            .selected_device
            .ok_or_else(|| state_err("device বাছা হয়নি"))?;
        let d = self
            .devices
            .devices
            .get(&id)
            .cloned()
            .ok_or_else(|| state_err("device নেই"))?;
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
            _ => return Err(state_err("অজানা limit")),
        };
        self.set_device_limits(id, up, down, monthly, now)
    }

    /// Device page এর আসল হিসাব: (মোট up, মোট down, এই মাস,
    /// শেষ সক্রিয়, upload limit, download limit, monthly limit)।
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

    // ---- Heatmap আসল activity থেকে ----

    /// (মাসের লেখা, 35 ঘরের level, মাসের হিসাব, ব্যস্ত দিন, বেছে
    /// নেওয়া দিনের হিসাব)। Level -1 মানে ওই ঘরে দিন নেই।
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

    /// Existing channel: ভিতরে vault descriptor থাকলে সেটা পুরনো
    /// drive, passphrase দিয়ে খুলতে হবে। না থাকলে খালি channel,
    /// নতুন vault বসবে।
    pub fn choose_existing_channel(&mut self, channel: ChannelRef) -> Result<bool> {
        let messages = self.transport().scan_channel(channel.id)?;
        let scan_truncated = messages
            .iter()
            .any(|m| m.caption.strip_prefix(RECORD_CAPTION_PREFIX) == Some("truncated-descriptor"));
        // সবচেয়ে নতুন descriptor টাই শেষ কথা। সেটা পড়া না গেলে
        // পুরনো descriptor এ ফিরে যাওয়া যাবে না: পুরনো
        // passphrase আর খরচ হওয়া recovery code আবার জীবন্ত
        // হয়ে যেত। Descriptor caption থাকা মানেই vault আছে,
        // খালি channel ধরে নতুন vault বসানোও যাবে না।
        let newest_descriptor = messages
            .iter()
            .filter(|m| m.caption == format!("{RECORD_CAPTION_PREFIX}descriptor"))
            .max_by_key(|m| m.message_id);
        // সব descriptor copy candidate হিসেবে থাকে, generation
        // অনুযায়ী সাজানো। সবচেয়ে নতুনটা বদলানো হলে (MAC
        // মেলে না) unlock পরের আসলটা নেবে; কিন্তু আসল
        // নতুনটা passphrase এ না খুললে পুরনোটায় ফেরা হবে না,
        // পুরনো passphrase/code জীবন্ত হবে না।
        let candidates = self.collect_descriptor_candidates(&messages, scan_truncated);
        // Reset (channel বদল) এই scan এর truncated চিহ্ন আর
        // সতর্কতা মুছে দিত, তারপর unlock এর refresh scan
        // ব্যর্থ হলে কাটা candidate তালিকা দিয়েই fail-closed
        // যাচাই ছাড়া unlock হতো। চিহ্নটা reset পেরিয়ে রাখা।
        let scan_was_truncated = self.descriptor_scan_truncated;
        let mut unreadable_newer = false;
        if candidates.is_empty() {
            if newest_descriptor.is_some() {
                return Err(state_err(
                    "vault descriptor পড়া যায়নি, channel বা connection যাচাই করে আবার চেষ্টা করুন",
                ));
            }
            // Descriptor নেই অথচ Tele Stash এর part/record পড়ে
            // আছে: অনাথ data, নতুন vault বসালে আগের file
            // চিরদিন অকেজো হতো।
            let orphan = messages.iter().any(|m| {
                m.caption.starts_with("TD1.") || m.caption.starts_with(RECORD_CAPTION_PREFIX)
            });
            if orphan {
                return Err(state_err(
                    "এই channel এ আগের Tele Stash data আছে কিন্তু vault descriptor পাওয়া যায়নি। নতুন vault বসালে আগের file গুলো আর খুলবে না, তাই বসানো হয়নি। Descriptor থাকা channel বাছুন, বা সত্যিই খালি নতুন channel বানান।",
                ));
            }
        } else {
            // পড়া না যাওয়া নতুন descriptor message থাকলেও
            // lockout নয়: ভুয়া/বড় document বসিয়ে আসল unlock
            // আটকানো যেত। Snapshot anchor আর জানা generation
            // দিয়ে rollback যাচাই unlock এই হয়, এখানে শুধু
            // সতর্কতা।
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
                    Some("একটা vault descriptor পড়া যায়নি, বাকিগুলো দিয়ে যাচাই হবে".to_string());
            }
        }
        let descriptor = candidates.first().map(|(_, _, d)| d.clone());
        // Startup এ আগের channel আবার বাছলে local queue/log
        // থাকবে, অন্য channel এ গেলে আগের drive এর অবস্থা যাবে।
        if self
            .channel
            .as_ref()
            .is_some_and(|old| old.id != channel.id)
        {
            self.reset_drive_state();
            self.descriptor_scan_truncated = scan_was_truncated;
            if unreadable_newer {
                let warning = "একটা vault descriptor পড়া যায়নি, বাকিগুলো দিয়ে যাচাই হবে";
                self.last_error = Some(match self.last_error.take() {
                    Some(existing) => format!("{existing}; {warning}"),
                    None => warning.to_string(),
                });
            }
        } else if self.dmk.is_some() {
            // একই channel আবার বাছা মানে নতুন করে unlock এর
            // ধাপ, আগের DMK ধরে রাখা যাবে না। Keyring session
            // ও মোছা, নইলে restore_session passphrase ছাড়াই
            // আবার খুলে দিত।
            if let Some(old) = &self.descriptor {
                let target = format!("drive-{}", hex(&old.drive_id));
                if let Err(e) = self.session_store.clear(&target) {
                    self.session_error = Some(e.to_string());
                    self.session_clear_failed = true;
                }
            }
            self.dmk = None;
            self.passphrase_memory = None;
        }
        self.channel = Some(channel);
        if let Some(d) = &descriptor {
            // Descriptor তখনো যাচাই হয়নি (একটাই drive_id
            // থাকলেও সেটা অন্য drive এর হতে পারে): legacy
            // head এখানে claim নয়, আসল unlock এর পর হবে।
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

    /// নতুন vault: DMK বানিয়ে passphrase আর ছয়টা recovery code
    /// দিয়ে মোড়ক, descriptor channel এ, তারপর code তালিকা
    /// দেখানোর অবস্থা। Code গুলো ফেরত আসে একবার দেখানোর জন্য।
    pub fn set_passphrase(&mut self, passphrase: &str) -> Result<Vec<String>> {
        // শুধু নতুন vault বসানোর ধাপেই। Existing vault এর ওপর
        // এটা চললে নতুন DMK বসে পুরনো file সব অকেজো হয়ে যেত।
        if self.state != (SetupState::NeedsPassphrase { existing: false })
            || self.descriptor.is_some()
        {
            return Err(state_err(
                "এই channel এ আগেই vault আছে, passphrase দিয়ে খুলুন",
            ));
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("আগে channel বাছতে হবে"))?;
        if !passphrase_strong_enough(passphrase) {
            return Err(state_err(
                "passphrase যথেষ্ট শক্ত নয়: পাঁচ-সাতটা আলাদা শব্দের বাক্য দিন, একই শব্দ বারবার নয়",
            ));
        }
        // বাছার পর channel এ অন্য কেউ vault/data বসিয়ে
        // থাকলে তার ওপর নতুন vault নয় (H4)। Scan ব্যর্থ হলে
        // এগোনো নয়, যাচাই ছাড়া বসানো যাবে না।
        let messages = self.transport().scan_channel(channel.id)?;
        if messages
            .iter()
            .any(|m| m.caption.starts_with("TD1.") || m.caption.starts_with(RECORD_CAPTION_PREFIX))
        {
            return Err(state_err(
                "এই channel এ আগেই Tele Stash data আছে, নতুন vault বসানো হয়নি। আগের passphrase দিয়ে খুলুন।",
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
        // নতুন vault অন্য drive: পুরনো drive এর legacy
        // চিহ্ন এর নয়। Claim করলে snapshot sequence আর
        // descriptor generation উত্তরাধিকার পেয়ে পরের
        // unlock rollback বলে আটকে যেত, আসল drive ও
        // চিহ্নটা হারাত। শুধু এখন claim না করাই যথেষ্ট নয়,
        // পরের unlock এই claim হতো: স্থায়ী অযোগ্য চিহ্ন
        // বসে, local state এও থেকে যায়।
        self.legacy_claim_ineligible.insert(descriptor.drive_id);
        self.apply_known_head(descriptor.drive_id);
        self.note_authentic_descriptor(&descriptor);
        self.descriptor = Some(descriptor);
        self.dmk = Some(dmk);
        self.passphrase_memory = Some(zeroize::Zeroizing::new(passphrase.to_string()));
        self.index = DriveIndex::new();
        self.pending_codes = codes.clone();
        self.state = SetupState::ShowingRecoveryCodes;
        // Snapshot ব্যর্থ হলেও code গুলো দেখাতেই হবে, নইলে
        // ব্যবহারকারী code না দেখেই আটকে যাবেন। Journal/caption
        // থেকে index ফেরে, snapshot পরে আবার উঠবে।
        self.post_snapshot_best_effort(now_unix());
        Ok(codes)
    }

    /// লিখে রাখা code type করে মেলানো, ভুল লেখা ধরা পড়বে।
    pub fn confirm_codes_written(&mut self, typed: &str) -> Result<()> {
        if self.state != SetupState::ShowingRecoveryCodes {
            return Err(state_err("recovery code দেখানোর ধাপে নেই"));
        }
        let typed = zeroize::Zeroizing::new(normalize_code(typed));
        if !self
            .pending_codes
            .iter()
            .any(|c| normalize_code(c) == *typed)
        {
            return Err(state_err("লেখা code মেলেনি, আবার দেখে লিখুন"));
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

    /// Unlock এর আগে channel এর সবচেয়ে নতুন descriptor টা
    /// আবার পড়া। অন্য device এ passphrase বদল বা recovery
    /// code খরচ হয়ে থাকলে পুরনো descriptor দিয়ে খোলা যাবে
    /// না, সেটাই আসল অবস্থা। Scan ব্যর্থ হলে false: অবস্থা
    /// অজানা, হাতে থাকা stale copy দিয়ে এগোনো যাবে না,
    /// নইলে refresh একবার ব্যর্থ আর পরের load scan সফল
    /// হলেই পুরনো passphrase/খরচ হওয়া code ফিরত। Caller
    /// fail-closed থামবে, আবার চেষ্টা চলবে। Channel বা
    /// descriptor ই না থাকলে true, ওটা caller এর নিজের
    /// error পথ। Drive পরিচয় না মিললে বদলানো হয় না।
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
        // Current descriptor টা ভুয়া বেশি generation এর হলে
        // তার drive_id দিয়ে ছাঁকলে আসল candidate বাদ পড়ে
        // fresh PC তে unlock আটকে যেত। জানা drive হলেই
        // ছাঁকা, নইলে সব candidate MAC যাচাইয়ে যাবে।
        let current_known = self.known_heads.contains_key(&current.drive_id);
        let mut candidates: Vec<(u64, i64, VaultDescriptor)> = self
            .collect_descriptor_candidates(&messages, scan_truncated)
            .into_iter()
            .filter(|(_, _, d)| !current_known || d.drive_id == current.drive_id)
            .collect();
        if candidates.is_empty() {
            return true;
        }
        // পড়া না যাওয়া নতুন descriptor থাকলে আগেরটাই ধরে
        // রাখা নয়, বাকি candidate (snapshot anchor সহ) দিয়েই
        // যাচাই হবে: ভুয়া unreadable বসিয়ে lockout নয়, আর
        // আসল নতুনটা snapshot এ থাকলে সেটাই ধরা পড়বে।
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
            self.last_error = Some("একটা vault descriptor পড়া যায়নি, বাকিগুলো দিয়ে যাচাই হবে".to_string());
        }
        // হাতে থাকা descriptor টা channel এ না থাকলেও
        // candidate তালিকায় থাকে, ভুয়া নতুনটা MAC এ আটকালে
        // আসলটা দিয়ে unlock হবে।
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
        if candidates[0].0 >= current.generation {
            self.descriptor = Some(candidates[0].2.clone());
        }
        self.descriptor_candidates = candidates.into_iter().map(|(_, _, d)| d).collect();
        true
    }

    /// Existing vault passphrase দিয়ে খোলা, তারপর channel থেকে
    /// index ফেরানো (snapshot, journal, না থাকলে caption)।
    pub fn unlock(&mut self, passphrase: &str) -> Result<()> {
        let local_descriptor_encode = self.descriptor.as_ref().map(|d| d.encode());
        if !self.refresh_descriptor_from_channel() {
            return Err(state_err("vault descriptor যাচাই হয়নি, আবার চেষ্টা করুন"));
        }
        if self.descriptor.is_none() {
            return Err(state_err("vault descriptor নেই, আগে channel বাছুন"));
        }
        // Candidate সবগুলো চেষ্টা হয়। সবচেয়ে নতুনটা ভুয়া
        // হলে (channel এ লিখতে পারা কেউ generation বাড়িয়ে
        // বসিয়েছে) সেটা passphrase এ খুলবে না, কিন্তু আসলটা
        // পরের candidate এ আছে: শুধু প্রথমটায় থামলে ভুয়া
        // copy দিয়ে আসল unlock আটকানো যেত। আবার পুরনো
        // passphrase দিয়ে পুরনো copy খুললেও চলবে না: খোলা
        // DMK দিয়ে নতুন candidate গুলোর MAC যাচাই হয়,
        // কোনোটা আসল (MAC মেলে) হলে passphrase টা পুরনো,
        // বাতিল। ভুয়া নতুনটার MAC এই DMK দিয়ে মিলবে না।
        let mut candidates = self.descriptor_candidate_list();
        // Refresh এর আগের local descriptor সবার আগে: flood
        // ভুয়া copy Argon2 budget খেয়ে আসলটা আটকাবে না।
        if let Some(local) = &local_descriptor_encode {
            candidates.sort_by_key(|c| c.encode() != *local);
        }
        let mut chosen: Option<(VaultDescriptor, MasterKey)> = None;
        let mut opened_but_tampered = false;
        // একই মোড়কের ভুয়া copy অনেকগুলো বসালে প্রতিটার জন্য
        // Argon2 চালিয়ে unlock আটকে দেওয়া যেত। মোড়ক ধরে
        // একবারই খোলা হয়, তারপর ওই DMK দিয়ে সব candidate
        // এর MAC যাচাই (সস্তা) করে সবচেয়ে নতুন আসলটা বাছা।
        // মোড়ক ধরে খোলা DMK cache: ভুয়া copy একই মোড়ক
        // নিয়ে আগে এলে আসল candidate skip হয়ে unlock
        // আটকাত। Cache থাকলে Argon2 ও একবারই, আসলটাও
        // যাচাইয়ে যায়।
        let mut tried_wrapped: Vec<(&WrappedKey, Option<MasterKey>)> = Vec::new();
        // Argon2 budget: distinct ভুয়া মোড়ক বন্যা বসিয়ে
        // unlock ঘণ্টার পর ঘণ্টা আটকানো যাবে না। Local আর
        // সবচেয়ে নতুন candidate আগে আসে বলে আসলটা সাধারণত
        // budget এর ভিতরেই থাকে; বাইরে গেলে ভুল passphrase
        // না বলে scan অসম্পূর্ণ বলা হয়।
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
                    // এই passphrase দিয়ে খোলা মোড়কটাই থাকতে
                    // হবে: শুধু MAC মিললেই নতুন descriptor
                    // বাছা যাবে না, নইলে পুরনো passphrase দিয়েও
                    // নতুনটায় ঢোকা যেত (DMK একই)।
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
            return Err(state_err(if opened_but_tampered {
                "vault descriptor মিলছে না, নষ্ট হতে পারে"
            } else if argon2_budget_exhausted || self.descriptor_scan_truncated {
                "vault descriptor scan সীমায় কাটা পড়েছে, আসল descriptor scan এর বাইরে থাকতে পারে"
            } else {
                "passphrase ভুল"
            }));
        };
        // এর চেয়ে নতুন আসল descriptor থাকলে এই passphrase
        // পুরনো, পুরনো copy দিয়ে ঢোকা যাবে না।
        if candidates.iter().any(|c| {
            c.drive_id == descriptor.drive_id
                && c.generation > descriptor.generation
                && c.verify_metadata(&dmk)
        }) {
            return Err(state_err("passphrase ভুল"));
        }
        // Scan কাটা পড়লে নতুন descriptor scan এর বাইরে
        // থাকতে পারে: পুরনো copy replay করে পুরনো
        // passphrase ফেরানো যাবে না। Local জানা descriptor
        // হুবহু মিললেই চলবে।
        if self.descriptor_scan_truncated
            && !(local_descriptor_encode.as_deref() == Some(descriptor.encode().as_slice())
                && self.known_heads.get(&descriptor.drive_id).is_some_and(|h| {
                    h.descriptor_generation == descriptor.generation && h.descriptor_generation > 0
                }))
        {
            return Err(state_err(
                "vault descriptor scan সীমায় কাটা পড়েছে, আসল descriptor scan এর বাইরে থাকতে পারে",
            ));
        }
        // একই generation এ আলাদা আসল descriptor মানে দুই
        // device একই ভিত্তি থেকে বদলেছে (generation reuse)।
        // কোন শাখা জিতবে অনুমান নয়: পুরনো passphrase এর
        // শাখা বেছে নিলে বাতিল passphrase ফিরত, তাই বন্ধ।
        if candidates.iter().any(|c| {
            c.drive_id == descriptor.drive_id
                && c.generation == descriptor.generation
                && c.encode_body() != descriptor.encode_body()
                && c.verify_metadata(&dmk)
        }) {
            return Err(state_err(
                "একই generation এ দুই রকম vault descriptor আছে, অন্য device এর বদল শেষ হলে আবার চেষ্টা করুন",
            ));
        }
        // নতুন descriptor channel থেকে মুছে পুরনোটা ফেরানো
        // হলে এই PC এর মনে থাকা generation দিয়ে ধরা পড়বে।
        if self.descriptor_rolled_back(&descriptor) {
            return Err(state_err(
                "channel এর vault descriptor আগের দেখা descriptor এর চেয়ে পুরনো, unlock বন্ধ রাখা হয়েছে",
            ));
        }
        // MAC মেলা আসল drive: legacy চিহ্ন এখনই এর, index
        // পড়ার আগেই, নইলে snapshot rollback যাচাইয়ে
        // legacy মাথাটা লাগত না আর চিহ্নটা পড়ে থেকে পরে
        // অন্য drive দখল করতে পারত।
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
        self.upgrade_descriptor_verifier();
        Ok(())
    }

    /// পুরনো descriptor এ verifier না থাকলে এখন বসিয়ে channel
    /// এ তোলা। ব্যর্থ হলে unlock আটকায় না, পরেরবার আবার হবে।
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
        // Seal ব্যর্থ হলে MAC ছাড়া descriptor post নয়।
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

    /// Descriptor বদলের পর পুরনো copy মোছা। পুরনো descriptor
    /// message আর পুরনো snapshot এর header এ আগের passphrase /
    /// খরচ হওয়া recovery code এর মোড়ক থেকে যায়: app নতুনটাই
    /// বাছে বলে স্বাভাবিক পথে পুরনোটা চলে না, কিন্তু channel
    /// পড়তে পারা কেউ পুরনো copy থেকে DMK খুলতে পারত। তাই
    /// নতুন descriptor ওঠার পর পুরনো descriptor message মোছা
    /// হয়, আর বর্তমান descriptor থাকা snapshot থাকলে বাকি
    /// snapshot ও মোছা হয়। মোছা ব্যর্থ হলে (যেমন PostOnly
    /// uploader) বদলটা তবু থাকে, কারণ last_error এ জানানো হয়।
    /// ডাকার আগে index ঠিক অবস্থায় থাকতে হবে, কারণ ভিতরে
    /// বর্তমান descriptor দিয়ে নতুন snapshot ওঠে।
    fn cleanup_superseded_descriptors(&mut self) {
        let Some(channel) = self.channel.clone() else {
            return;
        };
        let Some(dmk) = self.dmk.clone() else {
            return;
        };
        // বর্তমান descriptor থাকা snapshot আগে, নইলে পুরনো
        // snapshot মুছলে fallback anchor হারাত। Snapshot
        // বসাতে গিয়ে descriptor upgrade হলে (MAC বসানো)
        // বর্তমান রূপটা তার পরেই ধরা হয়। Anchor snapshot
        // deferred/ব্যর্থ হলে cleanup এই রাউন্ডে নয়:
        // anchor ছাড়া পুরনো snapshot মোছা যাবে না।
        if let Err(e) = self.post_snapshot(now_unix()) {
            self.last_error = Some(format!("snapshot ওঠেনি: {e}"));
            return;
        }
        let Some(descriptor) = self.descriptor.clone() else {
            return;
        };
        let scan_result = self.transport().scan_channel(channel.id);
        let messages = match scan_result {
            Ok(m) => m,
            Err(e) => {
                self.last_error = Some(format!("পুরনো descriptor যাচাই হয়নি: {e}"));
                return;
            }
        };
        let current = descriptor.encode();
        // শুধু যাচাই করা পুরনো copy মোছা হবে। অন্য device এর
        // মধ্যে নতুন আসল descriptor বসিয়ে থাকলে (generation
        // বেশি, MAC মেলে) সেটা মোছা যাবে না: এই device পুরনো
        // অবস্থা থেকে cleanup চালিয়ে নতুনটাই মুছে দিত, পুরনো
        // passphrase/code আবার জীবন্ত হতো। পড়া/বোঝা না যাওয়া
        // descriptor ও মোছা নয়, নতুন format এর হতে পারে।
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
            // একই generation এ আলাদা আসল descriptor মানেও
            // concurrent বদল (দুই device একই ভিত্তি থেকে
            // বাড়িয়েছে)। কোনটা জিতবে cleanup ঠিক করবে না,
            // মোছা যাবে না, নইলে অন্য device এর বদল হারিয়ে
            // পুরনো passphrase/code ফিরত।
            if other.drive_id == descriptor.drive_id
                && other.generation >= descriptor.generation
                && other.verify_metadata(&dmk)
            {
                self.last_error =
                    Some("অন্য device এ নতুন vault descriptor বসেছে, পুরনো copy মোছা হয়নি".to_string());
                continue;
            }
            if other.drive_id != descriptor.drive_id {
                continue;
            }
            delete.push(m.message_id);
        }
        // Snapshot মোছার আগে প্রতিটা যাচাই: DMK দিয়ে খোলে,
        // এই drive এরই, ভিতরের descriptor বোঝা যায়। ভুয়া
        // snapshot এ বর্তমান descriptor এর copy বসিয়ে আসল
        // snapshot গুলো মোছানো যাবে না, আর অন্য device এর
        // নতুন snapshot (sequence বেশি) বা নতুন descriptor
        // থাকা snapshot ও মোছা যাবে না। যাচাই না হওয়া
        // snapshot থাকলে snapshot মোছাই বন্ধ।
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
        // বর্তমান descriptor থাকা সবচেয়ে নতুন বৈধ snapshot।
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
                // ভিতরে নতুন আসল descriptor থাকলে রাখা।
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
                    "পুরনো descriptor copy সব মোছা যায়নি, owner account দিয়ে আবার চেষ্টা করুন".to_string(),
                );
            }
            Ok(_) => {}
            Err(e) => {
                self.last_error = Some(format!(
                    "পুরনো descriptor copy মোছা যায়নি ({e}), owner account দিয়ে আবার চেষ্টা করুন"
                ));
            }
        }
    }

    /// Recovery code দিয়ে খোলা। Code Used হয়ে descriptor আবার
    /// channel এ ওঠে, যাতে দ্বিতীয়বার না চলে।
    pub fn unlock_with_recovery_code(&mut self, code: &str) -> Result<()> {
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("আগে channel বাছতে হবে"))?;
        // অন্য device এ code টা এরই মধ্যে খরচ হয়ে থাকলে
        // পুরনো descriptor দিয়ে আবার চলবে না।
        let local_descriptor_encode = self.descriptor.as_ref().map(|d| d.encode());
        if !self.refresh_descriptor_from_channel() {
            // Code খরচ হয়নি, আবার চেষ্টা চলবে।
            return Err(state_err("vault descriptor যাচাই হয়নি, আবার চেষ্টা করুন"));
        }
        if self.descriptor.is_none() {
            return Err(state_err("vault descriptor নেই"));
        }
        // কোন entry টা এই code এর, index সহ সরাসরি বের করা।
        // আগের Used entry থাকলে position() সেটাই ফেরত দিয়ে
        // race যাচাই বাদ পড়ে যেত। সব candidate চেষ্টা হয়:
        // সবচেয়ে নতুনটা ভুয়া হলে code টা তাতে মিলবে না,
        // কিন্তু আসলটা পরেরটায় আছে, ভুয়া copy দিয়ে unlock
        // আটকানো যাবে না। পুরনো copy দিয়ে খরচ হওয়া code
        // ফিরবেও না: খোলা DMK দিয়ে নতুন candidate এর MAC
        // যাচাই হয়, আসল নতুন থাকলে code টা ওখানেই শেষ কথা।
        let normalized = zeroize::Zeroizing::new(normalize_code(code));
        let mut candidates = self.descriptor_candidate_list();
        if let Some(local) = &local_descriptor_encode {
            candidates.sort_by_key(|c| c.encode() != *local);
        }
        let mut chosen: Option<(VaultDescriptor, MasterKey, usize)> = None;
        let mut failure: Option<EngineError> = None;
        // একই মোড়কের ভুয়া copy বারবার Argon2 চালাবে না,
        // কিন্তু cache করা DMK দিয়ে আসল candidate ও যাচাই
        // হবে: skip করলে ভুয়া copy আসল recovery আটকাত।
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
                    failure = Some(state_err("vault descriptor মিলছে না, নষ্ট হতে পারে"));
                }
            }
        }
        let Some((original, dmk, redeemed_index)) = chosen else {
            if argon2_budget_exhausted && failure.is_none() {
                return Err(state_err(
                    "vault descriptor scan সীমায় কাটা পড়েছে, আসল descriptor scan এর বাইরে থাকতে পারে",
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
                "vault descriptor scan সীমায় কাটা পড়েছে, আসল descriptor scan এর বাইরে থাকতে পারে",
            ));
        }
        if candidates.iter().any(|c| {
            c.drive_id == original.drive_id
                && c.generation == original.generation
                && c.encode_body() != original.encode_body()
                && c.verify_metadata(&dmk)
        }) {
            return Err(state_err(
                "একই generation এ দুই রকম vault descriptor আছে, অন্য device এর বদল শেষ হলে আবার চেষ্টা করুন",
            ));
        }
        // এর চেয়ে নতুন আসল descriptor থাকলে code এর অবস্থা
        // ওখানেই ঠিক করা: খরচ হয়ে থাকলে বা তালিকা বদলে
        // থাকলে পুরনো copy দিয়ে চলবে না।
        if let Some(newer) = candidates
            .iter()
            .filter(|c| {
                c.drive_id == original.drive_id
                    && c.generation > original.generation
                    && c.verify_metadata(&dmk)
            })
            .max_by_key(|c| c.generation)
        {
            // নতুন তালিকায় code টা খরচ হলে Used, তালিকা
            // বদলে code টাই না থাকলে Used নয়, অচল code।
            // মিল index ধরে নয়, মোড়ক ধরে: তালিকা নতুন
            // করে সাজানো হলে একই index এ অন্য code থাকতে
            // পারে, তার Used চিহ্ন এই code এর নয়।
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
                "channel এর vault descriptor আগের দেখা descriptor এর চেয়ে পুরনো, unlock বন্ধ রাখা হয়েছে",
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
        // Code খরচের চিহ্ন channel এ তোলার আগে index পড়া আর
        // blocked যাচাই শেষ: কোনোটা ব্যর্থ হলে code টা খরচ
        // হয়নি, আবার চলবে। আগে post করে পরে load ব্যর্থ হলে
        // delete ব্যর্থ হলেই code পুড়ে যেত।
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
        // আগে থেকে পড়া না যাওয়া descriptor থাকলে সেটা
        // concurrent জয়ী নয়, ভুয়া বসিয়ে recovery চিরদিন
        // আটকানো যেত। শুধু post এর জানালায় আসা অজানা
        // descriptor এই race আটকাবে। এই scan ব্যর্থ হলে
        // post এর আগেই থামা: তালিকা খালি ধরে এগোলে পুরনো
        // unreadable টাই race বলে নিজের Used descriptor
        // মুছতে হতো, delete ব্যর্থ হলেই code পুড়ত (F05)।
        let mut preexisting_unreadable: Option<Vec<i64>> = None;
        let mut scan_error: Option<EngineError> = None;
        let mut race_unknown = false;
        for _ in 0..3 {
            let scan_result = self.transport().scan_channel(channel.id);
            match scan_result {
                Ok(messages) => {
                    // Post এর আগেই race যাচাই: refresh এর পর
                    // অন্য device code খরচ করে থাকলে তার
                    // descriptor এখানেই ধরা পড়বে, নিজের Used
                    // copy বসিয়ে পরে মোছার ওপর ভরসা নয়
                    // (delete ব্যর্থ হলেই code পুড়ে unlock ও
                    // হয়ে যেত, এক code দুইবার)। Truncated
                    // scan, সবচেয়ে নতুন আসল descriptor এর
                    // পরের unreadable descriptor, বা নতুন
                    // generation এর আসল descriptor থাকলে
                    // অবস্থা অজানা/বদলে গেছে: post নয়, code
                    // খরচ হয়নি, আবার চেষ্টা চলবে। আসলটার
                    // আগের unreadable পুরনো জঞ্জাল, সেটা
                    // দিয়ে recovery চিরদিন আটকানো নয়।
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
                state_err("recovery code যাচাই সম্পূর্ণ হয়নি, আবার চেষ্টা করুন")
            } else {
                scan_error.unwrap_or_else(|| state_err("recovery code যাচাই হয়নি"))
            });
        };
        let descriptor_bytes = descriptor.encode();
        let posted = match self.post_record_verified(channel.id, "descriptor", &descriptor_bytes) {
            Ok(id) => id,
            Err(e) => {
                // Post এর উত্তর হারালে Used descriptor channel
                // এ পৌঁছে থাকতে পারে। তখন ব্যর্থ বলে ফিরলে
                // code পুড়ত অথচ unlock হতো না। Exact copy
                // খুঁজে পেলে সেটাই নিজের post ধরে এগোনো হয়।
                // Scan সফল অথচ copy নেই মানেই post পৌঁছায়নি,
                // code আবার চলবে। Scan ও ব্যর্থ হলে অবস্থা
                // অজানা বলে আলাদা করে জানানো হয়।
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
                                "recovery code এর descriptor channel এ পৌঁছেছে কিনা জানা যায়নি, code টা খরচ হয়ে থাকতে পারে। আবার চেষ্টা করার আগে passphrase বা পরের code দিয়ে দেখুন",
                            )
                        });
                    }
                }
            }
        };
        // একই মুহূর্তে অন্য device ও একই code খরচ করে থাকলে
        // দুটো Used descriptor channel এ থাকবে। যার message
        // আগে (ছোট id) সেটাই জিতেছে, পরেরটা নিজে lock হয়ে
        // যাবে, এক code দুইবার চলবে না। আগের descriptor
        // download না হলে জয়ী আছে কিনা জানা যায় না: নিজেরটা
        // মুছে আবার চেষ্টা করতে বলা, code খরচ ধরা নয়।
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
                    // Scan কাটা পড়লে আগের জয়ী descriptor
                    // scan এর বাইরে থাকতে পারে: জয়ী নেই ধরে
                    // এগোলে এক code দুই device এ চলত। অজানা
                    // ধরে নিজেরটা মুছে আবার চেষ্টা।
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
                                        && d.recovery.entries.get(index).is_some_and(|e| e.used)
                                        && !used_before.get(index).copied().unwrap_or(true)
                                })
                    });
                    if lost_race || unknown_earlier {
                        let delete_result = self.transport().delete_messages(channel.id, &[posted]);
                        let deleted = matches!(delete_result, Ok(n) if n >= 1);
                        if !deleted && !lost_race {
                            // নিজের Used descriptor মোছা যায়নি:
                            // code এমনিতেই পুড়েছে, "আবার চেষ্টা
                            // করুন" বললে পরের চেষ্টা Used বলেই
                            // ফিরত, unlock ও হতো না। Scan ব্যর্থ
                            // পথের মতোই এই device দিয়ে unlock
                            // শেষ, সতর্কতা থাকে। জয়ী অন্য device
                            // থাকলে (lost_race) মোছা ব্যর্থ হলেও
                            // unlock নয়, এক code দুইবার নয়।
                            self.last_error = Some(
                                "recovery code যাচাই সম্পূর্ণ হয়নি, তবু unlock করা হয়েছে কারণ code টা খরচ হয়ে গেছে"
                                    .to_string(),
                            );
                        } else {
                            self.refresh_descriptor_from_channel();
                            self.dmk = None;
                            self.state = SetupState::NeedsPassphrase { existing: true };
                            return Err(state_err(if lost_race {
                                "এই recovery code টা অন্য device এ এরই মধ্যে ব্যবহার হয়েছে"
                            } else {
                                "recovery code যাচাই সম্পূর্ণ হয়নি, আবার চেষ্টা করুন"
                            }));
                        }
                    }
                }
                Err(e) => {
                    // Race যাচাই ব্যর্থ। নিজের Used descriptor
                    // মুছতে পারলে code খরচ হয়নি, আবার চলবে।
                    // মোছাও ব্যর্থ হলে code এমনিতেই পুড়েছে:
                    // তখন ব্যর্থ বলে ফেরা মানে code ও গেল,
                    // unlock ও হলো না। ওই অবস্থায় এই device
                    // দিয়েই unlock শেষ করা হয়, সতর্কতা থাকে।
                    let delete_result = self.transport().delete_messages(channel.id, &[posted]);
                    match delete_result {
                        Ok(deleted) if deleted >= 1 => {
                            self.dmk = None;
                            self.state = SetupState::NeedsPassphrase { existing: true };
                            return Err(EngineError::State(format!(
                                "recovery code যাচাই হয়নি, আবার চেষ্টা করুন: {e}"
                            )));
                        }
                        _ => {
                            self.last_error = Some(format!(
                                "recovery code যাচাই সম্পূর্ণ হয়নি ({e}), তবু unlock করা হয়েছে কারণ code টা খরচ হয়ে গেছে"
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
        // খরচ হওয়া code এর পুরনো মোড়ক থাকা copy মোছা।
        self.cleanup_superseded_descriptors();
        Ok(())
    }

    /// Recovery code দিয়ে ঢোকার পর নতুন passphrase বসানো
    /// (M3)। পুরনো passphrase জানা নেই বলেই code ব্যবহার
    /// হয়েছে, তাই পুরনোটা চাওয়া হয় না; DMK নতুন passphrase
    /// দিয়ে আবার মোড়া হয়, বাকি recovery code আগের মতোই
    /// চলে। শুধু recovery দিয়ে ঢোকা অবস্থাতেই চলবে।
    /// Descriptor বদলের আগে channel এর বর্তমান অবস্থা যাচাই:
    /// অন্য device এর মধ্যে বদলে থাকলে পুরনো ভিত্তি থেকে
    /// একই generation আবার বসানো (fork) যাবে না।
    fn ensure_descriptor_current(&mut self, dmk: &MasterKey) -> Result<VaultDescriptor> {
        let base = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("vault নেই"))?;
        if !self.refresh_descriptor_from_channel() {
            // Stale ভিত্তি থেকে descriptor বদল নয়: অন্য
            // device এর বদল দেখা না গেলে fork/revival হতো।
            return Err(state_err("vault descriptor যাচাই হয়নি, আবার চেষ্টা করুন"));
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
                "অন্য device এ vault descriptor বদলেছে, lock করে আবার unlock করে চেষ্টা করুন",
            ));
        }
        self.descriptor = Some(base.clone());
        Ok(base)
    }

    pub fn reset_passphrase_after_recovery(&mut self, new: &str) -> Result<()> {
        if !self.unlocked_via_recovery {
            return Err(state_err(
                "নতুন passphrase বসাতে recovery code দিয়ে ঢুকতে হবে, নয়তো পুরনো passphrase দিয়ে বদলান",
            ));
        }
        // Read-only/paused/revoked device passphrase বদলাতে
        // পারবে না: এটা মালিকের কাজ, সাধারণ file কাজ নয়।
        self.authorize_owner_self()?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let dmk = self.require_unlocked()?.clone();
        let mut descriptor = self.ensure_descriptor_current(&dmk)?;
        if !passphrase_strong_enough(new) {
            return Err(state_err(
                "passphrase যথেষ্ট শক্ত নয়: পাঁচ-সাতটা আলাদা শব্দের বাক্য দিন, একই শব্দ বারবার নয়",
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
        // Wrap key বদলে সঙ্গে সঙ্গে file এ বসানো হয়: keyring
        // থেকে session মোছা ব্যর্থ হলেও পুরনো মোড়ক নতুন
        // চাবিতে খুলবে না। পরের save পর্যন্ত অপেক্ষা করলে
        // crash/restart এ পুরনো চাবি file থেকে ফিরে পুরনো
        // session আবার খুলত, lock টাই fail-open হতো।
        // Persist ব্যর্থ হলে পুরনো চাবির file মুছে ফেলা হয়
        // (fail-closed: session খুলবে না, passphrase লাগবে);
        // মোছাও ব্যর্থ হলে এই চলতি অবস্থায় session restore
        // বন্ধ আর কারণটা জানানো হয়।
        // নতুন চাবি বানানো না গেলেও lock fail-open হবে না:
        // পুরনো চাবির file মুছে দেওয়া হয়, session খুলবে না।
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
                    self.session_error = Some(format!("session wrap key save হয়নি: {e}"));
                    self.last_error =
                        Some("session wrap key save হয়নি, passphrase ছাড়া আবার খুলবে না".to_string());
                }
            }
        }
        // Lock মানে keyring session ও মুছে যাবে, আবার passphrase।
        let target = self
            .descriptor
            .as_ref()
            .map(|d| format!("drive-{}", hex(&d.drive_id)));
        if let Some(target) = target {
            if let Err(e) = self.session_store.clear(&target) {
                self.session_error = Some(e.to_string());
                self.session_clear_failed = true;
                self.last_error = Some("session মোছা যায়নি, passphrase ছাড়া আবার খুলবে না".to_string());
            }
        }
        // MasterKey drop হলেই memory মুছে যায় (ZeroizeOnDrop)।
        self.dmk = None;
        self.passphrase_memory = None;
        self.unlocked_via_recovery = false;
        self.pending_codes.clear();
        // Plaintext cache lock এর পর পড়ে থাকবে না (H5)।
        // মোছা ব্যর্থ হলে চুপ নয়, জানানো হয়।
        if let Err(e) = self.clear_cache() {
            self.last_error = Some(format!("cache মোছা যায়নি: {e}"));
        }
        if self.descriptor.is_some() {
            self.state = SetupState::Locked;
        }
    }

    /// শুধু unlock অবস্থায়, Account page এর চোখের বোতামের জন্য।
    /// Folder সীমাবদ্ধ/read-only device passphrase দেখতেও
    /// পারবে না, এটা মালিকের তথ্য।
    pub fn reveal_passphrase(&self) -> Option<&str> {
        if self.is_unlocked() && self.authorize_owner_self().is_ok() {
            self.passphrase_memory.as_ref().map(|p| p.as_str())
        } else {
            None
        }
    }

    pub fn add_recovery_code(&mut self) -> Result<String> {
        // Setup এর code দেখানোর অবস্থায় চললে pending_codes
        // বদলে গিয়ে আসল ছয়টা code হারাত। শুধু Ready অবস্থায়।
        if self.state != SetupState::Ready {
            return Err(state_err("আগে setup শেষ করে drive খুলুন"));
        }
        self.authorize_owner_self()?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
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

    /// Passphrase বদল: পুরনোটা যাচাই করে DMK নতুন passphrase
    /// দিয়ে আবার মোড়ক, descriptor channel এ। File আবার
    /// encrypt করতে হয় না, recovery code গুলো আগের মতোই চলে।
    pub fn change_passphrase(&mut self, old: &str, new: &str) -> Result<()> {
        self.authorize_owner_self()?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let dmk = self.require_unlocked()?.clone();
        let mut descriptor = self.ensure_descriptor_current(&dmk)?;
        // পুরনো passphrase ঠিক কিনা মোড়ক খুলে যাচাই, আর সেটা
        // এই drive এরই DMK কিনা।
        let old_dmk = unwrap_master_key(old.as_bytes(), &descriptor.passphrase_wrapped)
            .map_err(|_| state_err("পুরনো passphrase ভুল"))?;
        if old_dmk.0 != dmk.0 {
            return Err(state_err("vault descriptor মিলছে না, নষ্ট হতে পারে"));
        }
        if !passphrase_strong_enough(new) {
            return Err(state_err(
                "passphrase যথেষ্ট শক্ত নয়: পাঁচ-সাতটা আলাদা শব্দের বাক্য দিন, একই শব্দ বারবার নয়",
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
        // Remote sign_out ব্যর্থ হলেও স্থানীয় lock/cleanup
        // হবেই (fail-closed): নইলে drive unlocked আর
        // plaintext cache পড়ে থাকত, অথচ ব্যবহারকারী
        // logout চেপেছেন। Remote error টা ফেরত যায়,
        // যাতে UI সত্যিটা বলতে পারে: স্থানীয়ভাবে lock
        // হয়েছে, Telegram sign-out হয়নি।
        let result = self.transport().sign_out();
        self.lock();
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
            .ok_or_else(|| state_err("channel নেই"))?;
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
        // বৈধ snapshot গুলো message id সহ একবারই পড়া হয়:
        // বাছাই, checkpoint seed আর prune তিনটাই এখান থেকে।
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
        // সব journal record, sequence অনুযায়ী। Device তালিকা আর
        // version ইতিহাস পুরো journal থেকেই তৈরি হয়, snapshot এর
        // আগের ঘটনাও বাদ যায় না। পড়া না যাওয়া batch চুপচাপ
        // বাদ নয়, সতর্কতা থাকবে।
        let mut all_records: Vec<(i64, JournalEnvelope)> = Vec::new();
        // Prune এর জন্য কোন journal message এ কোন record
        // পরিচয় আছে। Record এর পুরো copy আবার রাখা নয়।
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
                            // Server সময়ের সাথে record এর দাবি
                            // করা সময় মেলে না মানে backdate/
                            // future-date করা record: trash
                            // সময় পেছিয়ে grace এড়ানো বা purge
                            // সময় এগিয়ে grace পার দেখানো
                            // যাবে না। ওই record বাদ, লেখা বন্ধ।
                            let batch: Vec<JournalEnvelope> = batch
                                .into_iter()
                                .filter(|env| {
                                    let ok = m.date_unix == 0
                                        || env.timestamp_unix.saturating_sub(m.date_unix).abs()
                                            <= td_core::index::TRASH_TIME_SKEW_SECS;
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
                            // আসল journal batch এর magic (TDJRNL01/02)
                            // আর nonce+tag এর জায়গা থাকলেও AEAD
                            // মিলছে না: এটা নষ্ট হয়ে যাওয়া আসল
                            // record হতে পারে, অসম্পূর্ণ তালিকার ওপর
                            // লিখলে আসল পরিবর্তন ঢেকে যাবে, তাই
                            // লেখা বন্ধ। Magic ই নেই এমন blob ভুয়া
                            // জঞ্জাল: একটা বসিয়ে চিরদিন লেখা বন্ধ
                            // রাখা যাবে না, সতর্কতা থাকবে, লেখা চলবে।
                            // Download ব্যর্থ (document নেই) আলাদা:
                            // আসল record হতে পারে, তখনও লেখা বন্ধ।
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
            warnings.push(format!("{unreadable_journals} journal record পড়া যায়নি"));
        }
        if corrupted_journals > 0 {
            warnings.push(format!(
                "{corrupted_journals} journal record নষ্ট, লেখা বন্ধ রাখা হয়েছে"
            ));
        }
        if backdated_journals > 0 {
            warnings.push(format!(
                "{backdated_journals} journal record এর সময় server সময়ের সাথে মেলে না, লেখা বন্ধ রাখা হয়েছে"
            ));
        }
        if missing_journals > 0 {
            warnings.push(format!("{missing_journals} journal record download হয়নি"));
        }
        // ক্রম timestamp/device/counter। Dedup শুধু হুবহু একই
        // record এ; একই counter অন্য device থেকে আলাদা
        // record, দুটোই থাকবে, revoke হারাবে না (H1)। একই
        // (device, counter) এ আলাদা record হলে দুটোই রাখা
        // হয় device হিসাবের জন্য, index replay দ্বিতীয়টাকে
        // conflict বলে দেখাবে।
        all_records.sort_by(|a, b| td_core::index::journal_order(&a.1, &b.1));
        let mut deduped: Vec<(i64, JournalEnvelope)> = Vec::with_capacity(all_records.len());
        let mut seen_identities: std::collections::HashSet<([u8; 16], u64)> =
            std::collections::HashSet::new();
        for (message_id, record) in all_records {
            // সাজানো বলে হুবহু একই record পাশাপাশি থাকে।
            // সবচেয়ে নতুন message id টা থাকে: snapshot এর পর
            // আবার post হওয়া duplicate record checkpoint seed
            // এর পরেও device হিসেবে ধরা পড়বে।
            if deduped.last().is_some_and(|(_, last)| last == &record) {
                if let Some((last_id, _)) = deduped.last_mut() {
                    *last_id = (*last_id).max(message_id);
                }
                continue;
            }
            if !seen_identities.insert((record.device_id, record.sequence)) {
                if record.device_id == self.device_id {
                    // নিজের id থেকেই দুই রকম record মানে এই
                    // device এর পরিচয় আরেক জায়গায় চলছে (clone
                    // করা PC/state), নয়তো আগের লেখা আবার
                    // ব্যবহার হয়েছে। একটা record conflict হয়ে
                    // হারাতে পারে, পরিচয় বদলানোই পথ।
                    warnings.push(
                        "এই device এর পরিচয় আরেক জায়গায়ও চলছে বলে মনে হচ্ছে (একই device id থেকে দুই রকম journal record)। Devices পাতা থেকে এই device এর identity reset করুন, নইলে record হারাতে পারে"
                            .into(),
                    );
                } else {
                    warnings.push(format!(
                        "journal record {} একই device থেকে দুই রকম, দুটোই রাখা হয়েছে",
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
        // Downgrade সুরক্ষা: channel এ এই build এর চেয়ে
        // নতুন format এর snapshot থাকলে সেটা নতুন app
        // এর লেখা। ওটা পড়তে না পেরে পুরনো অবস্থা থেকে
        // লিখলে নতুন device/version হিসাব নষ্ট হতো, আর
        // journal prune হয়ে থাকলে হিসাব ফিরতও না। তাই
        // বাছাই করা snapshot এর চেয়ে নতুন sequence এর
        // অচেনা-format snapshot থাকলে লেখা/অনুমতি বন্ধ,
        // update চাওয়া হয়। Header peek যাচাই করা নয়,
        // ভুয়া snapshot এ লেখা বন্ধ হওয়া fail-closed
        // দিকেই ভুল।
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
        // Checkpoint থাকলে device/version হিসাব snapshot
        // থেকেই শুরু, journal শুধু snapshot এ ঢাকা নয় এমন
        // record আর snapshot এর পর আসা duplicate এর জন্য।
        // এটাই journal prune এর পরের load পথ। Checkpoint না
        // থাকলে আগের মতো পুরো journal ইতিহাস।
        // Registry অসম্পূর্ণ কিনা rebuild এর আগেই ঠিক হয়:
        // missing/corrupted journal ছাড়াও scan কাটা, counter
        // gap, বা বাছাই করা snapshot এর চেয়ে নতুন snapshot
        // download না হওয়া মানেই restriction record হারিয়ে
        // থাকতে পারে। শুধু missing/corrupted ধরলে gap/
        // truncated load এ local সীমা reset হয়ে সীমাবদ্ধ
        // device অনিয়ন্ত্রিত দেখাত, আর repair ওই অবস্থাই
        // checkpoint এ স্থায়ী করত (fail-open)।
        let present: std::collections::HashSet<(DeviceId, u64)> = all_records
            .iter()
            .map(|(_, record)| (record.device_id, record.sequence))
            .collect();
        let journal_gap_possible = all_records.iter().any(|(_, record)| {
            record.sequence > 1
                && !present.contains(&(record.device_id, record.sequence - 1))
                && !snapshot.as_ref().is_some_and(|snap| {
                    // আগেরটা snapshot এ প্রয়োগ থাকলে ফাঁক
                    // নেই। এই record টাই snapshot এ প্রয়োগ
                    // আর seen থাকলে gap টা repair এ মেনে
                    // নেওয়া হয়েছে, চিরদিন অসম্পূর্ণ নয়।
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
        // Checkpoint আছে অথচ decode হয়নি (নষ্ট বা অচেনা
        // format): খালি checkpoint (পুরনো snapshot, journal
        // prune হয়নি) থেকে এটা আলাদা। এখানে device সীমা/
        // revoke checkpoint এই ছিল, journal prune হয়ে গেলে
        // আর কোথাও নেই। Seed ছাড়া journal থেকে rebuild
        // করে অনিয়ন্ত্রিত ধরা fail-open হতো, তাই local
        // সীমা reset নয় (scan incomplete), লেখা/মালিকের
        // কাজ/repair বন্ধ, আর অনুমতি পুরোপুরি বন্ধ
        // (restrictions_unknown)। Repair ও নয়: repair
        // snapshot বসালে সীমাহীন অবস্থাটাই checkpoint এ
        // স্থায়ী হয়ে যেত।
        let checkpoint_undecodable = snapshot.as_ref().is_some_and(|snap| {
            !snap.checkpoint.is_empty() && decode_checkpoint(&snap.checkpoint).is_none()
        });
        // Snapshot এর ভিতরের descriptor বর্তমান আসল
        // descriptor এর চেয়ে পুরনো হলে snapshot টা descriptor
        // বদলের আগের: device সীমা বদলেও generation বাড়ে
        // (anchor), তাই পুরনো snapshot/journal ফিরিয়ে সীমা
        // তোলা হলে এখানে ধরা পড়বে। Journal record থাকলেও
        // সম্পূর্ণ কিনা প্রমাণ নেই, তাই লেখা বন্ধ; owner
        // repair snapshot বসালে নতুন anchor মিলবে।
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
        // Rollback/fork/truncated snapshot rebuild এর আগেই:
        // নইলে পুরনো checkpoint local সীমা মুছে download ও
        // চলত, শুধু লেখা বন্ধ থাকত।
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
            || snapshot_descriptor_stale
            || snapshot_rollback
            || snapshot_truncated_unknown
            || newer_format_snapshot
            || self.known_head_unreadable;
        if newer_format_snapshot {
            warnings.push(
                "এই drive নতুন app version দিয়ে ব্যবহার হয়েছে, পুরনো version দিয়ে লেখা বন্ধ রাখা হয়েছে। App update করুন।"
                    .into(),
            );
        }
        if snapshot_descriptor_stale {
            warnings.push(
                "snapshot পুরনো vault descriptor এর সময়ের, device সীমা যাচাই না হওয়া পর্যন্ত লেখা বন্ধ রাখা হয়েছে".into(),
            );
        }
        if checkpoint_undecodable {
            warnings.push(
                "snapshot এর device হিসাব পড়া যায়নি, নিরাপত্তার জন্য লেখা ও অনুমতি বন্ধ রাখা হয়েছে".into(),
            );
        }
        self.scan_journal_incomplete = missing_journals > 0
            || corrupted_journals > 0
            || scan_truncated
            || journal_gap_possible
            || missing_newer_snapshot
            || checkpoint_undecodable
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
        // Snapshot rollback/fork হলে owner repair দিয়ে
        // এগোনো যাবে না, ওটা journal হারানো নয়। Checkpoint
        // decode ব্যর্থ হলেও repair নয় (ওপরে দেখুন)।
        let mut repair_blocked = checkpoint_undecodable
            || backdated_journals > 0
            || snapshot_rollback
            || snapshot_truncated_unknown
            || newer_format_snapshot
            || self.known_head_unreadable;
        if backdated_journals > 0 || newer_format_snapshot {
            self.index_incomplete = true;
        }
        if checkpoint_undecodable {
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
                warnings.push(format!("{} journal record মেলেনি", conflicts.len()));
            }
        };
        // Scan budget এ বাদ পড়া পুরনো snapshot load আটকাবে
        // না: checkpoint সহ বাছাই করা snapshot টাই হিসাবের
        // ভিত্তি, তার চেয়ে পুরনো copy না পাওয়া শুধু fallback
        // কমা। বাছাই করা snapshot এর চেয়ে নতুন message
        // download না হলে সেটা আসল নতুন snapshot হতে পারে,
        // তখনই লেখা বন্ধ। বৈধ snapshot একটাও না থাকলেও
        // missing মানেই অসম্পূর্ণ।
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
                "{missing_snapshots} snapshot download হয়নি, পুরনো snapshot থেকে তালিকা আসতে পারে"
            ));
        }
        if snapshot.is_none() && snapshot_blob_count > 0 {
            warnings.push("কোনো snapshot পড়া যায়নি, caption থেকে তালিকা ফেরানো হয়েছে".into());
        }
        if snapshot_scan_truncated {
            warnings
                .push("snapshot scan সীমায় কাটা পড়েছে, পুরনো snapshot scan এর বাইরে থাকতে পারে".into());
        }
        if scan_truncated {
            // পুরো history bound এর মধ্যে আসেনি: অসম্পূর্ণ
            // তালিকার ওপর লিখলে আসল record ঢেকে যেত।
            self.index_incomplete = true;
            warnings.push("channel scan সীমায় কাটা পড়েছে, লেখা বন্ধ রাখা হয়েছে".into());
        }
        // Snapshot বন্যায় আসলগুলো scan এর বাইরে গেলে
        // snapshot None হয়ে rollback যাচাই এড়িয়ে যেত।
        // আগে নতুন snapshot দেখা থাকলে এখন একটাও বৈধ না
        // পাওয়া মানেই অসম্পূর্ণ, লেখা বন্ধ।
        if snapshot.is_none() && self.known_snapshot_sequence > 0 {
            self.index_incomplete = true;
            repair_blocked = true;
            warnings.push("আগে দেখা snapshot এখন পাওয়া যাচ্ছে না, লেখা বন্ধ রাখা হয়েছে".into());
        }
        if let Some(snapshot) = snapshot {
            // Rollback: এই PC আগে এর চেয়ে নতুন snapshot
            // দেখেছে, channel এ এখন পুরনোটাই সবচেয়ে নতুন।
            // নতুনটা মোছা/ফিরিয়ে আনা হয়েছে ধরে লেখা বন্ধ,
            // নইলে পুরনো অবস্থার ওপর লিখে আসলটা ঢেকে যেত।
            if snapshot.meta.sequence < self.known_snapshot_sequence {
                self.index_incomplete = true;
                repair_blocked = true;
                warnings.push(
                    "channel এর snapshot আগের দেখা snapshot এর চেয়ে পুরনো, লেখা বন্ধ রাখা হয়েছে".into(),
                );
            } else if snapshot.meta.sequence == self.known_snapshot_sequence
                && self.known_snapshot_sequence > 0
                && snapshot.meta.hash != self.known_snapshot_hash
            {
                // একই sequence এ অন্য hash মানে fork: সতর্কতা
                // দিয়ে এগোলে fork টাই নতুন মাথা হয়ে যেত।
                self.index_incomplete = true;
                repair_blocked = true;
                warnings.push("একই sequence এ অন্য snapshot পাওয়া গেছে, লেখা বন্ধ রাখা হয়েছে".into());
            } else if snapshot.meta.sequence == self.known_snapshot_sequence.saturating_add(1)
                && self.known_snapshot_sequence > 0
                && snapshot.meta.previous_hash != self.known_snapshot_hash
            {
                // জানা মাথার ঠিক পরের sequence অথচ আগের hash
                // মেলে না: fork। আরও এগিয়ে থাকলে মাঝের
                // snapshot cleanup এ মুছে যাওয়া বৈধ হতে পারে,
                // তাই সেখানে কড়া যাচাই নয়।
                self.index_incomplete = true;
                repair_blocked = true;
                warnings.push(
                    "snapshot এর আগের hash জানা snapshot এর সাথে মেলে না, লেখা বন্ধ রাখা হয়েছে".into(),
                );
            }
            if snapshot_descriptor_stale {
                self.index_incomplete = true;
            }
            if snapshot.meta.sequence >= self.known_snapshot_sequence && !self.index_incomplete {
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
                // পুরনো snapshot এ per-device হিসাব নেই, শুধু
                // scalar। ওই পর্যন্ত record snapshot এ আছে ধরে
                // চিহ্ন দেওয়া হয়, তবে একই counter এ দুই device
                // এর সংঘর্ষ থাকলে সেই record গুলো আবার replay
                // হয়: আগের code একটা ফেলে দিয়েছিল, সেটা
                // ফেরানোর চেষ্টা, conflict হলে দেখা যাবে।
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
                        "পুরনো journal এ {} record এর counter সংঘর্ষ ছিল, আবার মেলানো হয়েছে",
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
                    "caption থেকে ফেরাতে {} জায়গায় অমিল",
                    report.conflicts.len()
                ));
            }
            if !report.incomplete_files.is_empty() {
                warnings.push(format!(
                    "{} file এর সব part পাওয়া যায়নি",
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
            // মাঝের journal record নেই: অসম্পূর্ণ তালিকার ওপর
            // লিখলে বা snapshot বসালে ফাঁকটা স্থায়ী হয়ে যেত।
            // লেখা বন্ধ; মালিক মেনে নিলে repair পথ আছে।
            warnings.push("journal এ মাঝের record পাওয়া যায়নি, লেখা বন্ধ রাখা হয়েছে".into());
            self.index_incomplete = true;
        }
        // Repair পথ: বৈধ snapshot থাকলে journal হারানো/নষ্ট/
        // scan কাটা পড়া owner মেনে নিয়ে snapshot বসিয়ে
        // পুরনো history prune করে এগোনো যায়। নইলে journal
        // বড় হতে হতে scan budget পেরোলেই চিরদিনের lockout
        // হতো, repair এর পথই থাকত না। Snapshot rollback/
        // fork হলে repair নয়। Snapshot ই না থাকলে শুধু
        // খাঁটি journal gap এই repair, আগের মতো।
        if self.index_incomplete {
            // Repair এর সীমা: শুধু journal হারানো/নষ্ট/gap আর
            // scan কাটা পড়া, তাও snapshot থাকলে। Snapshot
            // download ব্যর্থ হলে repair নয়: ওটা সবচেয়ে নতুন
            // snapshot হতে পারে, পুরনো অবস্থা থেকে snapshot
            // বসালে rollback টাই স্থায়ী হতো। Gap/scan-truncated
            // repair এক session এ একবারই: prune এর পরও scan
            // কাটা থাকলে (part caption এর বন্যা) আবার repair
            // শুধু আরেকটা snapshot যোগ করে ঘুরতেই থাকত।
            // নষ্ট/missing journal মোছা যায় বলে ওগুলো থাকলে
            // আবার চেষ্টা চলবে।
            self.journal_gap_only = if snapshot_present {
                !repair_blocked
                    && missing_blocking_snapshots == 0
                    && (snapshot_descriptor_stale
                        || corrupted_journals > 0
                        || missing_journals > 0
                        || (!self.repair_attempted && (journal_gap || scan_truncated)))
            } else {
                // Valid snapshot না থাকলেও repair_blocked
                // (নতুন format, rollback, নষ্ট checkpoint)
                // থাকলে repair নয়: নইলে downgrade করা
                // build journal gap repair দিয়ে নতুন
                // হিসাবের ওপর snapshot বসিয়ে দিত।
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
        // Purge মাঝপথে আটকে থাকা file তালিকায় ফিরবে না,
        // caption rebuild এ উঠে এলেও নয়। Part বাকি থাকলে
        // পরের purge চালালে মোছা শেষ হবে।
        for id in &self.index.purging {
            self.pending_purges.entry(*id).or_insert(0);
        }
        for id in self.pending_purges.keys() {
            self.index.files.remove(id);
        }
        if !self.pending_purges.is_empty() {
            warnings.push(format!(
                "{} file এর purge অসম্পূর্ণ, trash purge আবার চালালে শেষ হবে",
                self.pending_purges.len()
            ));
        }
        // Purge শেষ হওয়া file orphan caption থেকে ফিরবে না।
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
            // Caption rebuild এ purged/purging file এর id তে
            // placeholder folder বসে থাকলে সন্তান root এ সরিয়ে
            // placeholder সরানো হয়, নইলে purge আটকাত আর
            // purged∩folder snapshot নষ্ট হতো। Root এ নাম
            // মিললে recovered চিহ্ন বসে।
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
        // Trashed অথচ সময় জানা নেই (caption rebuild বা পুরনো
        // snapshot): এখন থেকে grace period ধরা হবে আর snapshot
        // এ লিখে রাখা হবে, নইলে প্রতিবার load এ সময় পিছিয়ে
        // purge কখনোই হতো না। আসল trash এর সময় এর চেয়ে
        // আগের হলেও grace শুধু লম্বা হয়, আগে মোছা হয় না।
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
                "{stamped} trashed জিনিসের trash এর সময় জানা ছিল না, এখন থেকে 30 দিন ধরা হয়েছে"
            ));
        }
        self.last_error = if warnings.is_empty() {
            None
        } else {
            Some(warnings.join("; "))
        };
        // Compaction (M5/F04/F09): journal অনেক বড় হলে
        // checkpoint সহ নতুন snapshot বসিয়ে snapshot এ ঢাকা
        // পুরনো journal আর পুরনো snapshot মোছা হয়। নইলে
        // journal/snapshot বাড়তে বাড়তে scan cap/budget
        // পেরিয়ে load অসম্পূর্ণ হয়ে চিরদিন লেখা বন্ধ হতো।
        // Checkpoint ছাড়া journal মোছা নয়: device/version
        // ইতিহাস ওখান থেকেই আসত। ব্যর্থ হলে load ব্যর্থ নয়।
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

    /// Journal ইতিহাস থেকে আগের version আর device তালিকা।
    /// Device ঘটনা পরপর প্রয়োগ হয়, শেষ অবস্থাই থাকে। নিজের
    /// device এর স্থানীয় নাম/সীমা journal এ না থাকলে মুছে যায় না,
    /// ঘটনা শুধু যেটা বলে সেটাই বদলায়।
    fn rebuild_versions_and_devices(
        &mut self,
        records: &[JournalEnvelope],
        seed: Option<(CheckpointSeed, DriveIndex, i64)>,
    ) {
        let journal_incomplete = self.scan_journal_incomplete;
        // Journal ই আসল হিসাব: local devices.txt থেকে আসা
        // সীমা/সীমাবদ্ধতা আগে মুছে journal record দিয়ে আবার
        // বসানো হয়। নইলে সীমাবদ্ধ device নিজের devices.txt
        // বদলে folder সীমা তুলে মালিকের কাজ করতে পারত।
        // কিন্তু journal অসম্পূর্ণ হলে restriction record টাই
        // হারিয়ে থাকতে পারে: তখন মুছলে fail-open হতো, তাই
        // স্থানীয় সীমাই থাকে আর মালিকের কাজ বন্ধ থাকে।
        if journal_incomplete {
            // নিচের replay তবু চলবে, শুধু reset টা নয়।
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
        // Checkpoint seed: device/version/purge হিসাব snapshot
        // থেকে, simulation ও snapshot index থেকে শুরু। তখন
        // records শুধু snapshot এ ঢাকা নয় এমনগুলো, পুরো
        // journal ইতিহাস আর লাগে না বলেই prune সম্ভব।
        // Checkpoint এর device হিসাব journal থেকে তৈরি বলেই
        // local devices.txt এর বদলানো সীমা এখানে টেকে না।
        let mut seeded_sim: Option<DriveIndex> = None;
        if let Some((mut seed, sim_index, created_unix)) = seed {
            if journal_incomplete {
                // Snapshot এর পরের restriction record টাই
                // missing journal এ থাকতে পারে। Checkpoint
                // দিয়ে local হিসাব পুরো বদলে দিলে ওই সীমা
                // উঠে fail-open হতো, তাই local কড়া দিকটা
                // seed এর সাথে merge হয়, শিথিল দিক নয়।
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
                    // Checkpoint এ সরানো device local তালিকা
                    // থেকে ফিরবে না: সরানোর record টা checkpoint
                    // এই আছে, local copy পুরনো হতে পারে।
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
                    // Local এ সরানো জানা থাকলে checkpoint এর
                    // জীবন্ত copy ও সরবে: সরানোর record টাই
                    // missing journal এ থাকতে পারে, জীবন্ত
                    // রেখে দিলে সরানো device আবার ঢুকত
                    // (fail-open)। সরানোই কড়া দিক, দুই দিকেই
                    // জেতে।
                    seed.devices.devices.remove(id);
                    seed.devices.removed.insert(*id);
                }
                if seed.devices.recovery_folder_id.is_none() {
                    seed.devices.recovery_folder_id = self.devices.recovery_folder_id;
                }
            }
            self.devices = seed.devices;
            for version in seed.versions {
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
            // Checkpoint pending শুধু snapshot purging এ থাকলেই:
            // checkpoint একা ভুয়া pending বসিয়ে owner purge
            // দিয়ে জীবন্ত file এর part মোছানো যাবে না।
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
        // Index replay যে record বাতিল করে, version/device/
        // purge হিসাবেও সেটা চলবে না। নইলে বাতিল FilePurged
        // জীবন্ত file সরিয়ে দিত, বাতিল FileUpdated ভুয়া
        // version বানাত। গোড়া থেকে simulation replay করে
        // যাচাই। ব্যতিক্রম: একই পরিচয়ে আলাদা device record
        // (clone) দ্বিতীয়টাও চলবে, revoke হারাবে না।
        let mut sim = seeded_sim.unwrap_or_default();
        for env in records {
            let mut duplicate_tightening = false;
            let accepted = match sim.apply_journal_outcome(env) {
                td_core::index::ApplyOutcome::Applied
                | td_core::index::ApplyOutcome::AppliedWithGap(_) => true,
                td_core::index::ApplyOutcome::Rejected(c)
                    if matches!(c.kind, td_core::index::ConflictKind::DuplicateSequence)
                        && match &env.record {
                            // Clone করা device একই counter এ
                            // DeviceRejoined/Active বসিয়ে revoke
                            // উল্টাতে পারবে না। Duplicate counter এ
                            // শুধু কড়া করা (revoke/block/pause/
                            // read-only/remove) চলবে, যাতে আসল
                            // revoke ও হারায় না।
                            JournalRecord::DeviceRemoved { .. } => true,
                            // Duplicate counter এ access record
                            // শুধু কড়া দিক merge হবে (নিচে)।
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
                        self.versions.record_current(
                            old,
                            *created,
                            env.timestamp_unix,
                            env.device_id,
                        );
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
                    // DeviceSeen শুধু পরিচয়/নাম। Revoke বা
                    // remove এটা উল্টাবে না, পুরনো record আবার
                    // পড়লেও নয় (H6)। সরানো device register
                    // হয় না, চিহ্ন থাকে।
                    let is_new = self.devices.register(*id, name.clone(), *at_unix);
                    if !is_new {
                        if let Some(d) = self.devices.devices.get_mut(id) {
                            d.name = name.clone();
                            d.last_active_unix = (*at_unix).max(d.last_active_unix);
                        }
                    }
                }
                JournalRecord::DeviceRejoined { id, name, at_unix } => {
                    // Passphrase দিয়ে ফেরা: সরানো চিহ্ন সরবে,
                    // revoked থেকে সক্রিয়, blocked হলে নয়।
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
                            // Duplicate counter এর record পুরোটা
                            // বসবে না, শুধু কড়া দিকটা merge:
                            // Blocked থেকে Active/Revoked/Paused
                            // নামা, read-only বা limit ওঠা চলবে
                            // না। অজানা state_code উপেক্ষা।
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
                            // শুধু কড়া দিক: folder তালিকা
                            // ছোট হওয়া, recovery অনুমতি ওঠা নয়।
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
            // Deferred কে সফল বলা যাবে না (Watcher):
            // journal repair এর মতো caller snapshot
            // উঠেছে ধরে পরের ধাপে যায়। Pending রেখে
            // error, caller আবার চেষ্টা করবে।
            self.snapshot_pending = true;
            return Err(state_err("snapshot অন্য ধাপে যাচ্ছে, একটু পরে আবার চেষ্টা করুন"));
        }
        if let Some(prepared) = self.prepare_snapshot(now)? {
            let result = prepared.execute();
            self.commit_snapshot(&prepared, result, now)?;
        }
        Ok(())
    }

    /// Snapshot blob প্রস্তুত, post নয়। সীমাবদ্ধ device হলে
    /// None (snapshot তার কাজ নয়)।
    fn prepare_snapshot(&mut self, now: i64) -> Result<Option<PreparedSnapshot<T>>> {
        if self.snapshot_in_flight {
            // Worker এর prepared snapshot যাচ্ছে: একই
            // sequence এ আরেকটা নয়, pending রেখে ফেরত।
            self.snapshot_pending = true;
            return Ok(None);
        }
        // Snapshot বসানো মালিক device এর কাজ: সীমাবদ্ধ/
        // read-only device প্রতি upload/load এ পুরো index এর
        // snapshot বসিয়ে channel ভরাতে পারত (prune ও তার
        // হাতে নয় বলে বন্যা কমতও না), আর descriptor MAC
        // upgrade এর পথে generation ও বাড়াতে পারত। Journal
        // ই আসল হিসাব, সীমাবদ্ধ device এর কাজ journal এই
        // থাকে; মালিক device পরের load এ snapshot/compaction
        // করবে। Setup এর প্রথম snapshot এ device এখনো
        // নথিভুক্ত নয়, সেটা চলবে।
        if !self.snapshot_anchor_bypass
            && self.devices.devices.contains_key(&self.device_id)
            && self.authorize_owner_self_allow_incomplete().is_err()
        {
            return Ok(None);
        }
        if self.index_incomplete {
            return Err(state_err("তালিকা অসম্পূর্ণ, snapshot বসানো হয়নি"));
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let mut descriptor = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("vault নেই"))?;
        let dmk = self
            .dmk
            .as_ref()
            .ok_or_else(|| state_err("locked"))?
            .clone();
        // Snapshot header এর descriptor copy ও MAC সহ যাবে,
        // নইলে anchor থেকে বদলানো copy ফিরত। MAC বসানো মানে
        // descriptor বদলানো, তাই generation বাড়িয়ে আসল
        // descriptor record হিসেবেও channel এ উঠবে: শুধু
        // snapshot এর ভিতরে নতুন রূপ থাকলে cleanup আসল
        // descriptor message টাকে পুরনো ভেবে মুছে দিত, আর
        // একই generation এ দুই রকম আসল copy থাকত।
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
            .ok_or_else(|| state_err("snapshot sequence সীমায় পৌঁছেছে"))?;
        // Checkpoint সহ: device/version হিসাব snapshot এই
        // থাকলে ঢাকা journal পরে মোছা যায় (F04/F09)।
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
        // Scan cap এর বড় snapshot post করা মানে নিজের পরের
        // load এই সেটা missing দেখে লেখা বন্ধ। Checkpoint
        // বাদ দিলে সীমায় এলে সেভাবেই যাবে (journal prune
        // হবে না, কিন্তু snapshot পড়া যাবে); তাও বড় হলে
        // post নয়, journal/caption ই ভরসা, কারণটা জানানো হয়।
        let (meta, blob) = if blob.len() > MAX_SNAPSHOT_SCAN_BYTES {
            let (meta, blob) = make_snapshot_with_checkpoint(
                &self.index,
                descriptor.drive_id,
                &dmk,
                sequence,
                self.snapshot_hash,
                now,
                &descriptor.encode(),
                &[],
            )?;
            if blob.len() > MAX_SNAPSHOT_SCAN_BYTES {
                return Err(state_err("snapshot scan সীমার চেয়ে বড়, snapshot বসানো হয়নি"));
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

    /// Lock এর বাইরে পাঠানো snapshot এর ফলাফল বসানো।
    /// মাঝখানে lock/drive বদল বা নতুন snapshot উঠে গেলে
    /// পুরনো প্রস্তুতির হিসাব বসবে না।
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

    /// Snapshot শুধু তাড়াতাড়ি ফেরার জন্য, journal আর caption
    /// ই আসল হিসাব। Snapshot উঠতে ব্যর্থ হলে মূল কাজটা ব্যর্থ
    /// বলে দেখানো হবে না, কারণটা last_error এ থাকবে।
    fn post_snapshot_best_effort(&mut self, now: i64) {
        if let Err(e) = self.post_snapshot(now) {
            self.last_error = Some(format!("snapshot ওঠেনি: {e}"));
        }
    }

    /// পুরনো snapshot আর snapshot এ ঢাকা journal মোছা
    /// (F04/F09)। সবচেয়ে নতুন 3টা বৈধ snapshot থাকে, যাতে
    /// নতুনটা নষ্ট হলে আগেরটায় ফেরা যায়। Journal মোছা হয়
    /// শুধু সবচেয়ে পুরনো রাখা snapshot এর checkpoint থাকলে
    /// আর record টা ওই snapshot এ প্রয়োগ হয়ে থাকলে:
    /// fallback ওই snapshot এ গেলেও device/version হিসাব
    /// checkpoint থেকে আর বাকি journal replay থেকে ফিরবে।
    /// বৈধ নয় এমন snapshot বা পড়া না যাওয়া journal মোছা
    /// হয় না, ওগুলো নতুন format বা অন্য device এর হতে পারে।
    /// মালিক device ছাড়া prune নয়। মোছা ব্যর্থ হলে load
    /// ব্যর্থ নয়, কারণটা last_error এ থাকে।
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
        // Scan এর পর নতুন snapshot উঠে থাকলে সেটাও রাখা
        // তালিকায়: বর্তমান অবস্থাই সবচেয়ে নতুন anchor।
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
                    // আসল snapshot এর checkpoint/index এখানে
                    // জানা নেই: post এ checkpoint মাপের কারণে
                    // বাদ পড়তে পারে, post ব্যর্থও হতে পারে,
                    // আর বর্তমান index snapshot এর পরের
                    // journal ও ধরে। বর্তমান অবস্থা দিয়ে
                    // checkpoint বানালে checkpoint-ছাড়া
                    // snapshot এর ভরসায় journal মুছে device
                    // সীমা/version হারিয়ে fail-open হতো।
                    // এই entry শুধু snapshot টাকে রাখা
                    // তালিকায় ধরে, journal মোছার প্রমাণ নয়।
                    // পরের scan এ আসলটা পড়া গেলে তখন prune।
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
        // সবচেয়ে নতুন format এর pool ই বাছাইয়ে জেতে। পুরনো
        // format এর বৈধ snapshot ভবিষ্যতের নয়, অতীতের:
        // রাখা pool এর চেয়ে পুরনো হলে মোছা হয়, নইলে ওগুলো
        // জমে scan এর snapshot cap (নতুন 32টা) ভরে আসল
        // নতুন snapshot কে scan এর বাইরে ঠেলে দিত। রাখা
        // সবচেয়ে পুরনোটার chain parent (previous_hash) এক
        // copy থাকে, নইলে ওটা chain-বিচ্ছিন্ন দেখাত।
        let best_version = snapshots
            .iter()
            .map(|(_, snap)| snap.meta.version)
            .max()
            .unwrap_or(0);
        let mut pool: Vec<&(i64, Snapshot)> = snapshots
            .iter()
            .filter(|(_, snap)| snap.meta.version == best_version)
            .collect();
        // একই sequence এ chain-linked টা আগে: fork বন্যা
        // আসল fallback কে রাখা তালিকার বাইরে ঠেলবে না।
        let chain_linked = |snap: &Snapshot| {
            (snap.meta.sequence <= 1 && snap.meta.previous_hash == [0u8; 32])
                || snapshots.iter().any(|(_, prev)| {
                    prev.meta.hash == snap.meta.previous_hash
                        && prev.meta.sequence.saturating_add(1) == snap.meta.sequence
                })
        };
        // পরের sequence এর parent হওয়াটাও প্রমাণ: একই
        // parent ধরা fork এর child থাকে না, আসলটার থাকে।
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
        // Keep বাছাই hash অনুযায়ী এক copy ধরে: duplicate
        // বন্যা fallback snapshot গুলোকে রাখা 3টার বাইরে
        // ঠেলে দিলে সেগুলো superseded বলে মুছে যেত, অথচ
        // বন্যার copy গুলোই থাকত।
        let mut seen_hashes = std::collections::HashSet::new();
        pool.retain(|(_, snap)| seen_hashes.insert(snap.meta.hash));
        // রাখা: নতুন 3টা, আর বাছাইয়ে জেতা snapshot টা
        // ওর মধ্যে না থাকলে সেটাও (fork বন্যায় জেতাটা
        // message id ক্রমে পিছিয়ে থাকতে পারে, prune যেন
        // জেতাটাকেই মুছে না ফেলে)।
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
            // হুবহু একই snapshot এর বাড়তি copy সবসময় মোছা:
            // copy বন্যা scan cap ভরত, এক copy ই যথেষ্ট।
            // প্রতি hash এ সবচেয়ে নতুন message টা থাকে।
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
                // Chain parent শুধু পুরনো format এর হলে থাকে
                // (format বদলের link): একই pool এর parent
                // রাখলে keep-3 কখনোই 3 হতো না।
                let superseded = snap.meta.sequence < oldest.meta.sequence
                    && !(snap.meta.version < best_version
                        && snap.meta.hash == oldest.meta.previous_hash);
                // একই sequence এ রাখা কয়টার বাইরে বাড়তি
                // fork ও মোছা: জেতাটা রাখা তালিকায় আছে,
                // বাকিগুলো জমলে scan cap ভরে যেত আর prune
                // কোনোদিন এগোত না।
                let flood_excess =
                    snap.meta.version == best_version && snap.meta.sequence == oldest.meta.sequence;
                if duplicate_copy || superseded || flood_excess {
                    delete.push(*message_id);
                }
            }
            // Journal শুধু checkpoint থাকলেই।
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
                    "পুরনো journal/snapshot সব মোছা যায়নি, owner account দিয়ে আবার চেষ্টা করুন"
                        .to_string(),
                );
            }
            Ok(_) => {}
            Err(e) => {
                self.last_error = Some(format!(
                    "পুরনো journal/snapshot মোছা যায়নি ({e}), owner account দিয়ে আবার চেষ্টা করুন"
                ));
            }
        }
    }

    /// Repair এর prune এর জন্য channel scan থেকে বৈধ
    /// snapshot আর journal record পরিচয়।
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

    /// Record post, উত্তর হারালে scan করে যাচাই: record টা
    /// channel এ পৌঁছে থাকলে সফলই, আবার post করে duplicate
    /// বানানো নয়। Scan ও ব্যর্থ হলে আসল error।
    fn post_record_verified(&mut self, channel_id: i64, kind: &str, bytes: &[u8]) -> Result<i64> {
        // Descriptor এমন byte এ post হবে না যা নিজেই decode
        // করতে পারে না।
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

    /// একাধিক record একটাই journal message এ: হয় সবগুলো
    /// channel এ যাবে, নয় একটাও নয়। আলাদা আলাদা post হলে
    /// মাঝপথে ব্যর্থতায় স্থানীয় অবস্থা আর channel এর অবস্থা
    /// আলাদা হয়ে যেত (identity reset এ নতুন পরিচয় গেলেও
    /// পুরনোটা সরানোর খবর না যাওয়া জাতীয়)।
    fn journal_batch(&mut self, records: Vec<JournalRecord>, now: i64) -> Result<()> {
        if self.index_incomplete {
            return Err(state_err(
                "তালিকা অসম্পূর্ণ পড়া হয়েছে (journal/snapshot download ব্যর্থ), লেখা বন্ধ। Connection ঠিক করে app আবার খুলুন",
            ));
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let dmk = self.require_unlocked()?.clone();
        let base_sequence = self.index.next_journal_counter(&self.device_id);
        if base_sequence > td_core::index::MAX_JOURNAL_SEQUENCE
            || self.index.journal_lamport >= td_core::index::MAX_JOURNAL_SEQUENCE
        {
            return Err(state_err(
                "journal counter সীমায় পৌঁছেছে, device identity reset করুন",
            ));
        }
        let base_lamport = self.index.journal_lamport;
        let envs: Vec<JournalEnvelope> = records
            .into_iter()
            .enumerate()
            .map(|(i, record)| JournalEnvelope {
                // Per-device counter: অন্য device এর counter এর
                // সাথে মিললেও পরিচয় আলাদা (H1)।
                sequence: base_sequence.saturating_add(i as u64),
                device_id: self.device_id,
                timestamp_unix: now,
                // Lamport: দেখা সব record এর পরে, causal ক্রম
                // একই second হলেও ঠিক থাকে। Batch এর ভিতরেও
                // ক্রম বাড়ে, যাতে replay তে সাজানো ঠিক থাকে।
                lamport: base_lamport.saturating_add(1 + i as u64),
                record,
            })
            .collect();
        // আগে স্থানীয়ভাবে প্রয়োগ করে যাচাই, channel এ পাঠানো
        // ব্যর্থ হলে আগের অবস্থা ফিরিয়ে আনা। নইলে স্থানীয় index
        // channel থেকে এগিয়ে গিয়ে দুই device দুই রকম দেখত।
        let backup = self.index.clone();
        for env in &envs {
            // Gap সহ প্রয়োগ ব্যর্থতা নয়, channel এ যাবে।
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
                // কিছুই channel এ যায়নি: local প্রয়োগ ফিরিয়ে
                // আনা, counter পোড়ানোর দরকার নেই।
                self.index = backup;
                return Err(e.into());
            }
        };
        let post_result = self.post_record_verified(channel.id, "journal", &blob);
        if let Err(e) = post_result {
            self.index = backup;
            // Counter গুলো পোড়ানো থাকল: post ব্যর্থ দেখালেও
            // record গুলো channel এ পৌঁছে থাকতে পারে (উত্তর
            // হারানো), একই counter আবার ব্যবহার করলে একই
            // পরিচয়ে দুই রকম record হয়ে একটা হারাত। ফাঁক
            // থাকলে SequenceGap সতর্কতা আসবে, record হারাবে না।
            for env in &envs {
                self.index.journal_mark_seen(&env.device_id, env.sequence);
                self.index.journal_lamport = self.index.journal_lamport.max(env.lamport);
            }
            return Err(e);
        }
        Ok(())
    }

    // ---- Folder, trash ----

    /// নাম চলবে কিনা আর ওই folder এ নামটা ফাঁকা কিনা।
    fn check_name_available(
        &self,
        folder: &FolderId,
        name: &str,
        exclude_file: Option<&FileId>,
        exclude_folder: Option<&FolderId>,
    ) -> Result<()> {
        validate_name(name).map_err(|_| {
            EngineError::InvalidName("এই নাম চলবে না: খালি, শেষে dot/space, CON জাতীয় সংরক্ষিত নাম, বা / \\ : * ? \" < > | থাকলে হয় না".into())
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
                "একই নামে আগেই আছে, নাম বদলে আবার চেষ্টা করুন".into(),
            ));
        }
        Ok(())
    }

    fn check_folder_usable(&self, folder: &FolderId) -> Result<()> {
        match self.index.folders.get(folder) {
            Some(f) if !f.trashed => Ok(()),
            Some(_) => Err(EngineError::NotFound("folder টা trash এ আছে".into())),
            None => Err(EngineError::NotFound("folder নেই".into())),
        }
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
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        if file.trashed {
            return Err(state_err("file আগেই trash এ আছে"));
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
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        if !file.trashed {
            return Err(state_err("file trash এ নেই"));
        }
        let (base, folder, name) = (file.revision, file.folder, file.name.clone());
        self.check_folder_usable(&folder)?;
        self.check_name_available(&folder, &name, Some(&id), None)?;
        self.authorize_self(DeviceAction::Modify, Some(&folder), now)?;
        self.journal(
            JournalRecord::FileRestored {
                id,
                base_revision: base,
            },
            now,
        )
    }

    pub fn rename_file(&mut self, id: FileId, name: &str, now: i64) -> Result<()> {
        self.require_unlocked()?;
        let file = self
            .index
            .files
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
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
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        let (base, name, source) = (file.revision, file.name.clone(), file.folder);
        self.check_name_available(&folder, &name, Some(&id), None)?;
        // উৎস আর গন্তব্য দুটোতেই অনুমতি লাগবে: শুধু গন্তব্য
        // দেখলে allowed folder এ টেনে এনে লুকানো folder এর
        // file বের করে আনা যেত।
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
            return Err(state_err("root folder এর নাম বদলানো যাবে না"));
        }
        let folder = self
            .index
            .folders
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("folder নেই".into()))?;
        let (base, parent) = (folder.revision, folder.parent);
        if let Some(parent) = parent {
            self.check_name_available(&parent, name, None, Some(&id))?;
        } else {
            validate_name(name).map_err(|_| EngineError::InvalidName("এই নাম চলবে না".into()))?;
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
            return Err(state_err("root folder মোছা যাবে না"));
        }
        let folder = self
            .index
            .folders
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("folder নেই".into()))?;
        if folder.trashed {
            return Err(state_err("folder আগেই trash এ আছে"));
        }
        let (base, parent) = (folder.revision, folder.parent);
        self.authorize_folder_own_and_parent(&id, parent.as_ref(), now)?;
        self.journal(
            JournalRecord::FolderTrashed {
                id,
                at_unix: now,
                base_revision: base,
            },
            now,
        )
    }

    pub fn restore_folder(&mut self, id: FolderId, now: i64) -> Result<()> {
        self.require_unlocked()?;
        let folder = self
            .index
            .folders
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("folder নেই".into()))?;
        if !folder.trashed {
            return Err(state_err("folder trash এ নেই"));
        }
        let (base, parent, name) = (folder.revision, folder.parent, folder.name.clone());
        if let Some(parent) = parent {
            self.check_folder_usable(&parent)?;
            self.check_name_available(&parent, &name, None, Some(&id))?;
        }
        // নিজের folder আর parent দুটোতেই অনুমতি: Recovery
        // Codes folder হলে parent allowed হলেও নিজের যাচাইয়ে
        // আটকাবে, আলাদা অনুমতি ছাড়া ফেরানো যাবে না।
        self.authorize_folder_own_and_parent(&id, parent.as_ref(), now)?;
        self.journal(
            JournalRecord::FolderRestored {
                id,
                base_revision: base,
            },
            now,
        )
    }

    pub fn move_folder(&mut self, id: FolderId, parent: FolderId, now: i64) -> Result<()> {
        self.require_unlocked()?;
        if id == ROOT_FOLDER_ID {
            return Err(state_err("root folder সরানো যাবে না"));
        }
        self.check_folder_usable(&parent)?;
        let folder = self
            .index
            .folders
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("folder নেই".into()))?;
        let (base, name) = (folder.revision, folder.name.clone());
        // নিজের ভিতরে নিজেকে ঢোকানো যাবে না।
        let mut cursor = Some(parent);
        let mut hops = 0;
        while let Some(current) = cursor {
            if current == id {
                return Err(state_err("folder নিজের ভিতরে সরানো যাবে না"));
            }
            hops += 1;
            if hops > self.index.folders.len() + 1 {
                return Err(state_err("folder কাঠামো নষ্ট"));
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

    /// Mount rename এর পুরো কাজ এক journal batch এ: গন্তব্য
    /// trash (replace হলে), move, rename একটাই message এ
    /// যায়, হয় সব, নয় একটাও নয়। আলাদা ধাপে করলে মাঝপথে
    /// ব্যর্থতায় গন্তব্য trash অথচ উৎস সরেনি, বা উৎস সরে
    /// গেছে অথচ নাম বদলায়নি জাতীয় অর্ধেক অবস্থা থাকত, আর
    /// rollback নিজেও ব্যর্থ হতে পারত। Move+rename দুটোই
    /// হলে মাঝে অস্থায়ী নাম: সরাসরি move এ পুরনো নাম
    /// গন্তব্যে আটকাতে পারে, সরাসরি rename এ নতুন নাম
    /// উৎসে আটকাতে পারে, অস্থায়ী নাম দুটোতেই ফাঁকা।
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
        validate_name(to_name).map_err(|_| EngineError::InvalidName("এই নাম চলবে না".into()))?;
        let file = self
            .index
            .files
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        if file.trashed {
            return Err(state_err("trash এ থাকা file সরানো যাবে না"));
        }
        let (base, from_folder, from_name) = (file.revision, file.folder, file.name.clone());
        // গন্তব্যের নাম ফাঁকা কিনা, উৎস আর trash হতে যাওয়া
        // গন্তব্য বাদে।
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
                "একই নামে আগেই আছে, নাম বদলে আবার চেষ্টা করুন".into(),
            ));
        }
        self.authorize_self(DeviceAction::Modify, Some(&from_folder), now)?;
        self.authorize_self(DeviceAction::Modify, Some(&to_folder), now)?;
        let mut records = Vec::new();
        if let Some(dest) = trash_dest {
            if dest == id {
                return Err(state_err("নিজেকেই replace করা যাবে না"));
            }
            let dest_file = self
                .index
                .files
                .get(&dest)
                .ok_or_else(|| EngineError::NotFound("গন্তব্য file নেই".into()))?;
            if dest_file.trashed {
                return Err(state_err("গন্তব্য আগেই trash এ আছে"));
            }
            // Trash শুধু সত্যিকারের গন্তব্যই হতে পারে: একই
            // folder এ, নতুন নামের সাথে মেলা নাম। Caller ভুল
            // id দিলে সম্পর্কহীন file একই batch এ trash হয়ে
            // যেত, তাই engine নিজেই যাচাই করে।
            if dest_file.folder != to_folder || !names_collide(&dest_file.name, to_name) {
                return Err(state_err("গন্তব্য file এই rename এর গন্তব্য নয়"));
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
                .ok_or_else(|| state_err("revision সীমায় পৌঁছেছে"))?;
        }
        if moved {
            records.push(JournalRecord::FileMoved {
                id,
                folder: to_folder,
                base_revision: revision,
            });
            revision = revision
                .checked_add(1)
                .ok_or_else(|| state_err("revision সীমায় পৌঁছেছে"))?;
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

    /// Folder এর একই atomic rename/move, গন্তব্য folder
    /// trash সহ এক batch এ।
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
            return Err(state_err("root folder সরানো যাবে না"));
        }
        self.check_folder_usable(&to_parent)?;
        validate_name(to_name).map_err(|_| EngineError::InvalidName("এই নাম চলবে না".into()))?;
        // নিজের ভিতরে নিজেকে ঢোকানো যাবে না।
        let mut cursor = Some(to_parent);
        let mut hops = 0;
        while let Some(current) = cursor {
            if current == id {
                return Err(state_err("folder নিজের ভিতরে সরানো যাবে না"));
            }
            hops += 1;
            if hops > self.index.folders.len() + 1 {
                return Err(state_err("folder কাঠামো নষ্ট"));
            }
            cursor = self.index.folders.get(&current).and_then(|f| f.parent);
        }
        let folder = self
            .index
            .folders
            .get(&id)
            .ok_or_else(|| EngineError::NotFound("folder নেই".into()))?;
        if folder.trashed {
            return Err(state_err("trash এ থাকা folder সরানো যাবে না"));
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
                "একই নামে আগেই আছে, নাম বদলে আবার চেষ্টা করুন".into(),
            ));
        }
        self.authorize_folder_own_and_parent(&id, from_parent.as_ref(), now)?;
        self.authorize_self(DeviceAction::Modify, Some(&to_parent), now)?;
        let mut records = Vec::new();
        if let Some(dest) = trash_dest {
            if dest == id {
                return Err(state_err("নিজেকেই replace করা যাবে না"));
            }
            let dest_folder = self
                .index
                .folders
                .get(&dest)
                .ok_or_else(|| EngineError::NotFound("গন্তব্য folder নেই".into()))?;
            if dest_folder.trashed {
                return Err(state_err("গন্তব্য আগেই trash এ আছে"));
            }
            // File এর মতোই: trash শুধু সত্যিকারের গন্তব্য
            // folder, গন্তব্য parent এর ভিতরে মেলা নাম।
            if dest_folder.parent != Some(to_parent) || !names_collide(&dest_folder.name, to_name) {
                return Err(state_err("গন্তব্য folder এই rename এর গন্তব্য নয়"));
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
                .ok_or_else(|| state_err("revision সীমায় পৌঁছেছে"))?;
        }
        if moved {
            records.push(JournalRecord::FolderMoved {
                id,
                parent: to_parent,
                base_revision: revision,
            });
            revision = revision
                .checked_add(1)
                .ok_or_else(|| state_err("revision সীমায় পৌঁছেছে"))?;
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

    /// Move+rename এর মাঝের অস্থায়ী নাম, উৎস আর গন্তব্য
    /// দুই folder এই ফাঁকা।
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

    // ---- Upload queue চালানো ----

    /// File পড়ে encrypt করে queue তে যোগ। আসল ওঠা run_queue এ।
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

    /// একই file এর নতুন version তোলা। আগের রূপ version হিসেবে
    /// থেকে যাবে, ফেরানো যাবে। Content একই হলে তোলা হবে না।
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
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        if current.trashed {
            return Err(state_err("trash এ থাকা file বদলানো যাবে না, আগে restore করুন"));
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

    /// Disk এর file থেকে নতুন version, পুরোটা RAM এ না তুলে।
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

    /// Replace upload এর প্রস্তুতি: hash/encrypt lock এর
    /// বাইরে হবে (PreparedEnqueue), এখানে শুধু যাচাই।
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
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        if current.trashed {
            return Err(state_err("trash এ থাকা file বদলানো যাবে না, আগে restore করুন"));
        }
        let folder = current.folder;
        let name = current.name.clone();
        self.prepare_enqueue_inner(folder, &name, path, Some(current), now, None)
    }

    /// Autosync replace: symlink না ধরে খোলা handle থেকে।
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
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        if current.trashed {
            return Err(state_err("trash এ থাকা file বদলানো যাবে না, আগে restore করুন"));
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

    /// Autosync replace, parent handle সাপেক্ষে খোলা file
    /// handle থেকে: path দিয়ে আবার খোলা নয়, parent
    /// বদলের race এ বাইরের file আসবে না।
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
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        if current.trashed {
            return Err(state_err("trash এ থাকা file বদলানো যাবে না, আগে restore করুন"));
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
            validate_name(name).map_err(|_| EngineError::InvalidName("এই নাম চলবে না".into()))?;
        }
        // Autosync এ handle আগেই খুলে যাচাই করা: ওই
        // handle টাই hash/encrypt পর্যন্ত থাকে, path বদলে
        // symlink বসালেও বাইরের content যাবে না।
        let meta = match &source_file {
            Some(file) => file.metadata()?,
            None => std::fs::metadata(path)?,
        };
        if !meta.is_file() {
            return Err(state_err("এটা file নয়"));
        }
        self.authorize_self_transfer(DeviceAction::Upload, Some(&folder), now, meta.len())?;
        let descriptor = self
            .descriptor
            .clone()
            .ok_or_else(|| state_err("vault নেই"))?;
        let channel_id = self
            .channel
            .as_ref()
            .map(|c| c.id)
            .ok_or_else(|| state_err("channel নেই"))?;
        let file_id = replacing.as_ref().map(|e| e.id).unwrap_or_else(random_id);
        if self.pending.values().any(|p| p.entry.id == file_id)
            || self
                .queue
                .jobs
                .iter()
                .any(|j| j.file_id == file_id && !j.is_finished())
        {
            return Err(EngineError::Duplicate(
                "এই file এর upload আগেই queue তে আছে".into(),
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

    /// Hash জানার পর duplicate/unchanged আর quota যাচাই,
    /// encrypt এর আগে। Finish এ manifest দিয়ে আবার হবে।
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

    /// Encrypt শেষ spool queue তে বসানো। মাঝখানে lock,
    /// session/drive বদল, restriction বদল, গন্তব্য বদল বা
    /// duplicate এলে spool মুছে error, queue তে ঢুকবে না।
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
            return Err(state_err("upload প্রস্তুতির মাঝে session বদলে গেছে"));
        }
        self.check_folder_usable(&prepared.folder)?;
        if let Some(old) = &prepared.replacing {
            // গন্তব্য মাঝখানে বদলে/মুছে/সরে গেলে পুরনো
            // ভিত্তির ওপর replace নয়।
            let current = self
                .index
                .files
                .get(&old.id)
                .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
            if current.trashed
                || current.revision != old.revision
                || current.folder != old.folder
                || current.name != old.name
                || current.manifest.plaintext_blake3 != old.manifest.plaintext_blake3
            {
                return Err(state_err("file টা মাঝখানে বদলে গেছে, আবার চেষ্টা করুন"));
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
                "এই file এর upload আগেই queue তে আছে".into(),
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

    /// Content duplicate/unchanged কিনা। Spool এর আগে hash
    /// দিয়ে আর পরে manifest দিয়ে, একই নিয়ম দুই জায়গায়।
    fn check_content_duplicate(
        &self,
        folder: FolderId,
        name: &str,
        replacing: Option<&FileEntry>,
        hash: &[u8; 32],
        len: u64,
    ) -> Result<()> {
        if let Some(current) = replacing {
            if &current.manifest.plaintext_blake3 == hash
                && current.manifest.total_plaintext_len == len
            {
                return Err(EngineError::Unchanged(
                    "content একই, নতুন version তোলার দরকার নেই".into(),
                ));
            }
        } else {
            match check_duplicate(&self.index, &folder, name, hash, len) {
                DuplicateDecision::Proceed => {}
                DuplicateDecision::AlreadyExists { .. } => {
                    // Error এ file এর নাম নয়: এই লেখা diag
                    // log/problem report এ যায়, extension ছাড়া
                    // নাম sanitize পেরিয়ে বেরিয়ে যেত।
                    return Err(EngineError::Duplicate(
                        "একই file আগেই আছে, আবার তোলা হলো না".into(),
                    ));
                }
                DuplicateDecision::NameConflict { .. } => {
                    return Err(EngineError::AlreadyExists(
                        "একই নামে আলাদা file আছে, নাম বদলে আবার চেষ্টা করুন".into(),
                    ));
                }
            }
        }
        // খালি file queue তে থাকলেও আরেকটা খালি file চলবে:
        // সব খালি file এর hash এক বলে আটকানো যাবে না।
        if len > 0
            && self.pending.values().any(|p| {
                &p.entry.manifest.plaintext_blake3 == hash
                    && p.entry.manifest.total_plaintext_len == len
            })
        {
            return Err(EngineError::Duplicate(
                "একই file queue তেই আছে, আবার তোলা হলো না".into(),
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
            validate_name(name).map_err(|_| EngineError::InvalidName("এই নাম চলবে না".into()))?;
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
            .ok_or_else(|| state_err("vault নেই"))?;
        let file_id = replacing.as_ref().map(|e| e.id).unwrap_or_else(random_id);
        // একই file এর অসমাপ্ত job থাকলে দ্বিতীয়টা আগেরটার
        // pending মুছে দিত, তাই আগেই আটকানো।
        if self.pending.values().any(|p| p.entry.id == file_id)
            || self
                .queue
                .jobs
                .iter()
                .any(|j| j.file_id == file_id && !j.is_finished())
        {
            return Err(EngineError::Duplicate(
                "এই file এর upload আগেই queue তে আছে".into(),
            ));
        }
        // Duplicate/unchanged আগেই ধরা: নইলে প্রতিটা flush
        // retry পুরো file আবার encrypt করে spool বানাত,
        // শেষে duplicate বলে ফেলে দিত। Hash জানা থাকলে
        // spool এর আগেই সিদ্ধান্ত।
        if let Some((hash, len)) = known {
            self.check_content_duplicate(folder, name, replacing.as_ref(), &hash, len)?;
        }
        // Encrypted part গুলো disk এ spool হয়, RAM এ শুধু একটা
        // chunk আর একটা part এর ciphertext থাকে split এর সময়,
        // তারপর সেটাও disk এ। বড় file এ RAM ভরবে না।
        let spool_dir = create_spool_dir(&self.spool_root())?;
        // Spool folder এর entry ও টেকসই: pending.bin এ এই
        // path লেখা হবে, power loss এ folder হারালে resume
        // অর্ধেক part নিয়ে আটকাত।
        sync_dir(&self.spool_root())?;
        // Spool root নিজে নতুন বানানো হলে তার entry parent এ:
        // parent sync না হলে power loss এ root টাই হারাত।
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
        // Chunk record ধরে spool file এ লেখা: part যত বড়ই
        // হোক (default 512MiB) RAM এ একটা chunk ই থাকে।
        let mut current_part: Option<(u32, std::fs::File, PathBuf)> = None;
        let manifest = split_and_encrypt_streaming(
            reader,
            file_id,
            &file_key,
            self.part_size,
            // Chunk part এর চেয়ে বড় হলে ছোট part মাপ কাজ করে না।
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
        // Duplicate আবার যাচাই: hash জানা না থাকলে, বা
        // hash করার পর file বদলে গেলে, এখানেই ধরা পড়বে।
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
        // Part file গুলো নিজে fsync হয়েছে, এবার spool
        // folder এর entry গুলোও: pending save এর আগে, নইলে
        // power loss এ pending থাকত, part file থাকত না।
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

    /// Disk এর file queue তে, পুরোটা RAM এ না তুলে। নাম file
    /// এর নিজের নামটাই।
    pub fn enqueue_upload_file(&mut self, folder: FolderId, path: &Path, now: i64) -> Result<u64> {
        // Non-UTF8 নাম lossy রূপে নয়: আলাদা নাম একই
        // replacement-চিহ্নওয়ালা নামে মিশে যেত।
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .ok_or_else(|| state_err("file এর নাম UTF-8 নয়, upload হয়নি"))?;
        self.enqueue_upload_file_as(folder, path, &name, now)
    }

    /// Disk এর file নির্দিষ্ট নামে queue তে। Mount staging এর
    /// জন্য: staging file টা আসল নামে কপি করার দরকার নেই,
    /// কপি করতে গিয়ে একই নামের অন্য file মুছে যেত।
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

    /// নতুন file upload এর প্রস্তুতি, hash/encrypt lock এর
    /// বাইরে হবে।
    pub fn prepare_enqueue_upload_file_as(
        &mut self,
        folder: FolderId,
        path: &Path,
        name: &str,
        now: i64,
    ) -> Result<PreparedEnqueue> {
        self.prepare_enqueue_inner(folder, name, path, None, now, None)
    }

    /// Autosync নতুন file: symlink না ধরে খোলা handle থেকে।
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

    /// Autosync নতুন file, parent handle সাপেক্ষে খোলা
    /// handle থেকে।
    pub fn prepare_enqueue_upload_file_as_handle(
        &mut self,
        folder: FolderId,
        file: std::fs::File,
        name: &str,
        now: i64,
    ) -> Result<PreparedEnqueue> {
        self.prepare_enqueue_inner(folder, name, Path::new(name), None, now, Some(file))
    }

    /// Autosync এক ধাপে (non-shared পথ): handle দিয়েই
    /// hash/encrypt/finish।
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

    /// Autosync এক ধাপে (non-shared পথ): no-follow handle
    /// দিয়েই hash/encrypt/finish।
    pub fn enqueue_upload_file_nofollow(
        &mut self,
        folder: FolderId,
        path: &Path,
        now: i64,
    ) -> Result<u64> {
        // Non-UTF8 নাম lossy রূপে নয়: আলাদা নাম একই
        // replacement-চিহ্নওয়ালা নামে মিশে যেত।
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .ok_or_else(|| state_err("file এর নাম UTF-8 নয়, upload হয়নি"))?;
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

    /// Queue তে থাকা job টা কোন file এর। Mount flush এর পর
    /// file index এ না আসা পর্যন্ত staged রূপটা ধরে রাখতে
    /// backend এর এটা লাগে।
    pub fn pending_file_id(&self, job_id: u64) -> Option<FileId> {
        self.pending.get(&job_id).map(|p| p.entry.id)
    }

    /// Queue থেকে job বাতিল, spool file সহ পরিষ্কার।
    pub fn cancel_upload(&mut self, job_id: u64) -> bool {
        let cancelled = self.queue.cancel_job(job_id);
        // Done job cancel হয়নি মানে pending টা finalize এর
        // অপেক্ষায় আছে, সেটা মুছলে উঠে যাওয়া file তালিকায়
        // আর ঢুকত না।
        if cancelled {
            if let Some(pending) = self.pending.remove(&job_id) {
                pending.cleanup_spool();
            }
        }
        cancelled
    }

    /// Queue র এক ধাপ: একটা part ওঠা, নয়তো শেষ job এর journal
    /// আর snapshot। পেছনের thread এটা বারবার ডাকে, ধাপের মাঝে
    /// lock ছেড়ে দেয় বলে UI আটকায় না। ফেরত: আরও কাজ বাকি কিনা।
    /// Job-নির্দিষ্ট বাধা (folder অনুমতি, quota, trash):
    /// error ছুঁড়ে job টা Active অবস্থায় ফেলে রাখলে
    /// সেটাই প্রতিবার আগে বাছা হতো, বাকি queue চিরদিন
    /// আটকে থাকত, কোনো retry/Failed চিহ্নও পড়ত না।
    /// বদলে backoff সহ WaitingRetry, বারবার হলে Failed,
    /// কারণটা job এর last_error এ দেখা যাবে।
    fn fail_queue_job(&mut self, job_id: u64, now: i64, error: EngineError) -> QueueStep<T> {
        self.last_error = Some(error.to_string());
        self.queue.mark_failed(job_id, now, error.to_string());
        QueueStep::Progressed
    }

    pub fn prepare_queue_step(&mut self, now: i64) -> Result<QueueStep<T>> {
        self.require_unlocked()?;
        if let Err(e) = self.authorize_self(DeviceAction::Upload, None, now) {
            // Device-স্তরের বাধা (revoked/paused/read-only/
            // quota শেষ): job গুলো Queued ই থাকে, অনুমতি
            // ফিরলে চলবে। কারণটা অন্তত দেখা যাক, worker
            // error টা ফেলে দেয়।
            self.last_error = Some(e.to_string());
            return Err(e);
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        // Finalize এর বাকি snapshot আগে, lock এর বাইরে
        // পাঠানোর ধাপ হিসেবে (L4)।
        if self.snapshot_pending {
            self.snapshot_pending = false;
            match self.prepare_snapshot(now) {
                Ok(Some(prepared)) => return Ok(QueueStep::Snapshot(Box::new(prepared))),
                Ok(None) => {}
                Err(e) => self.last_error = Some(format!("snapshot ওঠেনি: {e}")),
            }
        }
        // সব part উঠে গেছে কিন্তু index এ ঢোকেনি এমন job থাকলে
        // আগে সেটা শেষ করা (restart এর পরের অবস্থা)। এটা শুধু
        // journal লেখা, pause থাকলেও শেষ করা নিরাপদ।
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
        // Pause মানে pause: চলমান job এর পরের part ও উঠবে না।
        if self.queue.paused_all || self.queue.metered_pause {
            return Ok(QueueStep::Idle);
        }
        // চলমান job থাকলে সেটাই, নইলে সারির পরেরটা।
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
                .mark_failed(job_id, now, "pending data নেই, আবার যোগ করতে হবে".into());
            return Ok(QueueStep::Progressed);
        }
        // Queue তে ঢোকার সময় folder অনুমতি ছিল, এখন নাও
        // থাকতে পারে (restriction বদলেছে, folder trash):
        // part ওঠার আগেই আবার যাচাই। Replace হলে আসল
        // file এর folder ও।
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
                    return Ok(self.fail_queue_job(job_id, now, state_err("pending part নেই")));
                };
                // Quota plaintext মাপে, enqueue এর হিসাবের
                // সাথে মিলিয়ে: ciphertext overhead ধরলে ঠিক
                // সীমার সমান file enqueue পেরিয়ে prepare এ
                // চিরদিন আটকে থাকত। আগের ওঠা part গুলোও
                // যোগ, log finalize এর আগে বসে না বলে।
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
                // অন্য pending job এর ওঠা part ও যোগ: log
                // finalize এর আগে বসে না, নইলে দুই job মিলিয়ে
                // মাসের সীমা পেরিয়ে যেত।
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
            // Spool file নষ্ট/বদলানো হলে সেটা channel এ তুলে
            // file টা চিরদিনের জন্য নষ্ট করা যাবে না: hash আর
            // মাপ manifest এর সাথে মিললেই upload। Hash টা
            // engine lock এর বাইরে হবে (SpoolCheck), নইলে
            // বড় part এর পুরো পড়া জুড়ে UI/mount আটকাত।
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
        // সব part ওঠা অথচ job Done নয় (retry এর পরের অবস্থা):
        // Done করে finalize, নইলে এই ধাপ অনন্ত ঘুরত।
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

    /// Lock এর বাইরে spool hash যাচাইয়ের পরের ধাপ: মাঝখানে
    /// session/drive বদল, lock, pause, cancel বা অনুমতি
    /// বদল হয়ে থাকলে পুরনো প্রস্তুতি দিয়ে upload নয়।
    pub fn finish_prepare(
        &mut self,
        check: SpoolCheck,
        verified: bool,
        now: i64,
    ) -> Result<QueueStep<T>> {
        let prepared = check.upload;
        if !self.upload_identity_matches(&prepared) {
            // অন্য drive এর কাজ বাকি থাকতে পারে, আবার ডাকলে
            // সেটা প্রস্তুত হবে। পুরনো job এ হাত নয়।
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
                "spool file হারিয়ে গেছে বা নষ্ট, file টা আবার যোগ করতে হবে".into(),
            );
            return Ok(QueueStep::Progressed);
        }
        // Hash চলার মাঝে অনুমতি বদলাতে পারে: prepare এর
        // যাচাইগুলো আবার, quota সহ। বাধা পেলে job Active
        // আটকে নয়, backoff/Failed চিহ্ন নিয়ে থামবে।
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

    /// পাঠানো part এর ফলাফল বসানো। মাঝখানে lock/pause/cancel
    /// হয়ে থাকলেও হিসাব নষ্ট হয় না: ঠিকানা pending এ থাকে,
    /// finalize unlock অবস্থাতেই হয়। কিন্তু অন্য drive/channel
    /// খুলে থাকলে পুরনো part এর ঠিকানা বা error নতুন drive
    /// এর একই নম্বরের job এ বসবে না, commit বাতিল; part টা
    /// পুরনো channel এ orphan পড়ে থাকবে।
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
            // Job বাতিল/সরানো হয়ে গেছে, part channel এ orphan
            // পড়ে থাকবে, caption rebuild এ duplicate ধরা পড়ে।
            return Ok(self.queue.has_unfinished_work());
        }
        match result {
            Ok(message_id) if message_id <= 0 => {
                self.queue
                    .mark_failed(job_id, now, "upload এর উত্তর ঠিক নেই, আবার চেষ্টা হবে".into());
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

    /// Queue র এক ধাপ একসাথে (test আর সরাসরি চালানোর জন্য)।
    /// আসল app এর worker prepare/commit আলাদা করে চালায়,
    /// যাতে part পাঠানোর সময় engine lock ধরা না থাকে।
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
            // finish_prepare CheckSpool ফেরত দেয় না।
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
                    self.last_error = Some(format!("snapshot ওঠেনি: {e}"));
                }
                Ok(true)
            }
        }
    }

    /// সব part ওঠার পর file টা index এ ঢোকানো: journal এ
    /// FileAdded, log, snapshot। এটা না হলে part channel এ
    /// থাকলেও file তালিকায় আসে না।
    /// Finalize আটকে গেলে job Failed চিহ্নিত, যাতে Done+pending
    /// অবস্থায় পুরো queue চিরদিন আটকে না থাকে। Pending থাকে,
    /// ব্যবহারকারী দেখে সিদ্ধান্ত নিতে পারবে।
    fn fail_finalize(&mut self, job_id: u64, message: &str) {
        if let Some(job) = self.queue.jobs.iter_mut().find(|j| j.id == job_id) {
            job.state = td_core::queue::JobState::Failed;
            job.next_retry_unix = None;
            job.last_error = Some(message.to_string());
        }
        self.last_error = Some(message.to_string());
    }

    fn finalize_upload(&mut self, job_id: u64, now: i64) -> Result<()> {
        // Purge হয়ে যাওয়া file এর pending replacement
        // finalize হলে file টা ফিরে আসত। Purge ই শেষ কথা।
        if let Some(pending) = self.pending.get(&job_id) {
            if self.purged_file_ids.contains(&pending.entry.id)
                || self.pending_purges.contains_key(&pending.entry.id)
            {
                let message = "file টা purge হয়ে গেছে, upload বসানো হয়নি";
                self.fail_finalize(job_id, message);
                return Err(state_err(message));
            }
        }
        // Part ঠিকানা যাচাই finalize এর আগেই: প্রতিটা part এর
        // ঠিক একটা বৈধ message id, duplicate index এ আলাদা
        // ঠিকানা হলে দ্বন্দ্ব, চুপচাপ একটা বেছে নেওয়া নয় (H3)।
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
            let message = "সব part এর ঠিকানা নেই, upload আবার চেষ্টা করতে হবে";
            self.fail_finalize(job_id, message);
            return Err(state_err(message));
        }
        let (mut entry, base) = {
            let pending = self
                .pending
                .get(&job_id)
                .ok_or_else(|| state_err("pending upload নেই"))?;
            let mut entry = pending.entry.clone();
            let base = pending.base;
            let mut addresses = pending.addresses.clone();
            addresses.sort_by_key(|(index, _)| *index);
            addresses.dedup_by_key(|(index, _)| *index);
            // সব part এর ঠিকানা না থাকলে file তালিকায় ঢুকবে না,
            // আধা file দেখানোর চেয়ে job টা আটকে থাকা ভালো।
            let expected: Vec<u32> = entry.manifest.parts.iter().map(|m| m.index).collect();
            let got: Vec<u32> = addresses.iter().map(|(index, _)| *index).collect();
            if got != expected {
                return Err(state_err("সব part এর ঠিকানা নেই, upload আবার চেষ্টা করতে হবে"));
            }
            entry.part_addresses = addresses;
            (entry, base)
        };
        // Finalize ও metadata লেখা: queue চলার মাঝে device
        // pause/restrict হলে বা folder trash হলে এখানেই
        // আটকাবে, job Done অবস্থায় থাকবে, অনুমতি ফিরলে
        // আবার চেষ্টা হবে (fail করে সম্পাদনা ফেলা নয়)।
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
        // Idempotent finalize (H2): journal আগেই channel এ
        // গেছে কিন্তু pending পরিষ্কার হওয়ার আগে app বন্ধ
        // হয়েছিল, restart এ আবার finalize ডাকলে একই
        // revision+manifest+ঠিকানা দেখে done, দ্বিতীয় journal
        // বা revision বাড়ানো নয়।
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
                self.snapshot_pending = true;
                return Ok(());
            }
        }
        // আগের রূপ থাকলে এটা নতুন version: পুরনোটা version
        // হিসেবে রেখে FileUpdated journal।
        let journal_result = if let Some(old) = self.index.files.get(&file_id).cloned() {
            if old.trashed {
                let message = "file টা trash এ গেছে, upload বসানো হয়নি";
                self.fail_finalize(job_id, message);
                return Err(state_err(message));
            }
            if let Some((base_hash, _)) = base {
                if old.manifest.plaintext_blake3 != base_hash {
                    // মাঝখানে অন্য version উঠেছে: চুপচাপ সেটা
                    // মুছে এইটা বসানো যাবে না।
                    let message = "মাঝখানে file এর নতুন version উঠেছে, upload বসানো হয়নি";
                    self.fail_finalize(job_id, message);
                    return Err(state_err(message));
                }
            } else if entry.revision != old.revision.saturating_add(1) {
                let message = "version revision মিলছে না, আবার চেষ্টা করুন";
                self.fail_finalize(job_id, message);
                return Err(state_err(message));
            }
            // শুধু rename/move হয়ে থাকলে সেটা বাঁচবে, content
            // নতুনটাই বসবে।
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
            if result.is_ok() {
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
            // অবস্থার দ্বন্দ্ব (নাম দখল, folder trash) হলে আবার
            // চেষ্টায় সারবে না, job Failed। Transport ব্যর্থতা
            // হলে Done+pending থেকে পরের ধাপে আবার চেষ্টা হবে।
            if matches!(e, EngineError::State(_)) {
                self.fail_finalize(job_id, &e.to_string());
            }
            return Err(e);
        }
        let name = entry.name.clone();
        if let Some(pending) = self.pending.remove(&job_id) {
            pending.cleanup_spool();
        }
        self.log.push(LogEntry {
            at_unix: now,
            device_id: self.device_id,
            kind: LogKind::Upload,
            file_id: Some(file_id),
            name: Some(name),
            bytes,
            success: true,
        });
        // Snapshot এখানে নয় (L4): worker পরের ধাপে lock
        // এর বাইরে পাঠাবে।
        self.snapshot_pending = true;
        Ok(())
    }

    /// Queue র তৈরি job গুলো চালানো, ধাপে ধাপে শেষ পর্যন্ত।
    /// Pause থাকলে কিছু হয় না। আসল app এ পেছনের thread ধাপ
    /// ধরে চালায়, এটা test আর একবারে চালানোর জন্য।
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
        Ok(after - before)
    }

    /// Queue pause/resume শুধু unlock অবস্থায়: lock থাকতে
    /// tray/UI দিয়ে resume হলে unlock এর পর upload নিজে
    /// থেকে চলত, pause হলে ব্যবহারকারীর বসানো অবস্থা
    /// lock এর আড়ালে বদলে যেত। Gate engine এই, সব ডাকের
    /// পথেই (UI, tray) একই নিয়ম।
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

    /// File নামিয়ে writer এ, part ধরে ধরে। পুরো file বা সব
    /// part একসাথে RAM এ থাকে না। Transactional: decrypt
    /// আগে spool এর অস্থায়ী file এ, সব part আর পুরো file এর
    /// hash মিললেই কেবল writer এ copy হয়। মাঝপথে part
    /// নষ্ট/হারানো হলে writer এ এক byte ও যায় না, আধা
    /// plaintext আসল file বলে চলতে পারে না। Log সফল
    /// হলেই যায়।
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
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        self.authorize_self_transfer(
            DeviceAction::Download,
            Some(&entry.folder),
            now,
            entry.manifest.total_plaintext_len,
        )?;
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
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

    /// Trash এর সারি UI র জন্য: (file_id, নাম, কত দিন বাকি)।
    pub fn trash_rows(&self, now: i64) -> Vec<(FileId, String, i64)> {
        // Lock অবস্থায় বা folder সীমার বাইরের file এর নাম
        // দেখানো হবে না।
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

    /// 30 দিন পেরোনো trash এর আসল part মোছা। শর্ত তিনটা:
    /// grace period শেষ, ব্যবহারকারীর স্পষ্ট অনুমতি
    /// (`owner_confirmed`), আর এই account channel এর creator
    /// (owner)। PostOnly uploader দিয়ে মোছা যাবে না, সেটাই
    /// নকশা। দুই ধাপে হয়: আগে FilePurgeStarted journal
    /// (restore বন্ধ), তারপর part মোছা, শেষে FilePurged।
    /// মাঝে crash হলে pending purge পরেরবার শেষ হয়।
    pub fn purge_trash(&mut self, now: i64, owner_confirmed: bool) -> Result<usize> {
        self.require_unlocked()?;
        self.authorize_self(DeviceAction::Modify, None, now)?;
        if !owner_confirmed {
            return Err(state_err("আসল মোছার আগে owner এর স্পষ্ট অনুমতি লাগবে"));
        }
        // নতুন candidate আর আগের অসম্পূর্ণ purge দুটোই।
        let mut candidates = self.index.purge_candidates(now);
        for id in self.pending_purges.keys() {
            if !candidates.contains(id) {
                candidates.push(*id);
            }
        }
        // Folder সীমার বাইরের file purge হবে না। Entry নেই
        // এমন pending purge এর folder জানা নেই, সেটা শুধু
        // অনিয়ন্ত্রিত মালিক device শেষ করতে পারবে।
        candidates.retain(|id| match self.index.files.get(id) {
            Some(file) => {
                // Pending হলেও entry জীবন্ত/ grace বাকি হলে নয়।
                file.trashed
                    && file.trashed_unix.is_some_and(|at| {
                        now >= at.saturating_add(td_core::index::TRASH_GRACE_SECS)
                    })
                    && self
                        .authorize_self(DeviceAction::Modify, Some(&file.folder), now)
                        .is_ok()
            }
            // Entry নেই এমন pending শুধু index purging এ থাকলে
            // (validated intent), checkpoint একা যথেষ্ট নয়।
            None => self.index.purging.contains(id) && self.authorize_owner_self().is_ok(),
        });
        if candidates.is_empty() {
            return Ok(0);
        }
        // Owner যাচাই: admin তালিকায় creator এই account কিনা।
        let admins = self.refresh_admins()?;
        let self_id = self.transport().self_user_id()?;
        let is_owner = self_id.is_some()
            && admins
                .iter()
                .any(|a| a.creator && Some(a.user_id) == self_id);
        if !is_owner {
            return Err(state_err(
                "শুধু channel owner আসল part মুছতে পারবে, এই account owner নয়",
            ));
        }
        let channel = self
            .channel
            .clone()
            .ok_or_else(|| state_err("channel নেই"))?;
        let dmk = self.require_unlocked()?.clone();
        // অন্য file/version যেসব part ব্যবহার করছে সেগুলো নয়।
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
        // Caption scan সবসময়, entry থাকলেও: একই part দুবার
        // ওঠা, পুরনো revision এর part, বা version হিসাব হারানো
        // part index এর ঠিকানায় থাকে না, শুধু entry ধরে মুছলে
        // সেগুলো orphan হয়ে channel এ থেকে যেত আর caption
        // rebuild এ purge হওয়া file ফিরিয়ে আনতে পারত। Scan
        // ব্যর্থ হলে intent record এর আগেই থামা, অর্ধেক মোছা নয়।
        let mut caption_parts: std::collections::BTreeMap<FileId, Vec<(u64, i64)>> =
            Default::default();
        let messages = self.transport().scan_channel(channel.id)?;
        if messages.iter().any(|m| {
            m.caption == format!("{RECORD_CAPTION_PREFIX}truncated-scan")
                || m.caption == format!("{RECORD_CAPTION_PREFIX}truncated-descriptor")
                || m.caption == format!("{RECORD_CAPTION_PREFIX}truncated-snapshot")
        }) {
            // Scan কাটা পড়লে caption-only orphan part দেখা
            // যাবে না; তবু completion দিলে সেগুলো channel এ
            // চিরদিন orphan থেকে যেত। Intent এর আগেই থামা।
            return Err(state_err(
                "channel scan অসম্পূর্ণ, purge হয়নি, sync করে আবার চেষ্টা করুন",
            ));
        }
        // মোছার একমাত্র ভিত্তি caption যাচাই: কোন message
        // সত্যিই কোন file/revision/part এর, DMK দিয়ে খোলা
        // caption ই তা বলে। Entry/version এর ঠিকানা দাবি
        // মাত্র, সেটা ধরে সরাসরি মোছা নয়: ভুয়া/বদলানো
        // ঠিকানা descriptor/journal/অন্য file এর message এর
        // দিকে থাকলে আগের code সেটাই মুছে দিত। Scan এ থাকা
        // সব message id ও রাখা হয়, দাবি করা ঠিকানা channel
        // এ আছে অথচ যাচাই মেলে না কিনা বোঝার জন্য।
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
        // Error এ file এর নাম নয়: last_error log/problem
        // report এ গেলে extension ছাড়া নাম sanitize পেরিয়ে
        // বেরিয়ে যেত, quote করলেও নামের ভিতরের quote সেটা
        // ভাঙতে পারত। কোন file আটকেছে trash তালিকাতেই থাকে।
        let mut errors: Vec<String> = Vec::new();
        for id in candidates {
            let entry = self.index.files.get(&id).cloned();
            // Pending purge থাকলে তার base_revision ই শেষ
            // কথা, entry র বর্তমান revision নয়: purge শুরুর
            // পর নতুন revision এসে থাকলে entry ধরে এগোলে
            // নতুন part ও মুছে যেত। Pending base 0 মানে base
            // জানা নেই (পুরনো snapshot এর purging তালিকা বা
            // checkpoint ছাড়া ফেরা): entry থাকলে তার
            // revision ই ধরা হয় আর caption এ তার চেয়ে নতুন
            // থাকলে নিচে আটকায়, entry না থাকলে কোন
            // revision পর্যন্ত মোছা যাবে জানা নেই বলে purge
            // বন্ধ, pending থাকবে। আগে base 0 তে সব
            // revision এর part মুছে completion ও যেত, নতুন
            // revision এর জীবন্ত part ও যেত।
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
                    "purge এর base revision জানা নেই, part মোছা হয়নি, sync করে আবার চেষ্টা করুন"
                        .to_string(),
                );
                continue;
            }
            if entry.as_ref().is_some_and(|e| e.revision != base_revision) {
                errors.push(
                    "purge শুরুর পর revision বদলেছে, purge বন্ধ, sync করে আবার চেষ্টা করুন".to_string(),
                );
                continue;
            }
            // অন্য device এর নতুন revision channel এ থাকলে
            // এই purge পুরনো অবস্থা ধরে চলছে: নতুন part
            // মোছা যাবে না, completion ও নয়। Sync করে আবার।
            if caption_parts
                .get(&id)
                .is_some_and(|parts| parts.iter().any(|(rev, _)| *rev > base_revision))
            {
                errors.push("নতুন revision পাওয়া গেছে, purge বন্ধ, sync করে আবার চেষ্টা করুন".to_string());
                continue;
            }
            // Entry/version দাবি করা প্রতিটা ঠিকানা যাচাই:
            // message টা scan এ আছে অথচ caption বলে সেটা এই
            // file এর purge-যোগ্য revision এর part নয় (অন্য
            // file, record message, বা পড়া যায় না এমন
            // caption), তাহলে intent এর আগেই থামা। ওই
            // message মোছাও নয়, completion ও নয়: দাবি করা
            // part টা আসলে কোথায় জানা নেই। Scan এ নেই এমন
            // ঠিকানা আগেই মোছা ধরা হয়, সেটা আটকায় না।
            // Caption যাচাইয়ে এই file/revision/part মিললেই
            // শুধু ঠিকানা গ্রহণযোগ্য, নইলে ওপরে বলা
            // caption-ভিত্তিক মোছাতেও সেটা আসবে না।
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
                    && verified_parts.get(m)
                        != Some(&(id, *revision, *index))
                    // Caption নিজেই বলে এটা এই file এর
                    // purge-যোগ্য part, শুধু দাবির
                    // revision/index মেলেনি: caption ধরে
                    // মোছা হবে, আটকানোর কারণ নেই।
                    && !verified_parts
                        .get(m)
                        .is_some_and(|(file, rev, _)| *file == id && *rev <= base_revision)
            });
            if unverified_claim {
                errors
                    .push("part এর ঠিকানা যাচাই মেলেনি, purge হয়নি, sync করে আবার চেষ্টা করুন".to_string());
                continue;
            }
            // ধাপ ১: intent record আগে। এটা গেলেই file তালিকা
            // থেকে সরে, restore বন্ধ। এটা ব্যর্থ হলে part ছোঁয়া
            // হয় না, file আগের মতোই trash এ থাকে।
            if entry.is_some() && !self.pending_purges.contains_key(&id) {
                if let Err(e) =
                    self.journal(JournalRecord::FilePurgeStarted { id, base_revision }, now)
                {
                    errors.push(e.to_string());
                    continue;
                }
                self.pending_purges.insert(id, base_revision);
                // তালিকা থেকে সরানো, কিন্তু index.purging এ
                // entry র ঠিকানা snapshot এ থেকে যায়।
                self.index.files.remove(&id);
            }
            // ধাপ ২: আসল part মোছা। শুধু caption যাচাইয়ে এই
            // file এর বলে প্রমাণিত message ই মোছা হয়।
            // Entry/version এর দাবি করা ঠিকানা ওপরে যাচাই
            // হয়েছে: যাচাই মেলা ঠিকানা caption তালিকাতেই
            // আছে, scan এ না থাকা ঠিকানা আগেই মোছা, আর
            // যাচাই না মেলা ঠিকানা থাকলে এখানে আসাই হয়নি।
            let mut message_ids: Vec<i64> = Vec::new();
            if let Some(parts) = caption_parts.get(&id) {
                // শুধু purge হওয়া revision পর্যন্ত part।
                // base জানা না থাকলে ওপরে আগেই বন্ধ।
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
                        // Intent record আছে, pending থাকল। পরের
                        // purge এ বাকি part মুছে শেষ হবে, file
                        // restore করা যাবে না।
                        errors.push(e.to_string());
                        continue;
                    }
                    Ok(count) if count < message_ids.len() => {
                        // কম মোছা মানে কিছু আগেই মোছা ছিল হতে
                        // পারে, আবার কিছু রয়েও যেতে পারে। Scan
                        // করে দেখা: লক্ষ্য message এখনো থাকলে
                        // completion নয়, pending থাকবে।
                        let scan_result = self.transport().scan_channel(channel.id);
                        match scan_result {
                            Ok(messages) => {
                                // কাটা scan এ বাকি part না দেখা
                                // মানে মোছা প্রমাণ নয়: completion
                                // দিলে orphan থেকে যেত।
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
                                        "channel scan অসম্পূর্ণ, মোছা যাচাই হয়নি, আবার চেষ্টা হবে"
                                            .to_string(),
                                    );
                                    continue;
                                }
                                let remaining =
                                    messages.iter().any(|m| message_ids.contains(&m.message_id));
                                if remaining {
                                    errors.push("সব part মোছা যায়নি, আবার চেষ্টা হবে".to_string());
                                    continue;
                                }
                            }
                            Err(e) => {
                                errors.push(format!("মোছা যাচাই হয়নি: {e}"));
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
            // ধাপ ৩: completion record। এটা ব্যর্থ হলেও pending
            // থাকে, পরের purge এ part আর নেই দেখে শুধু এই
            // record টাই যাবে।
            if let Err(e) = self.journal(JournalRecord::FilePurged { id, base_revision }, now) {
                errors.push(e.to_string());
                continue;
            }
            self.pending_purges.remove(&id);
            self.purged_file_ids.insert(id);
            self.versions.remove_file(&id);
            // Local cache copy ও যাবে, নইলে purge এর পরও
            // plaintext copy PC তে পড়ে থাকত।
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
            // নাম ছাড়া একই কারণ বারবার লেখা অর্থহীন।
            let mut unique: Vec<String> = Vec::new();
            for error in errors {
                if !unique.contains(&error) {
                    unique.push(error);
                }
            }
            self.last_error = Some(format!("purge এ সমস্যা: {}", unique.join("; ")));
        }
        Ok(purged)
    }

    /// সব আগের version এর সারি UI র জন্য:
    /// (file_id, revision, লেখা)।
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

    /// আগের version ফেরানো: পুরনো রূপটাই নতুন revision হয়ে
    /// বসে, বর্তমান রূপটাও version হয়ে থাকে, ইতিহাস মোছে না।
    pub fn restore_version(&mut self, file_id: FileId, revision: u64, now: i64) -> Result<()> {
        self.require_unlocked()?;
        let current = self
            .index
            .files
            .get(&file_id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        // Folder ছাড়া Modify যাচাই সীমাবদ্ধ device কেও
        // লুকানো folder এর file বদলাতে দিত।
        self.authorize_self(DeviceAction::Modify, Some(&current.folder), now)?;
        if current.trashed {
            return Err(state_err(
                "file টা trash এ আছে, আগে restore করে তারপর version ফেরান",
            ));
        }
        self.check_folder_usable(&current.folder)?;
        let restored = self
            .versions
            .restore_entry(&current, revision)
            .ok_or_else(|| state_err("ওই version নেই"))?;
        self.journal(
            JournalRecord::FileUpdated {
                entry: Box::new(restored),
                base_revision: current.revision,
            },
            now,
        )?;
        // Journal সফল হলেই বর্তমান রূপ version হিসেবে যাবে,
        // ব্যর্থ হলে ইতিহাসে ভুয়া entry থাকবে না।
        self.versions
            .record_current(&current, now, now, self.device_id);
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

    /// Health check আসল পরীক্ষা দিয়ে: channel পড়া যায় কিনা,
    /// admin কয়জন আর owner কে, তালিকার part গুলো channel এ
    /// আছে কিনা, snapshot কত পুরনো, recovery code কয়টা বাকি,
    /// queue তে fail আছে কিনা। ফেরত: (সারসংক্ষেপ, সারি গুলো)।
    /// কোনো পরীক্ষা fail হলে সেটা লুকানো হয় না। Scan কাটা
    /// পড়লে (truncated marker) সম্পূর্ণ যাচাই হয়েছে বলা হয়
    /// না: channel/index/descriptor সারিতে অসম্পূর্ণ বলা হয়।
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

    /// Health check, engine lock শুধু snapshot আর ফলাফল
    /// বসানোর সময়: channel scan আর admin তালিকা (network)
    /// lock ছেড়ে হয়, GUI callback থেকে ডাকলেও UI/mount
    /// আটকায় না। মাঝে lock/channel বদলালে পুরনো ফলাফল
    /// বসে না, Locked ফেরত যায়।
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

    /// Admin তালিকা refresh, network engine lock ছেড়ে।
    /// মাঝে lock/channel বদলালে ফলাফল বসে না।
    pub fn refresh_admins_shared(engine: &Arc<Mutex<Self>>) -> Result<Vec<AdminRef>> {
        let (channel, transport, lock_generation) = {
            let engine = engine.lock().unwrap_or_else(|e| e.into_inner());
            if !engine.is_unlocked() {
                return Err(state_err("আগে unlock করতে হবে"));
            }
            let channel = engine
                .channel
                .clone()
                .ok_or_else(|| state_err("channel নেই"))?;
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
            return Err(state_err("refresh এর মাঝে session বদলে গেছে"));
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
            None => Err(state_err("channel নেই")),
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
        let mut worst = 0; // 0 সবুজ, 1 হলুদ, 2 লাল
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
                    // কাটা scan এর marker: ইতিহাসের এক অংশ
                    // দেখাই হয়নি, সম্পূর্ণ যাচাই দাবি নয়।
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
            // না-দেখা অংশে part থাকতেই পারে: missing বলে
            // লালও নয়, সব আছে বলে সবুজও নয়।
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

    // ---- Cache: অস্থায়ী, সীমা মানে, মোছা যায় ----

    fn cache_path(&self, file_id: &FileId, revision: u64) -> Option<PathBuf> {
        self.cache_dir
            .as_ref()
            .map(|d| d.join(format!("{}-r{revision}.bin", hex(file_id))))
    }

    /// Cache folder এ অন্য কিছু থাকলে সেটা আমাদের নয়, মোছা
    /// বা হিসাব কোনোটাতেই ধরা হবে না।
    fn is_cache_file_name(name: &str) -> bool {
        // আসল cache `<id>-r<rev>.bin`, নামানোর অস্থায়ী রূপ
        // `<id>-r<rev>.part-<hex>`। অস্থায়ীটা বাদ দিলে crash এর
        // পর আধা plaintext cache এ পড়ে থাকত, lock এর
        // clear_cache ও সেটা ছুঁত না।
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

    /// সীমা পেরোলে সবচেয়ে পুরনো cache আগে যাবে।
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
            if self.cache_is_pinned(&path) {
                self.cache_delete_pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(path.clone());
                continue;
            }
            if std::fs::remove_file(&path).is_ok() {
                total -= len;
                removed += len;
                self.verified_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&path);
            }
        }
        Ok(removed)
    }

    /// একটা file এর সব revision এর cache copy মোছা।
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
                    if self.cache_is_pinned(&path) {
                        self.cache_delete_pending
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(path.clone());
                        continue;
                    }
                    let _ = std::fs::remove_file(&path);
                    self.verified_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&path);
                }
            }
        }
    }

    pub fn clear_cache(&self) -> Result<u64> {
        // যাচাইয়ের হিসাবও যাবে: lock এর পর unlock হলে প্রথম
        // পড়ায় cache আবার পুরো hash মিলিয়ে তবেই চলবে।
        self.verified_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let Some(dir) = &self.cache_dir else {
            return Ok(0);
        };
        // মোছা ব্যর্থ হলে Err: plaintext cache পড়ে থাকা
        // অবস্থায় lock/reset সফল বলে চালানো যাবে না।
        // Folder টাই না থাকলে মোছার কিছু নেই।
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
            // Symlink/dir cache নামে থাকলে অনুসরণ করে মোছা
            // নয়, কিন্তু সফল বলাও নয়: cache নামের entry
            // রয়ে গেছে, ভিতরে plaintext থাকতে পারে।
            match entry.file_type() {
                Ok(kind) if kind.is_file() => {}
                Ok(_) => {
                    first_error.get_or_insert_with(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "cache folder এ অচেনা entry রয়ে গেছে",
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
            if self.cache_is_pinned(&entry.path()) {
                // পড়া চলছে: release এ মুছবে, মাঝপথে নয়।
                // তবু সফল বলা নয়, plaintext এখনো আছে।
                self.cache_delete_pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(entry.path());
                first_error.get_or_insert_with(|| {
                    std::io::Error::new(std::io::ErrorKind::WouldBlock, "cache পড়া চলছে, পরে মুছবে")
                });
                continue;
            }
            match std::fs::remove_file(entry.path()) {
                Ok(()) => removed = removed.saturating_add(len),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        match first_error {
            Some(e) => Err(e.into()),
            None => Ok(removed),
        }
    }

    /// File cache এ নামানো, আগের cache থাকলে hash মিলিয়ে
    /// সেটাই। Cache নষ্ট হলে আবার নামে, ভুল file খোলে না।
    /// একসাথে চালানো রূপ: আসল app/mount prepare/execute/
    /// finish আলাদা করে চালায় যাতে download/hash এর সময়
    /// engine lock ধরা না থাকে।
    pub fn download_to_cache(&mut self, id: FileId, now: i64) -> Result<PathBuf> {
        // সর্বোচ্চ দুই ধাপ: verify ব্যর্থের পর download ই শেষ
        // ধাপ, তৃতীয়বার ঘোরা নয়।
        let mut step = self.prepare_cache_download(id, now)?;
        for _ in 0..2 {
            match step {
                CacheDownloadStep::Ready(path) => return Ok(path),
                CacheDownloadStep::Work(work) => {
                    let (work, outcome) = work.execute();
                    step = self.finish_cache_download(work, outcome, now)?;
                }
            }
        }
        match step {
            CacheDownloadStep::Ready(path) => Ok(path),
            CacheDownloadStep::Work(_) => Err(state_err("cache download শেষ হয়নি")),
        }
    }

    /// Cache download এর প্রস্তুতি: hit হলে Ready, নইলে
    /// lock এর বাইরে করার কাজ। Cache hit হলেও lock/অনুমতি
    /// যাচাই আগে: lock অবস্থায় plaintext cache এর path
    /// ফেরত দেওয়া যাবে না।
    pub fn prepare_cache_download(&mut self, id: FileId, now: i64) -> Result<CacheDownloadStep<T>> {
        let dmk = self.require_unlocked()?.clone();
        let entry = self
            .index
            .files
            .get(&id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
        // Cache hit এ network transfer নেই, quota নয়, শুধু
        // দেখার অনুমতি। Miss হলে download quota যাচাই হবে।
        self.authorize_self(DeviceAction::View, Some(&entry.folder), now)?;
        let path = self
            .cache_path(&id, entry.revision)
            .ok_or_else(|| state_err("cache folder বসানো নেই"))?;
        // Cache path এ symlink বসানো থাকলে সেটা আমাদের file
        // নয়: hash মিললেও অন্য জায়গার file কে cache ধরা
        // যাবে না, symlink সরিয়ে আসলটা নামবে।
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
            .ok_or_else(|| state_err("channel নেই"))?;
        if path.exists() {
            // আগে যাচাই করা file হুবহু একই থাকলে (stat চিহ্ন
            // আর hash দুটোই মিললে) আবার পুরো hash নয়: mount
            // read প্রতি chunk এ এখানে আসে, প্রতিবার hash
            // মানেই বড় file এ O(n²) পড়া (F01)। Prune প্রতি
            // chunk এ নয়, কিন্তু hit পথে কখনোই না হলে সীমা
            // কমানোর পর বা বাইরে থেকে cache বড় হলে শুধু
            // hit চলতে থাকলে সীমা কখনোই কার্যকর হতো না:
            // মিনিটে একবার hit পথেই prune।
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
                        if now.saturating_sub(self.last_cache_prune_unix) >= 60 {
                            self.last_cache_prune_unix = now;
                            let _ = self.prune_cache_except(Some(&path));
                        }
                        return Ok(CacheDownloadStep::Ready(path));
                    }
                }
            }
            #[cfg(test)]
            {
                self.cache_hash_checks += 1;
            }
            // পুরো hash যাচাই lock এর বাইরে: বড় cache file
            // পড়ার সময় UI/mount আটকাবে না।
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
        // অস্থায়ী file এ নামিয়ে finish এ rename: মাঝপথে
        // বন্ধ হলে আধা cache আসল বলে চলবে না। Tmp নাম বড়
        // random আর তৈরি create_new/private দিয়ে: আগে থেকে
        // বসানো symlink/file অনুসরণ করে অন্য file এ
        // plaintext লেখা হবে না। Random না পেলে অনুমানযোগ্য
        // নামে ফেরা নয় (fail-closed)।
        let mut tmp = None;
        for _ in 0..16 {
            let mut suffix = [0u8; 12];
            if getrandom::fill(&mut suffix).is_err() {
                return Err(state_err("cache এর অস্থায়ী file এর নাম বানানো যায়নি"));
            }
            let candidate = path.with_extension(format!("part-{}", hex(&suffix)));
            match create_private_file(&candidate) {
                Ok(file) => {
                    // Handle ধরে রাখা: execute path আবার
                    // খুলবে না (symlink বদলের ফাঁক নেই)।
                    tmp = Some((candidate, file));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        let Some((tmp, tmp_file)) = tmp else {
            return Err(state_err("cache এর অস্থায়ী file বানানো যায়নি"));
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

    /// Lock এর বাইরে কাজ শেষে ফল বসানো: মাঝখানে lock,
    /// session বদল, restriction বদল বা file বদল হলে
    /// plaintext cache বসবে না/ফেরত যাবে না, অস্থায়ীটা
    /// মুছে যাবে। Verify ব্যর্থ হলে download ধাপ ফেরত আসে।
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
                return Err(state_err("download এর মাঝে session বদলে গেছে"));
            }
            let current = engine
                .index
                .files
                .get(&entry.id)
                .ok_or_else(|| EngineError::NotFound("file নেই".into()))?;
            if current.trashed
                || current.revision != entry.revision
                || current.folder != entry.folder
                || current.manifest.plaintext_blake3 != entry.manifest.plaintext_blake3
            {
                return Err(state_err("file টা মাঝখানে বদলে গেছে, আবার চেষ্টা করুন"));
            }
            Ok(())
        };
        match outcome {
            CacheDownloadOutcome::Verified(verified) => {
                validate(self)?;
                self.authorize_self(DeviceAction::View, Some(&entry.folder), now)?;
                let path = work.cache_path.clone();
                if !verified {
                    let _ = std::fs::remove_file(&path);
                    self.verified_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&path);
                    return self.prepare_cache_download(entry.id, now);
                }
                // Hash চলার মাঝে file বদলে গেলে সেই যাচাই
                // মনে রাখা যাবে না: আগের আর পরের stat চিহ্ন
                // একই হলেই কেবল memo বসে।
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
                    return Err(state_err("cache download ধাপ মিলছে না"));
                };
                let path = work.cache_path.clone();
                std::fs::rename(tmp, &path)?;
                work.armed = false;
                // সদ্য নামানো file টা prune এ যাবে না, সেটা
                // একাই সীমার চেয়ে বড় হলেও নয়, নইলে ফেরত
                // দেওয়া path মিথ্যা হতো।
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
                Ok(CacheDownloadStep::Ready(path))
            }
        }
    }

    fn remember_verified_cache(&self, path: &Path, verified: VerifiedCacheFile) {
        let mut memo = self
            .verified_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // হিসাব অসীম বাড়বে না: ভরে গেলে ফেলে দেওয়া, পরের
        // পড়ায় আবার hash হবে, সঠিকতায় কোনো ক্ষতি নেই।
        if memo.len() >= 512 && !memo.contains_key(path) {
            memo.clear();
        }
        memo.insert(path.to_path_buf(), verified);
    }

    /// Cache file ব্যবহার শেষ: সীমার চেয়ে বড় একটা file
    /// cache এ রেখে দিলে সীমা অর্থহীন হয়ে যেত (একাই সীমা
    /// পেরিয়ে চিরদিন থাকত)। ব্যবহারের সময় path টা থাকে,
    /// শেষ হলে বড় file টা মুছে যায়, পরেরবার আবার নামবে।
    pub fn pin_cache_file(&self, path: &Path) {
        *self
            .cache_pins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(path.to_path_buf())
            .or_insert(0) += 1;
    }
    fn cache_is_pinned(&self, path: &Path) -> bool {
        self.cache_pins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .is_some_and(|n| *n > 0)
    }
    pub fn release_cache_file(&self, path: &Path) {
        let still_pinned = {
            let mut pins = self.cache_pins.lock().unwrap_or_else(|e| e.into_inner());
            match pins.get_mut(path) {
                Some(n) if *n > 1 => {
                    *n -= 1;
                    true
                }
                Some(_) => {
                    pins.remove(path);
                    false
                }
                None => false,
            }
        };
        if still_pinned {
            return;
        }
        let pending = self
            .cache_delete_pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(path);
        let limit = self.settings.cache_limit_mb.saturating_mul(1024 * 1024);
        if pending || std::fs::metadata(path).is_ok_and(|m| m.len() > limit) {
            let _ = std::fs::remove_file(path);
            self.verified_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(path);
        }
    }

    // ---- Auto sync: একটা বেছে দেওয়া folder ----

    /// Sync শুরুর lookup map তিনটা: জীবন্ত file, queue তে
    /// থাকা নাম, জীবন্ত subfolder। নামের চাবি name_key, তাই
    /// case/Unicode folding এ মেলা নামও একই চাবিতে পড়ে,
    /// names_collide এর হুবহু একই নিয়ম।
    fn sync_lookup_maps(&self) -> (SyncFileLookup, SyncNameLookup, SyncFolderLookup) {
        let mut files = SyncFileLookup::new();
        for f in self.index.files.values() {
            if !f.trashed {
                files.entry((f.folder, name_key(&f.name))).or_insert((
                    f.id,
                    f.manifest.plaintext_blake3,
                    f.manifest.total_plaintext_len,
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

    /// Map ধরে subfolder: থাকলে সেটাই, না থাকলে তৈরি করে
    /// map এ বসানো। Map বানানোর পর অন্য পথে folder তৈরি
    /// হয়ে গেলে create AlreadyExists দেবে, তখন আসলটা
    /// খুঁজে নেওয়া হয়, ভুল করে দ্বিতীয় folder নয়।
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

    /// বেছে দেওয়া folder এর নতুন file queue তে, বদলানো file
    /// নতুন version হিসেবে, একই content আবার নয়। ভিতরের
    /// folder ও sync হয় (F10): drive এ একই নামের folder
    /// বানিয়ে/খুঁজে তার ভিতরে file ওঠে, নইলে subfolder এর
    /// file চুপচাপ বাদ পড়ত আর ব্যবহারকারী ভাবতেন backup
    /// হয়েছে। লুকানো (`.` দিয়ে শুরু) entry আর symlink বাদ:
    /// symlink ধরে বাইরের folder এ ঢোকা বা ঘুরপাক খাওয়া
    /// নয়। মোছা এখান থেকে drive এ যায় না, আগের মতোই।
    /// ফেরত: কয়টা queue তে গেল। আসল ওঠা queue worker এর কাজ।
    pub fn sync_folder_once(&mut self, folder: FolderId, dir: &Path, now: i64) -> Result<usize> {
        self.require_unlocked()?;
        self.check_folder_usable(&folder)?;
        let mut queued = 0;
        // Error এ file/folder এর নাম নয়: last_error log/problem
        // report এ গেলে extension ছাড়া নাম sanitize পেরিয়ে
        // বেরিয়ে যেত, quote করলেও নামের ভিতরের quote সেটা
        // ভাঙতে পারত (purge এর মতোই)। কোনটা আটকেছে sync
        // folder এই দেখা যায়।
        let mut errors: Vec<String> = Vec::new();
        // (drive folder, local folder, গভীরতা)।
        // Stack দিয়ে ঘোরা, recursion নয়: অস্বাভাবিক গভীর
        // গাছে stack overflow নয়, সীমা পেরোলে error জানানো।
        // Root একবার handle এ খোলা, তারপর সবকিছু ওই
        // handle সাপেক্ষে: মাঝে parent বদলে symlink
        // বসালেও বাইরের file sync হবে না।
        let root = SyncDir::open_root(dir)?;
        let (existing_files, mut pending_names, mut folder_names) = self.sync_lookup_maps();
        // (drive parent folder, local folder এর উৎস,
        // drive এ বানানোর নাম, গভীরতা)। নাম থাকলে folder
        // টা খোলার পরেই drive রূপ বানানো হয়, খুলতে না
        // পারলে খালি folder drive এ ওঠে না।
        let mut stack: Vec<(FolderId, SyncDirSource, Option<String>, usize)> =
            vec![(folder, SyncDirSource::Open(Arc::new(root)), None, 0)];
        while let Some((parent, source, sub_name, depth)) = stack.pop() {
            let dir = match source.resolve() {
                Ok(dir) => dir,
                Err(e) => {
                    errors.push(format!("subfolder sync হয়নি: {e}"));
                    continue;
                }
            };
            let folder = match &sub_name {
                Some(name) => {
                    match self.sync_subfolder_cached(&mut folder_names, parent, name, now) {
                        Ok(child) => child,
                        Err(e) => {
                            errors.push(format!("subfolder sync হয়নি: {e}"));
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
                    errors.push(format!("folder পড়া যায়নি: {e}"));
                    continue;
                }
            };
            let mut subdirs: Vec<(std::ffi::OsString, String)> = Vec::new();
            for (entry_name, is_dir) in entries {
                // Non-UTF8 নাম lossy রূপে drive এ উঠবে না:
                // আলাদা আলাদা নাম একই replacement-চিহ্নওয়ালা
                // নামে মিশে একটা আরেকটাকে ঢেকে দিত। লুকানো
                // entry আগের মতোই চুপচাপ বাদ, বাকিগুলো error
                // জানিয়ে বাদ যাতে ব্যবহারকারী নাম ঠিক করেন।
                if entry_name.to_string_lossy().starts_with('.') {
                    continue;
                }
                let Some(name) = entry_name.to_str().map(str::to_string) else {
                    errors.push("file এর নাম UTF-8 নয়, sync হয়নি".to_string());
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
                // আগে শুধু hash মিলিয়ে দেখা: একই content হলে
                // encrypt/spool কিছুই হবে না। প্রতি sync এ পুরো
                // folder আবার encrypt করা আগের আচরণ ছিল।
                // File টা parent handle সাপেক্ষে একবারই খোলা:
                // hash যাচাই আর queue দুটোই ওই handle থেকে।
                let file = match dir.open_file(&entry_name) {
                    Ok(file) => file,
                    Err(e) => {
                        errors.push(format!("file পড়া যায়নি: {e}"));
                        continue;
                    }
                };
                if let Some((_, hash, len)) = existing {
                    match file
                        .try_clone()
                        .map_err(EngineError::from)
                        .and_then(hash_reader)
                    {
                        Ok((file_hash, file_len)) if file_hash == hash && file_len == len => {
                            continue;
                        }
                        Ok(_) => {}
                        Err(e) => {
                            errors.push(format!("file পড়া যায়নি: {e}"));
                            continue;
                        }
                    }
                }
                if pending_names.contains(&key) {
                    continue;
                }
                let result = match existing {
                    Some((id, _, _)) => self.enqueue_replace_upload_file_handle(id, file, now),
                    None => self.enqueue_upload_file_handle(folder, file, &name, now),
                };
                match result {
                    Ok(_) => {
                        queued += 1;
                        // এই sync এই queue তে গেছে: একই নামের
                        // আরেকটা local file (case বদলানো) আবার
                        // queue তে যাবে না।
                        pending_names.insert(key);
                    }
                    // একই content বা queue তে আগেই আছে, এটা ব্যর্থতা
                    // নয়, sync এর স্বাভাবিক অবস্থা।
                    Err(EngineError::Duplicate(_)) => {
                        pending_names.insert(key);
                    }
                    // একটা file আটকালে বাকিগুলো থামবে না।
                    Err(e) => errors.push(format!("file queue তে যায়নি: {e}")),
                }
            }
            // উল্টো করে stack এ, যাতে সাজানো ক্রমেই ঘোরা হয়।
            for (entry_name, name) in subdirs.into_iter().rev() {
                if depth >= 32 {
                    errors.push("folder অনেক গভীর, sync হয়নি".to_string());
                    continue;
                }
                // Handle এখনই নয়, পালা এলে parent সাপেক্ষে
                // খুলবে: বদলে symlink বসলে তখনই error।
                stack.push((
                    folder,
                    SyncDirSource::Child(dir.clone(), entry_name),
                    Some(name),
                    depth + 1,
                ));
            }
        }
        if !errors.is_empty() {
            // নাম ছাড়া একই কারণ বারবার লেখা অর্থহীন।
            let mut unique: Vec<String> = Vec::new();
            for error in errors {
                if !unique.contains(&error) {
                    unique.push(error);
                }
            }
            self.last_error = Some(format!("sync এ সমস্যা: {}", unique.join("; ")));
        } else {
            self.clear_sync_error();
        }
        Ok(queued)
    }

    /// Sync এর subfolder এর drive রূপ: একই নামের folder
    /// থাকলে সেটাই, না থাকলে নতুন। একই নামে file থাকলে
    /// create_folder এর AlreadyExists error ই ফেরত যায়।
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

    /// Settings এ বেছে দেওয়া folder থাকলে sync, না থাকলে 0।
    pub fn auto_sync_once(&mut self, now: i64) -> Result<usize> {
        if !self.settings.sync_enabled {
            return Ok(0);
        }
        let Some(dir) = self.settings.sync_folder.clone() else {
            return Ok(0);
        };
        let result = self.sync_folder_once(td_core::index::ROOT_FOLDER_ID, Path::new(&dir), now);
        if let Err(error) = &result {
            // Background caller ফলাফল না দেখলেও root folder
            // পড়তে না পারার মতো hard error চুপচাপ হারাবে না;
            // UI refresh এ last_error দেখা যাবে।
            self.last_error = Some(format!("sync এ সমস্যা: {error}"));
        }
        result
    }

    /// Auto sync, engine lock শুধু ছোট ছোট যাচাইয়ে: folder
    /// ঘোরা, hash আর encrypt lock ছেড়ে হয়, বড় file sync
    /// এর সময় UI/mount আটকায় না। Settings থেকে folder
    /// নেওয়া হয় lock এ, তারপর sync_folder_once_shared।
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
            engine.last_error = Some(format!("sync এ সমস্যা: {error}"));
        }
        result
    }

    /// sync_folder_once এর lock-ছাড়া রূপ: একই নিয়ম, কিন্তু
    /// প্রতিটা file এর hash/encrypt engine lock এর বাইরে,
    /// queue তে বসানো finish এ আবার যাচাই করে।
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
                    errors.push(format!("subfolder sync হয়নি: {e}"));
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
                            errors.push(format!("subfolder sync হয়নি: {e}"));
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
                    errors.push(format!("folder পড়া যায়নি: {e}"));
                    continue;
                }
            };
            let mut subdirs: Vec<(std::ffi::OsString, String)> = Vec::new();
            for (entry_name, is_dir) in entries {
                // Non-UTF8 নাম lossy রূপে drive এ উঠবে না:
                // আলাদা আলাদা নাম একই replacement-চিহ্নওয়ালা
                // নামে মিশে একটা আরেকটাকে ঢেকে দিত। লুকানো
                // entry আগের মতোই চুপচাপ বাদ, বাকিগুলো error
                // জানিয়ে বাদ যাতে ব্যবহারকারী নাম ঠিক করেন।
                if entry_name.to_string_lossy().starts_with('.') {
                    continue;
                }
                let Some(name) = entry_name.to_str().map(str::to_string) else {
                    errors.push("file এর নাম UTF-8 নয়, sync হয়নি".to_string());
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                if is_dir {
                    subdirs.push((entry_name, name));
                    continue;
                }
                // Map sync শুরুর অবস্থার: মাঝে অন্য পথে file
                // queue/finalize হলে prepare/finish এর duplicate
                // যাচাই সেটা ধরবে, এখানে শুধু অযথা hash/encrypt
                // এড়ানো।
                let key = (folder, name_key(&name));
                let existing = existing_files.get(&key).copied();
                let pending_same = pending_names.contains(&key);
                let file = match dir.open_file(&entry_name) {
                    Ok(file) => file,
                    Err(e) => {
                        errors.push(format!("file পড়া যায়নি: {e}"));
                        continue;
                    }
                };
                if let Some((_, hash, len)) = existing {
                    match file
                        .try_clone()
                        .map_err(EngineError::from)
                        .and_then(hash_reader)
                    {
                        Ok((file_hash, file_len)) if file_hash == hash && file_len == len => {
                            continue;
                        }
                        Ok(_) => {}
                        Err(e) => {
                            errors.push(format!("file পড়া যায়নি: {e}"));
                            continue;
                        }
                    }
                }
                if pending_same {
                    continue;
                }
                // Prepare lock এ, hash/encrypt বাইরে, finish
                // আবার lock এ যাচাই করে।
                let result = (|| -> Result<u64> {
                    let prepared = {
                        let mut engine = engine.lock().unwrap_or_else(|e| e.into_inner());
                        match existing {
                            Some((id, _, _)) => {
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
                    Err(e) => errors.push(format!("file queue তে যায়নি: {e}")),
                }
            }
            for (entry_name, name) in subdirs.into_iter().rev() {
                if depth >= 32 {
                    errors.push("folder অনেক গভীর, sync হয়নি".to_string());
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
            engine.last_error = Some(format!("sync এ সমস্যা: {}", unique.join("; ")));
        } else {
            let mut engine = engine.lock().unwrap_or_else(|e| e.into_inner());
            engine.clear_sync_error();
        }
        Ok(queued)
    }

    // ---- UI র জন্য হিসাব, সব আসল data থেকে ----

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

    // ---- Pending upload file এ রাখা (PC বন্ধ হলেও ফিরবে) ----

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
        // V3: part এর byte নয়, spool file এর path, সাথে
        // replace এর base hash/revision। Save করা blob ছোট
        // থাকে, বারবার লিখলেও খরচ কম।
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

    /// Pending এ নেই এমন spool folder মোছা: crash এর পর
    /// পড়ে থাকা encrypted part, কোনো job এর নয় (Low)।
    /// শুধু restore_pending এর পর ডাকা হয়, যখন কোনটা
    /// জীবন্ত pending তা জানা আছে।
    fn cleanup_orphan_spool(&self) {
        // Spool root স্পষ্ট বসানো না থাকলে default জায়গায়
        // হাত নয়, ওটা অন্য instance এর হতে পারে।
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
            if path.is_dir() && !live.contains(&path) {
                // pending.bin হারালে/নষ্ট হলে spool folder ই
                // অসমাপ্ত upload এর একমাত্র encrypted copy হতে
                // পারে। চুপচাপ মোছা নয়, পড়ে থাকবে, হিসাব
                // ফিরলে বা ব্যবহারকারী নিজে সরালে যাবে।
                continue;
            } else if path.is_file() {
                // Download এর অস্থায়ী part ও এখানেই থাকে,
                // পড়ে থাকলে সেটা orphan।
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    /// Queue job এর নাম disk এ থাকে না (plaintext নয়),
    /// unlock এর পর pending/index থেকে ফেরে।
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
        // সফল না হলে sealed blob ফেলা হয় না: ভুল drive এ
        // unlock বা pending আগেই থাকলে আসল pending হারাত।
        let (Some(sealed), Some(dmk)) = (self.pending_sealed.clone(), self.dmk.clone()) else {
            // Sealed pending নেই মানে জীবন্ত spool ও নেই,
            // পড়ে থাকা সবই orphan। DMK না থাকলে (locked)
            // কিছু মোছা নয়, pending আছে কিনা জানা নেই।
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
        // Closure borrow সমস্যা এড়াতে macro ধরনের ছোট helper inline।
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
                    // পুরনো format এ part byte ভিতরেই ছিল, spool
                    // file এ নামিয়ে দেওয়া হয়।
                    if ensure_private_dir(&spool_dir).is_err() {
                        self.last_error = Some("আগের upload এর অস্থায়ী folder বানানো যায়নি".into());
                        return;
                    }
                    let path = spool_dir.join(format!("part-{index}.bin"));
                    // Private create_new: আগে থেকে বসানো
                    // symlink/file অনুসরণ করে লেখা নয়।
                    let written = create_private_file(&path).and_then(|mut file| {
                        use std::io::Write as _;
                        file.write_all(&stored)?;
                        file.sync_all()
                    });
                    if written.is_err() {
                        self.last_error = Some("আগের upload এর অংশ ফিরিয়ে আনা যায়নি".into());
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
            // গঠন যাচাই: নষ্ট pending দিয়ে ভুয়া entry, অন্য
            // file এর spool path মুছে ফেলা, বা অর্ধেক part নিয়ে
            // finalize আটকে থাকা চলবে না।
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
                self.last_error = Some("pending upload এর হিসাব নষ্ট, ফেরানো যায়নি".into());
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
        // Spool file হারিয়ে থাকলে job চুপচাপ আটকে থাকবে
        // না: কোন file এর part নেই তা জানানো হয়, queue ধাপে
        // job failed হবে, pending হিসাব মোছা হয় না।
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
                "অসমাপ্ত upload এর spool file পাওয়া যায়নি ({}), file আবার যোগ করতে হবে",
                missing_spool.join(", ")
            ));
        }
        self.pending = restored;
        self.pending_sealed = None;
        // Crash save এর মাঝখানে হলে queue.bin আর pending.bin
        // আলাদা generation এর হতে পারে (hash mismatch)।
        // Pending এর ঠিকানাই সত্য: queue র parts_done সেটা
        // দিয়ে মেলানো, নইলে Done অথচ ঠিকানা নেই এমন job
        // চিরদিন আটকে থাকত, বা ওঠা part আবার উঠত।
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

    /// Save ব্যর্থ হলে error last_error এও থাকে, caller
    /// ফলাফল না দেখলেও চুপচাপ হারায় না (H3)।
    pub fn save_local_state(&mut self, dir: &Path) -> Result<()> {
        self.state_dir = Some(dir.to_path_buf());
        match self.save_local_state_inner(dir) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.last_error = Some(format!("local state save হয়নি: {e}"));
                Err(e)
            }
        }
    }

    /// Queue/log এর পুরনো হিসাব ছাঁটা (F09): শেষ হওয়া
    /// job এর শেষ 50টা (Recent তালিকার জন্য যথেষ্ট) আর
    /// শেষ 400 দিনের log। Log এর মাসের সীমার হিসাব চলতি
    /// মাসের, heatmap এর জন্য 400 দিনের বেশি পুরনো entry
    /// রাখলে log.bin অনন্ত বড় হতো। ভবিষ্যতের timestamp
    /// (ঘড়ি পিছিয়ে থাকলে) মোছা নয়।
    fn prune_queue_and_log(&mut self) {
        self.queue.prune_finished(50);
        // Reference শুধু এখনকার সময়: ভবিষ্যতের একটা entry
        // (ঘড়ি এগিয়ে থাকা অবস্থায় লেখা, বা নষ্ট log.bin)
        // cutoff কে ভবিষ্যতে ঠেলে দিলে আসল সব entry মুছে
        // যেত। ভবিষ্যতের entry নিজে থাকে (cutoff এর পরেই),
        // শুধু অন্যদের মোছার কারণ হয় না।
        let now = now_unix();
        let cutoff = now.saturating_sub(400 * 86_400);
        // ভবিষ্যতের entry শুধু ছোট ঘড়ি-ভুল পর্যন্ত: অনেক
        // ভবিষ্যতের timestamp (নষ্ট log.bin) বছরের পর বছর
        // জায়গা ধরে রাখত আর count cap এ আসল entry ঠেলে
        // বের করে দিত।
        let future_limit = now.saturating_add(7 * 86_400);
        self.log
            .retain(|entry| entry.at_unix >= cutoff && entry.at_unix <= future_limit);
        // বয়সের পাশাপাশি সংখ্যার cap: 400 দিনের ভিতরে
        // entry অনন্ত জমলে log.bin আর প্রতি save এর খরচ
        // অনন্ত বাড়ত। নতুনগুলো থাকে।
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
        // Load না করে save হলে disk এর আসল পরিচয়টাই
        // নেওয়া হবে, constructor এর random দিয়ে মোছা নয়।
        if !self.device_id_persisted {
            // পড়া না গেলে বা নষ্ট হলে random দিয়ে overwrite
            // নয়: আসল পরিচয় হারিয়ে device তালিকায় ভুয়া
            // নতুন entry আসত চুপচাপ। Load পথে সতর্কতা দেখিয়ে
            // তবেই নতুন পরিচয় বসে।
            match read_capped(&dir.join("device-id.txt"), 128) {
                Ok(Some(bytes)) => {
                    match std::str::from_utf8(&bytes)
                        .ok()
                        .and_then(|text| unhex16(text.trim()))
                    {
                        Some(id) => self.device_id = id,
                        None => return Err(state_err("device পরিচয়ের file নষ্ট, save করা হয়নি")),
                    }
                }
                Ok(None) => {}
                Err(e) => return Err(e.into()),
            }
        }
        write_atomic(&dir.join("device-id.txt"), hex(&self.device_id).as_bytes())?;
        self.device_id_persisted = true;
        // Session wrap key গোপন file এ। State commit এর hash
        // তালিকায় নয়: গোপন চাবির hash রাখার দরকার নেই, নষ্ট
        // হলে session খুলবে না, passphrase পথ আছে।
        if self.session_wrap_key.is_none() && !self.rotate_session_wrap_key() {
            // Load ছাড়া save হলেও চাবি বানিয়ে file এই বসবে,
            // memory তে ঝুলে থাকবে না। বানানো না গেলে পুরনো
            // চাবির file ও থাকবে না, save থামবে।
            let _ = std::fs::remove_file(dir.join(SESSION_WRAP_KEY_FILE));
            return Err(state_err("session wrap key বানানো যায়নি"));
        }
        if let Some(key) = &self.session_wrap_key {
            let key = **key;
            match write_atomic(&dir.join(SESSION_WRAP_KEY_FILE), &key) {
                Ok(()) => {
                    let was_unpersisted = !self.session_wrap_key_persisted;
                    self.session_wrap_key_persisted = true;
                    if was_unpersisted && self.dmk.is_some() {
                        // চাবি এইমাত্র file এ বসল, আগের unlock এ
                        // বাদ পড়া session এখন মোড়ানো যায়।
                        self.save_session();
                    }
                }
                Err(e) => {
                    self.session_wrap_key_persisted = false;
                    // পুরনো চাবির file পড়ে থাকলে restart এ
                    // সেটাই ফিরে পুরনো session খুলত। মুছে
                    // fail-closed: passphrase পথই থাকবে।
                    let _ = std::fs::remove_file(dir.join(SESSION_WRAP_KEY_FILE));
                    self.session_error = Some(format!("session wrap key save হয়নি: {e}"));
                    return Err(e);
                }
            }
        }
        // আগে দেখা সবচেয়ে নতুন snapshot/descriptor এর চিহ্ন,
        // rollback ধরার জন্য। Drive অনুযায়ী আলাদা সারি:
        // channel বদলে save হলেও আগের drive এর চিহ্ন মুছবে
        // না, আর এক drive এর sequence অন্য drive এ লাগবে না।
        // গোপন কিছু নয়, শুধু sequence, hash, generation।
        self.remember_known_head();
        let mut heads: Vec<_> = self.known_heads.iter().collect();
        heads.sort_by_key(|(drive_id, _)| **drive_id);
        let mut head_text = String::new();
        for (drive_id, head) in heads {
            // পঞ্চম ঘরে legacy-claim অযোগ্য চিহ্ন, থাকলে।
            // একই file এ, একই atomic লেখায়: মাথা save হয়ে
            // চিহ্ন হারালে পরের unlock এ নতুন drive legacy
            // দখল করে ফেলত।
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
        // অযোগ্য drive এর মাথার সারি কোনোভাবে না থাকলেও
        // চিহ্নটা হারাবে না, খালি মাথাসহ সারি যাবে।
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
        // Device তালিকা: নাম, অবস্থা, read-only, সীমা। গোপন কিছু নয়।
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
        // সরানো device এর চিহ্নও থাকবে, restart এর পর journal
        // না পড়া পর্যন্ত সেটা আবার ঢুকতে পারবে না।
        for id in &self.devices.removed {
            devices_text.push_str(&format!("#removed:{}\n", hex(id)));
        }
        // Restrictions অজানা/rollback অবস্থায় পুরনো registry
        // local file এ লিখে আসল সীমা মুছে ফেলা যাবে না।
        if !self.restrictions_unknown {
            write_atomic(&dir.join("devices.txt"), devices_text.as_bytes())?;
        }
        // Pending upload DMK দিয়ে মোড়ানো। Locked অবস্থায় আগের
        // মোড়ানো file যেমন আছে তেমনই থাকবে, খালি দিয়ে মুছবে না।
        if self.dmk.is_some() {
            match self.encode_pending()? {
                Some(sealed) => write_atomic(&dir.join("pending.bin"), &sealed)?,
                // এখনো খোলা হয়নি এমন sealed pending থাকলে
                // file টা মোছা যাবে না।
                None if self.pending_sealed.is_none() => {
                    let _ = std::fs::remove_file(dir.join("pending.bin"));
                }
                None => {}
            }
        }
        // Generation commit সবার শেষে: সব file লেখা শেষ
        // হলেই এই marker বসে, ভিতরে প্রতিটা file এর hash।
        // মাঝপথে power গেলে পরের load এ hash মিলবে না,
        // অর্ধেক লেখা state চুপচাপ বিশ্বাস করা হবে না (H3)।
        // Channel ই আসল হিসাব, local state শুধু cache/queue।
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
        // Generation commit যাচাই: hash না মিললে আগের save
        // মাঝপথে থেমেছিল। Tolerant load চলবে, কিন্তু
        // সতর্কতা থাকবে, queue/pending গুলিয়ে থাকতে পারে।
        let mut expected_snapshot_head: Option<String> = None;
        if let Some(commit) =
            read_capped_text(&dir.join("state-commit.txt"), MAX_STATE_COMMIT_BYTES)
        {
            let mut mismatched = Vec::new();
            // Commit নিজের checksum: কাটা/বদলানো commit এর
            // hash তালিকা বিশ্বাস নয়। পুরনো format এ
            // checksum নেই, সেটা চলবে।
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
                    // বদলানো commit এর কোনো দাবিই নয়:
                    // snapshot-head expected ও বসবে না,
                    // anchor যাচাই file নিজে দিয়েই হবে।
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
                    "local state অর্ধেক লেখা অবস্থায় পাওয়া গেছে ({}), channel থেকে হিসাব মিলিয়ে নেওয়া হবে",
                    mismatched.join(", ")
                ));
            }
        }
        let (settings, settings_error) = Settings::load_reported(&dir.join("settings.txt"));
        self.settings = settings;
        if let Some(error) = settings_error {
            // আগের সতর্কতা (অর্ধেক লেখা state) মুছে নয়,
            // দুটোই থাকবে।
            self.last_error = Some(match self.last_error.take() {
                Some(previous) => format!("{previous}; {error}"),
                None => error,
            });
        }
        // সীমার বেশি queue.bin পড়াই হবে না: নষ্ট/বসানো বিশাল
        // file memory তে তুলে startup আটকানো যাবে না, queue
        // খালি থেকে pending/channel দিয়ে হিসাব ফিরবে।
        match read_capped(&dir.join("queue.bin"), td_core::queue::MAX_QUEUE_FILE_BYTES) {
            Ok(Some(bytes)) => {
                if let Some(queue) = UploadQueue::decode(&bytes) {
                    self.queue = queue;
                } else {
                    self.last_error =
                        Some("queue এর হিসাব পড়া যায়নি, channel থেকে মিলিয়ে নেওয়া হবে".into());
                }
            }
            Ok(None) => {}
            Err(e) => {
                self.last_error = Some(format!("queue এর হিসাব পড়া যায়নি: {e}"));
            }
        }
        // log.bin ও cap দিয়ে পড়া: বসানো বিশাল file পুরোটা
        // memory তে তুলে startup আটকানো যাবে না।
        let log_bytes =
            match read_capped(&dir.join("log.bin"), td_core::activity::MAX_LOG_FILE_BYTES) {
                Ok(bytes) => bytes,
                Err(e) => {
                    self.last_error = Some(format!("activity log পড়া যায়নি: {e}"));
                    None
                }
            };
        if let Some(bytes) = log_bytes {
            if let Some(mut log) = td_core::activity::decode_log(&bytes) {
                // পুরনো log.bin এ নাম plaintext থাকতে পারে:
                // memory তেও রাখা নয়, পরের save এ file থেকেও
                // মুছে যাবে।
                for entry in &mut log {
                    entry.name = None;
                }
                self.log = log;
            }
        }
        // পুরনো version এর জমানো queue/log load এই ছাঁটা,
        // নইলে পরের save পর্যন্ত বড় file টাই থেকে যেত।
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
                        // নষ্ট পরিচয় ফেরানো যায় না, নতুনটাই
                        // বসবে পরের save এ, কিন্তু চুপচাপ নয়:
                        // device তালিকায় নতুন entry আসবে।
                        self.last_error =
                            Some("device পরিচয়ের file নষ্ট, এই PC নতুন device হিসেবে আসবে".into());
                        // সতর্কতা দেওয়া হয়েছে, পরের save এ
                        // নতুন পরিচয়টাই বসবে।
                        self.device_id_persisted = true;
                    }
                }
            }
            Ok(None) => {}
            Err(e) => {
                self.last_error = Some(format!("device পরিচয় পড়া যায়নি: {e}"));
                self.device_id_persisted = true;
            }
        }
        // Session wrap key: symlink হলে পড়া নয় (অন্য জায়গার
        // file কে চাবি ধরা যাবে না), নতুন বানিয়ে rename এ
        // symlink টাই বদলে যাবে। না থাকলে/নষ্ট হলে নতুন চাবি,
        // পুরনো session তখন খুলবে না, passphrase লাগবে।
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
                // চাবি বানানো না গেলে লেখার কিছু নেই: session
                // মোড়ানো হবে না, passphrase পথ থাকবে।
                let written = match &self.session_wrap_key {
                    Some(key) => write_atomic(&wrap_path, &**key),
                    None => Err(state_err("OS random unavailable")),
                };
                match written {
                    Ok(()) => self.session_wrap_key_persisted = true,
                    Err(e) => {
                        // চাবি memory তেই থাকল: session মোড়ানো
                        // হবে না (save_session এর guard), কারণটা
                        // session_error এও থাকে যাতে পরে
                        // last_error বদলে গেলেও হারায় না।
                        self.session_wrap_key_persisted = false;
                        self.session_error = Some(format!("session wrap key save হয়নি: {e}"));
                        self.last_error = Some(format!("session wrap key save হয়নি: {e}"));
                    }
                }
            }
        }
        // Rollback anchor: না থাকা আর নষ্ট থাকা আলাদা।
        // Commit অনুযায়ী file থাকার কথা অথচ নেই, পড়া
        // যায়নি, UTF-8 নয়, বা কোনো সারি parse হয়নি:
        // anchor হারিয়েছে ধরে fail-closed। শুধু সত্যিকারের
        // প্রথম run (commit এও চিহ্ন নেই, file ও নেই) খালি
        // anchor নিয়ে এগোবে।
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
            // Commit অনুযায়ী সারি থাকার কথা অথচ file খালি:
            // atomic লেখায় এমন হয় না, truncate করা হয়েছে।
            // তবে vault বানানোর আগের বৈধ খালি anchor এর
            // hash commit এই থাকে, সেটা flag নয়।
            if head_expected
                && text.trim().is_empty()
                && self.expected_snapshot_head_hash.as_deref()
                    != Some(hex(blake3::hash(text.as_bytes()).as_bytes()).as_str())
            {
                self.known_head_unreadable = true;
            }
            let lines: Vec<&str> = text.lines().collect();
            // পুরনো format: দুই সারিতে sequence আর hash, drive
            // পরিচয় ছিল না। শূন্য পরিচয়ে রাখা হয়, প্রথম
            // বাছা drive এই প্রযোজ্য হবে।
            let legacy = lines.len() == 2
                && lines[0].trim().parse::<u64>().is_ok()
                && unhex32(lines[1].trim()).is_some();
            if legacy {
                // legacy যাচাইয়েই parse সফল প্রমাণিত, তবু
                // ব্যর্থ হলে 0 বসিয়ে anchor দুর্বল করা নয়।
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
                    // পঞ্চম ঘর থাকলে সেটা legacy-claim অযোগ্য
                    // চিহ্ন, অন্য কিছু হলে সারিটা নষ্ট: পুরো
                    // anchor ই অবিশ্বাস, আংশিক পড়ে এগোনো নয়।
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
            // Descriptor আগেই বাছা থাকলে ওই drive এর চিহ্ন
            // এখনই কার্যকর।
            if let Some(descriptor) = self.descriptor.clone() {
                self.apply_known_head(descriptor.drive_id);
            }
        }
        if self.known_head_unreadable {
            self.restrictions_unknown = true;
            self.index_incomplete = true;
            let error = "snapshot rollback anchor (snapshot-head.txt) পড়া যায়নি, নিরাপত্তার জন্য unlock ও লেখা বন্ধ রাখা হয়েছে";
            self.last_error = Some(match self.last_error.take() {
                Some(previous) => format!("{previous}; {error}"),
                None => error.to_string(),
            });
        }
        if let Some(text) = read_capped_text(&dir.join("devices.txt"), MAX_DEVICES_FILE_BYTES) {
            for line in text.lines() {
                if let Some(hex_id) = line.strip_prefix("#removed:") {
                    if let Some(id) = unhex16(hex_id.trim()) {
                        // Device সারি আগে পড়া হয়ে থাকলেও
                        // সরানোই জেতে, তালিকায় ফিরবে না।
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
                    // নষ্ট timestamp চুপচাপ 0 হলে device
                    // ইতিহাস ভুল দেখাত; জানিয়ে দেওয়া হয়,
                    // device সারি (revoke সহ) তবু থাকে।
                    let error = "devices.txt এ একটি device এর সময় পড়া যায়নি";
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
                // বিশাল/symlink pending পড়া হয়নি: spool
                // folder এর encrypted part থেকে হিসাব
                // ফেরার পথ থাকে, চুপচাপ নয়।
                self.last_error = Some(format!("pending upload এর হিসাব পড়া যায়নি: {e}"));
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
        // Relative TD_HOME নয়: কোন folder থেকে app চালু
        // হলো তার ওপর state এর জায়গা বদলে যেত, অন্যের
        // বসানো relative পথে state চলেও যেতে পারত।
        let path = PathBuf::from(dir.trim());
        if path.is_absolute() {
            return path;
        }
    }
    // Windows এ profile এর .telegram-drive ই আসল জায়গা
    // (আগের state ওখানেই, বদলালে হারাত)। সেটা না থাকলে
    // LOCALAPPDATA, HOME নয়: HOME অন্য tool বসিয়ে থাকতে পারে।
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
    // শেষ ভরসা temp, কিন্তু সবার জন্য একই অনুমানযোগ্য নাম নয়:
    // shared temp এ অন্য user আগে থেকে ওই নামে symlink/folder
    // বসিয়ে state নিজের দিকে টানতে পারত। User নাম থাকলে
    // সেটা, না থাকলে এই process এর নিজের নাম।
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

/// State folder নিরাপদে বানানো: symlink হলে চলবে না (অন্য
/// কেউ বসিয়ে থাকলে state তার folder এ যেত), Unix এ শুধু
/// owner এর অধিকার।
pub fn ensure_state_dir(dir: &Path) -> std::io::Result<()> {
    if !dir.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "state folder এর পথ absolute হতে হবে",
        ));
    }
    // Custom পথের parent symlink হলে state অন্যের folder এ
    // যেত। নিজের পরিচিত নামের ক্ষেত্রে parent হলো home,
    // সেটা symlink হওয়া স্বাভাবিক setup, বাতিল নয়।
    let own_name = matches!(
        dir.file_name().and_then(|name| name.to_str()),
        Some(".telegram-drive") | Some("TeleStash")
    );
    if !own_name {
        if let Some(parent) = dir.parent() {
            if std::fs::symlink_metadata(parent).is_ok_and(|meta| meta.file_type().is_symlink()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "state folder এর parent symlink, ব্যবহার করা যাবে না",
                ));
            }
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "state folder symlink, ব্যবহার করা যাবে না",
            ));
        }
    }
    std::fs::create_dir_all(dir)?;
    if std::fs::symlink_metadata(dir)?.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "state folder symlink, ব্যবহার করা যাবে না",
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

/// Windows এ state folder এ protected DACL: শুধু SYSTEM আর
/// চলমান user, উত্তরাধিকারযোগ্য যাতে ভিতরের file ও একই
/// আটকানো ACL পায়। আগে profile এর উত্তরাধিকার ACL ই
/// থাকত, shared PC তে অন্য user state পড়তে পারত।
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
            "current user SID পাওয়া যায়নি",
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
        // Floor: epoch এর আধ সেকেন্ড আগে -1, 0 নয়।
        assert_eq!(unix_seconds(UNIX_EPOCH - Duration::from_millis(500)), -1);
    }

    /// নকল channel, শুধু test এর ভিতরে। আসল Telegram নয়,
    /// কিন্তু engine এর সব ধাপ একই পথে যায়।
    #[derive(Default)]
    struct FakeTransport {
        authorized: bool,
        channels: Vec<ChannelRef>,
        next_channel: i64,
        next_message: i64,
        messages: Vec<(i64, i64, String, Vec<u8>)>, // channel, id, caption, bytes
        fail_uploads: bool,
        fail_records: bool,
        /// আসল transport এর ধাঁচ: ভুল 2FA password এ Err
        /// নয়, Ok(NeedsPassword)।
        password_wrong_ok: bool,
        fail_deletes: bool,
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
                Err(EngineError::Transport("code ভুল".into()))
            }
        }
        fn sign_out(&mut self) -> Result<()> {
            if self.fail_sign_out {
                return Err(EngineError::Transport("sign-out ব্যর্থ".into()));
            }
            self.authorized = false;
            Ok(())
        }
        fn submit_password(&mut self, password: &str) -> Result<LoginStep> {
            if password == "hunter2" {
                self.authorized = true;
                Ok(LoginStep::Authorized {
                    name: "Test User".into(),
                })
            } else if self.password_wrong_ok {
                Ok(LoginStep::NeedsPassword { hint: None })
            } else {
                Err(EngineError::Transport("password ভুল".into()))
            }
        }
        fn create_private_channel(&mut self, title: &str) -> Result<ChannelRef> {
            // আসল channel এ বানানো account ই creator (id 42,
            // self_user_id র সাথে মেলে)।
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
                return Err(EngineError::Transport("network নেই".into()));
            }
            assert!(caption.len() <= 1024);
            Ok(self.post(channel_id, caption.to_string(), bytes.to_vec()))
        }
        fn download_part(&mut self, channel_id: i64, message_id: i64) -> Result<Vec<u8>> {
            self.messages
                .iter()
                .find(|(c, id, _, _)| *c == channel_id && *id == message_id)
                .map(|(_, _, _, bytes)| bytes.clone())
                .ok_or_else(|| EngineError::Transport("message নেই".into()))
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
                return Err(EngineError::Transport("record যায়নি".into()));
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
                return Err(EngineError::Transport("মোছা যায়নি".into()));
            }
            let before = self.messages.len();
            self.messages
                .retain(|(c, id, _, _)| !(*c == channel_id && ids.contains(id)));
            Ok(before - self.messages.len())
        }
        fn scan_channel(&mut self, channel_id: i64) -> Result<Vec<ScannedMessage>> {
            if self.scan_failures_remaining > 0 {
                self.scan_failures_remaining -= 1;
                return Err(EngineError::Transport("scan ব্যর্থ".into()));
            }
            Ok(self
                .messages
                .iter()
                .filter(|(c, _, _, _)| *c == channel_id)
                .map(|(_, id, caption, bytes)| ScannedMessage {
                    message_id: *id,
                    date_unix: 0,
                    caption: caption.clone(),
                    // খালি bytes মানে download ব্যর্থ record।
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
        // ভুল লেখা ধরা পড়বে।
        assert!(engine
            .confirm_codes_written("wrong wrong wrong wrong wrong")
            .is_err());
        engine.confirm_codes_written(&codes[0]).unwrap();
        assert_eq!(engine.state, SetupState::Ready);
        (engine, codes)
    }

    /// State ধরে login: ভাগ করা transport আগে থেকেই
    /// authorized থাকলে login_phone সরাসরি NeedsChannel এ
    /// যায়, তখন code/password ধাপ ডাকা যাবে না (guard
    /// বাতিল করে, আসল app ও state ধরেই ডাকে)।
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
        // L3: remote sign_out ব্যর্থ হলেও স্থানীয় lock হবেই,
        // error ফেরত যাবে। আগে error এ আগেই ফিরে যেত,
        // drive unlocked আর plaintext পড়ে থাকত।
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
        // L2: autosync enumeration এর পর symlink বসালে
        // বাইরের file উঠবে না, সরাসরি বাতিল।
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
        // Engine পথেও: nofollow enqueue symlink বাতিল করে।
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
        // ভুয়া বেশি generation এর flood: generation ধরে
        // truncate করলে আসল gen-1 copy cap এর বাইরে যেত।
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
            "flood আসল পুরনো descriptor ঠেলে দিয়েছে"
        );
        assert!(engine.descriptor_scan_truncated);
        // পরের পরিষ্কার scan এ truncated চিহ্ন আটকে থাকে না।
        let clean = engine.collect_descriptor_candidates(&messages[..1], false);
        assert_eq!(clean.len(), 1);
        assert!(!engine.descriptor_scan_truncated);
        // Trying order দুই প্রান্ত থেকে: কম generation এর
        // আসলটা Argon2 budget এর শুরুতেই আসে, শুধু বেশি
        // generation এর flood আগে নয়।
        engine.descriptor = None;
        engine.descriptor_candidates = candidates.into_iter().map(|(_, _, d)| d).collect();
        let order = engine.descriptor_candidate_list();
        assert_eq!(order[0].encode(), genuine.encode());
        assert!(order[1].generation > 1_000);
        // Channel বদলের reset scan এর truncated চিহ্ন
        // মুছবে না: unlock এর refresh scan ব্যর্থ হলেও
        // কাটা তালিকায় fail-closed যাচাই থাকবে।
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
        // Clone করা handle থেকে সমান্তরাল hash: offset
        // ভাগ হলে ফল গুলিয়ে যেত।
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
        // Prepare এর পর file কমে গেলে কাটা রূপ upload নয়।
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
        // Cache folder এর জায়গায় file: পড়াই যাবে না,
        // clear সফল বলে চালানো যাবে না।
        let not_a_dir = dir.join("cache");
        std::fs::write(&not_a_dir, b"x").unwrap();
        engine.cache_dir = Some(not_a_dir);
        assert!(engine.clear_cache().is_err());
        engine.reset_drive_state();
        assert!(
            engine
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("cache মোছা যায়নি")),
            "{:?}",
            engine.last_error
        );
        // read_capped: না থাকা, সীমার বেশি, ঠিকঠাক আলাদা।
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
        // সীমার বেশি settings: পুরোটা memory তে নয়,
        // default settings ই থাকে।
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
        // বড় settings চুপচাপ default নয়, কারণ জানা যায়।
        let (_, error) = Settings::load_reported(&dir.join("settings.txt"));
        assert!(error.is_some(), "oversized settings error জানায়নি");
        // File না থাকা স্বাভাবিক, error নয়।
        let (_, error) = Settings::load_reported(&dir.join("no-settings.txt"));
        assert!(error.is_none());
        // নষ্ট মান কোন key তে, জানা যায়, বাকি মান ঠিক থাকে।
        let (settings, invalid) = Settings::decode_reported(
            "dark=banana\ncache_limit_mb=abc\ndrive_letter=1\nautostart=false\n",
        );
        assert_eq!(invalid, vec!["dark", "cache_limit_mb", "drive_letter"]);
        assert!(!settings.autostart);
        assert_eq!(settings.cache_limit_mb, Settings::default().cache_limit_mb);
        // Commit hash ও সীমার বেশি file পড়ে না।
        let big = std::fs::File::create(dir.join("big-state.bin")).unwrap();
        big.set_len(MAX_PENDING_FILE_BYTES + 1).unwrap();
        drop(big);
        assert!(hash_file_hex(&dir.join("big-state.bin")).is_none());
        // Symlink pending: অন্য জায়গার file sealed pending
        // হিসেবে বিশ্বাস নয়, error ও ওঠে।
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
        // সীমার বাইরের মান default + invalid তালিকায়,
        // চুপচাপ অসীম cache / সঙ্গে সঙ্গে lock নয়।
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
        // সীমার ভিতরের মান হুবহু থাকে, প্রান্তসহ।
        let (settings, invalid) = Settings::decode_reported(
            "cache_limit_mb=1048576\nlock_timeout_min=1440\nupload_limit_kib_per_sec=1\n",
        );
        assert!(invalid.is_empty(), "{invalid:?}");
        assert_eq!(settings.cache_limit_mb, 1_048_576);
        assert_eq!(settings.lock_timeout_min, 1_440);
        assert_eq!(settings.upload_limit_kib_per_sec, Some(1));
        // Newline/CR/space/% থাকা পথ encode-decode এ হুবহু।
        let settings = Settings {
            sync_folder: Some("/tmp/my folder\nline2\r100%".to_string()),
            ..Settings::default()
        };
        let (decoded, invalid) = Settings::decode_reported(&settings.encode());
        assert!(invalid.is_empty(), "{invalid:?}");
        assert_eq!(decoded.sync_folder, settings.sync_folder);
        // পুরনো file (শুধু sync_folder লাইন) আগের মতোই পড়ে।
        let (decoded, _) = Settings::decode_reported("sync_folder=/tmp/old folder\n");
        assert_eq!(decoded.sync_folder.as_deref(), Some("/tmp/old folder"));
        // নষ্ট escaped মান invalid, পুরনো লাইনে ফেরত।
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
        // নষ্ট file থাকলে save-before-load random দিয়ে
        // overwrite নয়, error আর file অক্ষত।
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
        // MAC flag 0 আকারটা wire এ কখনো আসল নয়।
        let mut flag_zero = current.clone();
        flag_zero.mac = None;
        // MAC কেটে ফেলা copy: generation/verifier থাকায়
        // এটা legacy নয়, decode এই বাতিল। হাতে বসানো
        // flag 0 wire এও আসল নয়।
        assert!(VaultDescriptor::decode(&flag_zero.encode()).is_err());
        let mut flag_zero_bytes = flag_zero.encode();
        flag_zero_bytes.push(0);
        assert!(VaultDescriptor::decode(&flag_zero_bytes).is_err());
        // Generation 0 তে নামিয়ে verifier রেখে দিলেও নয়,
        // generation 1 রেখে verifier সরালেও নয়: দুটোর
        // একটা থাকলেই MAC বাধ্যতামূলক।
        let mut downgraded = current.clone();
        downgraded.mac = None;
        downgraded.generation = 0;
        assert!(VaultDescriptor::decode(&downgraded.encode()).is_err());
        downgraded.generation = 1;
        downgraded.verifier = None;
        assert!(VaultDescriptor::decode(&downgraded.encode()).is_err());
        // আসল descriptor এর MAC কেটে ফেলা copy নতুন message
        // এ: decode বাতিল বলে dedup আসলটাকে ফেলতে পারে না।
        let encoded = current.encode();
        let truncated = &encoded[..encoded.len() - (1 + 24 + 4 + 48)];
        assert!(VaultDescriptor::decode(truncated).is_err());
        fresh
            .transport()
            .post_record(channel.id, "descriptor", truncated)
            .unwrap();
        // Used উল্টে generation কমিয়ে legacy সাজানো copy:
        // আসল MAC-ওয়ালা copy থাকতে এটা আসল হতে পারবে না।
        let mut tampered = current.clone();
        tampered.recovery.entries[0].used = false;
        tampered.generation = 1;
        tampered.verifier = None;
        tampered.mac = None;
        // MAC নেই মানেই পুরনো আকার, flag টাই নেই।
        let legacy_bytes = tampered.encode();
        fresh
            .transport()
            .post_record(channel.id, "descriptor", &legacy_bytes)
            .unwrap();

        // MAC-কাটা copy একা থাকলেও আসল নয় (in-memory
        // candidate হলেও একই নিয়ম)।
        let dmk = fresh.dmk.clone().unwrap();
        assert!(!tampered.is_authentic_among(&dmk, std::slice::from_ref(&tampered)));
        assert!(!flag_zero.is_authentic_among(&dmk, std::slice::from_ref(&flag_zero)));

        let mut fresh2 = fresh_engine(transport, channel);
        fresh2.unlock("river lantern mango bridge cloud").unwrap();
        fresh2.lock();
        // খরচ হওয়া code ফিরবে না, পরেরটা চলবে।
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
        // Channel এ শুধু legacy descriptor, snapshot anchor ও
        // নেই যাতে MAC-ওয়ালা copy কোথাও না থাকে।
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
        // Unlock এর পর MAC বসে গেছে।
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
        // Code খরচ হয়নি, আবার চলবে।
        fresh.unlock_with_recovery_code(&codes[0]).unwrap();
        assert!(fresh.recovery_status()[0]);
    }

    #[test]
    fn recovery_race_scan_failure_delete_decides_burn() {
        // Scan ব্যর্থ কিন্তু নিজের Used descriptor মোছা গেলে
        // code খরচ হয়নি, আবার চলবে।
        let (engine, codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh = fresh_engine(transport.clone(), channel.clone());
        fresh.transport().fail_scans_after_descriptor_post = 10;
        assert!(fresh.unlock_with_recovery_code(&codes[0]).is_err());
        fresh.transport().scan_failures_remaining = 0;
        fresh.unlock_with_recovery_code(&codes[0]).unwrap();

        // Scan ও delete দুটোই ব্যর্থ হলে code এমনিতেই
        // পুড়েছে, unlock শেষ হবে, code আর চলবে না।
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
        // Compaction snapshot ওঠে, রাখা 3টা snapshot এর
        // সবচেয়ে পুরনোটা এগোতে এগোতে ঢাকা journal মোছে।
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

        // Journal মোছার পরও fresh device এ folder, version
        // আর device সীমা checkpoint থেকে ফেরে।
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
        // Checkpoint আছে অথচ decode হয় না: সীমা অজানা ধরে
        // সব অনুমতি/লেখা/মালিকের কাজ বন্ধ, local সীমা reset
        // নয়, repair দিয়ে সীমাহীন অবস্থা স্থায়ী করাও নয়।
        // বৈধ checkpoint সহ নতুন snapshot এলে কাটবে।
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
        // Local এ কড়া সীমা: rebuild এ reset হয়ে যাবে না।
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
            "local সীমা reset হয়ে গেছে"
        );
        assert!(engine
            .authorize_self(DeviceAction::View, None, 201)
            .is_err());
        assert!(engine.download_file(file_id, 201).is_err());
        assert!(engine.create_folder(ROOT_FOLDER_ID, "Nope", 201).is_err());
        assert!(!engine.journal_gap_pending());
        assert!(engine.accept_journal_gap_and_repair(201).is_err());
        assert!(engine.add_recovery_code().is_err());

        // বৈধ checkpoint সহ পরের snapshot এলে আবার চলবে।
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
        // Downgrade: channel এ নতুন format এর snapshot
        // থাকলে পুরনো build ওটা এড়িয়ে পুরনো অবস্থা
        // থেকে লিখবে না, লেখা/অনুমতি বন্ধ করে update
        // চাইবে।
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
        // Version byte (magic এর পর) নতুন format এর করে
        // trailer hash মিলিয়ে দেওয়া: header peek এটাই
        // দেখবে, আসল নতুন build এর snapshot ও এমনই
        // দেখাত এই build এর চোখে।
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

        // Valid snapshot একটাও না থাকলে আর journal gap
        // থাকলেও repair দিয়ে bypass নয়। সরাসরি load
        // পথে শুধু নতুন-format snapshot আর gap সহ
        // journal দেওয়া হয়।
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
        // Snapshot download ব্যর্থ: repair নয়, ওটা সবচেয়ে
        // নতুন snapshot হতে পারে।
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
        // Scan কাটা পড়লে একবার repair, তবু কাটা থাকলে
        // আবার নয় (snapshot বেড়ে ঘুরত)।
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
        // Local: seed এ সরানো device জীবন্ত, seed এ জীবন্ত
        // device local এ সরানো।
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
        // হুবহু copy বন্যা (সবচেয়ে নতুন copy টাই থাকে),
        // একই sequence এ fork বন্যা, পুরনো format এর পুরনো
        // snapshot আর তার copy।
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
        // Chain parent (পুরনো format) এক copy থাকে।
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
            assert!(remaining.contains(&id), "রাখা snapshot {id} মুছেছে");
        }
        for id in doomed {
            assert!(!remaining.contains(&id), "বাড়তি snapshot {id} রয়ে গেছে");
        }
    }

    #[test]
    fn recovery_truncated_scan_and_delete_failure() {
        let (engine, codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        // Truncated marker থাকলে race অজানা: নিজের Used
        // descriptor মুছে আবার চেষ্টা, code পোড়ে না।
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
        // Truncated থাকলে post এর আগেই থামা: delete
        // ব্যর্থতার ওপর code পোড়া নির্ভর করে না।
        let mut second = fresh_engine(transport, channel.clone());
        second
            .transport()
            .post_record(channel.id, "truncated-descriptor", b"")
            .unwrap();
        second.transport().fail_deletes = true;
        // Post এর আগেই থামা বলে delete ব্যর্থ হলেও code
        // পোড়ে না, unlock ও হয় না।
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
        // Scan এ নেই এমন বর্তমান snapshot (checkpoint বাদ
        // পড়ে থাকতে পারে) আর checkpoint-ছাড়া রাখা
        // snapshot: কোনোটার ভরসায়ই journal মোছা নয়।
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
            "checkpoint ছাড়া journal মুছেছে"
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
        // Registry তে নিজেকে অনিয়ন্ত্রিত দেখালেও account
        // creator না হলে repair নয়, snapshot ও বসবে না।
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
            "gap load এ local সীমা reset হয়েছে"
        );
        assert!(engine.accept_journal_gap_and_repair(103).is_err());
    }

    #[test]
    fn recovery_unreadable_newer_descriptor_blocks_before_burn() {
        let (engine, codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut fresh = fresh_engine(transport, channel.clone());
        // সবচেয়ে নতুন descriptor পড়া যাচ্ছে না: ওটা অন্য
        // device এর Used copy হতে পারে, post এর আগেই থামা।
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
        // Entry নেই, pending base জানা নেই (0): কোন revision
        // পর্যন্ত মোছা যাবে জানা নেই বলে part ছোঁয়া নয়।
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
                "base 0 pending purge part মুছেছে"
            );
        }
        // Pending base এর চেয়ে entry নতুন revision হলেও নয়।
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
        // Purge error এ file এর নাম নয়, last_error log/report
        // এ গেলেও নাম বেরোবে না।
        let last_error = engine.last_error.clone().unwrap_or_default();
        assert!(last_error.contains("revision বদলেছে"), "{last_error}");
        assert!(!last_error.contains("new.txt"), "{last_error}");
        assert!(
            !crate::diag::sanitize(&last_error).contains("new"),
            "{last_error}"
        );
    }

    #[test]
    fn purge_forged_part_address_does_not_delete_other_message() {
        // Entry র part ঠিকানা ভুয়া/বদলানো হলে (এখানে vault
        // descriptor message এর দিকে) purge ওই message মুছবে
        // না, completion ও দেবে না: মোছা শুধু caption দিয়ে
        // যাচাই হওয়া ওই file/revision এর part ই। ঠিকানা
        // ঠিক হলে আবার purge চলবে, intent আগেই বসেনি বলে
        // file trash এই থাকে।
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
                "ভুয়া ঠিকানায় purge অন্য message মুছেছে"
            );
        }
        // আসল ঠিকানা ফিরলে purge শেষ হয়, descriptor থাকে।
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
        // অন্য device এ passphrase বদলের পর এই PC র হাতে
        // পুরনো descriptor। Unlock এর refresh scan একবার
        // ব্যর্থ হলেও পুরনো passphrase চলবে না: refresh
        // ব্যর্থ মানে অবস্থা অজানা, stale copy দিয়ে এগোনো
        // নয় (load scan সফল হলেও)। আবার চেষ্টায় নতুন
        // passphrase ই চলবে।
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

    // macOS বাদ: APFS/HFS+ non-UTF8 নামের file বানাতেই দেয় না
    // (Illegal byte sequence), তাই এই অবস্থা সেখানে ঘটতেই পারে না।
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn sync_skips_non_utf8_names_instead_of_collapsing_them() {
        use std::os::unix::ffi::OsStrExt;
        let (mut engine, _codes) = setup_engine();
        let base = std::env::temp_dir().join(format!("td-sync-utf8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("real.txt"), b"real").unwrap();
        // দুটো আলাদা non-UTF8 নাম lossy রূপে একই নাম হতো।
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
        // Drive এ একই নামে folder, local এ extension ছাড়া
        // file: queue তে যাবে না, error এ নামও থাকবে না।
        // Extension ছাড়া নাম quote ছাড়া গেলে sanitize
        // পেরিয়ে log/problem report এ বেরিয়ে যেত।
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
        assert!(last_error.contains("sync এ সমস্যা"), "{last_error}");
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

        // Root folder নেই: background caller Err উপেক্ষা করলেও
        // last_error এ কারণ থাকবে, চুপচাপ ব্যর্থ নয়।
        assert!(engine.auto_sync_once(100).is_err());
        assert!(
            engine
                .last_error
                .as_deref()
                .is_some_and(|error| error.starts_with("sync এ সমস্যা:")),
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
        // State path একটা file হলে wrap key বসবে না।
        let blocker = std::env::temp_dir().join(format!("td-wrap-blocker-{}", std::process::id()));
        let _ = std::fs::remove_file(&blocker);
        std::fs::write(&blocker, b"x").unwrap();
        let mut fresh = Engine::new(FakeTransport::default(), Settings::default());
        fresh.load_local_state(&blocker);
        assert!(!fresh.session_wrap_key_persisted);
        assert!(fresh.session_error.is_some());
        // Memory র চাবি দিয়ে session মোড়ানো নয়।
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
        // অনেক ভবিষ্যতের entry cutoff ঠেলে আসল entry
        // মোছাবে না, নিজেও থাকবে না (cap দখল ঠেকাতে)।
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
        // শুধু এখনকার entry আছে, পুরনো আর অনেক ভবিষ্যতেরটা নেই।
        assert_eq!(engine.log.len(), 1);
        // সংখ্যার cap: সীমার বেশি entry জমলে নতুনগুলো থাকে।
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
        // Channel এ আসল নাম বা data plaintext নেই।
        assert!(!engine.transport().contains_plaintext(b"secret-photo"));
        let stats = engine.stats(1_700_000_000);
        assert_eq!(stats.file_count, 1);
        assert!(stats.total_stored_bytes > 0);
        assert_eq!(engine.recent_files(3), vec!["secret-photo.jpg".to_string()]);

        let file_id = *engine.index.files.keys().next().unwrap();
        let back = engine.download_file(file_id, 1_700_000_100).unwrap();
        assert_eq!(back, data);

        // Lock করলে কাজ আটকায়, passphrase দেখা যায় না।
        engine.lock();
        assert_eq!(engine.state, SetupState::Locked);
        assert!(engine.reveal_passphrase().is_none());
        assert!(engine.enqueue_upload(ROOT_FOLDER_ID, "x", b"y", 0).is_err());
        // ভুল passphrase খোলে না, ঠিকটা খোলে, index ফেরে।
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
        // Channel এর part এর শেষ byte নষ্ট: decrypt/hash মিলবে
        // না। Transactional download এ writer এ আধা plaintext
        // যাবে না, আগের লেখা হুবহু থাকবে।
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
        // CappedWriter সীমা পেরোনো chunk পুরোটাই বাতিল করে,
        // আংশিক লিখে disk ভরে না।
        let mut capped = CappedWriter {
            inner: Vec::new(),
            remaining: 4,
        };
        capped.write_all(b"ab").unwrap();
        assert!(capped.write_all(b"cdef").is_err());
        assert_eq!(capped.inner, b"ab");

        // Download temp private জন্মে (Unix 0600)।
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

        // Channel এ part এর জায়গায় বড় document বসানো:
        // প্রত্যাশিত মাপে আটকে error, writer এ কিছু যায় না,
        // spool এ download temp পড়ে থাকে না।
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
        assert!(leftovers.is_empty(), "download temp পড়ে আছে: {leftovers:?}");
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

        // নতুন PC: শুধু transport (channel) আর code, local কিছু নয়।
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
        // একই code দ্বিতীয়বার চলবে না।
        fresh.lock();
        assert!(fresh.unlock_with_recovery_code(&codes[1]).is_err());
        // অন্য code চলবে।
        fresh.unlock_with_recovery_code(&codes[2]).unwrap();
        let file_id = *fresh.index.files.keys().next().unwrap();
        assert_eq!(fresh.download_file(file_id, 1_700_000_200).unwrap(), data);
    }

    #[test]
    fn wrong_2fa_password_is_an_error_not_silent_ok() {
        // আসল transport ভুল password এ Ok(NeedsPassword)
        // দেয়; engine সেটা error বানাবে, নইলে UI নীরবে
        // input মুছে সফল ভাব দেখাত। State NeedsPassword
        // থাকবে যাতে আবার চেষ্টা চলে।
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.transport().password_wrong_ok = true;
        engine.login_phone("+8801000000000").unwrap();
        engine.login_code("12345").unwrap();
        assert_eq!(engine.state, SetupState::NeedsPassword);
        let err = engine.login_password("wrong-password").unwrap_err();
        assert!(err.to_string().contains("2FA password ভুল"), "{err}");
        assert_eq!(engine.state, SetupState::NeedsPassword);
        // ঠিক password এ তবু ঢোকা যাবে।
        engine.login_password("hunter2").unwrap();
        assert_eq!(engine.state, SetupState::NeedsChannel);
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
        // Retry র সময় হলে আবার চলে।
        assert_eq!(engine.run_queue(100 + 60).unwrap(), 1);
        assert_eq!(engine.index.files.len(), 1);
    }

    #[test]
    fn new_vault_does_not_claim_legacy_head_and_writes_still_work() {
        // Regression: legacy (drive পরিচয়হীন) head পড়ে
        // থাকা অবস্থায় নতুন vault বানালে, পরের unlock এ
        // নতুন drive সেটা দখল করে snapshot sequence
        // উত্তরাধিকার পেত, নিজের লেখা rollback বলে আটকাত,
        // আসল legacy drive ও সুরক্ষা হারাত। নতুন drive
        // স্থায়ীভাবে অযোগ্য চিহ্ন পাবে, save/load পেরিয়েও।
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
        // আগের drive এর legacy চিহ্ন, অনেক এগিয়ে থাকা মাথা।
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
            "legacy চিহ্ন নতুন drive দখল করেছে"
        );
        assert!(engine.known_snapshot_sequence < 999);
        // লেখা আটকায়নি: upload finalize পর্যন্ত যাবে।
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"abc", 100)
            .unwrap();
        assert_eq!(engine.run_queue(100).unwrap(), 1);
        assert_eq!(engine.index.files.len(), 1);

        // Save/load পেরিয়ে আবার unlock: চিহ্নটা থাকে,
        // legacy তখনো দখল হয় না, লেখাও চলে।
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
            "unlock এ legacy চিহ্ন দখল হয়েছে"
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
        // Lock অবস্থায় pause/resume কোনোটাই অবস্থা বদলাবে না।
        engine.lock();
        engine.pause_queue();
        assert!(!engine.queue.paused_all, "lock অবস্থায় pause বসেছে");
        engine.queue.paused_all = true;
        engine.resume_queue();
        assert!(engine.queue.paused_all, "lock অবস্থায় resume হয়েছে");
    }

    #[test]
    fn quota_blocked_job_retries_with_backoff_then_fails_not_stalls_active() {
        // Quota বাধায় job Active আটকে থাকলে সেটাই প্রতিবার
        // আগে বাছা হয়ে পুরো queue চিরদিন থামত। এখন
        // WaitingRetry + backoff, বারবার হলে Failed আর
        // কারণ last_error এ।
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "big.bin", &[7u8; 100], 100)
            .unwrap();
        // Enqueue এর পর সীমা কমল (বা অন্য device খরচ করল)।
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
        // Backoff পেরিয়ে বারবার চেষ্টা: শেষে Failed, Active
        // আটকে নয়।
        let mut now = 100;
        for _ in 0..12 {
            now += 1000;
            let _ = engine.run_queue_step(now).unwrap();
            if engine.queue.jobs[0].state == td_core::queue::JobState::Failed {
                break;
            }
        }
        assert_eq!(engine.queue.jobs[0].state, td_core::queue::JobState::Failed);
        // সীমা তুলে হাতে retry করলে উঠবে।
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
        // "X::" trim করে X হবে না, default T থাকবে।
        assert_eq!(Settings::decode("drive_letter=X::\n").drive_letter, 'T');
        assert_eq!(Settings::decode("drive_letter=x:\n").drive_letter, 'X');
        assert_eq!(Settings::decode("drive_letter=XY\n").drive_letter, 'T');
        // Legacy file: মানটা পর্দায় KB/s দেখাত, KiB/s হিসেবেই
        // পড়া হবে। নতুন key থাকলে সেটাই শেষ কথা, legacy নয়।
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
        // 256 KB/s মানে 256*1024 byte/second, আট ভাগ নয়।
        engine.settings.upload_limit_kib_per_sec = Some(256);
        assert_eq!(
            engine.effective_rate_limits_bytes_per_sec().0,
            Some(256 * 1024)
        );
        // Device সীমা byte/second এই, ছোটটাই জিতবে।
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
        // আরও দুটো channel বানিয়ে তালিকায় রাখা, দ্বিতীয়টা বাছা।
        engine.transport().create_private_channel("Other").unwrap();
        let list = engine.list_channels().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(engine.available_channels.len(), 2);
        // প্রথমটা নিজে থেকে নয়: index 1 বাছলে সেটাই আসবে, খালি
        // channel বলে নতুন passphrase ধাপ।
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
        // "@@user" trim করে ঠিক বানানো হবে না।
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
        // পুরনো copy আবার post, আর generation বাড়ানো ভুয়া
        // copy যার মোড়ক অন্য DMK এর: আসল unlock আটকাবে না,
        // পুরনো passphrase ও ফিরবে না।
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
        // ভুয়া descriptor: অন্য drive_id, বেশি generation,
        // কিন্তু মোড়ক আসলটারই copy। Fresh PC তে এটা প্রথম
        // candidate হলেও আসল unlock/recovery আটকাবে না।
        let mut fake = engine.descriptor.clone().unwrap();
        fake.drive_id = [9u8; 16];
        fake.generation += 100;
        engine.transport().post(
            channel.id,
            format!("{RECORD_CAPTION_PREFIX}descriptor"),
            fake.encode(),
        );
        // আগে থেকে পড়া না যাওয়া descriptor ও recovery
        // আটকাবে না।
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
        // নতুন descriptor মুছে পুরনোটা ফিরিয়ে আনা।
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
        // সীমা বসার আগে root এ version, trash আর লুকানো
        // folder তৈরি, Photos এও trash candidate।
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
        // নিজের device কে একটা folder এ সীমাবদ্ধ করা হলো।
        engine
            .devices
            .devices
            .get_mut(&engine.device_id)
            .unwrap()
            .allowed_folders = Some([folder].into_iter().collect());
        assert!(engine.add_recovery_code().is_err());
        assert!(engine.add_admin("uploader", AdminPreset::Full).is_err());
        assert!(engine.reset_device_identity(200).is_err());
        // অন্য device নিয়ন্ত্রণ আর নিজের সীমা তোলা নয়,
        // নিজেকে আটকানো চলবে (এখানে pause করে দেখা নয়,
        // তাতে বাকি যাচাই আটকাত)।
        engine.devices.register([9; 16], "Other".into(), 200);
        engine.selected_device = Some([9; 16]);
        assert!(engine.device_control("block").is_err());
        engine.selected_device = Some(engine.device_id);
        assert!(engine.device_control("read-only-off").is_err());
        // Trash/version সারিতে শুধু allowed folder।
        let trash = engine.trash_rows(200);
        assert_eq!(trash.len(), 1);
        assert_eq!(trash[0].1, "keep.bin");
        assert!(engine.version_rows().is_empty());
        assert!(engine.restore_version(secret_id, 1, 200).is_err());
        assert!(engine.restore_folder(hidden, 200).is_err());
        // Purge শুধু allowed folder এর candidate, root এরটা
        // trash এই থেকে যাবে।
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
        // সীমা তুললে মালিকের কাজ আবার চলে।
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
        // Parent allowed মানেই তার subtree allowed:
        // subfolder rename/trash/restore চলবে, নইলে
        // সীমাবদ্ধ device এর subfolder sync ই আটকাত।
        set_allowed(&mut engine, &[parent]);
        engine.rename_folder(child, "Kid", 200).unwrap();
        engine.trash_folder(child, 201).unwrap();
        engine.restore_folder(trashed, 202).unwrap();
        // নিজের folder allowed, parent নয়: parent এর
        // তালিকা থেকে সরানো/নাম বদলানো আটকাবে।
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
        // Drive বদলের reset এ চিহ্ন মুছবে না।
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

        // নষ্ট anchor: unlock বন্ধ, save এ overwrite ও নয়।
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

        // Commit অনুযায়ী থাকার কথা অথচ file নেই: তাও বন্ধ।
        engine.save_local_state(&dir).unwrap();
        std::fs::remove_file(dir.join("snapshot-head.txt")).unwrap();
        let mut missing = Engine::with_transport_handle(transport.clone(), Settings::default())
            .with_test_params();
        missing.load_local_state(&dir);
        assert!(missing.known_head_unreadable);
        // Save হলেও commit থেকে প্রমাণ মুছবে না: পরের
        // load এও fail-closed থাকবে।
        missing.save_local_state(&dir).unwrap();
        let mut again =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        again.load_local_state(&dir);
        assert!(again.known_head_unreadable);
        let _ = std::fs::remove_dir_all(&dir);

        // Vault বানানোর আগের বৈধ খালি anchor flag নয়।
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
        // ভুল passphrase এ repair নয়, flag আগের মতোই।
        assert!(fresh
            .repair_known_head_anchor("wrong words here now please")
            .is_err());
        assert!(fresh.known_head_repair_pending());
        assert!(!fresh.is_unlocked());
        // ঠিক passphrase এ ব্যবহারকারীর নিশ্চিতকরণে repair:
        // unlock হবে, anchor file আবার লেখা হবে।
        fresh
            .repair_known_head_anchor("river lantern mango bridge cloud")
            .unwrap();
        assert!(!fresh.known_head_repair_pending());
        assert!(fresh.is_unlocked());
        let head_text = std::fs::read_to_string(dir.join("snapshot-head.txt")).unwrap();
        assert!(!head_text.contains("garbage"));
        // পরের restart এ আর আটকাবে না।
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

        // Channel বাছলেই legacy claim নয়: descriptor তখনো
        // যাচাই হয়নি, অন্য drive এরও হতে পারত।
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        fresh.known_heads.insert([0u8; 16], legacy);
        login_test_engine(&mut fresh);
        fresh.choose_existing_channel(channel).unwrap();
        assert!(fresh.known_heads.contains_key(&[0u8; 16]));
        assert_eq!(fresh.known_snapshot_sequence, 0);
        // ভুল passphrase এও claim নয়।
        assert!(fresh.unlock("wrong passphrase here now").is_err());
        assert!(fresh.known_heads.contains_key(&[0u8; 16]));
        // আসল unlock এই claim, snapshot rollback যাচাইসহ।
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        assert!(!fresh.known_heads.contains_key(&[0u8; 16]));
        let head = fresh.known_heads.get(&drive_id).copied().unwrap();
        assert!(head.snapshot_sequence >= legacy.snapshot_sequence);

        // নতুন vault অন্য drive: legacy চিহ্ন দখল করবে না,
        // নিজের মাথা শূন্য থেকেই শুরু হবে।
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
        // নিজের প্রথম snapshot এর মাথা, legacy রটা নয়।
        assert!(other.known_snapshot_sequence < legacy.snapshot_sequence);
        other.confirm_codes_written(&codes[0]).unwrap();
        other.lock();
        // উত্তরাধিকার পাওয়া generation থাকলে এই unlock
        // rollback বলে আটকে যেত।
        other.unlock("river lantern mango bridge cloud").unwrap();
    }

    #[test]
    fn session_restore_and_lock_clears() {
        let (mut engine, _codes) = setup_engine();
        // Wrap key file এ বসলেই session মোড়ানো হয়: আসল app
        // এ load/save_local_state এই ধাপটা করে।
        let dir = std::env::temp_dir().join(format!("td-session-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.save_local_state(&dir).unwrap();
        let channel = engine.channel.clone().unwrap();
        // একই session store ভাগ করে নতুন engine, যেন app আবার খুলল।
        let store_secret = engine
            .session_store
            .load(&format!(
                "drive-{}",
                hex(&engine.descriptor.as_ref().unwrap().drive_id)
            ))
            .unwrap();
        assert!(store_secret.is_some(), "unlock এর পর session থাকবে");
        // Keyring এ কাঁচা DMK নয়, মোড়ানো v3 session।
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
        // Wrap key state folder থেকে আসে, restart এ একই থাকে।
        fresh.session_wrap_key = engine.session_wrap_key.clone();
        fresh.session_wrap_key_persisted = true;
        fresh.choose_existing_channel(channel).unwrap();
        // device-id হারিয়ে নতুন id হলে session চলবে না।
        assert!(!fresh.restore_session().unwrap());
        assert!(!fresh.is_unlocked());
        fresh.device_id = engine.device_id;
        assert!(fresh.restore_session().unwrap());
        assert_eq!(fresh.state, SetupState::Ready);
        // Lock করলে session মুছে যাবে, আর ফিরবে না।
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
        // এক ধাপ চালিয়ে অর্ধেক অবস্থায় save, যেন PC বন্ধ হলো।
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
        // বাকি ধাপ চালালে file সম্পূর্ণ উঠবে, আগের part আবার নয়।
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
        // Magic ছাড়া ভুয়া journal blob: সতর্কতা, লেখা চলবে।
        engine
            .transport()
            .post_record(channel_id, "journal", b"not a journal at all, forged junk")
            .unwrap();
        engine.sync_from_channel().unwrap();
        assert!(!engine.index_incomplete);
        engine
            .create_folder(ROOT_FOLDER_ID, "StillWritable", 100)
            .unwrap();
        // আসল magic সহ নষ্ট blob: আসল record হতে পারে,
        // অসম্পূর্ণ তালিকার ওপর লেখা বন্ধ।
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
        // Vault থাকা অবস্থায় আবার set_passphrase চলবে না।
        assert!(engine
            .set_passphrase("another passphrase here now")
            .is_err());
        // নামের নিয়ম।
        assert!(engine.create_folder(ROOT_FOLDER_ID, "CON", 100).is_err());
        assert!(engine.create_folder(ROOT_FOLDER_ID, "a/b", 100).is_err());
        assert!(engine.create_folder(ROOT_FOLDER_ID, "Photos", 100).is_ok());
        assert!(engine.create_folder(ROOT_FOLDER_ID, "photos", 100).is_err());
        assert!(engine.rename_folder(ROOT_FOLDER_ID, "Root", 100).is_err());
        // Journal channel এ না গেলে স্থানীয় index বদলাবে না,
        // কিন্তু counter টা পোড়ানো থাকবে: post পৌঁছে উত্তর
        // হারিয়ে থাকলে একই counter আবার ব্যবহারে একই
        // পরিচয়ে দুই রকম record হয়ে একটা হারাত।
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
        // Session মাত্র থাকলে (passphrase হাতে নেই) reset নয়।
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
        // Journal post ব্যর্থ: পরিচয়, তালিকা, বাছাই, session
        // সব আগের মতোই থাকবে, অর্ধেক reset নয়।
        engine.transport().fail_records = true;
        assert!(engine.reset_device_identity(1_700_000_000).is_err());
        engine.transport().fail_records = false;
        assert_eq!(engine.device_id, old_id);
        assert!(engine.devices.devices.contains_key(&old_id));
        assert!(!engine.devices.removed.contains(&old_id));
        assert_eq!(engine.selected_device, selected_before);
        assert_eq!(engine.session_store.load(&target).unwrap(), session_before);
        // আবার চেষ্টায় পুরো reset একটাই journal message এ:
        // নতুন পরিচয় আর পুরনো সরানো একসাথে।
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
        // পুরনো snapshot/caption rebuild এর অবস্থা: trashed
        // অথচ সময় নেই। Snapshot এ ওভাবেই তুলে দেওয়া হলো।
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
            .expect("load এ trash এর সময় বসার কথা");
        assert_eq!(
            fresh.index.purge_candidates(stamped + 31 * 86_400),
            vec![file_id]
        );
        // আবার load এ সময় পিছিয়ে যাবে না, snapshot এ লেখা আছে।
        let transport = fresh.transport_handle();
        let mut fresh2 =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        login_test_engine(&mut fresh2);
        fresh2.choose_existing_channel(channel).unwrap();
        fresh2.unlock("river lantern mango bridge cloud").unwrap();
        // দ্বিতীয় load এ stamp আবার বসলে সেটা তখনকার সময়,
        // দুই unlock এর মাঝের ব্যবধান ধীর machine এ কয়েক
        // সেকেন্ডের বেশি হতে পারে (Argon2 সহ), তাই সহনশীলতা
        // বড়: আসল কথা সময় পিছিয়ে যাবে না, আর দিনের
        // হিসাবে এগিয়ে গিয়ে purge এর ঘড়ি নতুন করে শুরু
        // হবে না।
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
        assert!(path.exists(), "সদ্য নামানো cache prune এ যাবে না");
        assert!(dir.join("keep-me.txt").exists(), "অন্যের file মোছা হবে না");
        // সীমার (0) চেয়ে বড় file ব্যবহার শেষে cache এ থাকবে না।
        engine.release_cache_file(&path);
        assert!(!path.exists(), "বড় cache file release এ মুছবে");
        let path = engine.download_to_cache(file_id, 200).unwrap();
        engine.clear_cache().unwrap();
        assert!(!path.exists());
        assert!(dir.join("keep-me.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_read_chunks_do_not_rehash_whole_file() {
        // F01: mount read প্রতি chunk এ download_to_cache ডাকে।
        // যাচাই করা cache অপরিবর্তিত থাকলে পুরো file আবার
        // hash হবে না, বদলে গেলে আবার যাচাই হয়ে মেরামত হবে।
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
            "অপরিবর্তিত cache এ প্রতি read chunk এ rehash হচ্ছে"
        );
        // একই মাপে content বদলে বসালে stat চিহ্ন (inode/
        // file-index, mtime) বদলায়: আবার hash, মিলবে না,
        // নতুন করে নেমে আসলটা ফিরবে। পাশে বানিয়ে rename,
        // যাতে চিহ্ন বদলটা সময়ের সূক্ষ্মতার ওপর না থাকে।
        let corrupt = dir.join("corrupt.tmp");
        std::fs::write(&corrupt, b"HELLO CACHE").unwrap();
        std::fs::rename(&corrupt, &path).unwrap();
        let path = engine.download_to_cache(file_id, 200).unwrap();
        assert!(engine.cache_hash_checks > hashes_after_download);
        assert_eq!(std::fs::read(&path).unwrap(), b"hello cache");
        // Clear (lock এর পথ) এর পর যাচাইয়ের হিসাব থাকে না।
        engine.clear_cache().unwrap();
        assert!(engine.verified_cache.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn cache_tamper_with_restored_mtime_is_repaired() {
        // একই file এ (একই inode) একই মাপে content বদলে
        // mtime আগেরটায় ফিরিয়ে বসালে মাপ/mtime/inode সব
        // মিলে যায়। ctime ফিরিয়ে বসানো যায় না বলে চিহ্ন
        // বদলাবে, আবার hash হয়ে আসলটা ফিরবে। শুধু
        // metadata-তে ভরসা করলে নষ্ট cache ই চলত।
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
        // ctime এর সূক্ষ্মতা পেরোতে সামান্য অপেক্ষা, নইলে
        // একই tick এ বদল হলে চিহ্ন হুবহু মিলে যেতে পারে।
        std::thread::sleep(std::time::Duration::from_millis(5));
        {
            let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(b"HELLO CACHE").unwrap();
            file.sync_all().unwrap();
        }
        // mtime (আর atime) আগেরটায় ফিরিয়ে বসানো।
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
        assert_eq!(rc, 0, "mtime ফিরিয়ে বসানো যায়নি");
        let after = std::fs::metadata(&path).unwrap();
        assert_eq!(after.len(), before.len());
        assert_eq!(after.mtime(), before.mtime());
        assert_eq!(after.ino(), before.ino());
        let path = engine.download_to_cache(file_id, 200).unwrap();
        assert!(
            engine.cache_hash_checks > hashes_after_download,
            "mtime ফেরানো নষ্ট cache hash ছাড়াই চলেছে"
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
        // Symlink subfolder খুলবে না, আসলটা খুলবে।
        assert!(root.open_child(std::ffi::OsStr::new("link")).is_err());
        let real = root.open_child(std::ffi::OsStr::new("real")).unwrap();
        assert_eq!(real.entries().unwrap().len(), 1);
        // Parent swap race: child handle খোলার পর আসল
        // folder সরিয়ে ওই নামে বাইরের symlink বসালেও
        // handle থেকে ভিতরের file ই পড়া যাবে, বাইরেরটা নয়।
        std::fs::rename(base.join("real"), base.join("real-moved")).unwrap();
        std::os::unix::fs::symlink(base.join("outside"), base.join("real")).unwrap();
        let mut content = String::new();
        real.open_file(std::ffi::OsStr::new("a.txt"))
            .unwrap()
            .read_to_string(&mut content)
            .unwrap();
        assert_eq!(content, "inside");
        // Root handle থেকেও এখন বদলে যাওয়া নামটা খুলবে না।
        assert!(root.open_child(std::ffi::OsStr::new("real")).is_err());
        // Custom state পথের parent symlink ও বাতিল।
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
        // পুরনো v2 format এ কাঁচা DMK: আসল DMK দিয়েও খুলবে
        // না, entry টা মুছে যাবে যাতে কাঁচা চাবি পড়ে না থাকে।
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
    fn device_control_blocks_self_and_heatmap_real_data() {
        let (mut engine, _codes) = setup_engine();
        let now = 1_700_000_000;
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello", now)
            .unwrap();
        engine.run_queue(now).unwrap();
        // Heatmap এ আসল upload দেখা যাবে।
        let (_month, levels, totals, busiest, _selected, _day) = engine.heatmap(now);
        assert!(levels.iter().any(|l| *l > 0));
        assert!(totals.contains("up"));
        assert_ne!(busiest, "—");
        assert_eq!(engine.device_rows().len(), 1);
        engine.select_device_at(0).unwrap();
        // Read-only হলে upload আটকায়।
        engine.device_control("read-only-on").unwrap();
        assert!(engine
            .enqueue_upload(ROOT_FOLDER_ID, "b.bin", b"x", now)
            .is_err());
        // Read-only device নিজের সীমা নিজে তুলতে পারবে না।
        assert!(engine.device_control("read-only-off").is_err());
        // অন্য মালিক device তুলেছে ধরে সরাসরি বদল।
        engine
            .devices
            .devices
            .get_mut(&engine.device_id)
            .unwrap()
            .read_only = false;
        assert!(engine
            .enqueue_upload(ROOT_FOLDER_ID, "b.bin", b"x", now)
            .is_ok());
        engine.run_queue(now).unwrap();
        // Revoke করলে lock, passphrase দিয়ে ফেরা যায়।
        engine.select_device_at(0).unwrap();
        engine.device_control("revoke").unwrap();
        assert!(!engine.is_unlocked());
        engine.unlock("river lantern mango bridge cloud").unwrap();
        assert!(engine.is_unlocked());
        // নিজের device block করলে drive lock, passphrase দিলেও
        // খুলবে না। Unblock অন্য device থেকে journal দিয়ে আসতে
        // হবে, mock test এ দুই device দিয়ে যাচাই হয়।
        engine.select_device_at(0).unwrap();
        engine.device_control("block").unwrap();
        assert!(!engine.is_unlocked());
        assert!(engine
            .enqueue_upload(ROOT_FOLDER_ID, "c.bin", b"x", now)
            .is_err());
        assert!(engine.unlock("river lantern mango bridge cloud").is_err());
    }

    #[test]
    fn finalize_upload_is_idempotent() {
        // H2: finalize হয়ে যাওয়া upload আবার finalize ডাকলে
        // done, দ্বিতীয় journal/revision নয়।
        let (mut engine, _codes) = setup_engine();
        let job = engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"hello idempotent", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let file_id = *engine.index.files.keys().next().unwrap();
        let revision = engine.index.files[&file_id].revision;
        let messages_before = engine.transport().messages.len();
        // Pending আবার বসানো, যেন restart এ pending.bin থেকে
        // ফিরেছে কিন্তু journal আগেই গেছে।
        let entry = engine.index.files[&file_id].clone();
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
        assert_eq!(engine.index.files[&file_id].revision, revision);
        assert!(!engine.pending.contains_key(&job));
        // Snapshot যেতে পারে, journal নয়।
        let journals = engine.transport().messages[messages_before..]
            .iter()
            .filter(|(_, _, caption, _)| caption.ends_with("journal"))
            .count();
        assert_eq!(journals, 0);
    }

    #[test]
    fn orphan_channel_refuses_new_vault() {
        // H4: descriptor নেই কিন্তু TD1. part আছে এমন channel
        // এ নতুন vault নয়।
        let (mut engine, _codes) = setup_engine();
        engine
            .enqueue_upload(ROOT_FOLDER_ID, "a.bin", b"data", 100)
            .unwrap();
        engine.run_queue(100).unwrap();
        let channel = engine.channel.clone().unwrap();
        // Descriptor message মুছে ফেলা অবস্থা।
        engine
            .transport()
            .messages
            .retain(|(_, _, caption, _)| !caption.ends_with("descriptor"));
        // Snapshot anchor থাকলে সেটা দিয়েই পুরনো vault চেনা
        // যাবে, নতুন বসানো নয়।
        let transport = engine.transport_handle();
        let mut fresh =
            Engine::with_transport_handle(transport, Settings::default()).with_test_params();
        assert!(fresh.choose_existing_channel(channel.clone()).unwrap());
        assert_eq!(fresh.state, SetupState::NeedsPassphrase { existing: true });
        fresh.unlock("river lantern mango bridge cloud").unwrap();
        assert_eq!(fresh.index.files.len(), 1);
        // Snapshot ও মুছলে অনাথ data: স্পষ্ট error, নতুন
        // vault এর ধাপ নয়।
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
        // চার শব্দ আর নীতির বাইরে: পাঁচ শব্দই লাগবে।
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
        // Recovery ছাড়া reset নয়।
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
        // H6: DeviceSeen revoke/remove উল্টাবে না, শুধু
        // DeviceRejoined (passphrase দিয়ে ফেরা) পারবে।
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
        // Duplicate counter এ Active+read-only বসিয়ে Blocked
        // নামানো বা limit তোলা যাবে না, শুধু কড়া merge।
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
        // Remove এর পর DeviceSeen দিয়ে ফেরা নয়।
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
        // সরানো device passphrase দিয়ে ফিরলে খবরটা
        // DeviceRejoined হতে হবে। DeviceSeen গেলে অন্য
        // device এর সরানো-চিহ্ন সরত না, device টা ওখানে
        // চিরদিন অনুপস্থিত থাকত।
        let (mut engine, _codes) = setup_engine();
        let channel = engine.channel.clone().unwrap();
        let transport = engine.transport_handle();
        let mut other = fresh_engine(transport, channel);
        other.unlock("river lantern mango bridge cloud").unwrap();
        let self_id = engine.device_id;
        other.selected_device = Some(self_id);
        other.device_control("remove").unwrap();
        // নিজের device সরানো জানলে sync lock করে।
        assert!(engine.sync_from_channel().is_err());
        assert!(engine.devices.removed.contains(&self_id));
        // Passphrase দিয়ে আবার ঢোকা: rejoin খবর যাবে।
        engine.unlock("river lantern mango bridge cloud").unwrap();
        assert_eq!(engine.devices.devices[&self_id].state, DeviceState::Active);
        other.sync_from_channel().unwrap();
        assert!(
            other.devices.devices.contains_key(&self_id),
            "অন্য device এও ফিরতে হবে"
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
        // জীবন্ত file এর FilePurged index বাতিল করে; rebuild
        // এও purged ধরা যাবে না, নইলে load এ file সরত।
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
        // Crash এ পড়ে থাকা আধা নামানো cache tmp ও lock এ যাবে।
        let tmp = path.with_extension("part-abcd1234");
        std::fs::write(&tmp, b"half plaintext").unwrap();
        engine.lock();
        assert!(!path.exists(), "lock এর পর plaintext cache থাকবে না");
        assert!(!tmp.exists(), "lock এর পর cache tmp ও থাকবে না");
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
        // আগের predictable tmp নামগুলোতে symlink বসানো:
        // নতুন random নাম + create_new এগুলো ছোঁবে না।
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
        // স্বাভাবিক পথ: begin, lock ছাড়া scan, finish।
        let scan = engine.begin_channel_sync().unwrap();
        let messages = scan.scan().unwrap();
        assert!(engine.finish_channel_sync(&scan, messages).unwrap());
        assert!(engine.stats(now_unix()).last_sync_unix.is_some());
        // আবার sync হলেও log এ Sync চিহ্ন একটাই থাকবে।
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
        // Scan এর মাঝে lock হলে পুরনো ফলাফল বসবে না।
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
        // Prepare ধাপ: spool hash lock এর বাইরে যাচাইয়ের
        // জন্য আলাদা ধাপে আসে, তারপর Upload।
        let prepared = match engine.prepare_queue_step(100).unwrap() {
            QueueStep::CheckSpool(check) => {
                assert!(check.verify());
                match engine.finish_prepare(*check, true, 100).unwrap() {
                    QueueStep::Upload(prepared) => prepared,
                    _ => panic!("spool যাচাইয়ের পর Upload ধাপ আসবে"),
                }
            }
            _ => panic!("prepare এ spool যাচাইয়ের ধাপ আসবে"),
        };
        assert_eq!(prepared.job_id, job);
        // পাঠানোর মাঝে অন্য drive/channel খুলেছে: queue তে
        // একই নম্বরের job থাকলেও পুরনো part এর ঠিকানা বা
        // error সেখানে বসবে না।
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
            "অন্য drive এ পুরনো ঠিকানা বসবে না"
        );
        assert_ne!(
            engine.queue.job(job).unwrap().state,
            td_core::queue::JobState::Done
        );
        assert!(engine.index.files.is_empty(), "finalize ও হবে না");
        let _ = engine
            .commit_upload(
                &prepared,
                Err(EngineError::Transport("পুরনো error".into())),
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
                    _ => panic!("Upload ধাপ আসবে"),
                }
            }
            _ => panic!("spool যাচাইয়ের ধাপ আসবে"),
        };
        // একই drive lock হয়ে গেলে ঠিকানা pending এ থাকে,
        // finalize unlock এর পর হবে।
        engine.lock();
        let _ = engine.commit_upload(&prepared, Ok(4242), 101).unwrap();
        assert_eq!(engine.pending[&job].addresses.len(), 1);
        assert!(engine.index.files.is_empty(), "lock অবস্থায় finalize নয়");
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
        // Cache path এ symlink বসিয়ে আবার ডাকলে victim file
        // এ plaintext যাবে না, আসল cache ই ফিরবে।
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
        // Generation বাড়িয়ে ভুয়া নতুন সাজানো যাবে না।
        let mut tampered = descriptor.clone();
        tampered.generation = 999;
        assert!(!tampered.verify_metadata(&dmk));
        // Used flag উল্টালেও MAC ভাঙবে।
        let mut tampered = descriptor.clone();
        tampered.recovery.entries[0].used = !tampered.recovery.entries[0].used;
        assert!(!tampered.verify_metadata(&dmk));
        // Verifier সরালে verify_dmk সত্য বলবে না।
        let mut tampered = descriptor.clone();
        tampered.verifier = None;
        assert!(!tampered.verify_dmk(&dmk));
        assert!(!tampered.verify_metadata(&dmk));
        // Encode/decode ঘুরে MAC থাকে।
        let decoded = VaultDescriptor::decode(&descriptor.encode()).unwrap();
        assert!(decoded.verify_metadata(&dmk));
    }

    #[test]
    fn journal_duplicate_rename_is_idempotent() {
        let (mut engine, _codes) = setup_engine();
        let folder = engine.create_folder(ROOT_FOLDER_ID, "Docs", 100).unwrap();
        engine.rename_folder(folder, "Papers", 101).unwrap();
        // Lost response এর পর একই record আবার এলে conflict নয়।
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
        // Upload finalize আর সরাসরি snapshot, দুটোতেই বন্যা নয়।
        engine
            .enqueue_upload(folder, "a.bin", b"data", 101)
            .unwrap();
        engine.run_queue(101).unwrap();
        engine.post_snapshot_best_effort(102);
        assert_eq!(snapshot_count(&engine), before);
        // সীমা উঠলে মালিক device আবার snapshot বসায়।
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
        assert_eq!(queued, 1, "subfolder এর file queue তে যাবে");
        engine.run_queue(102).unwrap();
        let file = engine
            .index
            .files
            .values()
            .find(|f| f.name == "a.txt")
            .unwrap();
        // File টা nested subfolder এই, allowed folder এ নয়।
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
        // পরের save ছাড়াই file এ নতুন চাবি: restart এ পুরনো
        // session পুরনো চাবিতে খুলবে না।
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
        // সীমা কমিয়ে পুরনো বাড়তি cache বসানো হলো; শুধু hit
        // চললেও prune হয়ে সেটা যাবে, ব্যবহৃত file টা থাকবে।
        engine.settings.cache_limit_mb = 0;
        let stale = dir.join(format!("{}-r1.bin", "a".repeat(32)));
        std::fs::write(&stale, b"stale").unwrap();
        assert_eq!(engine.download_to_cache(file_id, 201).unwrap(), path);
        // Throttle এর ভিতরে আবার prune নয়, মিনিট পেরোলে হবে।
        assert!(stale.exists());
        assert_eq!(engine.download_to_cache(file_id, 300).unwrap(), path);
        assert!(!stale.exists(), "hit পথে prune হয়নি");
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn older_missing_snapshot_does_not_block_writes() {
        let (mut engine, _codes) = setup_engine();
        engine.post_snapshot_best_effort(1_700_000_000);
        let channel_id = engine.channel.clone().unwrap().id;
        // বাছাই করা snapshot এর চেয়ে পুরনো missing copy
        // (scan budget এ বাদ পড়া): message id ছোট বলে
        // সামনে বসানো, খালি bytes মানেই download ব্যর্থ।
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
            "পুরনো missing snapshot এ লেখা বন্ধ হয়েছে: {:?}",
            engine.last_error
        );
        engine
            .create_folder(ROOT_FOLDER_ID, "StillWritable", 100)
            .unwrap();
    }

    #[test]
    fn session_restore_refreshes_ttl_when_half_spent() {
        let (mut engine, _codes) = setup_engine();
        let dir = std::env::temp_dir().join(format!("td-session-ttl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        engine.save_local_state(&dir).unwrap();
        let channel = engine.channel.clone().unwrap();
        let descriptor = engine.descriptor.clone().unwrap();
        // মেয়াদ প্রায় শেষ এমন session হাতে বানানো।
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
        // Refresh হয়ে নতুন secret, মেয়াদ আবার পুরো TTL এর দিকে।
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
}
