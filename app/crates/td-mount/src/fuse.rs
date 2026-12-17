//! FUSE adapter: Linux আর Mac এর mount মুখ।
//!
//! Linux: kernel এর FUSE, /dev/fuse দিয়ে, fusermount3 থাকলে
//! সাধারণ user mount করতে পারে, না থাকলে root/CAP_SYS_ADMIN।
//! Mac: macFUSE এর FSKit backend, তাই macOS 26 বা পরের
//! version লাগবে; তার আগের macOS সমর্থিত নয়। Kernel
//! extension বা Apple Silicon এ Reduced Security লাগে না।
//!
//! এখানে শুধু অনুবাদ: kernel এর ডাক মূল app এর
//! [`DriveBackend`] এর path-ভিত্তিক ডাকে বদলে দেওয়া, যাতে
//! Windows WinFsp adapter এর সাথে আচরণ এক থাকে।

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    AccessFlags, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation,
    INodeNo, LockOwner, MountOption, OpenAccMode, OpenFlags, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, ReplyXattr,
    Request, TimeOrNow, WriteFlags,
};

use crate::ipc::{AppOffBackend, AppState, DriveBackend};
use crate::{fold_component, Node, NodeKind, VfsError, ROOT_INO};

const TTL: Duration = Duration::from_secs(1);

fn errno(err: VfsError) -> Errno {
    match err {
        VfsError::NotFound => Errno::ENOENT,
        VfsError::NotDirectory => Errno::ENOTDIR,
        VfsError::IsDirectory => Errno::EISDIR,
        VfsError::AlreadyExists => Errno::EEXIST,
        VfsError::InvalidName => Errno::EINVAL,
        VfsError::DirectoryNotEmpty => Errno::ENOTEMPTY,
        VfsError::ReadOnly => Errno::EROFS,
        VfsError::PermissionDenied => Errno::EACCES,
        VfsError::Io => Errno::EIO,
    }
}

/// Mount করা user এর uid/gid, hardcoded নয়। Mac এ প্রথম user
/// সাধারণত 501, Linux এ 1000, দুটোই process থেকেই আসলটা।
fn owner_ids() -> (u32, u32) {
    // SAFETY: getuid/getgid কোনো pointer নেয় না, ব্যর্থও হয় না।
    unsafe { (libc::getuid(), libc::getgid()) }
}

/// Lock অবস্থার notice file এর ino। Backend এর node ino 0,
/// FUSE এ 0 চলবে না, তাই adapter নিজে এই স্থির ino দেয়।
const NOTICE_INO: u64 = u64::MAX - 1;

/// setxattr এ কোন error ফিরবে, None মানে ফেলে দিয়ে সফল।
/// শুধু Finder এর com.apple.* জঞ্জালই ফেলা হয়।
fn xattr_set_errno(name: &OsStr) -> Option<Errno> {
    if name.to_string_lossy().starts_with("com.apple.") {
        None
    } else {
        Some(Errno::ENOTSUP)
    }
}

fn modified_time(node: &Node) -> SystemTime {
    if node.modified_unix > 0 {
        UNIX_EPOCH + Duration::from_secs(node.modified_unix as u64)
    } else {
        UNIX_EPOCH
    }
}

fn attr(node: &Node) -> FileAttr {
    let (kind, perm, nlink) = match node.kind {
        NodeKind::Directory => (FileType::Directory, 0o755, 2),
        NodeKind::RegularFile if node.ino == NOTICE_INO => (FileType::RegularFile, 0o444, 1),
        NodeKind::RegularFile => (FileType::RegularFile, 0o644, 1),
    };
    FileAttr {
        ino: INodeNo(node.ino),
        size: node.size,
        blocks: node.size.div_ceil(512),
        // জানা থাকলে আসল বদলের সময়, অজানা (0) হলে epoch:
        // বানানো "এখন" বসালে প্রতি getattr এ file নতুন দেখাত,
        // backup/sync tool অকারণে আবার copy করত।
        atime: modified_time(node),
        mtime: modified_time(node),
        ctime: modified_time(node),
        crtime: modified_time(node),
        kind,
        perm,
        nlink,
        uid: owner_ids().0,
        gid: owner_ids().1,
        rdev: 0,
        flags: 0,
        blksize: 512,
    }
}

/// Telegram এর কোনো মোট সীমা নেই, কিন্তু Finder statfs এ 0
/// ফাঁকা দেখলে copy শুরুতেই আটকে দেয়। Windows পথের মতোই
/// নামমাত্র 1TB দেখানো হয়, এটা quota নয়।
fn reply_statfs(reply: ReplyStatfs) {
    let blocks = 1024 * 1024 * 1024 * 1024 / 512;
    reply.statfs(blocks, blocks, blocks, 0, 0, 512, 255, 0);
}

fn mount_config() -> Config {
    let mut config = Config::default();
    config.mount_options.extend([
        MountOption::FSName("TeleStash".to_string()),
        MountOption::NoSuid,
        MountOption::NoDev,
    ]);
    // Mac: drive letter নেই, folder ই mount হয়। FSKit backend
    // এ kernel extension লাগে না, Apple Silicon এ Reduced
    // Security ও নয়; প্রথমবার System Settings এ macFUSE এর
    // file system extension চালু করতে হয়। volname Finder এ
    // নামটা দেখায়, noappledouble/noapplexattr Finder এর
    // ._* আর xattr জঞ্জাল channel এ ওঠা আটকায়।
    #[cfg(target_os = "macos")]
    config.mount_options.extend([
        MountOption::CUSTOM("backend=fskit".to_string()),
        MountOption::CUSTOM("volname=Tele Stash".to_string()),
        MountOption::CUSTOM("local".to_string()),
        MountOption::CUSTOM("noappledouble".to_string()),
        MountOption::CUSTOM("noapplexattr".to_string()),
    ]);
    config
}

/// চলমান folder mount এর handle। Drop করলে unmount হয়।
pub type FolderMount = fuser::BackgroundSession;

/// আসল app এর backend folder হিসেবে mount করা (Mac/Linux)।
/// Mount ব্যর্থ হলে (macFUSE নেই, extension বন্ধ, folder
/// ব্যস্ত) error সঙ্গে সঙ্গে ফেরত আসে, চুপচাপ ভান নয়।
pub fn spawn_mount_backend<B: DriveBackend + Send + Sync + 'static>(
    backend: B,
    mountpoint: &Path,
) -> std::io::Result<FolderMount> {
    fuser::spawn_mount(BackendFs::new(backend), mountpoint, &mount_config())
}

/// Finder নিজে বানানো জঞ্জাল file। এগুলো channel এ উঠলে
/// প্রতিটা folder এ আবর্জনা জমত, তাই Mac এ বানানোই আটকানো
/// হয়। Finder .DS_Store বানাতে না পারলে চুপচাপ এগিয়ে যায়।
#[cfg(any(target_os = "macos", test))]
fn is_mac_junk(name: &str) -> bool {
    name.starts_with("._")
        || matches!(
            name.to_ascii_lowercase().as_str(),
            ".ds_store"
                | ".spotlight-v100"
                | ".fseventsd"
                | ".trashes"
                | ".temporaryitems"
                | ".documentrevisions-v100"
                | ".appledouble"
                | ".volumeicon.icns"
        )
}

fn join_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

fn parent_path(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => path[..idx].to_string(),
    }
}

/// Path-ভিত্তিক [`DriveBackend`] (আসল app এর MountBackend) এর
/// FUSE মুখ। Windows এ একই backend pipe দিয়ে T: drive এ যায়,
/// Mac/Linux এ সরাসরি folder mount এ। Lock থাকলে আসল file এর
/// বদলে notice file, Windows app-off রূপের মতোই।
/// ino map এর একটা entry। Kernel lookup count আর খোলা handle
/// দুটোই শূন্য হলেই entry সরে: forget এলেও open file এর
/// flush/release ওই ino দিয়েই আসে, আগেই সরালে সম্পাদনা
/// queue তে যেত না।
struct PathEntry {
    path: String,
    lookups: u64,
    opens: u64,
    /// setattr এ বসানো perm/সময়, এই mount session এর জন্য।
    /// Index এ এই metadata রাখার জায়গা নেই, কিন্তু চুপচাপ
    /// ফেলে সফল বলার বদলে session জুড়ে হুবহু ফেরত দেওয়া
    /// হয়, যাতে copy tool যাচাইয়ে মিল পায়।
    perm: Option<u16>,
    atime: Option<SystemTime>,
    mtime: Option<SystemTime>,
    crtime: Option<SystemTime>,
    /// Unlink/replace এর সময় খোলা থাকায় backing লুকানো
    /// নামে সরানো হয়েছে: আসল নামটা এখানে, শেষ handle
    /// বন্ধ আর forget এলে backing মুছে যায়। POSIX এ খোলা
    /// file unlink হলেও handle দিয়ে পড়া/লেখা চলবে।
    detached_name: Option<String>,
}

const DETACHED_PREFIX: &str = ".telestash-open-";

/// setattr এর অনুরোধ একসাথে।
struct SetAttr {
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    size: Option<u64>,
    atime: Option<TimeOrNow>,
    mtime: Option<TimeOrNow>,
    crtime: Option<SystemTime>,
    chgtime: Option<SystemTime>,
    bkuptime: Option<SystemTime>,
    flags: Option<fuser::BsdFileFlags>,
}

/// Path এর প্রতিটা অংশ backend folding এ, তুলনার জন্য।
fn fold_path(path: &str) -> String {
    path.split('/')
        .map(fold_component)
        .collect::<Vec<_>>()
        .join("/")
}

fn fold_eq(a: &str, b: &str) -> bool {
    fold_path(a) == fold_path(b)
}

/// Path এর শুরুটা (অংশ ধরে, folding মিলিয়ে) `from` হলে
/// সেটা `to` দিয়ে বদলে দেওয়া। Byte prefix দিয়ে নয়:
/// folding এ byte দৈর্ঘ্য বদলায়, কাটলে ভুল হতো।
fn replace_folded_prefix(path: &str, from: &str, to: &str) -> Option<String> {
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let from_parts: Vec<&str> = from.split('/').filter(|part| !part.is_empty()).collect();
    if parts.len() < from_parts.len()
        || !parts
            .iter()
            .zip(from_parts.iter())
            .all(|(a, b)| fold_component(a) == fold_component(b))
    {
        return None;
    }
    let rest = &parts[from_parts.len()..];
    if rest.is_empty() {
        Some(to.to_string())
    } else if to == "/" {
        Some(format!("/{}", rest.join("/")))
    } else {
        Some(format!("{to}/{}", rest.join("/")))
    }
}

fn time_or_now(value: TimeOrNow) -> SystemTime {
    match value {
        TimeOrNow::SpecificTime(time) => time,
        TimeOrNow::Now => SystemTime::now(),
    }
}

/// Readdir এ দেখা কিন্তু kernel কখনো lookup করেনি এমন entry
/// forget ও পায় না, তাই map এর ঊর্ধ্বসীমা: পেরোলে কারো
/// ধরে না রাখা entry ঝরে যায়।
const MAX_PATH_ENTRIES: usize = 8192;

pub struct BackendFs<B: DriveBackend + Send + Sync> {
    // RwLock: পড়া (download সহ) সমান্তরাল, লেখা
    // exclusive। একটা বড় download lookup/readdir/
    // অন্য read আটকে রাখবে না।
    backend: RwLock<B>,
    detached_counter: AtomicU64,
    /// ino থেকে path। Backend এর ino id অনুযায়ী স্থির, staged
    /// নতুন file এর ino flush এর পর বদলাতে পারে বলে path ই
    /// আসল পরিচয়, ino শুধু kernel এর জন্য।
    paths: Mutex<HashMap<u64, PathEntry>>,
}

impl<B: DriveBackend + Send + Sync> BackendFs<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend: RwLock::new(backend),
            detached_counter: AtomicU64::new(0),
            paths: Mutex::new(HashMap::from([(
                ROOT_INO,
                PathEntry {
                    path: "/".to_string(),
                    lookups: 0,
                    opens: 0,
                    perm: None,
                    atime: None,
                    mtime: None,
                    crtime: None,
                    detached_name: None,
                },
            )])),
        }
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&mut dyn DriveBackend) -> Result<T, VfsError>,
    ) -> Result<T, VfsError> {
        let mut guard = self.backend.write().unwrap_or_else(|e| e.into_inner());
        if guard.state() == AppState::Locked {
            let mut off = AppOffBackend { locked: true };
            f(&mut off)
        } else {
            f(&mut *guard)
        }
    }

    /// পড়ার ডাক shared lock এ: download চললেও অন্য
    /// lookup/readdir/read এগোয়। Exclusive lock ফাঁকা
    /// থাকলে আগে prune (finalize হওয়া staged সরানো),
    /// তারপর downgrade করে পড়া; ব্যস্ত থাকলে prune
    /// বাদ, পরের লেখার ডাকে হবে।
    fn with_read<T>(
        &self,
        f: impl FnOnce(&dyn DriveBackend) -> Result<T, VfsError>,
    ) -> Result<T, VfsError> {
        let guard = match self.backend.try_write() {
            Ok(mut write) => {
                if write.state() != AppState::Locked {
                    write.prune();
                }
                {
                    drop(write);
                    self.backend.read().unwrap_or_else(|e| e.into_inner())
                }
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                self.backend.read().unwrap_or_else(|e| e.into_inner())
            }
            Err(std::sync::TryLockError::Poisoned(e)) => {
                drop(e.into_inner());
                self.backend.read().unwrap_or_else(|e| e.into_inner())
            }
        };
        if guard.state() == AppState::Locked {
            let off = AppOffBackend { locked: true };
            f(&off)
        } else {
            f(&*guard)
        }
    }

    fn locked(&self) -> bool {
        self.backend
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .state()
            == AppState::Locked
    }

    /// এই path টা আসলেই খোলা-অবস্থায় unlink/replace হওয়া
    /// file এর লুকানো backing কিনা। শুধু prefix দেখে লুকানো
    /// নয়: user এর নিজের `.telestash-open-notes.txt` জাতীয়
    /// বৈধ নামও ওই prefix এ শুরু হতে পারে, সেটা দেখা যাবে,
    /// বানানো যাবে। Crash এর পর পড়ে থাকা orphan backing ও
    /// তালিকায় দেখা যাবে, user নিজে মুছতে পারবে।
    fn is_tracked_detached(&self, path: &str) -> bool {
        // Backend এর name_key folding দিয়েই তুলনা: শুধু ASCII
        // case মেলালে ſ জাতীয় fold-variant নামে লুকানো
        // backing এ পৌঁছে যাওয়া যেত।
        let folded = fold_path(path);
        self.paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|entry| entry.detached_name.is_some() && fold_path(&entry.path) == folded)
    }

    /// Folder এ লেখা/খোঁজার perm যাচাই: setattr এ বসানো
    /// perm থাকলে সেটাই মানা হয়, access যা বলে কাজও তাই।
    fn check_dir_perm(&self, ino: u64, need: u16) -> Result<(), VfsError> {
        if let Some(perm) = self
            .paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ino)
            .and_then(|entry| entry.perm)
        {
            if perm & need != need {
                return Err(VfsError::PermissionDenied);
            }
        }
        Ok(())
    }

    /// Node এর কার্যকর perm: setattr এ বসানো থাকলে সেটা,
    /// নইলে ধরন অনুযায়ী default।
    fn perm_of(&self, node: &Node) -> u16 {
        if let Some(perm) = self
            .paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&node.ino)
            .and_then(|entry| entry.perm)
        {
            return perm;
        }
        match node.kind {
            NodeKind::Directory => 0o755,
            NodeKind::RegularFile if node.ino == NOTICE_INO => 0o444,
            NodeKind::RegularFile => 0o644,
        }
    }

    /// Kernel কে দেওয়ার attr, session এ বসানো perm/সময়সহ।
    fn attr_for(&self, node: &Node) -> FileAttr {
        let mut out = attr(node);
        out.perm = self.perm_of(node);
        if let Some(entry) = self
            .paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&node.ino)
        {
            if let Some(atime) = entry.atime {
                out.atime = atime;
            }
            if let Some(mtime) = entry.mtime {
                out.mtime = mtime;
            }
            if let Some(crtime) = entry.crtime {
                out.crtime = crtime;
            }
        }
        out
    }

    fn path_of(&self, ino: u64) -> Result<String, VfsError> {
        if ino == ROOT_INO {
            return Ok("/".to_string());
        }
        if ino == NOTICE_INO {
            let off = AppOffBackend { locked: true };
            return Ok(format!("/{}", off.file_name()));
        }
        self.paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ino)
            .map(|entry| entry.path.clone())
            .ok_or(VfsError::NotFound)
    }

    /// `counted` মানে kernel কে entry reply যাচ্ছে (lookup/
    /// create/mkdir), তার lookup count বাড়বে আর forget এ
    /// কমবে। Readdir এর entry counted নয়।
    fn remember(&self, node: Node, path: &str, counted: bool) -> Node {
        self.remember_inner(node, path, counted, true)
    }

    fn remember_inner(
        &self,
        mut node: Node,
        path: &str,
        counted: bool,
        inherit_metadata: bool,
    ) -> Node {
        if node.ino == 0 {
            node.ino = NOTICE_INO;
        }
        if node.ino != ROOT_INO && node.ino != NOTICE_INO {
            let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
            if !paths.contains_key(&node.ino) && paths.len() >= MAX_PATH_ENTRIES {
                paths.retain(|ino, entry| *ino == ROOT_INO || entry.lookups > 0 || entry.opens > 0);
            }
            // একই path এর পুরনো entry (staged ino) তে session
            // metadata থাকলে নতুন ino (upload finalize এর পর
            // index ino) তে স্থানান্তর: নইলে copy তে বসানো
            // perm/mtime finalize এর পর হারিয়ে যেত।
            // Create পথে inheritance নয়: নতুন file পুরনো
            // একই নামের file এর perm/mtime নিয়ে জন্মাবে না।
            // শুধু lookup/readdir (finalize এর পরের ino বদল)
            // এ স্থানান্তর। খোঁজায় metadata যাচাই fold এর
            // আগে, নইলে বড় folder এর প্রতিটা readdir এ
            // সব entry fold হয়ে quadratic হতো।
            let inherited = if !inherit_metadata
                || paths
                    .get(&node.ino)
                    .is_some_and(|e| e.perm.is_some() || e.mtime.is_some())
            {
                None
            } else {
                let folded = fold_path(path);
                paths
                    .iter_mut()
                    .find(|(ino, e)| {
                        **ino != node.ino
                            && e.detached_name.is_none()
                            && (e.perm.is_some()
                                || e.atime.is_some()
                                || e.mtime.is_some()
                                || e.crtime.is_some())
                            && fold_path(&e.path) == folded
                    })
                    .map(|(ino, e)| {
                        (
                            *ino,
                            e.perm.take(),
                            e.atime.take(),
                            e.mtime.take(),
                            e.crtime.take(),
                        )
                    })
            };
            let entry = paths.entry(node.ino).or_insert_with(|| PathEntry {
                path: path.to_string(),
                lookups: 0,
                opens: 0,
                perm: None,
                atime: None,
                mtime: None,
                crtime: None,
                detached_name: None,
            });
            // Detached entry র লুকানো path বাইরের lookup এ
            // বদলাবে না।
            if entry.detached_name.is_none() {
                entry.path = path.to_string();
            }
            let mut source_ino = None;
            if let Some((source, perm, atime, mtime, crtime)) = inherited {
                entry.perm = entry.perm.or(perm);
                entry.atime = entry.atime.or(atime);
                entry.mtime = entry.mtime.or(mtime);
                entry.crtime = entry.crtime.or(crtime);
                source_ino = Some(source);
            }
            if counted {
                entry.lookups += 1;
            }
            let _ = entry;
            // স্থানান্তরের পর source entry zombie হয়ে থাকবে না।
            if let Some(source) = source_ino {
                if paths
                    .get(&source)
                    .is_some_and(|e| e.opens == 0 && e.lookups == 0 && e.detached_name.is_none())
                {
                    paths.remove(&source);
                }
            }
        }
        node
    }

    /// Kernel ino ছেড়ে দিয়েছে। Lookup count কমে, খোলা handle
    /// না থাকলে entry সরে, নইলে stale ino পুরনো path এ
    /// পড়া/লেখা চালিয়ে যেত আর map বাড়তেই থাকত।
    fn forget_ino(&self, ino: u64, nlookup: u64) {
        if ino == ROOT_INO || ino == NOTICE_INO {
            return;
        }
        {
            let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = paths.get_mut(&ino) {
                entry.lookups = entry.lookups.saturating_sub(nlookup);
            }
        }
        self.cleanup_detached(ino);
    }

    /// Detached backing এর শেষ handle আর lookup দুটোই গেলে
    /// আসল remove এখনই: তার আগে খোলা handle পড়া/লেখা
    /// চালিয়ে যাবে।
    fn cleanup_detached(&self, ino: u64) {
        // Lock থাকলে remove AppOff এ গিয়ে হারাত: entry রেখে
        // দেওয়া, unlock এর পর sweep এ মুছবে।
        if self.locked() {
            return;
        }
        let path = {
            let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
            let done = paths.get(&ino).is_some_and(|entry| {
                entry.detached_name.is_some() && entry.opens == 0 && entry.lookups == 0
            });
            if done {
                // Entry এখনই সরানো নয়: remove ব্যর্থ হলে
                // (lock/restriction/network) retry এর হিসাব
                // হারিয়ে detached file orphan হয়ে থাকত।
                paths.get(&ino).map(|entry| entry.path.clone())
            } else {
                // সাধারণ entry: দুটোই শূন্য হলে map থেকে সরবে,
                // তবে session metadata থাকলে থাকবে: staged
                // ino থেকে index ino তে স্থানান্তরের জন্য
                // remember এর ওই entry টা দরকার।
                if paths.get(&ino).is_some_and(|e| {
                    e.opens == 0
                        && e.lookups == 0
                        && e.perm.is_none()
                        && e.atime.is_none()
                        && e.mtime.is_none()
                        && e.crtime.is_none()
                }) {
                    paths.remove(&ino);
                }
                None
            }
        };
        if let Some(path) = path {
            match self.with(|b| b.remove(&path, false)) {
                // আগেই গেছে মানেও কাজ শেষ।
                Ok(()) | Err(VfsError::NotFound) => {
                    let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
                    // মাঝে আবার খোলা হয়ে থাকলে (একই ino
                    // নতুন lookup) entry সরানো নয়।
                    if paths.get(&ino).is_some_and(|entry| {
                        entry.detached_name.is_some()
                            && entry.opens == 0
                            && entry.lookups == 0
                            && entry.path == path
                    }) {
                        paths.remove(&ino);
                    }
                }
                // ব্যর্থ: entry থাকে, পরের sweep/release/
                // forget এ আবার চেষ্টা হবে।
                Err(_) => {}
            }
        }
    }

    fn sweep_detached(&self) {
        if self.locked() {
            return;
        }
        let done: Vec<u64> = self
            .paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, e)| e.detached_name.is_some() && e.opens == 0 && e.lookups == 0)
            .map(|(ino, _)| *ino)
            .collect();
        for ino in done {
            self.cleanup_detached(ino);
        }
    }

    fn detached_path(&self, parent_path: &str, ino: u64) -> String {
        let n = self.detached_counter.fetch_add(1, Ordering::Relaxed);
        join_path(parent_path, &format!("{DETACHED_PREFIX}{ino}-{n}"))
    }

    fn open_ino(&self, ino: u64) {
        if ino == ROOT_INO || ino == NOTICE_INO {
            return;
        }
        if let Some(entry) = self
            .paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&ino)
        {
            entry.opens += 1;
        }
    }

    fn release_ino(&self, ino: u64) {
        if ino == ROOT_INO || ino == NOTICE_INO {
            return;
        }
        {
            let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = paths.get_mut(&ino) {
                entry.opens = entry.opens.saturating_sub(1);
            }
        }
        self.cleanup_detached(ino);
    }

    fn lookup_ino(&self, parent: u64, name: &str) -> Result<Node, VfsError> {
        self.lookup_ino_counted(parent, name, true)
    }

    fn lookup_ino_counted(&self, parent: u64, name: &str, counted: bool) -> Result<Node, VfsError> {
        self.sweep_detached();
        #[cfg(target_os = "macos")]
        if is_mac_junk(name) {
            return Err(VfsError::NotFound);
        }
        if name != "." && name != ".." {
            self.check_dir_perm(parent, 0o100)?;
        }
        let parent = self.path_of(parent)?;
        let path = match name {
            "." => parent,
            ".." => parent_path(&parent),
            _ => join_path(&parent, name),
        };
        // লুকানো backing এর নামে lookup নয়, কিন্তু একই
        // prefix এর বৈধ user file চলবে। "."/".." detached
        // folder এর ভিতর থেকে আসতে পারে, সেগুলো আটকানো নয়।
        if name != "." && name != ".." && self.is_tracked_detached(&path) {
            return Err(VfsError::NotFound);
        }
        let node = self.with_read(|b| b.lookup(&path))?;
        Ok(self.remember(node, &path, counted))
    }

    fn getattr_ino(&self, ino: u64) -> Result<Node, VfsError> {
        let path = self.path_of(ino)?;
        let mut node = self.with_read(|b| b.lookup(&path))?;
        if let Some(name) = self
            .paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ino)
            .and_then(|entry| entry.detached_name.clone())
        {
            node.name = name;
        }
        // Kernel যে ino চেয়েছে সেটাই ফেরত: staged file index এ
        // ঢুকলে backend ino বদলায়, মাঝপথে ino বদলে গেলে
        // Finder file হারিয়ে ফেলত।
        node.ino = ino;
        Ok(node)
    }

    fn readdir_ino(&self, ino: u64) -> Result<Vec<Node>, VfsError> {
        self.sweep_detached();
        let path = self.path_of(ino)?;
        let entries = self.with_read(|b| b.readdir(&path))?;
        let tracked: std::collections::HashSet<String> = self
            .paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|entry| entry.detached_name.is_some())
            .map(|entry| fold_path(&entry.path))
            .collect();
        Ok(entries
            .into_iter()
            // শুধু আসল লুকানো backing লুকানো থাকে, একই
            // prefix এর বৈধ user file নয়।
            .filter(|node| !tracked.contains(&fold_path(&join_path(&path, &node.name))))
            // আগের/অন্য platform থেকে index এ ঢুকে থাকা Mac
            // জঞ্জাল Finder এ দেখানো নয়, lookup ও ENOENT
            // দেয় বলে ghost entry হয়ে থাকত।
            .filter(|node| {
                #[cfg(target_os = "macos")]
                {
                    !is_mac_junk(&node.name)
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = &node.name;
                    true
                }
            })
            .map(|node| {
                let child = join_path(&path, &node.name);
                self.remember(node, &child, false)
            })
            .collect())
    }

    fn create_ino(
        &self,
        parent: u64,
        name: &str,
        directory: bool,
        mode: u32,
    ) -> Result<Node, VfsError> {
        self.check_dir_perm(parent, 0o300)?;
        #[cfg(target_os = "macos")]
        if is_mac_junk(name) {
            return Err(VfsError::ReadOnly);
        }
        let path = join_path(&self.path_of(parent)?, name);
        if self.is_tracked_detached(&path) {
            return Err(VfsError::AlreadyExists);
        }
        let node = self.with(|b| b.create(&path, directory))?;
        let node = self.remember_inner(node, &path, true, false);
        // Create/mkdir এর mode সঙ্গে সঙ্গে কার্যকর: mkdir 700
        // বা create 400 পরে setattr না এলেও ঠিক দেখাবে।
        // Default perm হলে আলাদা করে রাখার দরকার নেই, নইলে
        // প্রতিটা entry metadata ধরে map এ থেকে যেত।
        let perm = (mode & 0o777) as u16;
        let default_perm = if directory { 0o755 } else { 0o644 };
        if let Some(entry) = self
            .paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&node.ino)
        {
            // নতুন file: আগের একই নামের metadata কিছুই
            // থাকবে না, perm শুধু create mode থেকে।
            entry.perm = (perm != default_perm).then_some(perm);
            entry.atime = None;
            entry.mtime = None;
            entry.crtime = None;
        }
        if !directory {
            // Create মানেই খোলা handle ও: forget আগে এলেও
            // release পর্যন্ত entry থাকবে।
            self.open_ino(node.ino);
        }
        Ok(node)
    }

    fn remove_ino(&self, parent: u64, name: &str, directory: bool) -> Result<(), VfsError> {
        self.check_dir_perm(parent, 0o300)?;
        let parent_path = self.path_of(parent)?;
        let path = join_path(&parent_path, name);
        if self.is_tracked_detached(&path) {
            return Err(VfsError::NotFound);
        }
        // খোলা handle থাকলে backing লুকানো নামে সরিয়ে
        // বাঁচিয়ে রাখা: unlink এর পরও handle পড়া/লেখা
        // চলবে, শেষ release+forget এ আসল remove হবে।
        let open_ino = if directory {
            None
        } else {
            self.paths
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .find(|(_, entry)| fold_eq(&entry.path, &path) && entry.opens > 0)
                .map(|(ino, _)| *ino)
        };
        if let Some(ino) = open_ino {
            let hidden = self.detached_path(&parent_path, ino);
            self.with(|b| b.rename(&path, &hidden, false))?;
            let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
            for entry in paths.values_mut() {
                if fold_eq(&entry.path, &path) && entry.opens > 0 {
                    entry.path = hidden.clone();
                    entry.detached_name = Some(name.to_string());
                }
            }
            paths.retain(|_, entry| !fold_eq(&entry.path, &path));
            return Ok(());
        }
        self.with(|b| b.remove(&path, directory))?;
        self.paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, entry| !fold_eq(&entry.path, &path));
        Ok(())
    }

    fn rename_ino(
        &self,
        parent: u64,
        name: &str,
        new_parent: u64,
        new_name: &str,
        replace: bool,
    ) -> Result<(), VfsError> {
        #[cfg(target_os = "macos")]
        if is_mac_junk(new_name) {
            return Err(VfsError::ReadOnly);
        }
        let from = join_path(&self.path_of(parent)?, name);
        let to_parent_path = self.path_of(new_parent)?;
        let to = join_path(&to_parent_path, new_name);
        self.check_dir_perm(parent, 0o300)?;
        self.check_dir_perm(new_parent, 0o300)?;
        if self.is_tracked_detached(&from) {
            return Err(VfsError::NotFound);
        }
        // লুকানো backing এর ওপর rename বসিয়ে সেটা replace
        // করা যাবে না, খোলা handle এর content হারাত।
        if self.is_tracked_detached(&to) {
            return Err(VfsError::AlreadyExists);
        }
        // গন্তব্য খোলা থাকলে আগে লুকানো নামে সরানো: replace
        // এর পরও পুরনো handle পুরনো content ই পড়বে, নতুন
        // file নয়। ব্যর্থ হলে গন্তব্য ফিরিয়ে আনা হয়।
        // শুধু case/fold বদলের rename এ dest আসলে source
        // নিজেই, সরিয়ে রাখা নয়।
        let same_folded = fold_eq(&from, &to);
        let dest_open_ino = if replace && !same_folded {
            self.paths
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .find(|(_, entry)| {
                    replace_folded_prefix(&entry.path, &to, &to).is_some() && entry.opens > 0
                })
                .map(|(ino, _)| *ino)
        } else {
            None
        };
        // Dest সরানোর আগেই যাচাই: নইলে backend এর ধরন/
        // খালি-folder যাচাই এড়িয়ে ভুল rename সফল হতো আর
        // পুরনো dest hidden orphan হয়ে থাকত।
        if dest_open_ino.is_some() {
            let from_node = self.with(|b| b.lookup(&from))?;
            if let Ok(to_node) = self.with(|b| b.lookup(&to)) {
                match (from_node.kind, to_node.kind) {
                    (NodeKind::RegularFile, NodeKind::RegularFile) => {}
                    (NodeKind::Directory, NodeKind::Directory) => {
                        if !self.with(|b| b.readdir(&to))?.is_empty() {
                            return Err(VfsError::DirectoryNotEmpty);
                        }
                    }
                    (NodeKind::Directory, NodeKind::RegularFile) => {
                        return Err(VfsError::NotDirectory);
                    }
                    (NodeKind::RegularFile, NodeKind::Directory) => {
                        return Err(VfsError::IsDirectory);
                    }
                }
            }
        }
        let mut moved_aside: Option<String> = None;
        if let Some(ino) = dest_open_ino {
            let hidden = self.detached_path(&to_parent_path, ino);
            // গন্তব্য আসলেই আছে কিনা backend rename ই বলবে;
            // না থাকলে সাধারণ rename পথেই যাবে।
            match self.with(|b| b.rename(&to, &hidden, false)) {
                Ok(()) => {
                    let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
                    for entry in paths.values_mut() {
                        if entry.opens > 0 {
                            if let Some(moved) = replace_folded_prefix(&entry.path, &to, &hidden) {
                                entry.path = moved;
                                entry.detached_name = Some(new_name.to_string());
                            }
                        }
                    }
                    moved_aside = Some(hidden);
                }
                Err(VfsError::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        if let Err(e) = self.with(|b| b.rename(&from, &to, replace)) {
            if let Some(hidden) = moved_aside {
                let _ = self.with(|b| b.rename(&hidden, &to, false));
                let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
                for entry in paths.values_mut() {
                    if entry.detached_name.is_some() {
                        if let Some(restored) = replace_folded_prefix(&entry.path, &hidden, &to) {
                            entry.path = restored;
                            entry.detached_name = None;
                        }
                    }
                }
            }
            return Err(e);
        }
        // Ino map এ path prefix বদল, folder সরলে ভিতরের সব।
        // গন্তব্যে আগে থাকা file/folder এর ino বাতিল: replace
        // এর পর ওই ino একই path দেখালে পুরনো handle নতুন
        // file পড়ত/মুছত। Source subtree এর entry বাদে
        // গন্তব্য path এর সব entry সরানো হয় আগে।
        let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
        if !same_folded {
            paths.retain(|_, entry| {
                let in_source = replace_folded_prefix(&entry.path, &from, &from).is_some();
                let in_dest = replace_folded_prefix(&entry.path, &to, &to).is_some();
                in_source || !in_dest
            });
        }
        for entry in paths.values_mut() {
            if let Some(moved) = replace_folded_prefix(&entry.path, &from, &to) {
                entry.path = moved;
            }
        }
        Ok(())
    }

    fn read_ino(&self, ino: u64, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        let path = self.path_of(ino)?;
        self.with_read(|b| b.read(&path, offset, size))
    }

    fn write_ino(&self, ino: u64, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        let path = self.path_of(ino)?;
        let written = self.with(|b| b.write(&path, offset, data))?;
        self.touch_mtime(ino);
        Ok(written)
    }

    fn truncate_ino(&self, ino: u64, size: u64) -> Result<(), VfsError> {
        let path = self.path_of(ino)?;
        self.with(|b| b.truncate(&path, size))?;
        self.touch_mtime(ino);
        Ok(())
    }

    /// লেখার পর session mtime এখন: cp -p তে বসানো পুরনো
    /// সময় edit এর পরও দেখালে backup tool একই size এর
    /// বদল বাদ দিয়ে দিত।
    fn touch_mtime(&self, ino: u64) {
        if let Some(entry) = self
            .paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&ino)
        {
            if entry.mtime.is_some() {
                entry.mtime = Some(SystemTime::now());
            }
        }
    }

    /// setattr: বসানো যায় এমন metadata (perm, atime, mtime,
    /// crtime) session এ থাকে আর getattr এ হুবহু ফেরে।
    /// বসানো যায় না এমনটা (অন্য uid/gid, setuid/sticky,
    /// chgtime/bkuptime, BSD flags) চুপচাপ ফেলে সফল বলা
    /// নয়, স্পষ্ট error। Lock অবস্থায় যেকোনো বদল EROFS।
    fn setattr_ino(&self, ino: u64, change: SetAttr) -> Result<Node, Errno> {
        let node = self.getattr_ino(ino).map_err(errno)?;
        let any_change = change.mode.is_some()
            || change.uid.is_some()
            || change.gid.is_some()
            || change.size.is_some()
            || change.atime.is_some()
            || change.mtime.is_some()
            || change.crtime.is_some()
            || change.chgtime.is_some()
            || change.bkuptime.is_some()
            || change.flags.is_some();
        if any_change && self.locked() {
            return Err(Errno::EROFS);
        }
        if change.chgtime.is_some()
            || change.bkuptime.is_some()
            || change.flags.is_some_and(|flags| !flags.is_empty())
        {
            return Err(Errno::ENOTSUP);
        }
        if let Some(mode) = change.mode {
            // setuid/setgid/sticky এই mount এ (NoSuid) অর্থহীন,
            // ফেলে দিয়ে সফল বলা নয়।
            if mode & 0o7000 != 0 {
                return Err(Errno::ENOTSUP);
            }
        }
        let (uid, gid) = owner_ids();
        if change.uid.is_some_and(|value| value != uid)
            || change.gid.is_some_and(|value| value != gid)
        {
            return Err(Errno::EPERM);
        }
        if let Some(size) = change.size {
            // chmod 400 file truncate দিয়েও কাটা যাবে না।
            if self.perm_of(&node) & 0o200 == 0 {
                return Err(Errno::EACCES);
            }
            self.truncate_ino(ino, size).map_err(errno)?;
        }
        {
            let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = paths.get_mut(&ino) {
                if let Some(mode) = change.mode {
                    entry.perm = Some((mode & 0o777) as u16);
                }
                if let Some(atime) = change.atime {
                    entry.atime = Some(time_or_now(atime));
                }
                if let Some(mtime) = change.mtime {
                    entry.mtime = Some(time_or_now(mtime));
                }
                if let Some(crtime) = change.crtime {
                    entry.crtime = Some(crtime);
                }
            }
        }
        let _ = node;
        self.getattr_ino(ino).map_err(errno)
    }

    /// access(2): আসল perm আর lock অবস্থা দিয়ে যাচাই।
    /// আগে শুধু lock এ W_OK আটকাত, exec নয় এমন file এ
    /// X_OK ও সফল বলত।
    fn access_ino(&self, ino: u64, mask: AccessFlags) -> Result<(), Errno> {
        let node = self.getattr_ino(ino).map_err(errno)?;
        let perm = self.perm_of(&node);
        if mask.contains(AccessFlags::R_OK) && perm & 0o400 == 0 {
            return Err(Errno::EACCES);
        }
        if mask.contains(AccessFlags::W_OK) {
            if self.locked() {
                return Err(Errno::EROFS);
            }
            if perm & 0o200 == 0 {
                return Err(Errno::EACCES);
            }
        }
        if mask.contains(AccessFlags::X_OK) && perm & 0o100 == 0 {
            return Err(Errno::EACCES);
        }
        Ok(())
    }

    /// open এর access mode যাচাই: লেখার mode এ lock অবস্থায়
    /// বা perm এ লেখা না থাকলে খোলাই আটকাবে, পরে write এ
    /// গিয়ে অবাক করা নয়। Folder লেখার mode এ খোলা EISDIR।
    fn check_open(&self, ino: u64, flags: OpenFlags) -> Result<Node, Errno> {
        let node = self.getattr_ino(ino).map_err(errno)?;
        let perm = self.perm_of(&node);
        match flags.acc_mode() {
            OpenAccMode::O_RDONLY => {
                if perm & 0o400 == 0 {
                    return Err(Errno::EACCES);
                }
            }
            OpenAccMode::O_WRONLY | OpenAccMode::O_RDWR => {
                if self.locked() {
                    return Err(Errno::EROFS);
                }
                if node.kind == NodeKind::Directory {
                    return Err(Errno::EISDIR);
                }
                if perm & 0o200 == 0 {
                    return Err(Errno::EACCES);
                }
                if flags.acc_mode() == OpenAccMode::O_RDWR && perm & 0o400 == 0 {
                    return Err(Errno::EACCES);
                }
            }
        }
        Ok(node)
    }

    fn flush_ino(&self, ino: u64) -> Result<(), VfsError> {
        // Detached (unlink/replace হওয়া খোলা) file এর লেখা
        // upload হবে না: POSIX এ ওই content হারানোরই কথা,
        // লুকানো নামে channel এ ওঠা নয়।
        let detached = self
            .paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ino)
            .is_some_and(|entry| entry.detached_name.is_some());
        if detached {
            return Ok(());
        }
        let path = self.path_of(ino)?;
        self.with_read(|b| b.flush(&path))
    }
}

impl<B: DriveBackend + Send + Sync + 'static> Filesystem for BackendFs<B> {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        match self.lookup_ino(u64::from(parent), name) {
            Ok(node) => reply.entry(&TTL, &self.attr_for(&node), Generation(0)),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match self.getattr_ino(u64::from(ino)) {
            Ok(node) => reply.attr(&TTL, &self.attr_for(&node)),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        crtime: Option<SystemTime>,
        chgtime: Option<SystemTime>,
        bkuptime: Option<SystemTime>,
        flags: Option<fuser::BsdFileFlags>,
        reply: ReplyAttr,
    ) {
        // ctime kernel নিজে বসায়, user বসাতে পারে না; এলে
        // উপেক্ষা করাই POSIX আচরণ, বাকি সব যাচাই হয়।
        let _ = ctime;
        let change = SetAttr {
            mode,
            uid,
            gid,
            size,
            atime,
            mtime,
            crtime,
            chgtime,
            bkuptime,
            flags,
        };
        match self.setattr_ino(u64::from(ino), change) {
            Ok(node) => reply.attr(&TTL, &self.attr_for(&node)),
            Err(e) => reply.error(e),
        }
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        match self.create_ino(u64::from(parent), name, true, mode) {
            Ok(node) => reply.entry(&TTL, &self.attr_for(&node), Generation(0)),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        match self.remove_ino(u64::from(parent), name, false) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        match self.remove_ino(u64::from(parent), name, true) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: fuser::RenameFlags,
        reply: ReplyEmpty,
    ) {
        #[cfg(not(target_os = "linux"))]
        let _ = flags;
        let (Some(name), Some(newname)) = (name.to_str(), newname.to_str()) else {
            reply.error(Errno::EINVAL);
            return;
        };
        #[cfg(target_os = "linux")]
        if flags
            .intersects(fuser::RenameFlags::RENAME_EXCHANGE | fuser::RenameFlags::RENAME_WHITEOUT)
        {
            reply.error(Errno::EINVAL);
            return;
        }
        let replace = {
            #[cfg(target_os = "linux")]
            {
                !flags.contains(fuser::RenameFlags::RENAME_NOREPLACE)
            }
            #[cfg(not(target_os = "linux"))]
            {
                true
            }
        };
        match self.rename_ino(
            u64::from(parent),
            name,
            u64::from(newparent),
            newname,
            replace,
        ) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn forget(&self, _req: &Request, ino: INodeNo, nlookup: u64) {
        self.forget_ino(u64::from(ino), nlookup);
    }

    fn open(&self, _req: &Request, ino: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        let ino = u64::from(ino);
        match self.check_open(ino, flags) {
            Ok(_) => {
                // O_TRUNC লেখার mode এ খোলার সময়ই file খালি
                // করে, kernel setattr আলাদা করে নাও পাঠাতে পারে।
                if flags.0 & libc::O_TRUNC != 0 && flags.acc_mode() != OpenAccMode::O_RDONLY {
                    if let Err(e) = self.truncate_ino(ino, 0) {
                        reply.error(errno(e));
                        return;
                    }
                }
                self.open_ino(ino);
                reply.opened(FileHandle(0), FopenFlags::empty())
            }
            Err(e) => reply.error(e),
        }
    }

    fn flush(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        // Handle বন্ধ হলেই লেখা upload queue তে যায়, Windows
        // WinFsp flush এর মতোই।
        match self.flush_ino(u64::from(ino)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn release(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        // Flush ছাড়া বন্ধ হওয়া পথেও সম্পাদনা queue তে যাবে।
        // Flush নিজে idempotent, dirty না থাকলে কিছু হয় না।
        let result = self.flush_ino(u64::from(ino));
        self.release_ino(u64::from(ino));
        match result {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn fsync(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        match self.flush_ino(u64::from(ino)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        match self.read_ino(u64::from(ino), offset, size) {
            Ok(data) => reply.data(&data),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        match self.write_ino(u64::from(ino), offset, data) {
            Ok(written) => reply.written(written),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        match self.create_ino(u64::from(parent), name, false, mode) {
            Ok(node) => reply.created(
                &TTL,
                &self.attr_for(&node),
                Generation(0),
                FileHandle(0),
                FopenFlags::empty(),
            ),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let ino = u64::from(ino);
        let entries = match self.readdir_ino(ino) {
            Ok(entries) => entries,
            Err(e) => {
                reply.error(errno(e));
                return;
            }
        };
        // Parent ino backend lookup দিয়ে: path map এ parent
        // entry না থাকলে (শুধু child জানা থাকলে) root বলে
        // ভুল parent দেখাত, ".." ভুল folder এ যেত।
        let parent_ino = self
            .lookup_ino_counted(ino, "..", false)
            .map(|node| node.ino)
            .unwrap_or(ROOT_INO);
        let mut all = vec![
            (ino, FileType::Directory, ".".to_string()),
            (parent_ino, FileType::Directory, "..".to_string()),
        ];
        for node in entries {
            let kind = match node.kind {
                NodeKind::Directory => FileType::Directory,
                NodeKind::RegularFile => FileType::RegularFile,
            };
            all.push((node.ino, kind, node.name));
        }
        for (i, (entry_ino, kind, name)) in all.into_iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(entry_ino), (i + 1) as u64, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        reply_statfs(reply);
    }

    fn access(&self, _req: &Request, ino: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
        match self.access_ino(u64::from(ino), mask) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    // xattr সংরক্ষণ হয় না। Finder এর নিজের com.apple.*
    // জঞ্জাল (quarantine/resource fork) ফেলে দেওয়া হয় যাতে
    // copy আটকে না যায়, ওগুলো channel এ যাওয়ারও নয়। কিন্তু
    // user.* জাতীয় আসল metadata চুপচাপ ফেলে সফল বলা নয়:
    // ENOTSUP পেলে copy tool নিজে সিদ্ধান্ত নেবে, নীরব
    // metadata হারানো হবে না।
    fn setxattr(
        &self,
        _req: &Request,
        _ino: INodeNo,
        name: &OsStr,
        _value: &[u8],
        _flags: i32,
        _position: u32,
        reply: ReplyEmpty,
    ) {
        match xattr_set_errno(name) {
            None => reply.ok(),
            Some(errno) => reply.error(errno),
        }
    }

    fn getxattr(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _name: &OsStr,
        _size: u32,
        reply: ReplyXattr,
    ) {
        reply.error(Errno::NO_XATTR);
    }

    fn listxattr(&self, _req: &Request, _ino: INodeNo, size: u32, reply: ReplyXattr) {
        if size == 0 {
            reply.size(0);
        } else {
            reply.data(&[]);
        }
    }

    fn removexattr(&self, _req: &Request, _ino: INodeNo, _name: &OsStr, reply: ReplyEmpty) {
        // কোনো xattr ই সংরক্ষিত থাকে না, মোছার মতো কিছু নেই
        // বলাটাই সত্যি; সফল বললে ছিল বলে ভুল বোঝা যেত।
        reply.error(Errno::NO_XATTR);
    }
}

#[cfg(test)]
mod backend_tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Default)]
    struct FakeBackend {
        files: HashMap<String, Vec<u8>>,
        dirs: Vec<String>,
        locked: bool,
        fail_remove: bool,
        flushed: Mutex<Vec<String>>,
        inos: Mutex<HashMap<String, u64>>,
        next_ino: AtomicU64,
    }

    impl FakeBackend {
        fn ino_for(&self, path: &str) -> u64 {
            let mut inos = self.inos.lock().unwrap();
            if let Some(ino) = inos.get(path) {
                return *ino;
            }
            let ino = 101 + self.next_ino.fetch_add(1, Ordering::Relaxed);
            inos.insert(path.to_string(), ino);
            ino
        }
        fn node(&self, path: &str) -> Result<Node, VfsError> {
            if path == "/" || self.dirs.iter().any(|d| d == path) {
                return Ok(Node {
                    ino: if path == "/" { ROOT_INO } else { 10 },
                    kind: NodeKind::Directory,
                    size: 0,
                    name: path.rsplit('/').next().unwrap_or("").to_string(),
                    modified_unix: 0,
                });
            }
            let size = self
                .files
                .iter()
                .find(|(key, _)| fold_eq(key, path))
                .map(|(_, data)| data.len() as u64)
                .ok_or(VfsError::NotFound)?;
            let ino = self.ino_for(path);
            Ok(Node {
                ino,
                kind: NodeKind::RegularFile,
                size,
                name: path.rsplit('/').next().unwrap_or("").to_string(),
                modified_unix: 0,
            })
        }
    }

    impl DriveBackend for FakeBackend {
        fn lookup(&self, path: &str) -> Result<Node, VfsError> {
            self.node(path)
        }
        fn readdir(&self, path: &str) -> Result<Vec<Node>, VfsError> {
            if path != "/" {
                return Err(VfsError::NotFound);
            }
            let mut out = Vec::new();
            for dir in self.dirs.clone() {
                out.push(self.node(&dir)?);
            }
            for file in self.files.keys().cloned().collect::<Vec<_>>() {
                out.push(self.node(&file)?);
            }
            Ok(out)
        }
        fn read(&self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
            let data = self.files.get(path).ok_or(VfsError::NotFound)?;
            let start = (offset as usize).min(data.len());
            let end = data.len().min(start + size as usize);
            Ok(data[start..end].to_vec())
        }
        fn write(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
            let buf = self.files.entry(path.to_string()).or_default();
            let end = offset as usize + data.len();
            if buf.len() < end {
                buf.resize(end, 0);
            }
            buf[offset as usize..end].copy_from_slice(data);
            Ok(data.len() as u32)
        }
        fn create(&mut self, path: &str, directory: bool) -> Result<Node, VfsError> {
            if directory {
                self.dirs.push(path.to_string());
            } else {
                self.files.entry(path.to_string()).or_default();
            }
            self.node(path)
        }
        fn remove(&mut self, path: &str, directory: bool) -> Result<(), VfsError> {
            if self.fail_remove {
                return Err(VfsError::Io);
            }
            if directory {
                self.dirs.retain(|d| d != path);
                Ok(())
            } else {
                // আসল backend folding এ নাম মেলায়, fake ও তাই।
                let key = self
                    .files
                    .keys()
                    .find(|key| fold_eq(key, path))
                    .cloned()
                    .ok_or(VfsError::NotFound)?;
                self.inos.lock().unwrap().remove(&key);
                self.files
                    .remove(&key)
                    .map(|_| ())
                    .ok_or(VfsError::NotFound)
            }
        }
        fn rename(&mut self, from: &str, to: &str, _replace: bool) -> Result<(), VfsError> {
            let key = self
                .files
                .keys()
                .find(|key| fold_eq(key, from))
                .cloned()
                .ok_or(VfsError::NotFound)?;
            let data = self.files.remove(&key).ok_or(VfsError::NotFound)?;
            {
                let mut inos = self.inos.lock().unwrap();
                if let Some(ino) = inos.remove(&key) {
                    inos.insert(to.to_string(), ino);
                }
            }
            self.files.insert(to.to_string(), data);
            Ok(())
        }
        fn truncate(&mut self, path: &str, size: u64) -> Result<(), VfsError> {
            let buf = self.files.entry(path.to_string()).or_default();
            buf.resize(size as usize, 0);
            Ok(())
        }
        fn flush(&self, path: &str) -> Result<(), VfsError> {
            self.flushed.lock().unwrap().push(path.to_string());
            Ok(())
        }
        fn state(&self) -> AppState {
            if self.locked {
                AppState::Locked
            } else {
                AppState::Ready
            }
        }
    }

    #[test]
    fn backend_fs_create_write_flush_rename() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend.clone());
        let file = fs.create_ino(ROOT_INO, "note.txt", false, 0o644).unwrap();
        fs.write_ino(file.ino, 0, b"hello mac").unwrap();
        assert_eq!(fs.read_ino(file.ino, 6, 3).unwrap(), b"mac");
        fs.flush_ino(file.ino).unwrap();
        assert_eq!(
            *backend.lock().unwrap().flushed.lock().unwrap(),
            vec!["/note.txt".to_string()]
        );
        fs.rename_ino(ROOT_INO, "note.txt", ROOT_INO, "renamed.txt", true)
            .unwrap();
        // Ino একই, path নতুন: getattr/read নতুন path দিয়েই।
        assert_eq!(fs.getattr_ino(file.ino).unwrap().name, "renamed.txt");
        assert_eq!(fs.read_ino(file.ino, 0, 5).unwrap(), b"hello");
        let listed = fs.readdir_ino(ROOT_INO).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "renamed.txt");
    }

    #[test]
    fn backend_fs_rename_replace_preserves_open_dest_ino() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend);
        let src = fs.create_ino(ROOT_INO, "a.txt", false, 0o644).unwrap();
        fs.write_ino(src.ino, 0, b"new").unwrap();
        let dst = fs.create_ino(ROOT_INO, "b.txt", false, 0o644).unwrap();
        fs.write_ino(dst.ino, 0, b"old").unwrap();
        assert_ne!(src.ino, dst.ino);
        fs.rename_ino(ROOT_INO, "a.txt", ROOT_INO, "b.txt", true)
            .unwrap();
        // Source ino নতুন path এ, খোলা dest handle পুরনো
        // content ই পড়বে (POSIX), নতুন file নয়।
        assert_eq!(fs.read_ino(src.ino, 0, 3).unwrap(), b"new");
        assert_eq!(fs.getattr_ino(dst.ino).unwrap().name, "b.txt");
        assert_eq!(fs.read_ino(dst.ino, 0, 3).unwrap(), b"old");
        // লুকানো backing তালিকায় দেখা যাবে না।
        let listed = fs.readdir_ino(ROOT_INO).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "b.txt");
        // শেষ handle বন্ধ + forget এ backing মুছে যায়।
        fs.release_ino(dst.ino);
        fs.forget_ino(dst.ino, 1);
        assert_eq!(fs.read_ino(dst.ino, 0, 3), Err(VfsError::NotFound));
    }

    #[test]
    fn backend_fs_unlink_preserves_open_handle() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend.clone());
        let file = fs.create_ino(ROOT_INO, "note.txt", false, 0o644).unwrap();
        fs.write_ino(file.ino, 0, b"hello").unwrap();
        fs.remove_ino(ROOT_INO, "note.txt", false).unwrap();
        // নাম গেছে, তালিকায় নেই, কিন্তু খোলা handle চলবে।
        assert_eq!(fs.lookup_ino(ROOT_INO, "note.txt"), Err(VfsError::NotFound));
        assert!(fs.readdir_ino(ROOT_INO).unwrap().is_empty());
        assert_eq!(fs.read_ino(file.ino, 0, 5).unwrap(), b"hello");
        fs.write_ino(file.ino, 0, b"HELLO").unwrap();
        assert_eq!(fs.read_ino(file.ino, 0, 5).unwrap(), b"HELLO");
        // Detached flush upload করে না।
        fs.flush_ino(file.ino).unwrap();
        assert!(backend.lock().unwrap().flushed.lock().unwrap().is_empty());
        // একই নামে নতুন file বানানো যাবে।
        let again = fs.create_ino(ROOT_INO, "note.txt", false, 0o644).unwrap();
        fs.write_ino(again.ino, 0, b"new").unwrap();
        assert_eq!(fs.read_ino(again.ino, 0, 3).unwrap(), b"new");
        assert_eq!(fs.read_ino(file.ino, 0, 5).unwrap(), b"HELLO");
        // শেষ handle বন্ধ + forget এ backing মুছে যায়।
        fs.release_ino(file.ino);
        fs.forget_ino(file.ino, 1);
        assert_eq!(fs.read_ino(file.ino, 0, 5), Err(VfsError::NotFound));
        assert_eq!(fs.read_ino(again.ino, 0, 3).unwrap(), b"new");
    }

    #[test]
    fn detached_cleanup_failure_keeps_retry_record() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend.clone());
        let file = fs.create_ino(ROOT_INO, "note.txt", false, 0o644).unwrap();
        fs.write_ino(file.ino, 0, b"hello").unwrap();
        fs.remove_ino(ROOT_INO, "note.txt", false).unwrap();
        // শেষ handle বন্ধের সময় remove ব্যর্থ: backing ও
        // retry হিসাব দুটোই থাকে, orphan হয় না।
        backend.lock().unwrap().fail_remove = true;
        fs.release_ino(file.ino);
        fs.forget_ino(file.ino, 1);
        assert!(backend
            .lock()
            .unwrap()
            .files
            .keys()
            .any(|path| path.contains(DETACHED_PREFIX)));
        // পরের sweep এ আবার চেষ্টা হয়ে backing মুছে যায়।
        backend.lock().unwrap().fail_remove = false;
        assert_eq!(fs.lookup_ino(ROOT_INO, "note.txt"), Err(VfsError::NotFound));
        assert!(backend.lock().unwrap().files.is_empty());
        assert_eq!(fs.read_ino(file.ino, 0, 5), Err(VfsError::NotFound));
    }

    #[test]
    fn backend_fs_locked_shows_notice_only() {
        let backend = Arc::new(Mutex::new(FakeBackend {
            locked: true,
            ..Default::default()
        }));
        backend
            .lock()
            .unwrap()
            .files
            .insert("/secret.txt".to_string(), b"secret".to_vec());
        let fs = BackendFs::new(backend);
        let listed = fs.readdir_ino(ROOT_INO).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].name.contains("lock"));
        assert_eq!(listed[0].ino, NOTICE_INO);
        let text = fs.read_ino(NOTICE_INO, 0, 4096).unwrap();
        assert!(String::from_utf8_lossy(&text).contains("locked"));
        assert_eq!(
            fs.create_ino(ROOT_INO, "x.txt", false, 0o644),
            Err(VfsError::ReadOnly)
        );
        assert_eq!(
            fs.lookup_ino(ROOT_INO, "secret.txt"),
            Err(VfsError::NotFound)
        );
    }

    #[test]
    fn forget_removes_inode_but_not_while_open() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend);
        let file = fs.create_ino(ROOT_INO, "note.txt", false, 0o644).unwrap();
        fs.write_ino(file.ino, 0, b"hello").unwrap();
        // Create = lookup + open। Forget এলেও open থাকায়
        // entry থাকে, flush/release চলবে।
        fs.forget_ino(file.ino, 1);
        assert_eq!(fs.read_ino(file.ino, 0, 5).unwrap(), b"hello");
        fs.flush_ino(file.ino).unwrap();
        // Release এর পর lookup ও নেই, entry সরে: stale ino
        // দিয়ে আর পড়া যাবে না।
        fs.release_ino(file.ino);
        assert_eq!(fs.read_ino(file.ino, 0, 5), Err(VfsError::NotFound));
        assert_eq!(fs.getattr_ino(file.ino), Err(VfsError::NotFound));
        // আংশিক forget এ entry থাকে, পুরোটা গেলে সরে।
        let again = fs.lookup_ino(ROOT_INO, "note.txt").unwrap();
        assert_eq!(again.ino, file.ino);
        let _ = fs.lookup_ino(ROOT_INO, "note.txt").unwrap();
        fs.forget_ino(file.ino, 1);
        assert!(fs.read_ino(file.ino, 0, 5).is_ok());
        fs.forget_ino(file.ino, 1);
        assert_eq!(fs.read_ino(file.ino, 0, 5), Err(VfsError::NotFound));
        // Root forget এ সরে না।
        fs.forget_ino(ROOT_INO, 99);
        assert!(fs.readdir_ino(ROOT_INO).is_ok());
    }

    #[test]
    fn detached_prefix_user_file_is_visible() {
        // Prefix মিললেই লুকানো নয়: user এর বৈধ নাম বানানো,
        // lookup আর তালিকা, সব চলবে। আসল detached backing
        // তবু লুকানো থাকে (unlink test এ যাচাই আছে)।
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend);
        for name in [".telestash-open-notes.txt", ".telestash-open-123-4"] {
            let file = fs.create_ino(ROOT_INO, name, false, 0o644).unwrap();
            fs.write_ino(file.ino, 0, b"mine").unwrap();
            assert_eq!(fs.lookup_ino(ROOT_INO, name).unwrap().ino, file.ino);
            assert_eq!(fs.read_ino(file.ino, 0, 4).unwrap(), b"mine");
        }
        let listed = fs.readdir_ino(ROOT_INO).unwrap();
        assert_eq!(listed.len(), 2);
        // Rename করেও ওই prefix নামে যাওয়া যাবে।
        fs.rename_ino(
            ROOT_INO,
            ".telestash-open-notes.txt",
            ROOT_INO,
            ".telestash-open-renamed.txt",
            true,
        )
        .unwrap();
        assert!(fs
            .lookup_ino(ROOT_INO, ".telestash-open-renamed.txt")
            .is_ok());
    }

    #[test]
    fn setattr_access_and_open_are_honest() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend);
        let file = fs.create_ino(ROOT_INO, "note.txt", false, 0o644).unwrap();
        fs.write_ino(file.ino, 0, b"hello").unwrap();
        // Default perm 644: পড়া/লেখা চলবে, exec নয়।
        assert!(fs.access_ino(file.ino, AccessFlags::R_OK).is_ok());
        assert!(fs.access_ino(file.ino, AccessFlags::W_OK).is_ok());
        assert_eq!(
            fs.access_ino(file.ino, AccessFlags::X_OK),
            Err(Errno::EACCES)
        );
        // chmod 400 বসালে attr এ ফেরে, লেখা আটকায়।
        let node = fs
            .setattr_ino(
                file.ino,
                SetAttr {
                    mode: Some(0o400),
                    uid: None,
                    gid: None,
                    size: None,
                    atime: None,
                    mtime: Some(TimeOrNow::SpecificTime(
                        UNIX_EPOCH + Duration::from_secs(1_700_000_000),
                    )),
                    crtime: None,
                    chgtime: None,
                    bkuptime: None,
                    flags: None,
                },
            )
            .unwrap();
        let attr = fs.attr_for(&node);
        assert_eq!(attr.perm, 0o400);
        assert_eq!(attr.mtime, UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        assert_eq!(
            fs.access_ino(file.ino, AccessFlags::W_OK),
            Err(Errno::EACCES)
        );
        assert_eq!(
            fs.check_open(file.ino, OpenFlags(libc::O_WRONLY))
                .unwrap_err(),
            Errno::EACCES
        );
        assert!(fs.check_open(file.ino, OpenFlags(libc::O_RDONLY)).is_ok());
        // বসানো যায় না এমন metadata চুপচাপ সফল নয়।
        let unsupported = |change: SetAttr| fs.setattr_ino(file.ino, change).unwrap_err();
        let base = || SetAttr {
            mode: None,
            uid: None,
            gid: None,
            size: None,
            atime: None,
            mtime: None,
            crtime: None,
            chgtime: None,
            bkuptime: None,
            flags: None,
        };
        let mut change = base();
        change.bkuptime = Some(UNIX_EPOCH);
        assert_eq!(unsupported(change), Errno::ENOTSUP);
        let mut change = base();
        change.mode = Some(0o4755);
        assert_eq!(unsupported(change), Errno::ENOTSUP);
        let mut change = base();
        change.uid = Some(owner_ids().0.wrapping_add(1));
        assert_eq!(unsupported(change), Errno::EPERM);
        // নিজের uid/gid বসানো no-op হিসেবে চলবে।
        let mut change = base();
        change.uid = Some(owner_ids().0);
        change.gid = Some(owner_ids().1);
        assert!(fs.setattr_ino(file.ino, change).is_ok());
    }

    #[test]
    fn session_metadata_survives_ino_change_and_write_updates_mtime() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend);
        // Create mode সঙ্গে সঙ্গে কার্যকর।
        let file = fs.create_ino(ROOT_INO, "note.txt", false, 0o640).unwrap();
        assert_eq!(fs.attr_for(&file).perm, 0o640);
        fs.write_ino(file.ino, 0, b"hello").unwrap();
        let old = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        fs.setattr_ino(
            file.ino,
            SetAttr {
                mode: Some(0o600),
                uid: None,
                gid: None,
                size: None,
                atime: None,
                mtime: Some(TimeOrNow::SpecificTime(old)),
                crtime: None,
                chgtime: None,
                bkuptime: None,
                flags: None,
            },
        )
        .unwrap();
        // Upload finalize এর পর index ino আলাদা: একই path এর
        // নতুন ino তে metadata স্থানান্তর হবে।
        let moved = fs.remember(
            Node {
                ino: 999,
                kind: NodeKind::RegularFile,
                size: 5,
                name: "note.txt".to_string(),
                modified_unix: 0,
            },
            "/note.txt",
            true,
        );
        let attr = fs.attr_for(&moved);
        assert_eq!(attr.perm, 0o600);
        assert_eq!(attr.mtime, old);
        // Edit এর পর পুরনো mtime থাকবে না।
        fs.write_ino(999, 0, b"HELLO").unwrap();
        assert!(fs.attr_for(&moved).mtime > old);
        // chmod 400 file setattr truncate দিয়েও কাটা যাবে না।
        fs.setattr_ino(
            999,
            SetAttr {
                mode: Some(0o400),
                uid: None,
                gid: None,
                size: None,
                atime: None,
                mtime: None,
                crtime: None,
                chgtime: None,
                bkuptime: None,
                flags: None,
            },
        )
        .unwrap();
        assert_eq!(
            fs.setattr_ino(
                999,
                SetAttr {
                    mode: None,
                    uid: None,
                    gid: None,
                    size: Some(0),
                    atime: None,
                    mtime: None,
                    crtime: None,
                    chgtime: None,
                    bkuptime: None,
                    flags: None,
                },
            )
            .unwrap_err(),
            Errno::EACCES
        );
    }

    #[test]
    fn detached_fold_variant_and_dir_perm_are_enforced() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend);
        let file = fs.create_ino(ROOT_INO, "note.txt", false, 0o644).unwrap();
        fs.write_ino(file.ino, 0, b"hello").unwrap();
        fs.remove_ino(ROOT_INO, "note.txt", false).unwrap();
        // ſ fold হয়ে s: variant নামেও backing ধরা পড়বে।
        let hidden = format!("/{DETACHED_PREFIX}{}-0", file.ino);
        let variant = hidden.replace("telestash", "tele\u{17f}tash");
        assert!(fs.is_tracked_detached(&variant));
        // Folder perm 500: ভিতরে create আটকাবে।
        let dir = fs.create_ino(ROOT_INO, "folder", true, 0o500).unwrap();
        assert_eq!(fs.attr_for(&dir).perm, 0o500);
        assert_eq!(
            fs.create_ino(dir.ino, "x.txt", false, 0o644),
            Err(VfsError::PermissionDenied)
        );
    }

    #[test]
    fn fold_variant_unlink_detaches_and_create_does_not_inherit() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend);
        // ſ দিয়ে বানানো file s দিয়ে unlink: backend folding
        // এ একই file, খোলা handle detached হয়ে বাঁচবে।
        let file = fs
            .create_ino(ROOT_INO, "\u{17f}ecret.txt", false, 0o644)
            .unwrap();
        fs.write_ino(file.ino, 0, b"hello").unwrap();
        fs.setattr_ino(
            file.ino,
            SetAttr {
                mode: Some(0o400),
                uid: None,
                gid: None,
                size: None,
                atime: None,
                mtime: Some(TimeOrNow::SpecificTime(
                    UNIX_EPOCH + Duration::from_secs(1_600_000_000),
                )),
                crtime: None,
                chgtime: None,
                bkuptime: None,
                flags: None,
            },
        )
        .unwrap();
        fs.remove_ino(ROOT_INO, "secret.txt", false).unwrap();
        assert_eq!(fs.read_ino(file.ino, 0, 5).unwrap(), b"hello");
        assert!(fs.readdir_ino(ROOT_INO).unwrap().is_empty());
        // একই নামে নতুন file: পুরনো perm/mtime পাবে না।
        let fresh = fs.create_ino(ROOT_INO, "secret.txt", false, 0o644).unwrap();
        let attr = fs.attr_for(&fresh);
        assert_eq!(attr.perm, 0o644);
        assert_ne!(attr.mtime, UNIX_EPOCH + Duration::from_secs(1_600_000_000));
        fs.write_ino(fresh.ino, 0, b"new").unwrap();
        assert_eq!(fs.read_ino(file.ino, 0, 5).unwrap(), b"hello");
    }

    #[test]
    fn xattr_only_apple_junk_is_dropped() {
        // Finder জঞ্জাল ফেলে সফল, আসল metadata তে ENOTSUP:
        // চুপচাপ হারানো নয়।
        assert_eq!(xattr_set_errno(OsStr::new("com.apple.quarantine")), None);
        assert_eq!(
            xattr_set_errno(OsStr::new("user.myattr")),
            Some(Errno::ENOTSUP)
        );
        assert_eq!(
            xattr_set_errno(OsStr::new("security.selinux")),
            Some(Errno::ENOTSUP)
        );
    }

    #[test]
    fn modified_time_known_and_unknown() {
        let mut node = Node {
            ino: 2,
            kind: NodeKind::RegularFile,
            size: 0,
            name: "a.txt".into(),
            modified_unix: 1_700_000_000,
        };
        assert_eq!(
            modified_time(&node),
            UNIX_EPOCH + Duration::from_secs(1_700_000_000)
        );
        node.modified_unix = 0;
        assert_eq!(modified_time(&node), UNIX_EPOCH);
    }

    #[test]
    fn mac_junk_names() {
        assert!(is_mac_junk(".DS_Store"));
        assert!(is_mac_junk("._photo.jpg"));
        assert!(is_mac_junk(".Spotlight-V100"));
        assert!(!is_mac_junk("photo.jpg"));
        assert!(!is_mac_junk(".hidden.txt"));
    }
}
