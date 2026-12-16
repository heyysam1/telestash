//! FUSE adapter: Linux আর Mac এর mount মুখ।
//!
//! Linux: kernel এর FUSE, /dev/fuse দিয়ে, fusermount3 থাকলে
//! সাধারণ user mount করতে পারে, না থাকলে root/CAP_SYS_ADMIN।
//! Mac: macFUSE এর FSKit backend (macOS 26+, kernel extension
//! লাগে না), তার আগের macOS এ macFUSE kernel extension পথ,
//! যেটা Apple Silicon এ Reduced Security চায়। বিস্তারিত
//! CROSS-PLATFORM.md তে।
//!
//! এখানে শুধু অনুবাদ: kernel এর ডাক [`Vfs`] এর ডাকে বদলে দেওয়া।
//! নিয়ম সব Vfs এ, যাতে Windows WinFsp adapter এর সাথে আচরণ
//! এক থাকে।

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    AccessFlags, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation,
    INodeNo, LockOwner, MountOption, OpenFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, ReplyXattr, Request, WriteFlags,
};

use crate::ipc::{AppOffBackend, AppState, DriveBackend};
use crate::{ContentStore, Node, NodeKind, Vfs, VfsError, ROOT_INO};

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
        atime: UNIX_EPOCH,
        mtime: UNIX_EPOCH,
        ctime: UNIX_EPOCH,
        crtime: UNIX_EPOCH,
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

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// FUSE filesystem, ভিতরে Mutex এ Vfs। একবারে একটা ডাক
/// চলবে, PLAN.md র single writer নিয়মের সাথে মেলে।
pub struct FuseFs<S: ContentStore + Send> {
    vfs: Mutex<Vfs<S>>,
}

impl<S: ContentStore + Send> FuseFs<S> {
    pub fn new(vfs: Vfs<S>) -> Self {
        Self {
            vfs: Mutex::new(vfs),
        }
    }
}

impl<S: ContentStore + Send + 'static> Filesystem for FuseFs<S> {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let mut vfs = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        match vfs.lookup(u64::from(parent), name) {
            Ok(node) => reply.entry(&TTL, &attr(&node), Generation(0)),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let mut vfs = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        match vfs.getattr(u64::from(ino)) {
            Ok(node) => reply.attr(&TTL, &attr(&node)),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        _mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<fuser::TimeOrNow>,
        _mtime: Option<fuser::TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<fuser::BsdFileFlags>,
        reply: ReplyAttr,
    ) {
        let mut vfs = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(size) = size {
            if let Err(e) = vfs.truncate(u64::from(ino), size) {
                reply.error(errno(e));
                return;
            }
        }
        match vfs.getattr(u64::from(ino)) {
            Ok(node) => reply.attr(&TTL, &attr(&node)),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let mut vfs = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        match vfs.mkdir(u64::from(parent), name) {
            Ok(node) => reply.entry(&TTL, &attr(&node), Generation(0)),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let mut vfs = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        match vfs.unlink(u64::from(parent), name, now_unix()) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let mut vfs = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        match vfs.rmdir(u64::from(parent), name, now_unix()) {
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
        // RENAME_EXCHANGE/WHITEOUT সমর্থন নেই, চুপচাপ সাধারণ
        // rename করে দেওয়া যাবে না। NOREPLACE মানে গন্তব্য
        // থাকলে ব্যর্থ, replace নয়।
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
        let mut vfs = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        match vfs.rename(
            u64::from(parent),
            name,
            u64::from(newparent),
            newname,
            replace,
            now_unix(),
        ) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn open(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        let mut vfs = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        match vfs.getattr(u64::from(ino)) {
            Ok(_) => reply.opened(FileHandle(0), FopenFlags::empty()),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        reply.ok();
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
        let mut vfs = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        match vfs.read(u64::from(ino), offset, size) {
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
        let mut vfs = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        match vfs.write(u64::from(ino), offset, data) {
            Ok(written) => reply.written(written),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let mut vfs = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        match vfs.create_file(u64::from(parent), name) {
            Ok(node) => reply.created(
                &TTL,
                &attr(&node),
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
        let mut vfs = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        let ino = u64::from(ino);
        let entries = match vfs.readdir(ino) {
            Ok(entries) => entries,
            Err(e) => {
                reply.error(errno(e));
                return;
            }
        };
        let parent_ino = vfs
            .lookup(ino, "..")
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

pub fn mount<S: ContentStore + Send + 'static>(
    vfs: Vfs<S>,
    mountpoint: &Path,
) -> std::io::Result<()> {
    fuser::mount(FuseFs::new(vfs), mountpoint, &mount_config())
}

/// চলমান folder mount এর handle। Drop করলে unmount হয়।
pub type FolderMount = fuser::BackgroundSession;

/// আসল app এর backend folder হিসেবে mount করা (Mac/Linux)।
/// Mount ব্যর্থ হলে (macFUSE নেই, extension বন্ধ, folder
/// ব্যস্ত) error সঙ্গে সঙ্গে ফেরত আসে, চুপচাপ ভান নয়।
pub fn spawn_mount_backend<B: DriveBackend + Send + 'static>(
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
pub struct BackendFs<B: DriveBackend + Send> {
    backend: Mutex<B>,
    /// ino থেকে path। Backend এর ino id অনুযায়ী স্থির, staged
    /// নতুন file এর ino flush এর পর বদলাতে পারে বলে path ই
    /// আসল পরিচয়, ino শুধু kernel এর জন্য।
    paths: Mutex<HashMap<u64, String>>,
}

impl<B: DriveBackend + Send> BackendFs<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend: Mutex::new(backend),
            paths: Mutex::new(HashMap::from([(ROOT_INO, "/".to_string())])),
        }
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&mut dyn DriveBackend) -> Result<T, VfsError>,
    ) -> Result<T, VfsError> {
        let mut guard = self.backend.lock().unwrap_or_else(|e| e.into_inner());
        if guard.state() == AppState::Locked {
            let mut off = AppOffBackend { locked: true };
            f(&mut off)
        } else {
            f(&mut *guard)
        }
    }

    fn locked(&self) -> bool {
        self.backend
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state()
            == AppState::Locked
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
            .cloned()
            .ok_or(VfsError::NotFound)
    }

    fn remember(&self, mut node: Node, path: &str) -> Node {
        if node.ino == 0 {
            node.ino = NOTICE_INO;
        }
        if node.ino != ROOT_INO && node.ino != NOTICE_INO {
            self.paths
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(node.ino, path.to_string());
        }
        node
    }

    fn lookup_ino(&self, parent: u64, name: &str) -> Result<Node, VfsError> {
        #[cfg(target_os = "macos")]
        if is_mac_junk(name) {
            return Err(VfsError::NotFound);
        }
        let parent = self.path_of(parent)?;
        let path = match name {
            "." => parent,
            ".." => parent_path(&parent),
            _ => join_path(&parent, name),
        };
        let node = self.with(|b| b.lookup(&path))?;
        Ok(self.remember(node, &path))
    }

    fn getattr_ino(&self, ino: u64) -> Result<Node, VfsError> {
        let path = self.path_of(ino)?;
        let mut node = self.with(|b| b.lookup(&path))?;
        // Kernel যে ino চেয়েছে সেটাই ফেরত: staged file index এ
        // ঢুকলে backend ino বদলায়, মাঝপথে ino বদলে গেলে
        // Finder file হারিয়ে ফেলত।
        node.ino = ino;
        Ok(node)
    }

    fn readdir_ino(&self, ino: u64) -> Result<Vec<Node>, VfsError> {
        let path = self.path_of(ino)?;
        let entries = self.with(|b| b.readdir(&path))?;
        Ok(entries
            .into_iter()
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
                self.remember(node, &child)
            })
            .collect())
    }

    fn create_ino(&self, parent: u64, name: &str, directory: bool) -> Result<Node, VfsError> {
        #[cfg(target_os = "macos")]
        if is_mac_junk(name) {
            return Err(VfsError::ReadOnly);
        }
        let path = join_path(&self.path_of(parent)?, name);
        let node = self.with(|b| b.create(&path, directory))?;
        Ok(self.remember(node, &path))
    }

    fn remove_ino(&self, parent: u64, name: &str, directory: bool) -> Result<(), VfsError> {
        let path = join_path(&self.path_of(parent)?, name);
        self.with(|b| b.remove(&path, directory))?;
        self.paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, p| p != &path);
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
        let to = join_path(&self.path_of(new_parent)?, new_name);
        self.with(|b| b.rename(&from, &to, replace))?;
        // Ino map এ path prefix বদল, folder সরলে ভিতরের সব।
        // গন্তব্যে আগে থাকা file/folder এর ino বাতিল: replace
        // এর পর ওই ino একই path দেখালে পুরনো handle নতুন
        // file পড়ত/মুছত। Source subtree এর entry বাদে
        // গন্তব্য path এর সব entry সরানো হয় আগে।
        let prefix = format!("{from}/");
        let dest_prefix = format!("{to}/");
        let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
        if from != to {
            paths.retain(|_, path| {
                let in_source = *path == from || path.starts_with(&prefix);
                let in_dest = *path == to || path.starts_with(&dest_prefix);
                in_source || !in_dest
            });
        }
        for path in paths.values_mut() {
            if *path == from {
                *path = to.clone();
            } else if let Some(rest) = path.strip_prefix(&prefix) {
                *path = format!("{to}/{rest}");
            }
        }
        Ok(())
    }

    fn read_ino(&self, ino: u64, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        let path = self.path_of(ino)?;
        self.with(|b| b.read(&path, offset, size))
    }

    fn write_ino(&self, ino: u64, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        let path = self.path_of(ino)?;
        self.with(|b| b.write(&path, offset, data))
    }

    fn truncate_ino(&self, ino: u64, size: u64) -> Result<(), VfsError> {
        let path = self.path_of(ino)?;
        self.with(|b| b.truncate(&path, size))
    }

    fn flush_ino(&self, ino: u64) -> Result<(), VfsError> {
        let path = self.path_of(ino)?;
        self.with(|b| b.flush(&path))
    }
}

impl<B: DriveBackend + Send + 'static> Filesystem for BackendFs<B> {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        match self.lookup_ino(u64::from(parent), name) {
            Ok(node) => reply.entry(&TTL, &attr(&node), Generation(0)),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match self.getattr_ino(u64::from(ino)) {
            Ok(node) => reply.attr(&TTL, &attr(&node)),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        _mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<fuser::TimeOrNow>,
        _mtime: Option<fuser::TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<fuser::BsdFileFlags>,
        reply: ReplyAttr,
    ) {
        let ino = u64::from(ino);
        if let Some(size) = size {
            if let Err(e) = self.truncate_ino(ino, size) {
                reply.error(errno(e));
                return;
            }
        }
        match self.getattr_ino(ino) {
            Ok(node) => reply.attr(&TTL, &attr(&node)),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        match self.create_ino(u64::from(parent), name, true) {
            Ok(node) => reply.entry(&TTL, &attr(&node), Generation(0)),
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

    fn open(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        match self.getattr_ino(u64::from(ino)) {
            Ok(_) => reply.opened(FileHandle(0), FopenFlags::empty()),
            Err(e) => reply.error(errno(e)),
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
        match self.flush_ino(u64::from(ino)) {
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
        _mode: u32,
        _umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        match self.create_ino(u64::from(parent), name, false) {
            Ok(node) => reply.created(
                &TTL,
                &attr(&node),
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
            .lookup_ino(ino, "..")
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
        if self.getattr_ino(u64::from(ino)).is_err() {
            reply.error(Errno::ENOENT);
        } else if mask.contains(AccessFlags::W_OK) && self.locked() {
            reply.error(Errno::EROFS);
        } else {
            reply.ok();
        }
    }

    // xattr সংরক্ষণ হয় না: Finder এর quarantine/resource fork
    // channel এ যাবে না। Set সফল বলে দেওয়া হয় যাতে copy
    // আটকে না যায়, get এ নেই বলা হয়। আসল file byte ঠিক থাকে।
    fn setxattr(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _name: &OsStr,
        _value: &[u8],
        _flags: i32,
        _position: u32,
        reply: ReplyEmpty,
    ) {
        reply.ok();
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
        reply.ok();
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
        flushed: Vec<String>,
    }

    impl FakeBackend {
        fn node(&self, path: &str) -> Result<Node, VfsError> {
            if path == "/" || self.dirs.iter().any(|d| d == path) {
                return Ok(Node {
                    ino: if path == "/" { ROOT_INO } else { 10 },
                    kind: NodeKind::Directory,
                    size: 0,
                    name: path.rsplit('/').next().unwrap_or("").to_string(),
                });
            }
            let data = self.files.get(path).ok_or(VfsError::NotFound)?;
            Ok(Node {
                ino: 20 + path.bytes().map(u64::from).sum::<u64>(),
                kind: NodeKind::RegularFile,
                size: data.len() as u64,
                name: path.rsplit('/').next().unwrap_or("").to_string(),
            })
        }
    }

    impl DriveBackend for FakeBackend {
        fn lookup(&mut self, path: &str) -> Result<Node, VfsError> {
            self.node(path)
        }
        fn readdir(&mut self, path: &str) -> Result<Vec<Node>, VfsError> {
            if path != "/" {
                return Err(VfsError::NotFound);
            }
            let mut out = Vec::new();
            for dir in &self.dirs {
                out.push(self.node(dir)?);
            }
            for file in self.files.keys() {
                out.push(self.node(file)?);
            }
            Ok(out)
        }
        fn read(&mut self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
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
            if directory {
                self.dirs.retain(|d| d != path);
                Ok(())
            } else {
                self.files
                    .remove(path)
                    .map(|_| ())
                    .ok_or(VfsError::NotFound)
            }
        }
        fn rename(&mut self, from: &str, to: &str, _replace: bool) -> Result<(), VfsError> {
            let data = self.files.remove(from).ok_or(VfsError::NotFound)?;
            self.files.insert(to.to_string(), data);
            Ok(())
        }
        fn truncate(&mut self, path: &str, size: u64) -> Result<(), VfsError> {
            let buf = self.files.entry(path.to_string()).or_default();
            buf.resize(size as usize, 0);
            Ok(())
        }
        fn flush(&mut self, path: &str) -> Result<(), VfsError> {
            self.flushed.push(path.to_string());
            Ok(())
        }
        fn state(&mut self) -> AppState {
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
        let file = fs.create_ino(ROOT_INO, "note.txt", false).unwrap();
        fs.write_ino(file.ino, 0, b"hello mac").unwrap();
        assert_eq!(fs.read_ino(file.ino, 6, 3).unwrap(), b"mac");
        fs.flush_ino(file.ino).unwrap();
        assert_eq!(
            backend.lock().unwrap().flushed,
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
    fn backend_fs_rename_replace_invalidates_dest_ino() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend);
        let src = fs.create_ino(ROOT_INO, "a.txt", false).unwrap();
        fs.write_ino(src.ino, 0, b"new").unwrap();
        let dst = fs.create_ino(ROOT_INO, "b.txt", false).unwrap();
        fs.write_ino(dst.ino, 0, b"old").unwrap();
        assert_ne!(src.ino, dst.ino);
        fs.rename_ino(ROOT_INO, "a.txt", ROOT_INO, "b.txt", true)
            .unwrap();
        // Source ino নতুন path এ চলবে, dest ino বাতিল।
        assert_eq!(fs.read_ino(src.ino, 0, 3).unwrap(), b"new");
        assert_eq!(fs.getattr_ino(dst.ino), Err(VfsError::NotFound));
        assert_eq!(fs.read_ino(dst.ino, 0, 3), Err(VfsError::NotFound));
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
            fs.create_ino(ROOT_INO, "x.txt", false),
            Err(VfsError::ReadOnly)
        );
        assert_eq!(
            fs.lookup_ino(ROOT_INO, "secret.txt"),
            Err(VfsError::NotFound)
        );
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
