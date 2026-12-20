use std::collections::{HashMap, VecDeque};
use std::ffi::OsStr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    AccessFlags, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation,
    INodeNo, LockOwner, MountOption, OpenAccMode, OpenFlags, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, ReplyXattr,
    Request, TimeOrNow, WriteFlags,
};

use crate::ipc::{AppOffBackend, AppState, DriveBackend};
use crate::{fold_component, volume_capacity, volume_free, Node, NodeKind, VfsError, ROOT_INO};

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

fn owner_ids() -> (u32, u32) {
    unsafe { (libc::getuid(), libc::getgid()) }
}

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
        NodeKind::RegularFile => (FileType::RegularFile, 0o644, 1),
    };
    FileAttr {
        ino: INodeNo(node.ino),
        size: node.size,
        blocks: node.size.div_ceil(512),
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

fn statfs_blocks(used_bytes: u64) -> (u64, u64) {
    (
        volume_capacity(used_bytes) / 512,
        volume_free(used_bytes) / 512,
    )
}

fn reply_statfs(reply: ReplyStatfs, used_bytes: u64) {
    let (blocks, free_blocks) = statfs_blocks(used_bytes);
    reply.statfs(blocks, free_blocks, free_blocks, 0, 0, 512, 255, 0);
}

fn mount_config() -> Config {
    let mut config = Config::default();
    config.mount_options.extend([
        MountOption::FSName("TeleStash".to_string()),
        MountOption::NoSuid,
        MountOption::NoDev,
    ]);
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

pub type FolderMount = fuser::BackgroundSession;

pub fn spawn_mount_backend<B: DriveBackend + Send + Sync + 'static>(
    backend: B,
    mountpoint: &Path,
) -> std::io::Result<FolderMount> {
    fuser::spawn_mount(BackendFs::new(backend), mountpoint, &mount_config())
}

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

struct PathEntry {
    path: String,
    lookups: u64,
    opens: u64,
    perm: Option<u16>,
    atime: Option<SystemTime>,
    mtime: Option<SystemTime>,
    crtime: Option<SystemTime>,
    detached_name: Option<String>,
}

const DETACHED_PREFIX: &str = ".telestash-open-";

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

fn fold_path(path: &str) -> String {
    path.split('/')
        .map(fold_component)
        .collect::<Vec<_>>()
        .join("/")
}

fn fold_eq(a: &str, b: &str) -> bool {
    fold_path(a) == fold_path(b)
}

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

const MAX_PATH_ENTRIES: usize = 8192;

/// One directory listing row: inode, kind, name ("." and ".."
/// included). Captured at opendir so paging by offset stays
/// stable while the directory mutates underneath.
type DirEntry = (u64, FileType, String);

const MAX_DIR_SNAPSHOTS: usize = 64;

/// Open-directory snapshots keyed by file handle. Bounded:
/// inserting past the cap evicts the oldest snapshot, whose
/// handle then falls back to a live listing.
#[derive(Default)]
struct DirSnapshots {
    next_fh: u64,
    order: VecDeque<u64>,
    map: HashMap<u64, (u64, Arc<Vec<DirEntry>>)>,
}

impl DirSnapshots {
    fn insert(&mut self, ino: u64, entries: Vec<DirEntry>) -> u64 {
        while self.map.len() >= MAX_DIR_SNAPSHOTS {
            match self.order.pop_front() {
                Some(oldest) => {
                    self.map.remove(&oldest);
                }
                None => break,
            }
        }
        let fh = loop {
            self.next_fh = self.next_fh.wrapping_add(1);
            if self.next_fh != 0 && !self.map.contains_key(&self.next_fh) {
                break self.next_fh;
            }
        };
        self.order.push_back(fh);
        self.map.insert(fh, (ino, Arc::new(entries)));
        fh
    }

    fn get(&self, fh: u64, ino: u64) -> Option<Arc<Vec<DirEntry>>> {
        match self.map.get(&fh) {
            Some((snap_ino, entries)) if *snap_ino == ino => Some(entries.clone()),
            _ => None,
        }
    }

    fn remove(&mut self, fh: u64) {
        self.map.remove(&fh);
        self.order.retain(|&queued| queued != fh);
    }
}

pub struct BackendFs<B: DriveBackend + Send + Sync> {
    backend: RwLock<B>,
    detached_counter: AtomicU64,
    paths: Mutex<HashMap<u64, PathEntry>>,
    dir_snapshots: Mutex<DirSnapshots>,
    /// Serializes path resolution against rename/remove:
    /// the path snapshot before a backend call and the
    /// tracked-path update after a rename must not race,
    /// or a flush that snapshotted the old path while a
    /// rename was in flight flushes a name that no longer
    /// holds the staged file and reports success without
    /// queueing it. Rename/remove take the write side;
    /// operations that resolve an inode to a path and act
    /// on it take the read side for the whole
    /// resolve-and-act sequence. Backend calls themselves
    /// run concurrently (the backend synchronizes
    /// internally); only prune still takes the backend
    /// RwLock write side, opportunistically.
    path_serial: RwLock<()>,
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
            dir_snapshots: Mutex::new(DirSnapshots::default()),
            path_serial: RwLock::new(()),
        }
    }

    fn path_read(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        self.path_serial.read().unwrap_or_else(|e| e.into_inner())
    }

    fn path_write(&self) -> std::sync::RwLockWriteGuard<'_, ()> {
        self.path_serial.write().unwrap_or_else(|e| e.into_inner())
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&dyn DriveBackend) -> Result<T, VfsError>,
    ) -> Result<T, VfsError> {
        // Read lock even for writes: the backend
        // synchronizes internally, so a long staging
        // download in one write no longer stalls every
        // lookup/read behind the RwLock write side.
        // Path-level exclusion is path_serial's job.
        let guard = self.backend.read().unwrap_or_else(|e| e.into_inner());
        if guard.state() == AppState::Locked {
            let off = AppOffBackend { locked: true };
            f(&off)
        } else {
            f(&*guard)
        }
    }

    fn with_read<T>(
        &self,
        f: impl FnOnce(&dyn DriveBackend) -> Result<T, VfsError>,
    ) -> Result<T, VfsError> {
        let guard = match self.backend.try_write() {
            Ok(write) => {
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

    fn is_tracked_detached(&self, path: &str) -> bool {
        let folded = fold_path(path);
        self.paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|entry| entry.detached_name.is_some() && fold_path(&entry.path) == folded)
    }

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
            NodeKind::RegularFile => 0o644,
        }
    }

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
        self.paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ino)
            .map(|entry| entry.path.clone())
            .ok_or(VfsError::NotFound)
    }

    fn remember(&self, node: Node, path: &str, counted: bool) -> Node {
        self.remember_inner(node, path, counted, true, None)
    }

    fn remember_inner(
        &self,
        node: Node,
        path: &str,
        counted: bool,
        inherit_metadata: bool,
        // Prebuilt folded-path -> ino index of entries
        // carrying inheritable metadata, for batch callers
        // (readdir): scanning every tracked path, folding
        // each, for every listed entry made a big folder
        // listing quadratic.
        inherit_index: Option<&mut HashMap<String, u64>>,
    ) -> Node {
        if node.ino != ROOT_INO {
            let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
            if !paths.contains_key(&node.ino) && paths.len() >= MAX_PATH_ENTRIES {
                paths.retain(|ino, entry| *ino == ROOT_INO || entry.lookups > 0 || entry.opens > 0);
            }
            let inherited = if !inherit_metadata
                || paths
                    .get(&node.ino)
                    .is_some_and(|e| e.perm.is_some() || e.mtime.is_some())
            {
                None
            } else if let Some(index) = inherit_index {
                index
                    .remove(&fold_path(path))
                    .filter(|source| *source != node.ino)
                    .and_then(|source| {
                        paths.get_mut(&source).map(|e| {
                            (
                                source,
                                e.perm.take(),
                                e.atime.take(),
                                e.mtime.take(),
                                e.crtime.take(),
                            )
                        })
                    })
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

    fn forget_ino(&self, ino: u64, nlookup: u64) {
        if ino == ROOT_INO {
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

    fn cleanup_detached(&self, ino: u64) {
        if self.locked() {
            return;
        }
        let path = {
            let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
            let done = paths.get(&ino).is_some_and(|entry| {
                entry.detached_name.is_some() && entry.opens == 0 && entry.lookups == 0
            });
            if done {
                paths.get(&ino).map(|entry| entry.path.clone())
            } else {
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
                Ok(()) | Err(VfsError::NotFound) => {
                    let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
                    if paths.get(&ino).is_some_and(|entry| {
                        entry.detached_name.is_some()
                            && entry.opens == 0
                            && entry.lookups == 0
                            && entry.path == path
                    }) {
                        paths.remove(&ino);
                    }
                }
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
        if ino == ROOT_INO {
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
        if ino == ROOT_INO {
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
        let _serial = self.path_read();
        self.lookup_ino_inner(parent, name, counted)
    }

    fn lookup_ino_inner(&self, parent: u64, name: &str, counted: bool) -> Result<Node, VfsError> {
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
        if name != "." && name != ".." && self.is_tracked_detached(&path) {
            return Err(VfsError::NotFound);
        }
        let node = self.with_read(|b| b.lookup(&path))?;
        Ok(self.remember(node, &path, counted))
    }

    fn getattr_ino(&self, ino: u64) -> Result<Node, VfsError> {
        let _serial = self.path_read();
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
        node.ino = ino;
        Ok(node)
    }

    fn readdir_ino(&self, ino: u64) -> Result<Vec<Node>, VfsError> {
        let _serial = self.path_read();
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
        let entries: Vec<Node> = entries
            .into_iter()
            .filter(|node| !tracked.contains(&fold_path(&join_path(&path, &node.name))))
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
            .collect::<Vec<_>>();
        let mut inherit_index: HashMap<String, u64> = self
            .paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, e)| {
                e.detached_name.is_none()
                    && (e.perm.is_some()
                        || e.atime.is_some()
                        || e.mtime.is_some()
                        || e.crtime.is_some())
            })
            .map(|(ino, e)| (fold_path(&e.path), *ino))
            .collect();
        Ok(entries
            .into_iter()
            .map(|node| {
                let child = join_path(&path, &node.name);
                self.remember_inner(node, &child, false, true, Some(&mut inherit_index))
            })
            .collect())
    }

    /// Full listing rows for a directory, "." and ".." first.
    /// Goes through readdir_ino, so locked state at capture
    /// time applies (empty root, error elsewhere).
    fn dir_listing(&self, ino: u64) -> Result<Vec<DirEntry>, VfsError> {
        let entries = self.readdir_ino(ino)?;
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
        Ok(all)
    }

    fn opendir_ino(&self, ino: u64) -> Result<u64, VfsError> {
        let listing = self.dir_listing(ino)?;
        Ok(self
            .dir_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(ino, listing))
    }

    fn releasedir_fh(&self, fh: u64) {
        self.dir_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(fh);
    }

    /// Rows to serve for one readdir call: the opendir snapshot
    /// when the handle is known, else a live listing (clients
    /// that skip opendir). While locked the live path always
    /// wins, so a pre-lock snapshot cannot keep leaking names
    /// after the app locks. A continuation page (offset > 0)
    /// whose snapshot was evicted or released must not fall
    /// back to a live listing: the offset cookie indexes the
    /// snapshot, so applying it to a changed live listing
    /// silently skips entries. Fail the page instead; the
    /// caller can reopen the directory and start over.
    fn readdir_entries(
        &self,
        ino: u64,
        fh: u64,
        offset: u64,
    ) -> Result<Arc<Vec<DirEntry>>, VfsError> {
        if fh != 0 && !self.locked() {
            if let Some(snapshot) = self
                .dir_snapshots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(fh, ino)
            {
                // Re-check after fetching the snapshot: a lock
                // that landed while it was being fetched must
                // not let this page serve the pre-lock names.
                // Fall through to the live listing, which is
                // empty/error while locked.
                if !self.locked() {
                    return Ok(snapshot);
                }
            } else if offset > 0 {
                return Err(VfsError::Io);
            }
        }
        Ok(Arc::new(self.dir_listing(ino)?))
    }

    fn create_ino(
        &self,
        parent: u64,
        name: &str,
        directory: bool,
        mode: u32,
    ) -> Result<Node, VfsError> {
        let _serial = self.path_read();
        if self.locked() {
            return Err(VfsError::ReadOnly);
        }
        self.check_dir_perm(parent, 0o300)?;
        #[cfg(target_os = "macos")]
        if is_mac_junk(name) {
            return Err(VfsError::ReadOnly);
        }
        if self.lookup_ino_inner(parent, name, false).is_ok() {
            return Err(VfsError::AlreadyExists);
        }
        let path = join_path(&self.path_of(parent)?, name);
        if self.is_tracked_detached(&path) {
            return Err(VfsError::AlreadyExists);
        }
        let node = self.with(|b| b.create(&path, directory))?;
        let node = self.remember_inner(node, &path, true, false, None);
        let perm = (mode & 0o777) as u16;
        let default_perm = if directory { 0o755 } else { 0o644 };
        if let Some(entry) = self
            .paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&node.ino)
        {
            entry.perm = (perm != default_perm).then_some(perm);
            entry.atime = None;
            entry.mtime = None;
            entry.crtime = None;
        }
        if !directory {
            self.open_ino(node.ino);
        }
        Ok(node)
    }

    fn create_file_ino(
        &self,
        parent: u64,
        name: &str,
        mode: u32,
        flags: i32,
    ) -> Result<Node, VfsError> {
        match self.lookup_ino_counted(parent, name, false) {
            Ok(node) => {
                let path = join_path(&self.path_of(parent)?, name);
                if node.kind == NodeKind::Directory {
                    return Err(VfsError::IsDirectory);
                }
                if flags & libc::O_EXCL != 0 {
                    return Err(VfsError::AlreadyExists);
                }
                if flags & libc::O_NOFOLLOW != 0 {
                    return Err(VfsError::Io);
                }
                self.check_open(node.ino, OpenFlags(flags))
                    .map_err(|e| match e {
                        Errno::EACCES => VfsError::PermissionDenied,
                        Errno::EROFS => VfsError::ReadOnly,
                        Errno::EISDIR => VfsError::IsDirectory,
                        _ => VfsError::Io,
                    })?;
                if flags & libc::O_TRUNC != 0 {
                    if self.perm_of(&node) & 0o200 == 0 {
                        return Err(VfsError::PermissionDenied);
                    }
                    self.truncate_ino(node.ino, 0)?;
                }
                // A successful create replies with an entry,
                // so the kernel holds a lookup reference it
                // will later forget, exactly as for a fresh
                // create or a plain lookup. Count it here,
                // once every failure path is past: counting
                // the probe lookup above would leak a
                // reference on the excl/nofollow/perm/truncate
                // errors, and not counting at all let forget
                // drain the count to zero (dropping the
                // tracked path) while the kernel still held
                // the inode.
                let node = self.remember(node, &path, true);
                self.open_ino(node.ino);
                let mut node = node;
                if flags & libc::O_TRUNC != 0 {
                    node.size = 0;
                }
                Ok(node)
            }
            Err(VfsError::NotFound) => self.create_ino(parent, name, false, mode),
            Err(e) => Err(e),
        }
    }

    fn remove_ino(&self, parent: u64, name: &str, directory: bool) -> Result<(), VfsError> {
        let _serial = self.path_write();
        if self.locked() {
            return Err(VfsError::ReadOnly);
        }
        self.check_dir_perm(parent, 0o300)?;
        let parent_path = self.path_of(parent)?;
        let path = join_path(&parent_path, name);
        if self.is_tracked_detached(&path) {
            return Err(VfsError::NotFound);
        }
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
        let _serial = self.path_write();
        if self.locked() {
            return Err(VfsError::ReadOnly);
        }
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
        if self.is_tracked_detached(&to) {
            return Err(VfsError::AlreadyExists);
        }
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
        let mut moved_inos: Vec<u64> = Vec::new();
        if let Some(ino) = dest_open_ino {
            let hidden = self.detached_path(&to_parent_path, ino);
            match self.with(|b| b.rename(&to, &hidden, false)) {
                Ok(()) => {
                    let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
                    for (ino, entry) in paths.iter_mut() {
                        if entry.opens > 0 {
                            if let Some(moved) = replace_folded_prefix(&entry.path, &to, &hidden) {
                                entry.path = moved;
                                entry.detached_name = Some(new_name.to_string());
                                moved_inos.push(*ino);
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
                // Only point the tracked paths back if the backend
                // rollback actually happened; otherwise they must
                // keep naming the hidden location where the file
                // really is. Only entries moved by this rename are
                // restored, never pre-existing detached entries.
                if self.with(|b| b.rename(&hidden, &to, false)).is_ok() {
                    let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
                    for ino in &moved_inos {
                        if let Some(entry) = paths.get_mut(ino) {
                            if let Some(restored) = replace_folded_prefix(&entry.path, &hidden, &to)
                            {
                                entry.path = restored;
                                entry.detached_name = None;
                            }
                        }
                    }
                }
            }
            return Err(e);
        }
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
        let _serial = self.path_read();
        let path = self.path_of(ino)?;
        self.with_read(|b| b.read(&path, offset, size))
    }

    fn write_ino(&self, ino: u64, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        let _serial = self.path_read();
        if offset.checked_add(data.len() as u64).is_none() || data.len() > u32::MAX as usize {
            return Err(VfsError::Io);
        }
        if self.locked() {
            return Err(VfsError::ReadOnly);
        }
        let path = self.path_of(ino)?;
        let written = self.with(|b| b.write(&path, offset, data))?;
        self.touch_mtime(ino);
        Ok(written)
    }

    fn truncate_ino(&self, ino: u64, size: u64) -> Result<(), VfsError> {
        let _serial = self.path_read();
        if self.locked() {
            return Err(VfsError::ReadOnly);
        }
        let path = self.path_of(ino)?;
        self.with(|b| b.truncate(&path, size))?;
        self.touch_mtime(ino);
        Ok(())
    }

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
        let _serial = self.path_read();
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
        flags: i32,
        reply: ReplyCreate,
    ) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        match self.create_file_ino(u64::from(parent), name, mode, flags) {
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

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        match self.opendir_ino(u64::from(ino)) {
            Ok(fh) => reply.opened(FileHandle(fh), FopenFlags::empty()),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let entries = match self.readdir_entries(u64::from(ino), u64::from(fh), offset) {
            Ok(entries) => entries,
            Err(e) => {
                reply.error(errno(e));
                return;
            }
        };
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        for (i, (entry_ino, kind, name)) in entries.iter().enumerate().skip(start) {
            if reply.add(INodeNo(*entry_ino), (i + 1) as u64, *kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn releasedir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        self.releasedir_fh(u64::from(fh));
        reply.ok();
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        // Locked reports used 0 (MountBackend and AppOff both
        // do), so capacity/free fall back to the 1 TiB floor.
        let used = self
            .backend
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .used_bytes();
        reply_statfs(reply, used);
    }

    fn access(&self, _req: &Request, ino: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
        match self.access_ino(u64::from(ino), mask) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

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
        reply.error(Errno::NO_XATTR);
    }
}

#[cfg(test)]
mod backend_tests {
    use super::*;

    #[derive(Default)]
    struct RenameGate {
        started: Mutex<bool>,
        released: (Mutex<bool>, std::sync::Condvar),
    }

    impl RenameGate {
        fn wait_inside_rename(&self) {
            *self.started.lock().unwrap() = true;
            let (lock, cvar) = &self.released;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cvar.wait(released).unwrap();
            }
        }
        fn release(&self) {
            let (lock, cvar) = &self.released;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
    }

    #[derive(Default)]
    struct FakeBackend {
        files: Mutex<HashMap<String, Vec<u8>>>,
        dirs: Mutex<Vec<String>>,
        locked: std::sync::atomic::AtomicBool,
        fail_remove: std::sync::atomic::AtomicBool,
        flushed: Mutex<Vec<String>>,
        inos: Mutex<HashMap<String, u64>>,
        next_ino: AtomicU64,
        rename_gate: Option<Arc<RenameGate>>,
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
            if path == "/" || self.dirs.lock().unwrap().iter().any(|d| d == path) {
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
                .lock()
                .unwrap()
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
            // Bind first: a lock guard temporary in the
            // for-loop head lives for the whole loop and
            // node() would deadlock re-locking it.
            let dirs = self.dirs.lock().unwrap().clone();
            for dir in dirs {
                out.push(self.node(&dir)?);
            }
            let files: Vec<String> = self.files.lock().unwrap().keys().cloned().collect();
            for file in files {
                out.push(self.node(&file)?);
            }
            Ok(out)
        }
        fn read(&self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
            let files = self.files.lock().unwrap();
            let data = files.get(path).ok_or(VfsError::NotFound)?;
            let start = (offset as usize).min(data.len());
            let end = data.len().min(start + size as usize);
            Ok(data[start..end].to_vec())
        }
        fn write(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
            let mut files = self.files.lock().unwrap();
            let buf = files.entry(path.to_string()).or_default();
            let end = offset as usize + data.len();
            if buf.len() < end {
                buf.resize(end, 0);
            }
            buf[offset as usize..end].copy_from_slice(data);
            Ok(data.len() as u32)
        }
        fn create(&self, path: &str, directory: bool) -> Result<Node, VfsError> {
            if directory {
                self.dirs.lock().unwrap().push(path.to_string());
            } else {
                self.files
                    .lock()
                    .unwrap()
                    .entry(path.to_string())
                    .or_default();
            }
            self.node(path)
        }
        fn remove(&self, path: &str, directory: bool) -> Result<(), VfsError> {
            if self.fail_remove.load(Ordering::Relaxed) {
                return Err(VfsError::Io);
            }
            if directory {
                self.dirs.lock().unwrap().retain(|d| d != path);
                Ok(())
            } else {
                let mut files = self.files.lock().unwrap();
                let key = files
                    .keys()
                    .find(|key| fold_eq(key, path))
                    .cloned()
                    .ok_or(VfsError::NotFound)?;
                self.inos.lock().unwrap().remove(&key);
                files.remove(&key).map(|_| ()).ok_or(VfsError::NotFound)
            }
        }
        fn rename(&self, from: &str, to: &str, _replace: bool) -> Result<(), VfsError> {
            if let Some(gate) = self.rename_gate.clone() {
                gate.wait_inside_rename();
            }
            let mut files = self.files.lock().unwrap();
            let key = files
                .keys()
                .find(|key| fold_eq(key, from))
                .cloned()
                .ok_or(VfsError::NotFound)?;
            let data = files.remove(&key).ok_or(VfsError::NotFound)?;
            {
                let mut inos = self.inos.lock().unwrap();
                if let Some(ino) = inos.remove(&key) {
                    inos.insert(to.to_string(), ino);
                }
            }
            files.insert(to.to_string(), data);
            Ok(())
        }
        fn truncate(&self, path: &str, size: u64) -> Result<(), VfsError> {
            let mut files = self.files.lock().unwrap();
            let buf = files.entry(path.to_string()).or_default();
            buf.resize(size as usize, 0);
            Ok(())
        }
        fn flush(&self, path: &str) -> Result<(), VfsError> {
            self.flushed.lock().unwrap().push(path.to_string());
            Ok(())
        }
        fn state(&self) -> AppState {
            if self.locked.load(Ordering::Relaxed) {
                AppState::Locked
            } else {
                AppState::Ready
            }
        }
    }

    #[test]
    fn statfs_blocks_reflect_used_and_headroom() {
        let tib_blocks = crate::VOLUME_MIN_CAPACITY / 512;
        assert_eq!(statfs_blocks(0), (tib_blocks, tib_blocks));
        let used = 2 * crate::VOLUME_MIN_CAPACITY;
        let (blocks, free) = statfs_blocks(used);
        assert_eq!(blocks, (used + crate::VOLUME_HEADROOM) / 512);
        assert_eq!(free, crate::VOLUME_HEADROOM / 512);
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
        assert_eq!(fs.getattr_ino(file.ino).unwrap().name, "renamed.txt");
        assert_eq!(fs.read_ino(file.ino, 0, 5).unwrap(), b"hello");
        let listed = fs.readdir_ino(ROOT_INO).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "renamed.txt");
    }

    #[test]
    fn flush_racing_rename_flushes_the_new_path() {
        let gate = Arc::new(RenameGate::default());
        let backend = Arc::new(Mutex::new(FakeBackend {
            rename_gate: Some(gate.clone()),
            ..FakeBackend::default()
        }));
        let fs = Arc::new(BackendFs::new(backend.clone()));
        let file = fs.create_ino(ROOT_INO, "note.txt", false, 0o644).unwrap();
        fs.write_ino(file.ino, 0, b"hello").unwrap();
        let renaming = {
            let fs = fs.clone();
            std::thread::spawn(move || {
                fs.rename_ino(ROOT_INO, "note.txt", ROOT_INO, "renamed.txt", true)
            })
        };
        for _ in 0..3000 {
            if *gate.started.lock().unwrap() {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            *gate.started.lock().unwrap(),
            "rename never reached backend"
        );
        let (tx, rx) = std::sync::mpsc::channel();
        let flushing = {
            let fs = fs.clone();
            let ino = file.ino;
            std::thread::spawn(move || {
                let _ = tx.send(fs.flush_ino(ino));
            })
        };
        assert!(
            rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "flush finished while rename was in flight"
        );
        gate.release();
        renaming.join().unwrap().unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)).unwrap(), Ok(()));
        flushing.join().unwrap();
        // The flush must queue the staged file under its new
        // name, not report success against the old path.
        assert_eq!(
            *backend.lock().unwrap().flushed.lock().unwrap(),
            vec!["/renamed.txt".to_string()]
        );
    }

    #[test]
    fn create_existing_file_honours_trunc_and_excl() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend);
        let file = fs.create_ino(ROOT_INO, "note.txt", false, 0o644).unwrap();
        fs.write_ino(file.ino, 0, b"old content").unwrap();
        assert_eq!(
            fs.create_file_ino(ROOT_INO, "note.txt", 0o644, libc::O_CREAT | libc::O_EXCL),
            Err(VfsError::AlreadyExists)
        );
        assert_eq!(
            fs.create_file_ino(
                ROOT_INO,
                "note.txt",
                0o644,
                libc::O_CREAT | libc::O_NOFOLLOW
            ),
            Err(VfsError::Io)
        );
        let opened = fs
            .create_file_ino(ROOT_INO, "note.txt", 0o644, libc::O_CREAT)
            .unwrap();
        assert_eq!(opened.size, 11);
        let truncated = fs
            .create_file_ino(ROOT_INO, "note.txt", 0o644, libc::O_CREAT | libc::O_TRUNC)
            .unwrap();
        assert_eq!(truncated.size, 0);
        assert!(fs.read_ino(file.ino, 0, 11).unwrap().is_empty());
        // Lookup references must balance: the fresh create
        // counted one, the failed excl/nofollow creates
        // counted none (no entry replied), and each
        // successful create-on-existing counted one for the
        // entry it replies with. Opens likewise: create,
        // opened, truncated.
        {
            let paths = fs.paths.lock().unwrap();
            let entry = paths.get(&file.ino).unwrap();
            assert_eq!(entry.lookups, 3);
            assert_eq!(entry.opens, 3);
        }
        for _ in 0..3 {
            fs.release_ino(file.ino);
        }
        fs.forget_ino(file.ino, 3);
        assert!(!fs.paths.lock().unwrap().contains_key(&file.ino));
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
        assert_eq!(fs.read_ino(src.ino, 0, 3).unwrap(), b"new");
        assert_eq!(fs.getattr_ino(dst.ino).unwrap().name, "b.txt");
        assert_eq!(fs.read_ino(dst.ino, 0, 3).unwrap(), b"old");
        let listed = fs.readdir_ino(ROOT_INO).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "b.txt");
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
        assert_eq!(fs.lookup_ino(ROOT_INO, "note.txt"), Err(VfsError::NotFound));
        assert!(fs.readdir_ino(ROOT_INO).unwrap().is_empty());
        assert_eq!(fs.read_ino(file.ino, 0, 5).unwrap(), b"hello");
        fs.write_ino(file.ino, 0, b"HELLO").unwrap();
        assert_eq!(fs.read_ino(file.ino, 0, 5).unwrap(), b"HELLO");
        fs.flush_ino(file.ino).unwrap();
        assert!(backend.lock().unwrap().flushed.lock().unwrap().is_empty());
        let again = fs.create_ino(ROOT_INO, "note.txt", false, 0o644).unwrap();
        fs.write_ino(again.ino, 0, b"new").unwrap();
        assert_eq!(fs.read_ino(again.ino, 0, 3).unwrap(), b"new");
        assert_eq!(fs.read_ino(file.ino, 0, 5).unwrap(), b"HELLO");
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
        backend
            .lock()
            .unwrap()
            .fail_remove
            .store(true, Ordering::Relaxed);
        fs.release_ino(file.ino);
        fs.forget_ino(file.ino, 1);
        assert!(backend
            .lock()
            .unwrap()
            .files
            .lock()
            .unwrap()
            .keys()
            .any(|path| path.contains(DETACHED_PREFIX)));
        backend
            .lock()
            .unwrap()
            .fail_remove
            .store(false, Ordering::Relaxed);
        assert_eq!(fs.lookup_ino(ROOT_INO, "note.txt"), Err(VfsError::NotFound));
        assert!(backend.lock().unwrap().files.lock().unwrap().is_empty());
        assert_eq!(fs.read_ino(file.ino, 0, 5), Err(VfsError::NotFound));
    }

    #[test]
    fn backend_fs_locked_is_empty_and_read_only() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend.clone());
        let file = fs.create_ino(ROOT_INO, "secret.txt", false, 0o644).unwrap();
        fs.write_ino(file.ino, 0, b"secret").unwrap();
        backend
            .lock()
            .unwrap()
            .locked
            .store(true, Ordering::Relaxed);

        let root = fs.lookup_ino(ROOT_INO, ".").unwrap();
        assert_eq!(root.ino, ROOT_INO);
        assert_eq!(root.kind, NodeKind::Directory);
        assert!(fs.getattr_ino(ROOT_INO).is_ok());
        assert!(fs.readdir_ino(ROOT_INO).unwrap().is_empty());
        assert_eq!(
            fs.lookup_ino(ROOT_INO, "secret.txt"),
            Err(VfsError::NotFound)
        );
        assert_eq!(fs.getattr_ino(file.ino), Err(VfsError::NotFound));
        assert_eq!(fs.read_ino(file.ino, 0, 4096), Err(VfsError::NotFound));
        assert_eq!(fs.write_ino(file.ino, 0, b"x"), Err(VfsError::ReadOnly));
        assert_eq!(
            fs.create_ino(ROOT_INO, "x.txt", false, 0o644),
            Err(VfsError::ReadOnly)
        );
        assert_eq!(
            fs.remove_ino(ROOT_INO, "secret.txt", false),
            Err(VfsError::ReadOnly)
        );
        assert_eq!(
            fs.rename_ino(ROOT_INO, "secret.txt", ROOT_INO, "other.txt", false),
            Err(VfsError::ReadOnly)
        );
        assert_eq!(fs.truncate_ino(file.ino, 0), Err(VfsError::ReadOnly));
        assert_eq!(fs.flush_ino(ROOT_INO), Ok(()));
        assert_eq!(fs.flush_ino(file.ino), Err(VfsError::ReadOnly));
    }

    #[test]
    fn forget_removes_inode_but_not_while_open() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend);
        let file = fs.create_ino(ROOT_INO, "note.txt", false, 0o644).unwrap();
        fs.write_ino(file.ino, 0, b"hello").unwrap();
        fs.forget_ino(file.ino, 1);
        assert_eq!(fs.read_ino(file.ino, 0, 5).unwrap(), b"hello");
        fs.flush_ino(file.ino).unwrap();
        fs.release_ino(file.ino);
        assert_eq!(fs.read_ino(file.ino, 0, 5), Err(VfsError::NotFound));
        assert_eq!(fs.getattr_ino(file.ino), Err(VfsError::NotFound));
        let again = fs.lookup_ino(ROOT_INO, "note.txt").unwrap();
        assert_eq!(again.ino, file.ino);
        let _ = fs.lookup_ino(ROOT_INO, "note.txt").unwrap();
        fs.forget_ino(file.ino, 1);
        assert!(fs.read_ino(file.ino, 0, 5).is_ok());
        fs.forget_ino(file.ino, 1);
        assert_eq!(fs.read_ino(file.ino, 0, 5), Err(VfsError::NotFound));
        fs.forget_ino(ROOT_INO, 99);
        assert!(fs.readdir_ino(ROOT_INO).is_ok());
    }

    #[test]
    fn detached_prefix_user_file_is_visible() {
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
        assert!(fs.access_ino(file.ino, AccessFlags::R_OK).is_ok());
        assert!(fs.access_ino(file.ino, AccessFlags::W_OK).is_ok());
        assert_eq!(
            fs.access_ino(file.ino, AccessFlags::X_OK),
            Err(Errno::EACCES)
        );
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
        let mut change = base();
        change.uid = Some(owner_ids().0);
        change.gid = Some(owner_ids().1);
        assert!(fs.setattr_ino(file.ino, change).is_ok());
    }

    #[test]
    fn session_metadata_survives_ino_change_and_write_updates_mtime() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend);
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
        fs.write_ino(999, 0, b"HELLO").unwrap();
        assert!(fs.attr_for(&moved).mtime > old);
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
        let hidden = format!("/{DETACHED_PREFIX}{}-0", file.ino);
        let variant = hidden.replace("telestash", "tele\u{17f}tash");
        assert!(fs.is_tracked_detached(&variant));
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
        let fresh = fs.create_ino(ROOT_INO, "secret.txt", false, 0o644).unwrap();
        let attr = fs.attr_for(&fresh);
        assert_eq!(attr.perm, 0o644);
        assert_ne!(attr.mtime, UNIX_EPOCH + Duration::from_secs(1_600_000_000));
        fs.write_ino(fresh.ino, 0, b"new").unwrap();
        assert_eq!(fs.read_ino(file.ino, 0, 5).unwrap(), b"hello");
    }

    #[test]
    fn xattr_only_apple_junk_is_dropped() {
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

    fn names(rows: &[DirEntry]) -> Vec<&str> {
        rows.iter().map(|(_, _, name)| name.as_str()).collect()
    }

    #[test]
    fn dir_snapshot_paging_stable_under_mutation() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend);
        for name in ["a.txt", "b.txt", "c.txt"] {
            fs.create_ino(ROOT_INO, name, false, 0o644).unwrap();
        }
        let fh = fs.opendir_ino(ROOT_INO).unwrap();
        assert_ne!(fh, 0);
        let snapshot = fs.readdir_entries(ROOT_INO, fh, 0).unwrap();
        assert_eq!(names(&snapshot[..2]), vec![".", ".."]);
        assert_eq!(snapshot.len(), 5);
        // Mutate between pages: remove one, add one.
        fs.remove_ino(ROOT_INO, "a.txt", false).unwrap();
        fs.create_ino(ROOT_INO, "d.txt", false, 0o644).unwrap();
        // Paging the snapshot in chunks yields it exactly once.
        let mut paged: Vec<String> = Vec::new();
        let mut offset = 0;
        loop {
            let rows = fs.readdir_entries(ROOT_INO, fh, 0).unwrap();
            let page: Vec<String> = rows
                .iter()
                .skip(offset)
                .take(2)
                .map(|(_, _, name)| name.clone())
                .collect();
            if page.is_empty() {
                break;
            }
            offset += page.len();
            paged.extend(page);
        }
        assert_eq!(
            paged,
            snapshot
                .iter()
                .map(|(_, _, name)| name.clone())
                .collect::<Vec<_>>()
        );
        assert!(paged.iter().any(|n| n == "a.txt"));
        assert!(!paged.iter().any(|n| n == "d.txt"));
        // Unknown / zero handles fall back to the live listing.
        for live_fh in [0, fh + 1000] {
            let live = fs.readdir_entries(ROOT_INO, live_fh, 0).unwrap();
            assert!(names(&live).contains(&"d.txt"));
            assert!(!names(&live).contains(&"a.txt"));
        }
        // Releasedir drops the snapshot; a fresh page goes
        // live, but a continuation page must fail rather than
        // apply the snapshot offset to the changed listing
        // and silently skip entries.
        fs.releasedir_fh(fh);
        let live = fs.readdir_entries(ROOT_INO, fh, 0).unwrap();
        assert!(names(&live).contains(&"d.txt"));
        assert!(matches!(
            fs.readdir_entries(ROOT_INO, fh, 2),
            Err(VfsError::Io)
        ));
    }

    #[test]
    fn dir_snapshot_respects_locked_state() {
        let backend = Arc::new(Mutex::new(FakeBackend::default()));
        let fs = BackendFs::new(backend.clone());
        fs.create_ino(ROOT_INO, "secret.txt", false, 0o644).unwrap();
        let fh = fs.opendir_ino(ROOT_INO).unwrap();
        backend
            .lock()
            .unwrap()
            .locked
            .store(true, Ordering::Relaxed);
        // A pre-lock snapshot must not keep serving names.
        let rows = fs.readdir_entries(ROOT_INO, fh, 0).unwrap();
        assert_eq!(names(&rows), vec![".", ".."]);
        // Opendir while locked captures the empty root listing.
        let locked_fh = fs.opendir_ino(ROOT_INO).unwrap();
        let rows = fs.readdir_entries(ROOT_INO, locked_fh, 0).unwrap();
        assert_eq!(names(&rows), vec![".", ".."]);
    }

    #[test]
    fn dir_snapshots_evict_oldest_past_cap() {
        let mut store = DirSnapshots::default();
        let first = store.insert(ROOT_INO, Vec::new());
        let mut last = first;
        for _ in 0..MAX_DIR_SNAPSHOTS {
            last = store.insert(ROOT_INO, Vec::new());
        }
        assert_eq!(store.map.len(), MAX_DIR_SNAPSHOTS);
        assert!(store.get(first, ROOT_INO).is_none(), "oldest evicted");
        assert!(store.get(last, ROOT_INO).is_some());
        assert!(store.get(last, ROOT_INO + 1).is_none(), "ino must match");
        store.remove(last);
        assert!(store.get(last, ROOT_INO).is_none());
    }
}
