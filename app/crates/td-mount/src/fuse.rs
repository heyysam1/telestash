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

use std::ffi::OsStr;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
    LockOwner, MountOption, OpenFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, ReplyWrite, Request, WriteFlags,
};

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

fn attr(node: &Node) -> FileAttr {
    let (kind, perm, nlink) = match node.kind {
        NodeKind::Directory => (FileType::Directory, 0o755, 2),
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
        uid: 1000,
        gid: 1000,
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
        let mut vfs = self.vfs.lock().unwrap();
        match vfs.lookup(u64::from(parent), name) {
            Ok(node) => reply.entry(&TTL, &attr(&node), Generation(0)),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let mut vfs = self.vfs.lock().unwrap();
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
        let mut vfs = self.vfs.lock().unwrap();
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
        let mut vfs = self.vfs.lock().unwrap();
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
        let mut vfs = self.vfs.lock().unwrap();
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
        let mut vfs = self.vfs.lock().unwrap();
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
        _flags: fuser::RenameFlags,
        reply: ReplyEmpty,
    ) {
        let (Some(name), Some(newname)) = (name.to_str(), newname.to_str()) else {
            reply.error(Errno::EINVAL);
            return;
        };
        let mut vfs = self.vfs.lock().unwrap();
        match vfs.rename(u64::from(parent), name, u64::from(newparent), newname) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn open(&self, _req: &Request, _ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        reply.opened(FileHandle(0), FopenFlags::empty());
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
        let mut vfs = self.vfs.lock().unwrap();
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
        let mut vfs = self.vfs.lock().unwrap();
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
        let mut vfs = self.vfs.lock().unwrap();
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
        let mut vfs = self.vfs.lock().unwrap();
        let ino = u64::from(ino);
        let entries = match vfs.readdir(ino) {
            Ok(entries) => entries,
            Err(e) => {
                reply.error(errno(e));
                return;
            }
        };
        let mut all = vec![
            (ino, FileType::Directory, ".".to_string()),
            (ROOT_INO, FileType::Directory, "..".to_string()),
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
}

/// Mount করে আটকে থাকা, unmount হলে ফেরত আসে।
pub fn mount<S: ContentStore + Send + 'static>(
    vfs: Vfs<S>,
    mountpoint: &Path,
) -> std::io::Result<()> {
    let mut config = Config::default();
    config
        .mount_options
        .extend([MountOption::FSName("telegram-drive".to_string())]);
    fuser::mount(FuseFs::new(vfs), mountpoint, &config)
}
