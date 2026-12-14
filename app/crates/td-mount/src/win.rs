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
use std::fs::{File, OpenOptions};
use std::io;
use std::sync::Mutex;

use winfsp::constants::FspCleanupFlags;
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    VolumeInfo, WideNameInfo,
};
use winfsp::{FspError, Result, U16CStr};

use crate::ipc::{normalize_path, AppOffBackend, AppState, DriveBackend, IpcClient, PIPE_NAME};
use crate::{Node, NodeKind, VfsError};

const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
/// NtCreateFile এর FILE_DIRECTORY_FILE flag।
const FILE_DIRECTORY_FILE: u32 = 0x1;

enum Backend {
    Off(AppOffBackend),
    App(IpcClient<File>),
}

impl Backend {
    fn as_mut(&mut self) -> &mut dyn DriveBackend {
        match self {
            Backend::Off(off) => off,
            Backend::App(client) => client,
        }
    }
    fn is_off(&self) -> bool {
        matches!(self, Backend::Off(_))
    }
}

/// T: drive এর filesystem। Service এটা mount করে ধরে রাখে।
pub struct WinFs {
    backend: Mutex<Backend>,
}

impl Default for WinFs {
    fn default() -> Self {
        Self::new()
    }
}

impl WinFs {
    pub fn new() -> Self {
        Self {
            backend: Mutex::new(Backend::Off(AppOffBackend { locked: false })),
        }
    }

    /// মূল app এসেছে কিনা দেখা। App বন্ধ থাকলে প্রতিবার pipe
    /// খোলার চেষ্টা হয়, খরচ নামমাত্র, app চালু হলেই ধরা পড়ে।
    fn ensure_backend(&self) -> std::sync::MutexGuard<'_, Backend> {
        let mut backend = self.backend.lock().unwrap();
        if backend.is_off() {
            if let Ok(file) = OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
                if let Ok(client) = IpcClient::connect(file) {
                    *backend = match client.state {
                        AppState::Ready => Backend::App(client),
                        AppState::Locked => Backend::Off(AppOffBackend { locked: true }),
                    };
                }
            }
        }
        backend
    }

    /// পড়ার ডাক: app মাঝপথে বন্ধ হলে app-off রূপে আবার চেষ্টা।
    fn read_op<T>(
        &self,
        op: impl Fn(&mut dyn DriveBackend) -> std::result::Result<T, VfsError>,
    ) -> std::result::Result<T, VfsError> {
        let mut backend = self.ensure_backend();
        match op(backend.as_mut()) {
            Err(VfsError::Io) if !backend.is_off() => {
                *backend = Backend::Off(AppOffBackend { locked: false });
                op(backend.as_mut())
            }
            other => other,
        }
    }

    /// লেখার ডাক: app বন্ধ হলে error ই ফেরত, ভান নয়।
    fn write_op<T>(
        &self,
        op: impl FnOnce(&mut dyn DriveBackend) -> std::result::Result<T, VfsError>,
    ) -> std::result::Result<T, VfsError> {
        let mut backend = self.ensure_backend();
        let result = op(backend.as_mut());
        if matches!(result, Err(VfsError::Io)) && !backend.is_off() {
            *backend = Backend::Off(AppOffBackend { locked: false });
        }
        result
    }
}

pub struct WinFileContext {
    path: String,
    directory: bool,
    dir_buffer: DirBuffer,
    delete_pending: Mutex<bool>,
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

fn fill_info(info: &mut FileInfo, node: &Node, read_only: bool) {
    info.file_attributes = attributes(node, read_only);
    info.file_size = node.size;
    info.allocation_size = node.size.div_ceil(4096) * 4096;
    // সময় এখনো index এ নেই, শূন্য মানে অজানা। আসল সময় index
    // এ যোগ হলে এখানে বসবে, বানানো সময় বসানো হবে না।
    info.creation_time = 0;
    info.last_access_time = 0;
    info.last_write_time = 0;
    info.change_time = 0;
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
        VfsError::Io => io::ErrorKind::Other,
    };
    FspError::IO(kind)
}

impl FileSystemContext for WinFs {
    type FileContext = WinFileContext;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        _security_descriptor: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> Result<FileSecurity> {
        let path = to_path(file_name);
        let node = self
            .read_op(|backend| backend.lookup(&path))
            .map_err(fsp_error)?;
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: 0,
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
            path,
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
            path,
            dir_buffer: DirBuffer::new(),
            delete_pending: Mutex::new(false),
        })
    }

    fn cleanup(&self, context: &Self::FileContext, _file_name: Option<&U16CStr>, flags: u32) {
        let pending = *context.delete_pending.lock().unwrap();
        if pending && FspCleanupFlags::FspCleanupDelete.is_flagged(flags) {
            // মোছা মানে trash, মূল app এর index এ tombstone হবে।
            let _ = self.write_op(|backend| backend.remove(&context.path, context.directory));
        }
    }

    fn flush(&self, context: Option<&Self::FileContext>, file_info: &mut FileInfo) -> Result<()> {
        if let Some(context) = context {
            let node = self
                .read_op(|backend| backend.lookup(&context.path))
                .map_err(fsp_error)?;
            fill_info(file_info, &node, false);
        }
        Ok(())
    }

    fn get_file_info(&self, context: &Self::FileContext, file_info: &mut FileInfo) -> Result<()> {
        let node = self
            .read_op(|backend| backend.lookup(&context.path))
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
        self.write_op(|backend| backend.truncate(&context.path, allocation_size))
            .map_err(fsp_error)?;
        let node = self
            .read_op(|backend| backend.lookup(&context.path))
            .map_err(fsp_error)?;
        fill_info(file_info, &node, false);
        Ok(())
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> Result<u32> {
        if marker.is_none() {
            let entries = self
                .read_op(|backend| backend.readdir(&context.path))
                .map_err(fsp_error)?;
            let lock = context.dir_buffer.acquire(true, None)?;
            // "." আর ".." Explorer আশা করে, root ছাড়া।
            if context.path != "/" {
                for name in [".", ".."] {
                    let mut info = DirInfo::<255>::new();
                    info.file_info_mut().file_attributes = FILE_ATTRIBUTE_DIRECTORY;
                    info.set_name(name)?;
                    lock.write(&mut info)?;
                }
            }
            for entry in &entries {
                let mut info = DirInfo::<255>::new();
                fill_info(info.file_info_mut(), entry, false);
                info.set_name(&entry.name)?;
                lock.write(&mut info)?;
            }
        }
        Ok(context.dir_buffer.read(marker, buffer))
    }

    fn rename(
        &self,
        context: &Self::FileContext,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> Result<()> {
        let from = to_path(file_name);
        let to = to_path(new_file_name);
        self.write_op(|backend| backend.rename(&from, &to, replace_if_exists))
            .map_err(fsp_error)?;
        let _ = context;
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
        let node = self
            .read_op(|backend| backend.lookup(&context.path))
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
        if delete_file {
            // আগেই যাচাই: folder খালি না হলে Explorer কে এখনই
            // জানাতে হবে, cleanup এ চুপচাপ ব্যর্থ নয়।
            if context.directory {
                let entries = self
                    .read_op(|backend| backend.readdir(&context.path))
                    .map_err(fsp_error)?;
                if !entries.is_empty() {
                    return Err(fsp_error(VfsError::DirectoryNotEmpty));
                }
            }
            if self.ensure_backend().is_off() {
                return Err(fsp_error(VfsError::ReadOnly));
            }
        }
        *context.delete_pending.lock().unwrap() = delete_file;
        Ok(())
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        _set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> Result<()> {
        self.write_op(|backend| backend.truncate(&context.path, new_size))
            .map_err(fsp_error)?;
        let node = self
            .read_op(|backend| backend.lookup(&context.path))
            .map_err(fsp_error)?;
        fill_info(file_info, &node, false);
        Ok(())
    }

    fn read(&self, context: &Self::FileContext, buffer: &mut [u8], offset: u64) -> Result<u32> {
        let size = buffer.len().min(u32::MAX as usize) as u32;
        let data = self
            .read_op(|backend| backend.read(&context.path, offset, size))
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
        _constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> Result<u32> {
        let offset = if write_to_eof {
            let node = self
                .read_op(|backend| backend.lookup(&context.path))
                .map_err(fsp_error)?;
            node.size
        } else {
            offset
        };
        let written = self
            .write_op(|backend| backend.write(&context.path, offset, buffer))
            .map_err(fsp_error)?;
        let node = self
            .read_op(|backend| backend.lookup(&context.path))
            .map_err(fsp_error)?;
        fill_info(file_info, &node, false);
        Ok(written)
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> Result<()> {
        // Telegram এ সীমা নেই, ভুয়া সীমা দেখানো হবে না। মোট আর
        // ফাঁকা দুটোই বড় সংখ্যা নয়, Explorer যাতে ভুল হিসাব
        // না দেখায় সেজন্য আসল ব্যবহার মূল app এর storage
        // হিসাব থেকে পরে বসবে। আপাতত label টাই আসল তথ্য।
        out_volume_info.set_volume_label("Telegram Drive");
        out_volume_info.total_size = 0;
        out_volume_info.free_size = 0;
        Ok(())
    }
}

/// T: drive mount করে dispatcher চালু করা। ফেরত আসা host ধরে
/// রাখলেই drive থাকে, drop করলে সরে যায়। Service এর কাজ এই
/// host টা সবসময় ধরে রাখা।
pub fn mount_drive(mount_point: &str) -> Result<winfsp::host::FileSystemHost<WinFs>> {
    let _init = winfsp::winfsp_init()?;
    let mut params = winfsp::host::VolumeParams::new();
    params.filesystem_name("TelegramDrive");
    params.sector_size(512);
    params.sectors_per_allocation_unit(8);
    params.max_component_length(255);
    let mut host = winfsp::host::FileSystemHost::new(params, WinFs::new())?;
    host.mount(mount_point)?;
    host.start()?;
    Ok(host)
}
