//! Mount backend: T: drive (Windows service) আর FUSE এর
//! path-ভিত্তিক ডাকগুলো আসল engine এ পৌঁছে দেওয়া।
//!
//! নিয়ম:
//! - পড়া cache দিয়ে: file একবার নামে, তারপর range পড়া।
//! - লেখা staging file এ জমে, flush এ upload queue তে যায়।
//!   Explorer লেখা শেষ করে handle বন্ধ করলেই WinFsp flush
//!   ডাকে, তখনই file channel এ ওঠার সারিতে যায়।
//! - মোছা মানে trash, আসল মোছা নয়।
//! - Lock থাকলে সব ডাক ReadOnly, file তালিকাও নয়।

use std::collections::HashMap;
use std::io::{self, Read, Write};
#[cfg(not(any(unix, windows)))]
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};

use td_core::devices::DeviceAction;
use td_core::index::{name_key, names_collide, validate_name, FileId, FolderId, ROOT_FOLDER_ID};
use td_mount::ipc::{
    decode_request, encode_response, read_frame, write_frame, AppState, DriveBackend, Request,
    Response, MAX_FRAME, PROTOCOL_VERSION,
};
use td_mount::{constrained_write_len, Node, NodeKind, VfsError, ROOT_INO};

use crate::engine::{now_unix, sync_dir, CacheDownloadStep, ChannelTransport, Engine, EngineError};

struct StagedFile {
    /// Staging file এর path: শুধু মোছা/cleanup আর বাইরের
    /// বদল (symlink swap/মোছা) ধরার জন্য। Content পড়া/
    /// লেখা/flush কখনো এই path আবার খুলে নয়।
    path: PathBuf,
    /// তৈরি মুহূর্তের খোলা handle (create_private_file,
    /// CREATE_NEW): সব staged plaintext read/write/truncate/
    /// flush এই handle এর clone দিয়েই, অর্থাৎ একই inode এ।
    /// মাঝখানে path বদলে symlink/অন্য file বসালেও লক্ষ্যের
    /// content পড়া/লেখা/upload হবে না, আসল inode ই থাকবে।
    /// মোছার আগে entry drop করে handle বন্ধ করা হয়।
    /// Windows handle এ FILE_SHARE_DELETE আছে বলে clone
    /// বেঁচে থাকলেও delete/rename OS error 32 এ আটকায় না।
    file: std::fs::File,
    folder: FolderId,
    name: String,
    /// আগের file বদলানো হলে তার id, নতুন হলে None।
    existing: Option<FileId>,
    dirty: bool,
    /// Staging file এর প্রত্যাশিত মাপ। বাইরে থেকে কেটে
    /// ছোট করা হলে flush এ ধরা পড়বে, শূন্য গর্তসহ নতুন
    /// version উঠে আসল file নষ্ট হবে না।
    expected_len: u64,
    /// শেষ write/truncate ব্যর্থ হয়েছে: মাপ অমিলটা বাইরের
    /// কাটা নয়, নিজের আংশিক লেখা, retry চলবে।
    write_failed: bool,
    /// Flush হয়ে upload queue তে গেছে কিন্তু index এ এখনো
    /// ঢোকেনি: (job_id, file_id)। এই অবস্থায় staged রূপটাই
    /// mount এ দেখা যাবে, নইলে copy শেষ হলেই file টা
    /// Explorer থেকে উধাও হয়ে যেত (upload শেষ না হওয়া
    /// পর্যন্ত, metered হলে অনির্দিষ্টকাল)।
    queued: Option<(u64, FileId)>,
    /// এই path এর flush (hash/encrypt) চলছে: সমান্তরাল
    /// flush একই content দুবার queue তে দেবে না, শেষ
    /// হওয়া পর্যন্ত অপেক্ষা করে তারপর no-op/retry।
    flushing: bool,
    /// এই staged file এর স্থির ino, rename হলেও বদলায় না।
    ino: u64,
}

/// Flush claim এর guard: যেকোনো পথে বেরোলেই
/// flushing পতাকা সরে আর অপেক্ষমাণ flush জাগে।
struct FlushClaim<'a, T: ChannelTransport> {
    backend: &'a MountBackend<T>,
    key: String,
    staging_path: PathBuf,
}

impl<T: ChannelTransport> Drop for FlushClaim<'_, T> {
    fn drop(&mut self) {
        if let Some(staged) = self.backend.staged_lock().get_mut(&self.key) {
            if staged.path == self.staging_path {
                staged.flushing = false;
            }
        }
        self.backend.flush_done.notify_all();
    }
}

/// Lock/quit এর write gate। Flush শুরু হলে Closing:
/// এরপর নতুন mount লেখা ReadOnly, নইলে flush শেষ আর
/// engine lock এর মাঝের window তে ঢোকা write dirty
/// হয়ে clear_staged এ মুছে যেত। Clear হলে
/// ClosedLocked: পরের unlock এর পর প্রথম লেখায় আবার
/// Open। Flush ব্যর্থ হলে Open ফিরে আসে, ব্যবহারকারী
/// কাজ চালিয়ে আবার চেষ্টা করতে পারে।
#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteGate {
    Open,
    Closing,
    ClosedLocked,
}

type ChildCache = (
    (usize, usize, u64, u64),
    HashMap<(FolderId, String), Resolved>,
);

pub struct MountBackend<T: ChannelTransport> {
    engine: Arc<Mutex<Engine<T>>>,
    staging_dir: PathBuf,
    /// Staged হিসাব Mutex এ: পড়ার ডাক shared backend lock
    /// এ চললেও prune (finalize হওয়া staged সরানো, ব্যর্থ
    /// job dirty করা) পড়ার ডাকেই হতে হবে, নইলে stale
    /// staged রূপই সার্ভ হতো। Guard শুধু ছোট হিসাবের
    /// কাজে ধরা হয়, engine lock/download এর ওপরে নয়।
    staged: Mutex<HashMap<String, StagedFile>>,
    /// Flush শেষের সংকেত, একই path এর অপেক্ষমাণ
    /// flush এর জন্য (staged lock এর সাথেই ব্যবহৃত)।
    flush_done: Condvar,
    /// Flush গুলো একটার পর একটা: আলাদা file এর
    /// সমান্তরাল flush duplicate/quota যাচাই পেরিয়ে
    /// দুটোই queue তে যেতে পারত। এই lock শুধু flush
    /// ধরে, read/lookup/readdir আটকায় না।
    flush_serial: Mutex<()>,
    /// মোছা ব্যর্থ হওয়া staged plaintext এর path। Map থেকে
    /// entry সরলেও হিসাব থাকে, পরের ডাকে আবার মোছার চেষ্টা
    /// হয়; নইলে ব্যর্থ মোছা মানেই plaintext orphan হয়ে
    /// disk এ পড়ে থাকা, কেউ জানতও না। Staging নাম random
    /// বলে path আবার ব্যবহার হয় না, দেরিতে মোছা নিরাপদ।
    /// Mutex: engine guard ধরা অবস্থায়ও discard ডাকা হয়,
    /// আর backend এখন Sync (সমান্তরাল read)।
    pending_delete: Mutex<Vec<PathBuf>>,
    /// File/folder id থেকে ino: id এর প্রথম 8 byte কেটে নিলে
    /// দুটো আলাদা id একই ino পেতে পারত (truncation), তাই
    /// backend নিজে ক্রমিক ino বসায়, এক id এক ino ই থাকে।
    ino_map: Mutex<HashMap<[u8; 16], u64>>,
    next_ino: AtomicU64,
    /// Path resolve এর child তালিকা cache: প্রতি component এ
    /// পুরো index scan (O(n)) নয়। Index বদলালে journal
    /// counter/length বদলায়, তখন cache আবার বানানো হয়।
    child_cache: Mutex<Option<ChildCache>>,
    /// Flush এ upload queue তে job গেলে মূল app কে জানানো,
    /// যাতে upload worker তখনই ওঠে। না থাকলে job টা
    /// পরের মিনিটের tick পর্যন্ত বসে থাকত।
    on_flush_enqueued: Option<Arc<dyn Fn() + Send + Sync>>,
    write_gate: Mutex<(WriteGate, u64)>,
    /// flush_dirty_staged একটার পর একটা: সমান্তরাল
    /// দুই caller (timeout বনাম tray lock/quit) একসাথে
    /// ঢুকলে একজনের ব্যর্থতা অন্যজনের সফল Closing
    /// gate আবার খুলে দিতে পারত।
    flush_dirty_serial: Mutex<()>,
}

/// Staged file এর আসল mtime (unix second), খোলা handle
/// থেকেই, জানা না গেলে 0। Path দিয়ে নয়: swap করা
/// symlink এর লক্ষ্যের mtime দেখানো হবে না।
fn staged_modified_unix(file: &std::fs::File) -> i64 {
    file.metadata()
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Staging path টা এখনো আসল regular file ই আছে কিনা:
/// মোছা বা symlink/reparse swap হলে false। এটা tamper
/// ধরার fail-closed যাচাই; content এর নিরাপত্তা এর ওপর
/// নির্ভর করে না, সেটা খোলা handle ই দেয় (যাচাই আর
/// কাজের মাঝে swap হলেও handle আসল inode এই থাকে)।
/// Swap করা regular file এখানে ধরা পড়ে না, কিন্তু
/// content ওই file এ যায়ও না, handle এই থাকে।
fn staged_path_intact(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT (junction সহ)
        if meta.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    true
}

/// `..` আক্ষরিক নাম হিসেবেই থাকে, ওপরের folder এ ভাঁজ হয়
/// না: td-mount এর normalize_path ও একই নিয়ম মানে, আর ওই
/// নামের file/folder বানানো যায় না বলে lookup NotFound পাবে।
fn components(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(|c| c.to_string())
        .collect()
}

/// Staged map এর key: Windows case-insensitive আর Unicode
/// normalization ও একই নাম, তাই "/Note.txt" আর "/note.txt",
/// কিংবা café র NFC/NFD রূপ একই staged file। শুধু lowercase
/// হলে NFD পথে দ্বিতীয় staging খুলে একই file এর দুই রূপ
/// আলাদা আলাদা flush হতো। Path এর আকারও (//, /./, শেষে /)
/// একই key তে আসে।
fn staged_key(path: &str) -> String {
    let parts: Vec<String> = components(path).iter().map(|c| name_key(c)).collect();
    format!("/{}", parts.join("/"))
}

/// OS নিজে বানানো জঞ্জাল, যেকোনো platform থেকে channel এ
/// উঠলে সব folder এ আবর্জনা জমে।
fn is_os_junk(name: &str) -> bool {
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

fn parent_and_name(path: &str) -> Result<(String, String), VfsError> {
    let parts = components(path);
    let Some((name, parent)) = parts.split_last() else {
        return Err(VfsError::InvalidName);
    };
    let parent = if parent.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parent.join("/"))
    };
    Ok((parent, name.clone()))
}

#[derive(Clone, Copy)]
enum Resolved {
    Folder(FolderId),
    File(FileId),
}

impl<T: ChannelTransport> MountBackend<T> {
    pub fn new(engine: Arc<Mutex<Engine<T>>>, staging_dir: PathBuf) -> Self {
        Self {
            engine,
            staging_dir,
            staged: Mutex::new(HashMap::new()),
            flush_done: Condvar::new(),
            flush_serial: Mutex::new(()),
            pending_delete: Mutex::new(Vec::new()),
            ino_map: Mutex::new(HashMap::new()),
            next_ino: AtomicU64::new(ROOT_INO + 1),
            child_cache: Mutex::new(None),
            on_flush_enqueued: None,
            write_gate: Mutex::new((WriteGate::Open, 0)),
            flush_dirty_serial: Mutex::new(()),
        }
    }

    /// Flush queue তে job দিলে ডাকা হবে এমন callback বসানো
    /// (মূল app এর upload worker জাগানো)। Callback backend
    /// lock ধরা অবস্থায় চলে, তাই ওটা শুধু worker spawn
    /// করবে, backend/engine lock এর জন্য অপেক্ষা নয়।
    pub fn set_flush_wake(&mut self, wake: Arc<dyn Fn() + Send + Sync>) {
        self.on_flush_enqueued = Some(wake);
    }

    fn lock_engine(engine: &Arc<Mutex<Engine<T>>>) -> std::sync::MutexGuard<'_, Engine<T>> {
        engine.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn staged_lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, StagedFile>> {
        self.staged.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn ino_for(&self, id: &[u8; 16]) -> u64 {
        let mut map = self.ino_map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ino) = map.get(id) {
            return *ino;
        }
        let ino = self.fresh_ino();
        map.insert(*id, ino);
        ino
    }

    fn fresh_ino(&self) -> u64 {
        // ROOT_INO এর ওপরে থেকে শুরু, প্রতিবার এক বাড়ে।
        self.next_ino
            .fetch_add(1, Ordering::Relaxed)
            .max(ROOT_INO + 1)
    }

    /// একটা staged plaintext মোছা, ব্যর্থ হলে হিসাব রেখে
    /// পরে আবার চেষ্টা। মোছা সফল হলেও dir sync ব্যর্থ হলে
    /// power loss এ entry ফিরতে পারে, সেটাও ব্যর্থই ধরা হয়।
    fn discard_staged_path(&self, path: PathBuf) {
        if self.try_discard(&path).is_err() {
            let mut pending = self
                .pending_delete
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !pending.contains(&path) {
                pending.push(path);
            }
        }
    }

    fn try_discard(&self, path: &Path) -> std::io::Result<()> {
        match std::fs::remove_file(path) {
            Ok(()) => sync_dir(&self.staging_dir),
            Err(e) if e.kind() == io::ErrorKind::NotFound => sync_dir(&self.staging_dir),
            Err(e) => Err(e),
        }
    }

    /// আগের ব্যর্থ মোছাগুলো আবার চেষ্টা। যেটা এবারও ব্যর্থ
    /// সেটা হিসাবে থেকে যায়, প্রথম error টা ফেরে।
    fn retry_pending_deletes(&self) -> std::io::Result<()> {
        let pending = std::mem::take(
            &mut *self
                .pending_delete
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        let mut first_error: Option<std::io::Error> = None;
        for path in pending {
            if let Err(e) = self.try_discard(&path) {
                if first_error.is_none() {
                    first_error = Some(std::io::Error::new(e.kind(), e.to_string()));
                }
                self.pending_delete
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(path);
            }
        }
        match first_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Lock/quit এর আগে সব dirty staged সম্পাদনা upload
    /// queue তে তোলা। Flush মানে content encrypt হয়ে
    /// pending spool এ যায় আর queue হিসাব থাকে, তাই
    /// এরপর clear_staged plaintext মুছলেও সম্পাদনা হারায়
    /// না, পরের unlock/start এ upload এগোয়। Engine
    /// unlocked থাকা অবস্থায়ই ডাকতে হবে। একটা ব্যর্থ
    /// হলে বাকিগুলোও চেষ্টা হয়, প্রথম error ফেরে, ব্যর্থ
    /// staged dirty ই থেকে যায় যাতে caller lock/quit
    /// থামিয়ে ব্যবহারকারীকে জানাতে পারে, নীরবে ফেলা নয়।
    /// Mount লেখার gate যাচাই। Closing এ ReadOnly,
    /// ClosedLocked এ engine আবার unlocked হলে gate
    /// খুলে লেখা চলবে।
    fn ensure_write_open(&self) -> Result<(), VfsError> {
        // Gate ধরে engine lock নয়: flush পথ engine ধরে
        // gate বদলায়, উল্টো ক্রমে deadlock হতো।
        let gate = self.write_gate.lock().unwrap_or_else(|e| e.into_inner()).0;
        match gate {
            WriteGate::Open => Ok(()),
            WriteGate::Closing => Err(VfsError::ReadOnly),
            WriteGate::ClosedLocked => {
                if !Self::lock_engine(&self.engine).is_unlocked() {
                    return Err(VfsError::ReadOnly);
                }
                let mut gate = self.write_gate.lock().unwrap_or_else(|e| e.into_inner());
                if gate.0 == WriteGate::ClosedLocked {
                    gate.0 = WriteGate::Open;
                    Ok(())
                } else if gate.0 == WriteGate::Open {
                    Ok(())
                } else {
                    Err(VfsError::ReadOnly)
                }
            }
        }
    }

    /// Lock বাতিল হলে Closing gate আবার খোলা: নইলে
    /// mount লেখা অনির্দিষ্টকাল ReadOnly থাকত।
    pub fn reopen_write_gate(&self, generation: u64) {
        if Self::lock_engine(&self.engine).is_unlocked() {
            let mut gate = self.write_gate.lock().unwrap_or_else(|e| e.into_inner());
            // শুধু নিজের Closing: অন্য caller এর flush
            // generation বদলে দিলে তার gate খোলা নয়।
            if gate.0 == WriteGate::Closing && gate.1 == generation {
                gate.0 = WriteGate::Open;
            }
        }
    }

    pub fn flush_dirty_staged(&self) -> std::io::Result<(usize, u64)> {
        let _serial = self
            .flush_dirty_serial
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // আগে gate বন্ধ: flush চলার সময় বা শেষ হওয়ার
        // পর lock এর আগে নতুন write ঢুকে dirty হতে
        // পারবে না।
        let generation = {
            let mut gate = self.write_gate.lock().unwrap_or_else(|e| e.into_inner());
            gate.1 = gate.1.wrapping_add(1);
            gate.0 = WriteGate::Closing;
            gate.1
        };
        if !Self::lock_engine(&self.engine).is_unlocked() {
            // ইতিমধ্যে locked (remote revoke ইত্যাদি):
            // flush অসম্ভব, DMK নেই। Quit/lock আটকে
            // রাখা নয়, clear_staged ই পথ।
            self.write_gate.lock().unwrap_or_else(|e| e.into_inner()).0 = WriteGate::ClosedLocked;
            return Ok((0, generation));
        }
        let keys: Vec<String> = self
            .staged_lock()
            .iter()
            .filter(|(_, staged)| staged.dirty)
            .map(|(key, _)| key.clone())
            .collect();
        let mut flushed = 0usize;
        let mut first_error: Option<std::io::Error> = None;
        for key in keys {
            // Key টাই staged_key রূপ, flush ওই key দিয়েই
            // staged খোঁজে, আসল নামের case লাগে না।
            match DriveBackend::flush(self, &key) {
                Ok(()) => flushed += 1,
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(std::io::Error::other(format!(
                            "staged সম্পাদনা queue তে তোলা যায়নি ({key}): {e:?}"
                        )));
                    }
                }
            }
        }
        match first_error {
            Some(e) => {
                // Lock/quit থামবে, gate আবার খোলা যাতে
                // ব্যবহারকারী ঠিক করে আবার চেষ্টা করতে
                // পারে। মাঝে lock হয়ে গিয়ে থাকলে বন্ধই।
                let reopened = if Self::lock_engine(&self.engine).is_unlocked() {
                    WriteGate::Open
                } else {
                    WriteGate::ClosedLocked
                };
                self.write_gate.lock().unwrap_or_else(|e| e.into_inner()).0 = reopened;
                Err(e)
            }
            // সফল হলে Closing ই থাকে: caller lock/quit
            // শেষ করে clear_staged ডাকবে, তখন
            // ClosedLocked হবে।
            None => Ok((flushed, generation)),
        }
    }

    /// সব staged plaintext ফেলে দেওয়া (lock/quit)। তার
    /// আগে flush_dirty_staged ডাকা caller এর কাজ, নইলে
    /// queue তে না যাওয়া সম্পাদনা হারাবে। তবু lock এর
    /// পর plaintext disk এ পড়ে থাকা তার চেয়ে খারাপ বলে
    /// এখানে মোছা থামে না।
    pub fn clear_staged(&mut self) -> std::io::Result<()> {
        self.write_gate.lock().unwrap_or_else(|e| e.into_inner()).0 = WriteGate::ClosedLocked;
        // ব্যর্থতা ফেরত যায়: lock এর পর plaintext পড়ে
        // থাকলে caller user কে জানাবে, নীরব সফল নয়।
        // সবগুলো মোছার চেষ্টা হয়, প্রথম error টা থাকে।
        let mut first_error: Option<std::io::Error> = None;
        let mut note = |result: std::io::Result<()>| {
            if let Err(e) = result {
                if e.kind() != std::io::ErrorKind::NotFound && first_error.is_none() {
                    first_error = Some(e);
                }
            }
        };
        // আগের ব্যর্থ মোছা আগে: এবারও ব্যর্থ হলে error
        // ফিরবে আর হিসাব থেকে যাবে, lock সফল বলে ভান নয়।
        note(self.retry_pending_deletes());
        let staged: Vec<StagedFile> = self
            .staged_lock()
            .drain()
            .map(|(_, staged)| staged)
            .collect();
        for staged in staged {
            // এখানে ব্যর্থ হলে হিসাবেও থাকে, পরের clear/ডাকে
            // আবার চেষ্টা হবে; শুধু error ফিরিয়ে ভুলে যাওয়া নয়।
            // Handle আগে বন্ধ, তারপর মোছা।
            let StagedFile { path, file, .. } = staged;
            drop(file);
            match self.try_discard(&path) {
                Ok(()) => {}
                Err(e) => {
                    let mut pending = self
                        .pending_delete
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if !pending.contains(&path) {
                        pending.push(path);
                    }
                    note(Err(e));
                }
            }
        }
        // Map এ নেই এমন stage-* file ও (আগের crash এর) যাবে।
        match std::fs::read_dir(&self.staging_dir) {
            Ok(entries) => {
                for entry in entries {
                    match entry {
                        Ok(entry) => {
                            if entry.file_name().to_string_lossy().starts_with("stage-") {
                                let path = entry.path();
                                if let Err(e) = self.try_discard(&path) {
                                    let mut pending = self
                                        .pending_delete
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    if !pending.contains(&path) {
                                        pending.push(path);
                                    }
                                    note(Err(e));
                                }
                            }
                        }
                        Err(e) => note(Err(e)),
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => note(Err(e)),
        }
        // মোছা টেকসই: folder fsync না হলে power loss এ
        // staged plaintext entry ফিরে আসতে পারত, lock এর
        // পরিষ্কার তখন কাগজেই থাকত।
        note(sync_dir(&self.staging_dir));
        match first_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn ensure_ready(&self) -> Result<(), VfsError> {
        Self::lock_ready_engine(&self.engine).map(|_| ())
    }

    /// Device অনুমতি যাচাই mount পথে: শুধু unlock থাকলেই
    /// হবে না, read-only/paused device আর allowed folder
    /// তালিকার বাইরের folder ও আটকাতে হবে। Staged file এর
    /// ক্ষেত্রে এটা বিশেষ জরুরি, কারণ staged পড়া/লেখা
    /// engine এর upload/download যাচাই পেরিয়ে যায় না।
    fn authorize(
        engine: &Engine<T>,
        action: DeviceAction,
        folder: &FolderId,
    ) -> Result<(), VfsError> {
        engine
            .authorize_self(action, Some(folder), now_unix())
            .map_err(|_| VfsError::ReadOnly)
    }

    /// Unlock যাচাই engine lock এর ভিতরে, guard ফেরত: staged
    /// file পড়া/লেখার সময় guard ধরে রাখলে মাঝপথে lock
    /// ঢুকতে পারে না (lock কে engine lock এর জন্য অপেক্ষা
    /// করতে হয়), আর clear_staged backend lock এর পেছনে
    /// সারিতে থাকে। শুধু ensure_ready দেখে ছেড়ে দিলে যাচাই
    /// আর কাজের মাঝে lock হয়ে plaintext staged কাজ চলত।
    fn lock_ready_engine(
        engine: &Arc<Mutex<Engine<T>>>,
    ) -> Result<std::sync::MutexGuard<'_, Engine<T>>, VfsError> {
        let mut engine = Self::lock_engine(engine);
        if engine.is_unlocked() {
            // FUSE পথও activity: শুধু Windows pipe handle এ
            // stamp হলে Mac/Linux এ সক্রিয় ব্যবহারেও lock হতো।
            engine.mount_activity_unix = now_unix();
            Ok(engine)
        } else {
            Err(VfsError::ReadOnly)
        }
    }

    pub fn state(&self) -> AppState {
        if Self::lock_engine(&self.engine).is_unlocked() {
            AppState::Ready
        } else {
            AppState::Locked
        }
    }

    /// Mount দিয়ে কাজ হচ্ছে বলে চিহ্ন, lock timeout এর জন্য।
    fn touch(&self) {
        Self::lock_engine(&self.engine).mount_activity_unix = now_unix();
    }

    /// Cache download/hash যাচাই engine lock ছেড়ে: বড় file
    /// নামার সময় UI আর অন্য engine কাজ আটকাবে না। Finish
    /// এ lock/অনুমতি আবার যাচাই হয়, মাঝখানে lock হলে
    /// plaintext cache বসে না।
    fn download_cache(&self, id: FileId) -> Result<PathBuf, VfsError> {
        let step = {
            let mut engine = Self::lock_ready_engine(&self.engine)?;
            engine
                .prepare_cache_download(id, now_unix())
                .map_err(|e| map_engine_error(&e))?
        };
        match step {
            CacheDownloadStep::Ready(path) => {
                Self::lock_engine(&self.engine).pin_cache_file(&path);
                Ok(path)
            }
            CacheDownloadStep::Work(work) => {
                let (work, outcome) = work.execute();
                let step = {
                    let mut engine = Self::lock_engine(&self.engine);
                    engine
                        .finish_cache_download(work, outcome, now_unix())
                        .map_err(|e| map_engine_error(&e))?
                };
                match step {
                    CacheDownloadStep::Ready(path) => {
                        Self::lock_engine(&self.engine).pin_cache_file(&path);
                        Ok(path)
                    }
                    // Verify ব্যর্থের পর download ধাপটাই শেষ।
                    CacheDownloadStep::Work(work) => {
                        let (work, outcome) = work.execute();
                        let mut engine = Self::lock_engine(&self.engine);
                        match engine
                            .finish_cache_download(work, outcome, now_unix())
                            .map_err(|e| map_engine_error(&e))?
                        {
                            CacheDownloadStep::Ready(path) => {
                                engine.pin_cache_file(&path);
                                Ok(path)
                            }
                            CacheDownloadStep::Work(_) => Err(VfsError::Io),
                        }
                    }
                }
            }
        }
    }

    /// Queue তে যাওয়া staged file এর হিসাব মেলানো: finalize
    /// হয়ে গেলে staged রূপ সরে যাবে (আসল file ই দেখা যাবে),
    /// job ব্যর্থ/বাতিল হলে staged আবার dirty, পরের flush এ
    /// আবার queue তে যাবে, সম্পাদনা হারাবে না। শুধু index এ
    /// file_id থাকাই finalize নয়: replace (atomic save সহ)
    /// এ গন্তব্যের id আগেই index এ থাকে, ওই দেখে staged
    /// সরালে finalize এর আগেই নতুন content মুছে পুরনোটা
    /// দেখাত, upload ব্যর্থ হলে সম্পাদনা ফেরার পথও থাকত না।
    /// Dirty staged (queue এর পর আবার লেখা) এখানে ছোঁয়া হয়
    /// না, flush নিজে সেটা সামলায়।
    fn prune_queued(&self) {
        // আগের ব্যর্থ staged মোছা প্রতি ডাকেই আবার চেষ্টা।
        let _ = self.retry_pending_deletes();
        // Staging file বাইরে থেকে মোছা হয়ে থাকলে: dirty নয়,
        // queue তেও নেই এমন staged ফেলে দেওয়া (পরের লেখায়
        // আবার stage হবে)। Dirty আর queued টা থাকে: queued
        // ফেলে দিলে job টা হারানো path নিয়ে চলতে থাকত আর
        // একই নামে নতুন file বানালে finalize এ সংঘর্ষ হতো।
        // থাকলে নিচের হিসাব job বাতিল করে dirty করে দেয়,
        // read/write/flush পরিষ্কার error দেয়।
        // ফেলে দেওয়া entry র staging file ও মুছতে হবে: file
        // টা বাইরে থেকে কাটা/বদলানো হলেও তাতে plaintext
        // থেকে যেতে পারে, map থেকে সরলেই সেটা orphan হয়ে
        // disk এ পড়ে থাকত। Metadata যাচাই staged lock এর
        // বাইরে, সরানোর আগে entry একই আছে কিনা মিলিয়ে।
        // মাপ খোলা handle থেকে, path থেকে নয়: swap করা
        // symlink এর লক্ষ্যের মাপ মিললেও staged টিকে যাবে না।
        let clean: Vec<(String, PathBuf, u64, Option<u64>)> = self
            .staged_lock()
            .iter()
            .filter(|(_, staged)| !staged.dirty && staged.queued.is_none())
            .map(|(key, staged)| {
                (
                    key.clone(),
                    staged.path.clone(),
                    staged.expected_len,
                    staged.file.metadata().map(|m| m.len()).ok(),
                )
            })
            .collect();
        let mut dropped: Vec<PathBuf> = Vec::new();
        for (key, path, expected_len, handle_len) in clean {
            if handle_len == Some(expected_len) && staged_path_intact(&path) {
                continue;
            }
            let removed = {
                let mut staged_map = self.staged_lock();
                match staged_map.get(&key) {
                    Some(staged)
                        if !staged.dirty
                            && staged.queued.is_none()
                            && staged.path == path
                            && staged.expected_len == expected_len =>
                    {
                        staged_map.remove(&key)
                    }
                    _ => None,
                }
            };
            if let Some(staged) = removed {
                // Handle এখানেই বন্ধ, মোছা তার পরে।
                let StagedFile { path, file, .. } = staged;
                drop(file);
                dropped.push(path);
            }
        }
        for path in dropped {
            self.discard_staged_path(path);
        }
        // Queued হিসাবের snapshot staged lock এর বাইরে
        // engine দিয়ে মেলানো হয়; বদল বসানোর আগে entry
        // একই job এ আছে কিনা আবার মিলিয়ে নেওয়া হয়, যাতে
        // সমান্তরাল prune/read একে অন্যের হিসাব না ভাঙে।
        let queued: Vec<(String, u64, FileId, PathBuf)> = self
            .staged_lock()
            .iter()
            .filter_map(|(key, staged)| {
                if staged.dirty {
                    return None;
                }
                staged
                    .queued
                    .map(|(job_id, file_id)| (key.clone(), job_id, file_id, staged.path.clone()))
            })
            .collect();
        if queued.is_empty() {
            return;
        }
        let mut discarded: Vec<PathBuf> = Vec::new();
        {
            let mut engine = Self::lock_engine(&self.engine);
            if !engine.is_unlocked() {
                return;
            }
            for (key, job_id, file_id, path) in queued {
                let job_state = engine.queue.job(job_id).map(|j| j.state);
                let pending = engine.pending_file_id(job_id).is_some();
                // Finalize সত্যিই শেষ: সব part উঠে job Done,
                // pending সরেছে (finalize ই সরায়; বাতিল হলে
                // job Cancelled, ব্যর্থ হলে Failed আর pending
                // থাকে), আর file index এ আছে। এর আগে staged
                // সরানো নয়, replace এ index এর পুরনো রূপ
                // দেখা যেত।
                let finalized = !pending
                    && job_state == Some(td_core::queue::JobState::Done)
                    && engine.index.files.contains_key(&file_id);
                if finalized {
                    let removed = {
                        let mut staged_map = self.staged_lock();
                        match staged_map.get(&key) {
                            Some(staged)
                                if !staged.dirty && staged.queued == Some((job_id, file_id)) =>
                            {
                                staged_map.remove(&key)
                            }
                            _ => None,
                        }
                    };
                    if let Some(staged) = removed {
                        let StagedFile { path, file, .. } = staged;
                        drop(file);
                        discarded.push(path);
                    }
                } else if !staged_path_intact(&path) && engine.cancel_upload(job_id) {
                    // Queued staged এর staging file বাইরে থেকে
                    // মোছা: job বাতিল (হারানো path নিয়ে চললে
                    // ব্যর্থতা চুপচাপ থাকত, একই নামে নতুন file
                    // finalize এ সংঘর্ষ করত), staged dirty থাকে
                    // যাতে নামটা আটকে থাকে আর error পরিষ্কার
                    // হয়। বাতিল না হলে (finalize বাকি) queued
                    // ই থাকে, finalize শেষ হলে ওপরের শাখা
                    // সরিয়ে দেবে।
                    if let Some(staged) = self.staged_lock().get_mut(&key) {
                        if staged.queued == Some((job_id, file_id)) {
                            staged.queued = None;
                            staged.dirty = true;
                        }
                    }
                } else if job_state == Some(td_core::queue::JobState::Failed) || !pending {
                    // Job ব্যর্থ/বাতিল/নেই, কিংবা Done অথচ
                    // finalize বসেনি (index এ file নেই):
                    // pending সরিয়ে staged আবার dirty, নইলে
                    // file টা চিরদিন "উঠছে" বলে দেখাত কিন্তু
                    // কখনো উঠত না, replace হলে নতুন content ও
                    // হারাত। Done আর pending থাকলে finalize
                    // বাকি, queued ই থাকে।
                    engine.cancel_upload(job_id);
                    if let Some(staged) = self.staged_lock().get_mut(&key) {
                        if staged.queued == Some((job_id, file_id)) {
                            staged.queued = None;
                            staged.dirty = true;
                        }
                    }
                }
            }
        }
        for path in discarded {
            self.discard_staged_path(path);
        }
    }

    fn resolve(&self, engine: &Engine<T>, path: &str) -> Result<Resolved, VfsError> {
        let fingerprint = (
            engine.index.folders.len(),
            engine.index.files.len(),
            engine.index.journal_lamport,
            engine.index.last_journal_sequence,
        );
        if self
            .child_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(fp, _)| *fp)
            != Some(fingerprint)
        {
            let mut children: HashMap<(FolderId, String), Resolved> = HashMap::new();
            for folder in engine.index.folders.values() {
                if !folder.trashed {
                    if let Some(parent) = folder.parent {
                        children.insert(
                            (parent, name_key(&folder.name)),
                            Resolved::Folder(folder.id),
                        );
                    }
                }
            }
            for file in engine.index.files.values() {
                if !file.trashed {
                    children
                        .entry((file.folder, name_key(&file.name)))
                        .or_insert(Resolved::File(file.id));
                }
            }
            *self.child_cache.lock().unwrap_or_else(|e| e.into_inner()) =
                Some((fingerprint, children));
        }
        let cache = self.child_cache.lock().unwrap_or_else(|e| e.into_inner());
        let children = &cache.as_ref().unwrap().1;
        let parts = components(path);
        let mut folder = ROOT_FOLDER_ID;
        for (i, part) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            match children.get(&(folder, name_key(part))) {
                Some(Resolved::Folder(id)) => {
                    folder = *id;
                    if last {
                        return Ok(Resolved::Folder(folder));
                    }
                }
                Some(Resolved::File(id)) => {
                    if last {
                        return Ok(Resolved::File(*id));
                    }
                    return Err(VfsError::NotDirectory);
                }
                None => return Err(VfsError::NotFound),
            }
        }
        Ok(Resolved::Folder(ROOT_FOLDER_ID))
    }

    fn node_for(&self, engine: &Engine<T>, path: &str) -> Result<Node, VfsError> {
        // মাপ/mtime খোলা handle থেকে; path শুধু swap/মোছা
        // ধরতে। Swap করা symlink এর লক্ষ্যের মাপ দেখানো নয়।
        let staged = self.staged_lock().get(&staged_key(path)).map(|staged| {
            (
                staged.folder,
                staged.file.metadata().map(|m| m.len()).ok(),
                staged_path_intact(&staged.path),
                staged.expected_len,
                staged.dirty,
                staged.ino,
                staged.name.clone(),
                staged_modified_unix(&staged.file),
            )
        });
        if let Some((folder, handle_len, intact, expected_len, dirty, ino, name, modified)) = staged
        {
            Self::authorize(engine, DeviceAction::View, &folder)?;
            let size = match handle_len {
                Some(len) if intact && len == expected_len => len,
                // Dirty staged এর file নেই/কাটা/swap মানে
                // সম্পাদনা বিশ্বাসযোগ্য নয়, মাপ ভান করে
                // দেখানো নয়।
                _ if dirty => return Err(VfsError::Io),
                Some(len) if intact => len,
                _ => 0,
            };
            return Ok(Node {
                ino,
                kind: NodeKind::RegularFile,
                size,
                name,
                modified_unix: modified,
            });
        }
        match self.resolve(engine, path)? {
            Resolved::Folder(id) => {
                if !engine.device_can_traverse_folder(&id, now_unix()) {
                    return Err(VfsError::ReadOnly);
                }
                let name = if id == ROOT_FOLDER_ID {
                    String::new()
                } else {
                    engine
                        .index
                        .folders
                        .get(&id)
                        .map(|f| f.name.clone())
                        .unwrap_or_default()
                };
                Ok(Node {
                    ino: if id == ROOT_FOLDER_ID {
                        ROOT_INO
                    } else {
                        self.ino_for(&id)
                    },
                    kind: NodeKind::Directory,
                    size: 0,
                    name,
                    modified_unix: 0,
                })
            }
            Resolved::File(id) => {
                let file = engine.index.files.get(&id).ok_or(VfsError::NotFound)?;
                Self::authorize(engine, DeviceAction::View, &file.folder)?;
                let (size, name) = (file.manifest.total_plaintext_len, file.name.clone());
                Ok(Node {
                    ino: self.ino_for(&id),
                    kind: NodeKind::RegularFile,
                    size,
                    name,
                    modified_unix: 0,
                })
            }
        }
    }

    /// আসল লেখা, সাধারণ আর constrained (paging) দুটোই।
    /// `offset` None মানে append: EOF এই lock এর ভিতরেই
    /// ধরা হয়, বাইরে lookup করে offset বসালে সমান্তরাল
    /// append একই জায়গায় লিখে একে অন্যকে মুছত।
    fn write_inner(
        &mut self,
        path: &str,
        offset: Option<u64>,
        data: &[u8],
        constrained: bool,
    ) -> Result<u32, VfsError> {
        self.ensure_ready()?;
        self.ensure_write_open()?;
        self.prune_queued();
        self.stage(path)?;
        // Guard ধরে লেখা: ensure_ready র পর lock হয়ে গেলে
        // staged plaintext এ লেখা চলবে না, লেখার মাঝেও lock
        // ঢুকতে পারবে না।
        let _engine = Self::lock_ready_engine(&self.engine)?;
        let mut staged_map = self.staged_lock();
        let staged = staged_map.get_mut(&staged_key(path)).ok_or(VfsError::Io)?;
        let offset = offset.unwrap_or(staged.expected_len);
        if offset > 32 * 1024 * 1024 * 1024 {
            return Err(VfsError::Io);
        }
        // Constrained (paging) write: এই lock এর ভিতরেই
        // তখনকার মাপ ধরে কাটা, EOF পেরিয়ে file বাড়বে না।
        // কাটা অংশ শূন্য হলে dirty ও নয়, flush এ অকারণ
        // upload যাবে না।
        let data =
            &data[..constrained_write_len(offset, data.len(), staged.expected_len, constrained)];
        if data.is_empty() {
            return Ok(0);
        }
        // Path আবার খোলা নয়: খোলা handle এর clone, একই
        // inode। Path মোছা/symlink swap হলে fail-closed,
        // লক্ষ্যে লেখা যাবে না। Positional লেখা: clone
        // offset ভাগ করে, seek+write হলে সমান্তরাল read এর
        // seek লেখার জায়গা সরিয়ে দিতে পারত।
        if !staged_path_intact(&staged.path) {
            return Err(VfsError::Io);
        }
        let file = staged.file.try_clone().map_err(|_| VfsError::Io)?;
        // আংশিক লেখা ব্যর্থ হলেও dirty: নইলে flush সফল বলে
        // অর্ধেক বদল চুপচাপ হারাত।
        staged.dirty = true;
        let result = write_all_at(&file, offset, data);
        match result {
            Ok(()) => {
                staged.expected_len = staged
                    .expected_len
                    .max(offset.saturating_add(data.len() as u64));
                // আগের আংশিক ব্যর্থতা poison হয়ে থাকে: পরের
                // সফল লেখা পুরো file ঠিক করেছে প্রমাণ নয়,
                // flush আটকাবেই।
                Ok(data.len() as u32)
            }
            Err(_) => {
                staged.write_failed = true;
                Err(VfsError::Io)
            }
        }
    }

    /// লেখার জন্য staging file তৈরি। আগের file হলে cache থেকে
    /// কপি আসে, যাতে মাঝখানে লিখলেও বাকি byte ঠিক থাকে।
    fn stage(&mut self, path: &str) -> Result<(), VfsError> {
        let existing_staged = self.staged_lock().get(&staged_key(path)).map(|staged| {
            (
                staged.folder,
                staged.file.metadata().map(|m| m.len()).ok(),
                staged_path_intact(&staged.path),
                staged.expected_len,
                staged.dirty,
            )
        });
        if let Some((folder, actual, intact, expected_len, dirty)) = existing_staged {
            {
                let engine = Self::lock_ready_engine(&self.engine)?;
                Self::authorize(&engine, DeviceAction::Modify, &folder)?;
            }
            // Staging path হারিয়েছে/symlink swap, বা handle
            // এর file বাইরে থেকে কাটা: dirty হলে সম্পাদনা
            // বিশ্বাসযোগ্য নয়, খালি/কাটা/লক্ষ্যের file দিয়ে
            // ভান নয়। Dirty না হলে আবার stage করা যায়।
            // মাপ handle থেকে, swap লক্ষ্যের মাপে মিল নয়।
            if intact && actual == Some(expected_len) {
                return Ok(());
            }
            // write_failed poison: মাপ মিললেও flush আটকাবে,
            // এখানে expected_len বদলে poison মোছা নয়।
            if dirty {
                return Err(VfsError::Io);
            }
            // আবার stage করার আগে পুরনো staging file ও
            // মোছা: map থেকে সরিয়ে file রেখে দিলে কাটা/
            // বদলানো plaintext orphan হয়ে থাকত।
            let old = self.staged_lock().remove(&staged_key(path));
            if let Some(old) = old {
                let StagedFile { path, file, .. } = old;
                drop(file);
                self.discard_staged_path(path);
            }
        }
        let (parent, name) = parent_and_name(path)?;
        validate_name(&name).map_err(|_| VfsError::InvalidName)?;
        // Lock যাচাই এই guard এর ভিতরেই: ensure_ready র পর
        // lock হয়ে গেলে নতুন staged plaintext বানানো নয়।
        // Resolve/অনুমতি engine lock এ, কিন্তু download আর
        // copy lock ছেড়ে: বড় file stage করার সময় UI
        // আটকাবে না। Insert এর আগে আবার যাচাই হয়, মাঝখানে
        // lock/বদল হলে staging plaintext মুছে error।
        let (folder, existing, existing_revision) = {
            let engine = Self::lock_ready_engine(&self.engine)?;
            let folder = match self.resolve(&engine, &parent)? {
                Resolved::Folder(id) => id,
                Resolved::File(_) => return Err(VfsError::NotDirectory),
            };
            Self::authorize(&engine, DeviceAction::Modify, &folder)?;
            let existing = match self.resolve(&engine, path) {
                Ok(Resolved::File(id)) => Some(id),
                Ok(Resolved::Folder(_)) => return Err(VfsError::IsDirectory),
                Err(VfsError::NotFound) => None,
                Err(e) => return Err(e),
            };
            let revision = existing.and_then(|id| engine.index.files.get(&id).map(|f| f.revision));
            (folder, existing, revision)
        };
        std::fs::create_dir_all(&self.staging_dir).map_err(|_| VfsError::Io)?;
        // create_new private অধিকারে (Unix 0600, Windows
        // protected DACL): staged plaintext অন্য local user
        // পড়তে পারবে না। নাম সংঘর্ষে অন্য staged file কেটে
        // ফেলা নয়, নতুন নামে আবার চেষ্টা। সব চেষ্টায় সংঘর্ষ
        // হলে এগোনো নয়: শেষ নামটা অন্য কারো file/symlink
        // হতে পারে, তাতে copy করলে সেটাই নষ্ট হতো।
        // Random না পেলেও অনুমানযোগ্য নাম নয় (fail-closed)।
        // Handle খোলা থাকে: cache copy ওই handle দিয়েই,
        // path আবার খুলে নয়। Path দিয়ে fs::copy করলে
        // মাঝের ফাঁকে symlink বদল বা source এর permission
        // dest এ বসে private অধিকার নষ্ট হতে পারত।
        let mut staging = None;
        for _ in 0..16 {
            let candidate = self
                .staging_dir
                .join(format!("stage-{}", hex_random().ok_or(VfsError::Io)?));
            match crate::engine::create_private_file(&candidate) {
                Ok(file) => {
                    staging = Some((candidate, file));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(VfsError::Io),
            }
        }
        let (staging_path, mut staging_file) = staging.ok_or(VfsError::Io)?;
        let staged_len = match existing {
            Some(id) => (|| -> Result<u64, VfsError> {
                let cache = self.download_cache(id)?;
                let cache_len = std::fs::metadata(&cache).map(|m| m.len()).ok();
                let copied = std::fs::File::open(&cache)
                    .and_then(|mut src| io::copy(&mut src, &mut staging_file));
                // সীমার চেয়ে বড় file cache এ পড়ে থাকবে না।
                Self::lock_engine(&self.engine).release_cache_file(&cache);
                match (copied, cache_len) {
                    (Ok(copied), Some(len)) if copied == len => Ok(len),
                    _ => Err(VfsError::Io),
                }
            })(),
            None => Ok(0),
        };
        // Data আগে fsync, তারপর dir sync: উল্টো হলে power
        // loss এ entry থাকলেও data কাটা থাকতে পারত।
        let sync_result = staging_file.sync_all();
        // Handle বন্ধ নয়: entry তে থেকে যাবে, পরের সব
        // read/write/flush এই handle এর clone দিয়েই হবে,
        // path আবার খুলে নয়।
        // নতুন staging entry টেকসই করা: power loss এ entry
        // হারালে staged সম্পাদনার ভিত্তিটাই থাকত না।
        // Sync ব্যর্থ হলে সম্পাদনা গৃহীত বলে চালানো নয়।
        let dir_sync = sync_dir(&self.staging_dir);
        let expected_len = match staged_len.and_then(|len| {
            sync_result
                .map_err(|_| VfsError::Io)
                .and(dir_sync.map_err(|_| VfsError::Io))
                .map(|()| len)
        }) {
            Ok(len) => len,
            Err(e) => {
                // আংশিক plaintext staging পড়ে থাকবে না।
                // মোছার আগে handle বন্ধ।
                drop(staging_file);
                self.discard_staged_path(staging_path.clone());
                return Err(e);
            }
        };
        // Insert এর আগে শেষ যাচাই: মাঝখানে lock হলে বা
        // আসল file বদলে/সরে গেলে এই staging রূপটা ভুল
        // ভিত্তির ওপর দাঁড়াত, মুছে error।
        {
            let engine = match Self::lock_ready_engine(&self.engine) {
                Ok(engine) => engine,
                Err(e) => {
                    drop(staging_file);
                    self.discard_staged_path(staging_path.clone());
                    return Err(e);
                }
            };
            let still_valid = Self::authorize(&engine, DeviceAction::Modify, &folder).is_ok()
                && match existing {
                    Some(id) => engine.index.files.get(&id).is_some_and(|f| {
                        !f.trashed
                            && f.folder == folder
                            && f.name == name
                            && Some(f.revision) == existing_revision
                    }),
                    None => true,
                };
            if !still_valid {
                drop(staging_file);
                self.discard_staged_path(staging_path.clone());
                return Err(VfsError::Io);
            }
        }
        let ino = match existing {
            Some(id) => self.ino_for(&id),
            None => self.fresh_ino(),
        };
        self.staged_lock().insert(
            staged_key(path),
            StagedFile {
                path: staging_path,
                file: staging_file,
                folder,
                name,
                existing,
                dirty: false,
                expected_len,
                write_failed: false,
                queued: None,
                flushing: false,
                ino,
            },
        );
        Ok(())
    }
}

/// Staging নামের random অংশ। OS random না পেলে None:
/// সময়/pid দিয়ে অনুমানযোগ্য নাম বানিয়ে staged plaintext
/// এর জায়গা আগে থেকে দখল/ symlink বসানোর সুযোগ দেওয়া
/// যাবে না, কাজটাই ব্যর্থ হবে (fail-closed)।
fn hex_random() -> Option<String> {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

impl<T: ChannelTransport> DriveBackend for MountBackend<T> {
    fn lookup(&self, path: &str) -> Result<Node, VfsError> {
        self.ensure_ready()?;
        // Prune পড়ার ডাকেই: staged হিসাব Mutex এ, finalize
        // হওয়া staged stale রূপে সার্ভ হবে না, download
        // চললেও lookup আটকাবে না (engine lock শুধু ছোট
        // হিসাবের মুহূর্তে)।
        self.prune_queued();
        let engine = Self::lock_ready_engine(&self.engine)?;
        self.node_for(&engine, path)
    }

    fn readdir(&self, path: &str) -> Result<Vec<Node>, VfsError> {
        self.ensure_ready()?;
        self.prune_queued();
        let (folder, child_folders, child_files) = {
            let engine = Self::lock_ready_engine(&self.engine)?;
            let folder = match self.resolve(&engine, path)? {
                Resolved::Folder(id) => id,
                Resolved::File(_) => return Err(VfsError::NotDirectory),
            };
            if !engine.device_can_traverse_folder(&folder, now_unix()) {
                return Err(VfsError::ReadOnly);
            }
            let direct = engine.device_can_access_folder(&folder, now_unix());
            let child_folders: Vec<(FolderId, String)> = engine
                .index
                .folders
                .values()
                .filter(|f| {
                    !f.trashed
                        && f.parent == Some(folder)
                        && engine.device_can_traverse_folder(&f.id, now_unix())
                })
                .map(|f| (f.id, f.name.clone()))
                .collect();
            let child_files: Vec<(FileId, String, u64)> = if direct {
                engine
                    .index
                    .files
                    .values()
                    .filter(|f| !f.trashed && f.folder == folder)
                    .map(|f| (f.id, f.name.clone(), f.manifest.total_plaintext_len))
                    .collect()
            } else {
                Vec::new()
            };
            (folder, child_folders, child_files)
        };
        let mut nodes: Vec<Node> = Vec::new();
        for (id, name) in child_folders {
            nodes.push(Node {
                ino: self.ino_for(&id),
                kind: NodeKind::Directory,
                size: 0,
                name,
                modified_unix: 0,
            });
        }
        for (id, name, size) in child_files {
            // Staging এ থাকা file এর মাপ staging থেকেই, index এর
            // পুরনো মাপ নয়।
            let staged_path = if path == "/" {
                format!("/{name}")
            } else {
                format!("{path}/{name}")
            };
            // মাপ/mtime খোলা handle থেকে, path swap লক্ষ্যের নয়।
            let staged_info = self.staged_lock().get(&staged_key(&staged_path)).map(|s| {
                (
                    s.file.metadata().map(|m| m.len()).ok(),
                    staged_modified_unix(&s.file),
                )
            });
            let (size, modified_unix) = match staged_info {
                Some((Some(len), modified)) => (len, modified),
                Some((None, modified)) => (size, modified),
                None => (size, 0),
            };
            nodes.push(Node {
                ino: self.ino_for(&id),
                kind: NodeKind::RegularFile,
                size,
                name,
                modified_unix,
            });
        }
        // এখনো index এ না যাওয়া নতুন staging file।
        let direct = {
            let engine = Self::lock_ready_engine(&self.engine)?;
            engine.device_can_access_folder(&folder, now_unix())
        };
        let staged_nodes: Vec<Node> = self
            .staged_lock()
            .values()
            .filter(|staged| {
                direct
                    && staged.folder == folder
                    && staged.existing.is_none()
                    && !nodes.iter().any(|n| names_collide(&n.name, &staged.name))
            })
            .map(|staged| Node {
                ino: staged.ino,
                kind: NodeKind::RegularFile,
                size: staged.file.metadata().map(|m| m.len()).unwrap_or(0),
                name: staged.name.clone(),
                modified_unix: staged_modified_unix(&staged.file),
            })
            .collect();
        nodes.extend(staged_nodes);
        nodes.sort_by_key(|n| n.name.to_lowercase());
        Ok(nodes)
    }

    fn read(&self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        self.ensure_ready()?;
        self.prune_queued();
        let size = (size as usize).min(MAX_READ);
        let staged = self
            .staged_lock()
            .get(&staged_key(path))
            .map(|staged| (staged.folder, staged.path.clone(), staged.expected_len));
        if let Some((folder, staged_path, expected_len)) = staged {
            {
                let engine = Self::lock_ready_engine(&self.engine)?;
                Self::authorize(&engine, DeviceAction::Download, &folder)?;
            }
            // Path আবার খোলা নয়: entry র খোলা handle এর
            // clone staged lock এর ভিতরে, একই inode। Entry
            // বদলে গেলে পুরনো clone নয়, path মোছা/symlink
            // swap হলে fail-closed (লক্ষ্যের content ফেরত
            // যাবে না)। Clone এর পর lock ছেড়ে positional
            // পড়া, সমান্তরাল prune finalize দেখে entry
            // সরালেও clone থেকে পড়া ভাঙে না। Staged Mutex
            // ধরে I/O নয়, অন্য staged lookup/prune আটকায় না।
            let file = {
                let staged_map = self.staged_lock();
                let current = staged_map.get(&staged_key(path));
                if !current.is_some_and(|s| {
                    s.path == staged_path
                        && s.expected_len == expected_len
                        && staged_path_intact(&s.path)
                }) {
                    return Err(VfsError::Io);
                }
                let file = current
                    .unwrap()
                    .file
                    .try_clone()
                    .map_err(|_| VfsError::Io)?;
                if file.metadata().map(|m| m.len()).ok() != Some(expected_len) {
                    return Err(VfsError::Io);
                }
                file
            };
            return read_range_file(file, offset, size);
        }
        // Resolve/অনুমতি lock এ, download lock ছেড়ে, পড়ার
        // আগে আবার যাচাই: বড় file নামার সময় UI আটকাবে
        // না, মাঝখানে lock হলে plaintext ফেরত যাবে না।
        let id = {
            let engine = Self::lock_ready_engine(&self.engine)?;
            let id = match self.resolve(&engine, path)? {
                Resolved::File(id) => id,
                Resolved::Folder(_) => return Err(VfsError::IsDirectory),
            };
            let folder = engine
                .index
                .files
                .get(&id)
                .map(|file| file.folder)
                .ok_or(VfsError::NotFound)?;
            Self::authorize(&engine, DeviceAction::View, &folder)?;
            id
        };
        let cache = self.download_cache(id)?;
        // Download এর মাঝে file সরানো/trash হলে পুরনো
        // folder এর অনুমতিতে byte ফেরত নয়: বর্তমান অবস্থা
        // দিয়েই আবার যাচাই, cache থেকে পড়ার পরেও। মাঝখানে
        // lock/restriction এলে পড়া byte ফেলে error। যাচাই
        // ব্যর্থ হলেও cache release হবে, plaintext হিসাব
        // ঝুলে থাকবে না।
        let recheck = || -> Result<(), VfsError> {
            let engine = Self::lock_ready_engine(&self.engine)?;
            let current = engine
                .index
                .files
                .get(&id)
                .filter(|file| !file.trashed)
                .ok_or(VfsError::NotFound)?;
            Self::authorize(&engine, DeviceAction::Download, &current.folder)
        };
        if let Err(e) = recheck() {
            Self::lock_engine(&self.engine).release_cache_file(&cache);
            return Err(e);
        }
        let data = read_range(&cache, offset, size);
        let checked = recheck();
        Self::lock_engine(&self.engine).release_cache_file(&cache);
        checked?;
        data
    }

    fn write(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, Some(offset), data, false)
    }

    fn write_constrained(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, Some(offset), data, true)
    }

    fn write_append(&mut self, path: &str, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, None, data, false)
    }

    fn create(&mut self, path: &str, directory: bool) -> Result<Node, VfsError> {
        self.ensure_ready()?;
        self.ensure_write_open()?;
        self.prune_queued();
        let (parent, name) = parent_and_name(path)?;
        validate_name(&name).map_err(|_| VfsError::InvalidName)?;
        if is_os_junk(&name) {
            return Err(VfsError::InvalidName);
        }
        {
            let engine = Self::lock_ready_engine(&self.engine)?;
            let parent_id = match self.resolve(&engine, &parent)? {
                Resolved::Folder(id) => id,
                Resolved::File(_) => return Err(VfsError::NotDirectory),
            };
            Self::authorize(&engine, DeviceAction::Modify, &parent_id)?;
        }
        if self.staged_lock().contains_key(&staged_key(path)) {
            return Err(VfsError::AlreadyExists);
        }
        if directory {
            let mut engine = Self::lock_engine(&self.engine);
            let parent_id = match self.resolve(&engine, &parent)? {
                Resolved::Folder(id) => id,
                Resolved::File(_) => return Err(VfsError::NotDirectory),
            };
            let id = engine
                .create_folder(parent_id, &name, now_unix())
                .map_err(|e| map_engine_error(&e))?;
            Ok(Node {
                ino: self.ino_for(&id),
                kind: NodeKind::Directory,
                size: 0,
                name,
                modified_unix: now_unix(),
            })
        } else {
            {
                let engine = Self::lock_engine(&self.engine);
                match self.resolve(&engine, path) {
                    Ok(_) => return Err(VfsError::AlreadyExists),
                    Err(VfsError::NotFound) => {}
                    Err(e) => return Err(e),
                }
            }
            self.stage(path)?;
            let mut staged_map = self.staged_lock();
            let ino = match staged_map.get_mut(&staged_key(path)) {
                Some(staged) => {
                    // খালি file বানানোও একটা বদল, flush এ queue তে যাবে।
                    staged.dirty = true;
                    staged.ino
                }
                None => return Err(VfsError::Io),
            };
            Ok(Node {
                ino,
                kind: NodeKind::RegularFile,
                size: 0,
                name,
                modified_unix: now_unix(),
            })
        }
    }

    fn remove(&mut self, path: &str, directory: bool) -> Result<(), VfsError> {
        self.ensure_ready()?;
        self.ensure_write_open()?;
        self.prune_queued();
        if components(path).is_empty() {
            return Err(VfsError::InvalidName);
        }
        if self.staged_lock().contains_key(&staged_key(path)) {
            if directory {
                return Err(VfsError::NotDirectory);
            }
            let (existing, queued, staged_folder) = self
                .staged_lock()
                .get(&staged_key(path))
                .map(|staged| (staged.existing, staged.queued, staged.folder))
                .unwrap();
            {
                let engine = Self::lock_ready_engine(&self.engine)?;
                Self::authorize(&engine, DeviceAction::Modify, &staged_folder)?;
            }
            // Queue তে থাকা upload ও বাতিল: নইলে মোছা file
            // upload শেষে আবার ফিরে আসত। বাতিল না হলে (finalize
            // বাকি) file index এ এলে trash, না এলে এই remove
            // ব্যর্থ, staged থাকে।
            let mut trash_id = existing;
            if let Some((job_id, file_id)) = queued {
                let mut engine = Self::lock_engine(&self.engine);
                if !engine.cancel_upload(job_id) {
                    if engine.index.files.contains_key(&file_id) {
                        trash_id = Some(file_id);
                    } else {
                        // Finalize বাকি, বাতিল হয়নি: এখন remove
                        // সফল বললে upload শেষে file ফিরে আসত।
                        // Existing থাকলেও একই কথা, নতুন version
                        // হিসেবে ফিরত।
                        return Err(VfsError::Io);
                    }
                }
            }
            if let Some(id) = trash_id {
                // আগে index trash, সফল হলেই staging ফেলা:
                // ব্যর্থ হলে সম্পাদনা হারাবে না।
                let mut engine = Self::lock_engine(&self.engine);
                engine
                    .trash_file(id, now_unix())
                    .map_err(|e| map_engine_error(&e))?;
                drop(engine);
            }
            let removed = self.staged_lock().remove(&staged_key(path));
            if let Some(staged) = removed {
                let StagedFile { path, file, .. } = staged;
                drop(file);
                self.discard_staged_path(path);
            }
            return Ok(());
        }
        let mut engine = Self::lock_engine(&self.engine);
        match self.resolve(&engine, path)? {
            Resolved::File(id) => {
                if directory {
                    return Err(VfsError::NotDirectory);
                }
                engine
                    .trash_file(id, now_unix())
                    .map_err(|e| map_engine_error(&e))
            }
            Resolved::Folder(id) => {
                if !directory {
                    return Err(VfsError::IsDirectory);
                }
                let has_children = engine
                    .index
                    .folders
                    .values()
                    .any(|f| !f.trashed && f.parent == Some(id))
                    || engine
                        .index
                        .files
                        .values()
                        .any(|f| !f.trashed && f.folder == id)
                    || self
                        .staged_lock()
                        .values()
                        .any(|staged| staged.folder == id);
                if has_children {
                    return Err(VfsError::DirectoryNotEmpty);
                }
                engine
                    .trash_folder(id, now_unix())
                    .map_err(|e| map_engine_error(&e))
            }
        }
    }

    fn rename(&mut self, from: &str, to: &str, replace: bool) -> Result<(), VfsError> {
        self.ensure_ready()?;
        self.ensure_write_open()?;
        self.prune_queued();
        let (to_parent, to_name) = parent_and_name(to)?;
        validate_name(&to_name).map_err(|_| VfsError::InvalidName)?;
        if components(from).is_empty() {
            return Err(VfsError::InvalidName);
        }
        // শুধু case বদল: গন্তব্য নিজেই, trash করা যাবে না।
        if staged_key(from) == staged_key(to) {
            let mut engine = Self::lock_ready_engine(&self.engine)?;
            if let Some(staged) = self.staged_lock().get(&staged_key(from)) {
                Self::authorize(&engine, DeviceAction::Modify, &staged.folder)?;
            }
            // Queue তে থাকা file এর case বদল: pending entry তে
            // পুরনো নাম, finalize এ সেটাই ফিরত। Job বাতিল
            // rename এর আগেই: বাতিল ব্যর্থ হলে নাম বদলে error
            // দেওয়ার অর্ধেক অবস্থা থাকবে না।
            let queued = self
                .staged_lock()
                .get(&staged_key(from))
                .and_then(|s| s.queued);
            if let Some((job_id, file_id)) = queued {
                if engine.cancel_upload(job_id) {
                    if let Some(staged) = self.staged_lock().get_mut(&staged_key(from)) {
                        staged.queued = None;
                        staged.dirty = true;
                    }
                } else if !engine.index.files.contains_key(&file_id) {
                    // Finalize বাকি: pending entry র পুরনো নামই
                    // ফিরত, rename সফল বলা যাবে না।
                    return Err(VfsError::Io);
                }
            }
            match self.resolve(&engine, from) {
                Ok(Resolved::File(id)) => {
                    let current = engine
                        .index
                        .files
                        .get(&id)
                        .map(|f| f.name.clone())
                        .ok_or(VfsError::NotFound)?;
                    if current != to_name {
                        engine
                            .rename_file(id, &to_name, now_unix())
                            .map_err(|e| map_engine_error(&e))?;
                    }
                }
                Ok(Resolved::Folder(id)) => {
                    let current = engine
                        .index
                        .folders
                        .get(&id)
                        .map(|f| f.name.clone())
                        .ok_or(VfsError::NotFound)?;
                    if current != to_name {
                        engine
                            .rename_folder(id, &to_name, now_unix())
                            .map_err(|e| map_engine_error(&e))?;
                    }
                }
                Err(VfsError::NotFound) if self.staged_lock().contains_key(&staged_key(from)) => {}
                Err(e) => return Err(e),
            }
            if let Some(staged) = self.staged_lock().get_mut(&staged_key(from)) {
                staged.name = to_name;
            }
            return Ok(());
        }

        // গন্তব্যে flush না হওয়া সম্পাদনা (dirty staged) থাকলে
        // replace rename নয়: চুপচাপ ফেলে দিলে সম্পাদনা
        // হারাত, trash এও যেত না (index এ নেই বা পুরনো রূপ
        // আছে)। আগে flush/বন্ধ করে তারপর replace।
        if replace
            && self
                .staged_lock()
                .get(&staged_key(to))
                .is_some_and(|staged| staged.dirty)
        {
            return Err(VfsError::Io);
        }

        // Staging এ থাকা নতুন file (atomic save এর temp file
        // সহ): সব যাচাই শেষ না হওয়া পর্যন্ত staged সরানো হয়
        // না, ব্যর্থ rename এ সম্পাদনা হারায় না।
        let staged_is_new = self
            .staged_lock()
            .get(&staged_key(from))
            .is_some_and(|staged| staged.existing.is_none());
        if staged_is_new {
            let mut engine = Self::lock_ready_engine(&self.engine)?;
            let folder = match self.resolve(&engine, &to_parent)? {
                Resolved::Folder(id) => id,
                Resolved::File(_) => return Err(VfsError::NotDirectory),
            };
            let destination = self.resolve(&engine, to);
            let destination_staged = self.staged_lock().contains_key(&staged_key(to));
            match &destination {
                Ok(Resolved::Folder(_)) => return Err(VfsError::IsDirectory),
                Ok(Resolved::File(_)) if !replace => {
                    return Err(VfsError::AlreadyExists);
                }
                _ if destination_staged && !replace => {
                    return Err(VfsError::AlreadyExists);
                }
                _ => {}
            }
            if let Some(staged) = self.staged_lock().get(&staged_key(from)) {
                Self::authorize(&engine, DeviceAction::Modify, &staged.folder)?;
            }
            Self::authorize(&engine, DeviceAction::Modify, &folder)?;
            if let Some(staged) = self.staged_lock().get(&staged_key(to)) {
                Self::authorize(&engine, DeviceAction::Modify, &staged.folder)?;
            }
            // Queue তে থাকা staged rename/replace: pending entry
            // তে পুরনো নাম/folder, job বাতিল না করলে finalize এ
            // file পুরনো জায়গায় ফিরত, মোছা গন্তব্যও ফিরত।
            // বাতিল না হলে (finalize বাকি) rename ব্যর্থ, কিছুই
            // বদলায়নি।
            // আগে দুটোই বাতিল করা যায় কিনা যাচাই, নইলে একটা
            // বাতিল করে দ্বিতীয়টায় আটকে অর্ধেক বদল থেকে যেত।
            let queued_jobs: Vec<(String, u64)> = [staged_key(from), staged_key(to)]
                .into_iter()
                .filter_map(|key| {
                    self.staged_lock()
                        .get(&key)
                        .and_then(|s| s.queued)
                        .map(|(job_id, _)| (key, job_id))
                })
                .collect();
            for (_, job_id) in &queued_jobs {
                let cancellable = engine.queue.job(*job_id).is_some_and(|j| !j.is_finished());
                if !cancellable {
                    return Err(VfsError::Io);
                }
            }
            for (key, job_id) in queued_jobs {
                if !engine.cancel_upload(job_id) {
                    return Err(VfsError::Io);
                }
                if let Some(staged) = self.staged_lock().get_mut(&key) {
                    staged.queued = None;
                    staged.dirty = true;
                }
            }
            // Atomic save: temp file টা গন্তব্য file এরই নতুন
            // version, আলাদা file নয়। আগেরটা trash করে
            // নতুন id বানালে পুরনো version history গন্তব্য
            // থেকে বিচ্ছিন্ন হয়ে যেত (trash এর ভিতরে আলাদা
            // file), আর flush এর আগেই lock/crash হলে আসল
            // file টা trash এ চলে গিয়ে নামটা হারাত। তাই
            // গন্তব্যের id টাই staged এর existing হয়, flush
            // এ replace upload হয়ে version ইতিহাস একই file
            // এই থাকে, flush না হলে আসলটা অক্ষত থাকে।
            let replaced_existing = if replace {
                match destination {
                    Ok(Resolved::File(id)) => Some(id),
                    _ => None,
                }
            } else {
                None
            };
            // Guard ধরে staged সরানো: মাঝপথে lock ঢুকবে না।
            if destination_staged {
                let old = self.staged_lock().remove(&staged_key(to));
                if let Some(old) = old {
                    let StagedFile { path, file, .. } = old;
                    drop(file);
                    self.discard_staged_path(path);
                }
            }
            let mut staged = self
                .staged_lock()
                .remove(&staged_key(from))
                .ok_or(VfsError::NotFound)?;
            staged.folder = folder;
            staged.name = to_name;
            if replaced_existing.is_some() {
                staged.existing = replaced_existing;
                // Replace টা flush এ যেতেই হবে: queued বাতিলে
                // dirty হয়েই থাকে, তবু clean থাকলে flush
                // কিছু না করে পুরনো content ই রেখে দিত।
                staged.dirty = true;
            }
            self.staged_lock().insert(staged_key(to), staged);
            return Ok(());
        }

        let mut engine = Self::lock_ready_engine(&self.engine)?;
        let from_resolved = self.resolve(&engine, from)?;
        let to_parent_id = match self.resolve(&engine, &to_parent)? {
            Resolved::Folder(id) => id,
            Resolved::File(_) => return Err(VfsError::NotDirectory),
        };
        // Folder নিজের ভিতরে নয়, গন্তব্য trash করার আগেই যাচাই।
        if let Resolved::Folder(id) = from_resolved {
            let mut cursor = Some(to_parent_id);
            let mut hops = 0usize;
            while let Some(current) = cursor {
                if current == id {
                    return Err(VfsError::InvalidName);
                }
                hops += 1;
                if hops > engine.index.folders.len() + 1 {
                    return Err(VfsError::InvalidName);
                }
                cursor = engine.index.folders.get(&current).and_then(|f| f.parent);
            }
        }
        if let Some(staged) = self.staged_lock().get(&staged_key(from)) {
            Self::authorize(&engine, DeviceAction::Modify, &staged.folder)?;
        }
        if let Some(staged) = self.staged_lock().get(&staged_key(to)) {
            Self::authorize(&engine, DeviceAction::Modify, &staged.folder)?;
        }
        // গন্তব্যে কিছু থাকলে replace ছাড়া নয়। ধরন অমিল আর
        // খালি না থাকা folder আগেই বাতিল, কিছু trash করার আগে।
        let mut destination_to_trash: Option<Resolved> = None;
        if let Ok(existing) = self.resolve(&engine, to) {
            if !replace {
                return Err(VfsError::AlreadyExists);
            }
            match (&from_resolved, &existing) {
                (Resolved::File(_), Resolved::File(_)) => {}
                (Resolved::Folder(_), Resolved::Folder(id)) => {
                    let empty = !engine
                        .index
                        .folders
                        .values()
                        .any(|f| !f.trashed && f.parent == Some(*id))
                        && !engine
                            .index
                            .files
                            .values()
                            .any(|f| !f.trashed && f.folder == *id)
                        && !self
                            .staged_lock()
                            .values()
                            .any(|staged| staged.folder == *id);
                    if !empty {
                        return Err(VfsError::DirectoryNotEmpty);
                    }
                }
                (Resolved::Folder(_), Resolved::File(_)) => {
                    return Err(VfsError::NotDirectory);
                }
                (Resolved::File(_), Resolved::Folder(_)) => {
                    return Err(VfsError::IsDirectory);
                }
            }
            // গন্তব্যের staged upload job trash/move এর আগেই
            // বাতিল: পরে বাতিল ব্যর্থ হলে rename অর্ধেক হয়ে
            // error ফিরত (গন্তব্য trash, উৎস সরানো)। বাতিল
            // ব্যর্থ হলে এখনো কিছুই বদলায়নি। বাতিল সফল অথচ
            // পরে move ব্যর্থ হলে staged dirty থাকে, flush এ
            // আবার queue তে যাবে, সম্পাদনা হারাবে না।
            if let Some((job_id, _)) = self
                .staged_lock()
                .get(&staged_key(to))
                .and_then(|s| s.queued)
            {
                if !engine.cancel_upload(job_id) {
                    return Err(VfsError::Io);
                }
                if let Some(staged) = self.staged_lock().get_mut(&staged_key(to)) {
                    staged.queued = None;
                    staged.dirty = true;
                }
            }
            // Trash এখনই নয়: move/rename এর সাথে এক journal
            // batch এ যাবে, মাঝপথে ব্যর্থতায় অর্ধেক বদল নয়।
            destination_to_trash = Some(existing);
        } else if self.staged_lock().contains_key(&staged_key(to)) {
            if !replace {
                return Err(VfsError::AlreadyExists);
            }
            // শুধু staged গন্তব্য (index এ নেই): queued job
            // move এর আগেই বাতিল, ওপরের একই কারণে।
            if let Some((job_id, _)) = self
                .staged_lock()
                .get(&staged_key(to))
                .and_then(|s| s.queued)
            {
                if !engine.cancel_upload(job_id) {
                    return Err(VfsError::Io);
                }
                if let Some(staged) = self.staged_lock().get_mut(&staged_key(to)) {
                    staged.queued = None;
                    staged.dirty = true;
                }
            }
        }
        // উৎসের queued staged job বাতিল: pending entry তে
        // পুরনো নাম/folder, finalize এ পুরনো জায়গায় ফিরত।
        if let Resolved::File(_) = from_resolved {
            if let Some((job_id, _)) = self
                .staged_lock()
                .get(&staged_key(from))
                .and_then(|s| s.queued)
            {
                if !engine.cancel_upload(job_id) {
                    return Err(VfsError::Io);
                }
                if let Some(staged) = self.staged_lock().get_mut(&staged_key(from)) {
                    staged.queued = None;
                    staged.dirty = true;
                }
            }
        }
        let now = now_unix();
        // Trash+move+rename এক journal batch এ atomic: ব্যর্থ
        // হলে কিছুই বদলায়নি, rollback এর দরকারই নেই।
        match from_resolved {
            Resolved::File(id) => {
                let trash_dest = match destination_to_trash {
                    Some(Resolved::File(dest)) => Some(dest),
                    _ => None,
                };
                engine
                    .rename_move_file(id, to_parent_id, &to_name, trash_dest, now)
                    .map_err(|e| map_engine_error(&e))?;
            }
            Resolved::Folder(id) => {
                let trash_dest = match destination_to_trash {
                    Some(Resolved::Folder(dest)) => Some(dest),
                    _ => None,
                };
                engine
                    .rename_move_folder(id, to_parent_id, &to_name, trash_dest, now)
                    .map_err(|e| map_engine_error(&e))?;
            }
        }
        // গন্তব্যের queued job ওপরে, trash/move এর আগেই
        // বাতিল হয়েছে। Guard ধরে staged সরানো: মাঝপথে
        // lock ঢুকবে না।
        // গন্তব্যের পুরনো staged সম্পাদনা replace এ বাতিল।
        let old = self.staged_lock().remove(&staged_key(to));
        if let Some(old) = old {
            let StagedFile { path, file, .. } = old;
            drop(file);
            self.discard_staged_path(path);
        }
        // Staged key নতুন path এ: file নিজে, আর folder হলে
        // তার ভিতরের সব staged file এর path prefix।
        let from_key = staged_key(from);
        let to_key = staged_key(to);
        let prefix = format!("{from_key}/");
        let keys: Vec<String> = self
            .staged_lock()
            .keys()
            .filter(|key| *key == &from_key || key.starts_with(&prefix))
            .cloned()
            .collect();
        for key in keys {
            if let Some(mut staged) = self.staged_lock().remove(&key) {
                let new_key = if key == from_key {
                    staged.folder = to_parent_id;
                    staged.name = to_name.clone();
                    to_key.clone()
                } else {
                    format!("{to_key}/{}", &key[prefix.len()..])
                };
                self.staged_lock().insert(new_key, staged);
            }
        }
        Ok(())
    }

    fn truncate(&mut self, path: &str, size: u64) -> Result<(), VfsError> {
        // Sparse বিশাল truncate flush এ শূন্য byte encrypt
        // করে disk/network ভরত। যুক্তিসংগত ঊর্ধ্বসীমা।
        if size > 32 * 1024 * 1024 * 1024 {
            return Err(VfsError::Io);
        }
        self.ensure_ready()?;
        self.ensure_write_open()?;
        self.prune_queued();
        self.stage(path)?;
        let _engine = Self::lock_ready_engine(&self.engine)?;
        let mut staged_map = self.staged_lock();
        let staged = staged_map.get_mut(&staged_key(path)).ok_or(VfsError::Io)?;
        staged.dirty = true;
        // Path আবার খোলা নয়: খোলা handle এর clone, একই
        // inode। Symlink swap হলে লক্ষ্য কাটা নয়,
        // fail-closed।
        let file = match staged_path_intact(&staged.path)
            .then(|| staged.file.try_clone())
            .transpose()
        {
            Ok(Some(file)) => file,
            _ => {
                staged.write_failed = true;
                return Err(VfsError::Io);
            }
        };
        match file.set_len(size) {
            Ok(()) => {
                staged.expected_len = size;
                Ok(())
            }
            Err(_) => {
                staged.write_failed = true;
                Err(VfsError::Io)
            }
        }
    }

    fn flush(&self, path: &str) -> Result<(), VfsError> {
        self.ensure_ready()?;
        self.prune_queued();
        // একই path এর flush একটাই চলবে: দ্বিতীয়টা
        // অপেক্ষা করে, তারপর dirty না থাকলে no-op,
        // ব্যর্থ হয়ে থাকলে নিজে আবার চেষ্টা। Claim
        // staged lock এর ভিতরে, hash/encrypt lock ছেড়ে,
        // তাই অন্য file এর read/lookup আটকায় না। লেখা
        // backend exclusive lock এ সারি দেয় বলে staged
        // content মাঝপথে বদলায় না।
        let _serial = self.flush_serial.lock().unwrap_or_else(|e| e.into_inner());
        let key = staged_key(path);
        let (staging_file, folder, mut existing, name, queued, expected_len, _claim) = loop {
            let mut staged_map = self.staged_lock();
            match staged_map.get_mut(&key) {
                None => return Ok(()),
                Some(staged) if staged.flushing => {
                    drop(
                        self.flush_done
                            .wait(staged_map)
                            .unwrap_or_else(|e| e.into_inner()),
                    );
                }
                Some(staged) => {
                    if !staged.dirty {
                        return Ok(());
                    }
                    if staged.write_failed {
                        // আংশিক লেখা/truncate ব্যর্থ হয়েছিল:
                        // মাপ মিললেও content নষ্ট হতে পারে,
                        // upload নয়।
                        return Err(VfsError::Io);
                    }
                    // Path মোছা/symlink swap: লক্ষ্যের content
                    // upload নয়, fail-closed। Clone খোলা
                    // handle থেকেই, একই inode; hash/encrypt
                    // engine ওই clone থেকেই positional পড়ে।
                    if !staged_path_intact(&staged.path) {
                        return Err(VfsError::Io);
                    }
                    let staging_file = match staged.file.try_clone() {
                        Ok(file) => file,
                        Err(_) => return Err(VfsError::Io),
                    };
                    staged.flushing = true;
                    break (
                        staging_file,
                        staged.folder,
                        staged.existing,
                        staged.name.clone(),
                        staged.queued,
                        staged.expected_len,
                        FlushClaim {
                            backend: self,
                            key: key.clone(),
                            staging_path: staged.path.clone(),
                        },
                    );
                }
            }
        };
        if staging_file.metadata().map(|m| m.len()).ok() != Some(expected_len) {
            return Err(VfsError::Io);
        }
        // Hash আর encrypt engine lock ছেড়ে: বড় file flush
        // এ UI/mount আটকাবে না। Prepare/check/finish lock
        // এ, finish এ lock/অনুমতি/গন্তব্য আবার যাচাই হয়।
        let result = (|| -> Result<u64, EngineError> {
            let prepared = {
                let mut engine = Self::lock_ready_engine(&self.engine)
                    .map_err(|_| EngineError::Locked("locked".into()))?;
                Self::authorize(&engine, DeviceAction::Upload, &folder)
                    .map_err(|_| EngineError::Locked("locked".into()))?;
                // Queue তে যাওয়ার পর আবার লেখা হয়েছে: আগের
                // job বাতিল করে নতুন content queue তে যাবে।
                // বাতিল না হলে (সব part উঠে finalize বাকি)
                // index এ file এলে সেটার replace হিসেবে
                // যাবে, নইলে এই flush ব্যর্থ, staged dirty
                // থাকে।
                if let Some((job_id, file_id)) = queued {
                    if !engine.cancel_upload(job_id) {
                        if engine.index.files.contains_key(&file_id) {
                            existing = Some(file_id);
                        } else {
                            return Err(EngineError::State("finalize বাকি".into()));
                        }
                    }
                }
                // Handle variant: engine hash/encrypt এই
                // clone থেকেই করে, staging path আবার খোলে
                // না, মাঝখানে symlink swap হলেও বাইরের
                // content queue তে যাবে না।
                match existing {
                    Some(id) => engine.prepare_enqueue_replace_upload_file_handle(
                        id,
                        staging_file,
                        now_unix(),
                    )?,
                    None => engine.prepare_enqueue_upload_file_as_handle(
                        folder,
                        staging_file,
                        &name,
                        now_unix(),
                    )?,
                }
            };
            let known = prepared.hash_source()?;
            {
                let engine = Self::lock_engine(&self.engine);
                engine.check_prepared_enqueue(&prepared, known, now_unix())?;
            }
            let spool = prepared.execute()?;
            let mut engine = Self::lock_engine(&self.engine);
            engine.finish_enqueue(spool, now_unix())
        })();
        match result {
            Ok(job_id) => {
                // Staged রূপটা থেকে যাবে যতক্ষণ file index এ না
                // ঢোকে: upload শেষ হওয়ার আগেই সরিয়ে দিলে file
                // mount থেকে উধাও দেখাত, flush এর পরের lookup ও
                // ব্যর্থ হতো। Prune সেটা পরে সরায়।
                let file_id =
                    existing.or_else(|| Self::lock_engine(&self.engine).pending_file_id(job_id));
                match file_id {
                    Some(file_id) => {
                        if let Some(staged) = self.staged_lock().get_mut(&staged_key(path)) {
                            staged.dirty = false;
                            staged.queued = Some((job_id, file_id));
                            if existing.is_some() {
                                staged.existing = existing;
                            }
                        }
                    }
                    None => {
                        let removed = self.staged_lock().remove(&staged_key(path));
                        if let Some(staged) = removed {
                            let StagedFile { path, file, .. } = staged;
                            drop(file);
                            self.discard_staged_path(path);
                        }
                    }
                }
                // Job queue তে গেছে: upload worker এখনই
                // জাগুক, মিনিটের tick এর অপেক্ষা নয়।
                if let Some(wake) = &self.on_flush_enqueued {
                    wake();
                }
                Ok(())
            }
            // Replace এ content হুবহু আগেরটাই হলে ওঠার কিছু
            // নেই, সেটা সফলই, staged ফেলা নিরাপদ।
            Err(EngineError::Unchanged(_)) => {
                let removed = self.staged_lock().remove(&staged_key(path));
                if let Some(staged) = removed {
                    let StagedFile { path, file, .. } = staged;
                    drop(file);
                    self.discard_staged_path(path);
                }
                Ok(())
            }
            // Duplicate মানে একই content অন্য file/queue তে
            // আছে, এই নামের file টা index এ নেই। Staged ফেলে
            // দিলে নতুন নাম/সম্পাদনা চুপচাপ হারাত: staged
            // dirty থাকে, flush error দেয়, নাম বদলে বা মুছে
            // ব্যবহারকারীই ঠিক করবে।
            Err(EngineError::Duplicate(_)) => Err(VfsError::AlreadyExists),
            Err(_) => Err(VfsError::Io),
        }
    }

    fn state(&self) -> AppState {
        if Self::lock_engine(&self.engine).is_unlocked() {
            AppState::Ready
        } else {
            AppState::Locked
        }
    }

    fn prune(&mut self) {
        self.prune_queued();
    }
}

/// এক read এ সর্বোচ্চ byte: IPC frame এর অর্ধেক, যাতে উত্তর
/// এক frame এ ধরে। Caller cap করলেও read_range নিজে আবার
/// cap করে, অন্য পথে বড় size এলেও allocation সীমিত থাকে।
const MAX_READ: usize = MAX_FRAME / 2;

fn read_range(path: &Path, offset: u64, size: usize) -> Result<Vec<u8>, VfsError> {
    let file = std::fs::File::open(path).map_err(|_| VfsError::Io)?;
    read_range_file(file, offset, size)
}

/// Positional লেখা (pwrite/seek_write): handle clone
/// offset ভাগ করলেও লেখার জায়গা অন্য কাজের seek এ
/// সরে না।
fn write_all_at(file: &std::fs::File, mut offset: u64, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        #[cfg(unix)]
        let n = {
            use std::os::unix::fs::FileExt as _;
            file.write_at(data, offset)?
        };
        #[cfg(windows)]
        let n = {
            use std::os::windows::fs::FileExt as _;
            file.seek_write(data, offset)?
        };
        #[cfg(not(any(unix, windows)))]
        let n = {
            let mut handle = file;
            handle.seek(SeekFrom::Start(offset))?;
            handle.write(data)?
        };
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "staged write zero",
            ));
        }
        offset = offset.saturating_add(n as u64);
        data = &data[n..];
    }
    Ok(())
}

fn read_range_file(file: std::fs::File, offset: u64, size: usize) -> Result<Vec<u8>, VfsError> {
    // File এর বাকি অংশের বেশি allocation নয়: EOF এর পরে বা
    // ছোট file এ বড় size চাইলেও buffer ছোটই থাকে।
    let remaining = file
        .metadata()
        .map(|m| m.len().saturating_sub(offset))
        .map_err(|_| VfsError::Io)?;
    let size = (size.min(MAX_READ) as u64).min(remaining) as usize;
    // Positional পড়া: staged handle এর clone offset ভাগ
    // করে, seek+read হলে সমান্তরাল write এর জায়গা সরে
    // যেতে পারত।
    let mut buf = Vec::new();
    buf.try_reserve_exact(size).map_err(|_| VfsError::Io)?;
    buf.resize(size, 0);
    let mut filled = 0;
    while filled < size {
        let at = offset.saturating_add(filled as u64);
        #[cfg(unix)]
        let read = {
            use std::os::unix::fs::FileExt as _;
            file.read_at(&mut buf[filled..], at)
        };
        #[cfg(windows)]
        let read = {
            use std::os::windows::fs::FileExt as _;
            file.seek_read(&mut buf[filled..], at)
        };
        #[cfg(not(any(unix, windows)))]
        let read = {
            let mut handle = &file;
            handle
                .seek(SeekFrom::Start(at))
                .and_then(|_| handle.read(&mut buf[filled..]))
        };
        match read {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => return Err(VfsError::Io),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

fn map_engine_error(error: &EngineError) -> VfsError {
    match error {
        EngineError::AlreadyExists(_) | EngineError::Duplicate(_) => VfsError::AlreadyExists,
        EngineError::NotFound(_) => VfsError::NotFound,
        EngineError::InvalidName(_) => VfsError::InvalidName,
        EngineError::Locked(_) => VfsError::ReadOnly,
        _ => VfsError::Io,
    }
}

/// Pipe এর ওপাশে উত্তর দেওয়া। প্রতিটা request এ lock অবস্থা
/// নতুন করে দেখা হয়, মাঝপথে lock করলে পরের ডাকেই আটকাবে।
pub fn serve_stream<T: ChannelTransport, S: Read + Write>(
    backend: &mut MountBackend<T>,
    stream: &mut S,
) -> io::Result<()> {
    loop {
        let payload = match read_frame(stream) {
            Ok(payload) => payload,
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err),
        };
        let req = decode_request(&payload)?;
        let resp = handle(backend, &req);
        write_frame(stream, &encode_response(&resp))?;
    }
}

/// Shared backend এ pipe উত্তর: প্রতিটা connection নিজের
/// thread এ, পড়া shared lock এ, লেখা exclusive।
pub fn serve_stream_shared<T: ChannelTransport, S: Read + Write>(
    backend: &Arc<RwLock<MountBackend<T>>>,
    stream: &mut S,
) -> io::Result<()> {
    loop {
        let payload = match read_frame(stream) {
            Ok(payload) => payload,
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err),
        };
        let req = decode_request(&payload)?;
        let resp = handle_shared(backend, &req);
        write_frame(stream, &encode_response(&resp))?;
    }
}

/// Shared backend এ request: পড়া shared lock এ (download
/// চললেও অন্য connection এর lookup/read এগোয়), লেখা
/// exclusive। Lock অবস্থায় staged plaintext মোছা
/// exclusive lock ফাঁকা থাকলেই এই ডাকে; download চললে
/// Hello/ReadOnly উত্তরের জন্য অপেক্ষা নয়, মূল app এর
/// lock পথ download শেষে মোছা শেষ করবে।
fn handle_shared<T: ChannelTransport>(
    backend: &Arc<RwLock<MountBackend<T>>>,
    req: &Request,
) -> Response {
    fn clear_staged_if_free<T: ChannelTransport>(backend: &Arc<RwLock<MountBackend<T>>>) {
        match std::sync::RwLock::try_write(&**backend) {
            Ok(mut guard) => {
                let _ = guard.clear_staged();
            }
            Err(std::sync::TryLockError::Poisoned(e)) => {
                let _ = e.into_inner().clear_staged();
            }
            Err(std::sync::TryLockError::WouldBlock) => {}
        }
    }
    if let Request::Hello { .. } = req {
        let state = std::sync::RwLock::read(&**backend)
            .unwrap_or_else(|e| e.into_inner())
            .state();
        if state == AppState::Locked {
            clear_staged_if_free(backend);
        }
        return Response::Hello {
            version: PROTOCOL_VERSION,
            state,
        };
    }
    {
        let guard = std::sync::RwLock::read(&**backend).unwrap_or_else(|e| e.into_inner());
        if guard.state() == AppState::Locked {
            drop(guard);
            clear_staged_if_free(backend);
            return Response::Error(VfsError::ReadOnly);
        }
        guard.touch();
    }
    let result: Result<Response, VfsError> = (|| {
        Ok(match req {
            Request::Hello { .. } => unreachable!(),
            Request::Lookup { path } => Response::Node(read_guard(backend).lookup(path)?),
            Request::ReadDir { path } => Response::Entries(read_guard(backend).readdir(path)?),
            Request::Read { path, offset, size } => {
                Response::Data(read_guard(backend).read(path, *offset, *size)?)
            }
            Request::Write {
                path,
                offset,
                data,
                constrained,
                append,
            } => {
                let mut guard =
                    std::sync::RwLock::write(&**backend).unwrap_or_else(|e| e.into_inner());
                Response::Written(if *append {
                    guard.write_append(path, data)?
                } else if *constrained {
                    guard.write_constrained(path, *offset, data)?
                } else {
                    guard.write(path, *offset, data)?
                })
            }
            Request::Create { path, directory } => {
                let mut guard =
                    std::sync::RwLock::write(&**backend).unwrap_or_else(|e| e.into_inner());
                Response::Node(guard.create(path, *directory)?)
            }
            Request::Remove { path, directory } => {
                std::sync::RwLock::write(&**backend)
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(path, *directory)?;
                Response::Ok
            }
            Request::Rename { from, to, replace } => {
                std::sync::RwLock::write(&**backend)
                    .unwrap_or_else(|e| e.into_inner())
                    .rename(from, to, *replace)?;
                Response::Ok
            }
            Request::Truncate { path, size } => {
                std::sync::RwLock::write(&**backend)
                    .unwrap_or_else(|e| e.into_inner())
                    .truncate(path, *size)?;
                Response::Ok
            }
            Request::Flush { path } => {
                // Shared lock: বড় file এর hash/encrypt
                // চললেও lookup/readdir/read এগোয়।
                read_guard(backend).flush(path)?;
                Response::Ok
            }
        })
    })();
    match result {
        Ok(resp) => resp,
        Err(err) => Response::Error(err),
    }
}

/// পড়ার guard: shared lock, download চললেও অন্য
/// connection এর lookup/read এগোয়। Prune পড়ার ডাকের
/// ভিতরেই হয় (staged হিসাব Mutex এ), exclusive lock
/// নিয়ে prune করার দরকার নেই।
fn read_guard<T: ChannelTransport>(
    backend: &Arc<RwLock<MountBackend<T>>>,
) -> std::sync::RwLockReadGuard<'_, MountBackend<T>> {
    std::sync::RwLock::read(&**backend).unwrap_or_else(|e| e.into_inner())
}

fn handle<T: ChannelTransport>(backend: &mut MountBackend<T>, req: &Request) -> Response {
    if let Request::Hello { .. } = req {
        let state = backend.state();
        if state == AppState::Locked {
            let _ = backend.clear_staged();
        }
        return Response::Hello {
            version: PROTOCOL_VERSION,
            state,
        };
    }
    if backend.state() == AppState::Locked {
        // Lock এর পর staged plaintext disk এ থাকবে না।
        let _ = backend.clear_staged();
        return Response::Error(VfsError::ReadOnly);
    }
    // Drive ব্যবহারও activity: lock timeout শুধু UI দেখলে
    // Explorer এ কাজের মাঝপথে lock হয়ে flush আটকাত।
    backend.touch();
    let result: Result<Response, VfsError> = (|| {
        Ok(match req {
            Request::Hello { .. } => unreachable!(),
            Request::Lookup { path } => Response::Node(backend.lookup(path)?),
            Request::ReadDir { path } => Response::Entries(backend.readdir(path)?),
            Request::Read { path, offset, size } => {
                Response::Data(backend.read(path, *offset, *size)?)
            }
            Request::Write {
                path,
                offset,
                data,
                constrained,
                append,
            } => Response::Written(if *append {
                backend.write_append(path, data)?
            } else if *constrained {
                backend.write_constrained(path, *offset, data)?
            } else {
                backend.write(path, *offset, data)?
            }),
            Request::Create { path, directory } => {
                Response::Node(backend.create(path, *directory)?)
            }
            Request::Remove { path, directory } => {
                backend.remove(path, *directory)?;
                Response::Ok
            }
            Request::Rename { from, to, replace } => {
                backend.rename(from, to, *replace)?;
                Response::Ok
            }
            Request::Truncate { path, size } => {
                backend.truncate(path, *size)?;
                Response::Ok
            }
            Request::Flush { path } => {
                backend.flush(path)?;
                Response::Ok
            }
        })
    })();
    match result {
        Ok(resp) => resp,
        Err(err) => Response::Error(err),
    }
}

/// Windows named pipe server। Service T: drive থেকে এখানে
/// ডাকে। Pipe শুধু এই user (owner) আর SYSTEM (service) খুলতে
/// পারবে, অন্য local user নয়।
#[cfg(windows)]
pub fn spawn_pipe_server<T: ChannelTransport + Send + 'static>(
    engine: Arc<Mutex<Engine<T>>>,
    staging_dir: PathBuf,
) -> Arc<RwLock<MountBackend<T>>> {
    // একটাই pipe instance থাকলে একটা idle/ভুয়া connection
    // service কে চিরদিন আটকে রাখত। এখন একাধিক instance,
    // প্রতিটা নিজের thread এ; backend একটাই, RwLock দিয়ে
    // পড়া সমান্তরাল, লেখা একটার পর একটা (single writer)।
    // প্রথম instance FILE_FLAG_FIRST_PIPE_INSTANCE দিয়ে
    // বানানো হয়, যাতে অন্য process আগে থেকে pipe দখল করে
    // থাকলে সেটা ধরা পড়ে আর আমরা তার পেছনে লুকাই না।
    let backend = Arc::new(RwLock::new(MountBackend::new(engine, staging_dir)));
    let server_backend = backend.clone();
    std::thread::spawn(move || {
        let backend = server_backend;
        let mut first = true;
        loop {
            // Pipe নামে এই user এর SID: অন্য user এর app এর
            // pipe আলাদা, service নামের SID এর সাথে server
            // process এর আসল SID মিলিয়ে তবেই জুড়বে।
            let Some(sid) = current_user_sid() else {
                std::thread::sleep(std::time::Duration::from_secs(5));
                continue;
            };
            let Some(pipe_name) = td_mount::ipc::pipe_name_for_sid(&sid) else {
                std::thread::sleep(std::time::Duration::from_secs(5));
                continue;
            };
            match accept_pipe(first, &pipe_name, &sid) {
                Ok(mut stream) => {
                    first = false;
                    let backend = backend.clone();
                    std::thread::spawn(move || {
                        let _ = serve_stream_shared(&backend, &mut stream);
                    });
                }
                Err(_) => {
                    // Pipe বানানো না গেলে (আরেকটা app চলছে?)
                    // কিছুক্ষণ অপেক্ষা করে আবার, CPU পোড়ানো নয়।
                    std::thread::sleep(std::time::Duration::from_secs(5));
                }
            }
        }
    });
    backend
}

/// এই process এর user SID, pipe নামের জন্য।
#[cfg(windows)]
fn current_user_sid() -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token: *mut std::ffi::c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return None;
        }
        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return None;
        }
        // TOKEN_USER এর alignment pointer এর মতো; Vec<u8>
        // buffer কে সরাসরি cast করলে misaligned reference
        // হতো (UB)। usize buffer alignment নিশ্চিত করে।
        let mut buffer = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr() as *mut std::ffi::c_void,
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

#[cfg(windows)]
fn accept_pipe(first: bool, pipe_name: &str, owner_sid: &str) -> io::Result<std::fs::File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    let name: Vec<u16> = format!("{pipe_name}\0").encode_utf16().collect();
    // D:P = protected DACL, SY = LocalSystem (service),
    // আর চলমান user এর নিজের SID। OW নয়: elevated
    // অবস্থায় pipe বানালে owner Administrators হয়ে আসল
    // user বাদ পড়ত, আবার admin group অকারণে ঢুকত।
    if !crate::engine::is_valid_sid_string(owner_sid) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pipe owner SID পাওয়া যায়নি",
        ));
    }
    let sddl: Vec<u16> = format!("D:P(A;;GA;;;SY)(A;;GA;;;{owner_sid})\0")
        .encode_utf16()
        .collect();
    unsafe {
        let mut descriptor: *mut std::ffi::c_void = std::ptr::null_mut();
        let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        );
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let flags = if first {
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            PIPE_ACCESS_DUPLEX
        };
        let handle = CreateNamedPipeW(
            name.as_ptr(),
            flags,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            8,
            64 * 1024,
            64 * 1024,
            0,
            &mut attrs,
        );
        LocalFree(descriptor as _);
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let connected = ConnectNamedPipe(handle, std::ptr::null_mut());
        if connected == 0 {
            let err = io::Error::last_os_error();
            // ERROR_PIPE_CONNECTED (535) মানে client আগেই জুড়ে
            // গেছে, সেটা সফলই।
            if err.raw_os_error() != Some(535) {
                CloseHandle(handle);
                return Err(err);
            }
        }
        Ok(std::fs::File::from_raw_handle(handle as _))
    }
}

/// Mac/Linux এ drive এর folder: `~/TeleStash`। TD_MOUNT_POINT
/// দিয়ে বদলানো যায় (পরীক্ষা, অন্য জায়গায় রাখা), তবে শুধু
/// absolute path: relative path কোন folder থেকে app উঠল তার
/// ওপর নির্ভর করত। `~/TeleStash` ব্যবহার করা না গেলে
/// (নিজের file আছে, file হয়ে আছে, বা symlink) পরের খালি
/// নামটা (`~/TeleStash-2`, `-3`, ...) fallback: নিজের file
/// আড়ালে যাবে না, আবার drive ও একেবারে বন্ধ থাকবে না।
/// কোনটা বেছে নেওয়া হলো status এ দেখা যায়। HOME না থাকলে
/// বা root হলে shared temp এ সবার একই অনুমানযোগ্য নাম নয়,
/// user অনুযায়ী আলাদা নাম, নইলে অন্য user আগে থেকে ওই
/// নামে symlink বসিয়ে mount নিজের দিকে টানতে পারত।
#[cfg(unix)]
pub fn folder_mountpoint() -> PathBuf {
    folder_mountpoint_from(
        std::env::var("TD_MOUNT_POINT").ok(),
        std::env::var("HOME").ok(),
        std::env::var("USER").ok(),
        std::env::temp_dir(),
    )
}

#[cfg(unix)]
fn folder_mountpoint_from(
    explicit: Option<String>,
    home: Option<String>,
    user: Option<String>,
    temp: PathBuf,
) -> PathBuf {
    if let Some(path) = explicit {
        let path = PathBuf::from(path.trim());
        if path.is_absolute() {
            return path;
        }
    }
    if let Some(home) = home {
        let home = PathBuf::from(home.trim());
        if home.is_absolute() && home.parent().is_some() {
            for suffix in ["", "-2", "-3", "-4", "-5", "-6", "-7", "-8", "-9"] {
                let candidate = home.join(format!("TeleStash{suffix}"));
                if usable_mountpoint(&candidate) {
                    return candidate;
                }
            }
            // সব নামই ব্যস্ত: আসল নামটাই ফেরত, mount_folder
            // পরিষ্কার error দেবে কোন folder সরাতে হবে।
            return home.join("TeleStash");
        }
    }
    let who = user
        .map(|name| {
            name.chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                .collect::<String>()
        })
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("pid-{}", std::process::id()));
    temp.join(format!("TeleStash-{who}"))
}

/// Mountpoint হিসেবে চলবে কিনা: নেই (বানানো হবে), বা খালি
/// আসল folder। Symlink, file, বা ভিতরে file থাকা folder
/// চলবে না।
#[cfg(unix)]
fn usable_mountpoint(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => true,
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            std::fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_none())
        }
        _ => false,
    }
}

/// Mountpoint তৈরি/যাচাই। Symlink হলে mount নয়: mount
/// symlink এর লক্ষ্যে বসত, সেখানকার file আড়ালে যেত আর
/// folder টা কোথায় সেটাও অস্পষ্ট থাকত। File হয়ে থাকলে
/// বা ভিতরে নিজের file থাকলেও নয়। না থাকলে বানানো হয়,
/// শুধু owner এর অধিকার দিয়ে।
#[cfg(unix)]
fn prepare_mountpoint(mountpoint: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(mountpoint) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "{} একটা symlink, drive folder হিসেবে চলবে না। \
             Symlink টা সরিয়ে আবার চেষ্টা করুন।",
            mountpoint.display()
        )),
        Ok(meta) if !meta.is_dir() => Err(format!(
            "{} folder নয়, একটা file। File টা সরিয়ে আবার চেষ্টা করুন।",
            mountpoint.display()
        )),
        Ok(_) => {
            let mut entries = std::fs::read_dir(mountpoint)
                .map_err(|e| format!("{} folder পড়া গেল না: {e}", mountpoint.display()))?;
            if entries.next().is_some() {
                return Err(format!(
                    "{} folder এ নিজের file আছে, খালি folder লাগবে। \
                     File গুলো সরিয়ে আবার চেষ্টা করুন।",
                    mountpoint.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir_all(mountpoint)
                .map_err(|e| format!("{} folder বানানো গেল না: {e}", mountpoint.display()))?;
            // বানানোর পর আবার যাচাই: মাঝখানে কেউ symlink
            // বসিয়ে থাকলে সেখানে mount নয়।
            if std::fs::symlink_metadata(mountpoint)
                .map(|meta| meta.file_type().is_symlink() || !meta.is_dir())
                .unwrap_or(true)
            {
                return Err(format!(
                    "{} folder তৈরি করা গেল না, জায়গাটা বদলে গেছে। আবার চেষ্টা করুন।",
                    mountpoint.display()
                ));
            }
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(mountpoint, std::fs::Permissions::from_mode(0o700));
            Ok(())
        }
        Err(e) => Err(format!("{} folder দেখা গেল না: {e}", mountpoint.display())),
    }
}

/// Folder mount চালু করা। Folder না থাকলে বানানো হয়, ভিতরে
/// নিজের file থাকলে mount নয়: mount করলে সেগুলো আড়ালে চলে
/// যেত, ব্যবহারকারী ভাবতেন file হারিয়েছে।
#[cfg(unix)]
pub fn mount_folder<T: ChannelTransport + Send + 'static>(
    backend: &Arc<RwLock<MountBackend<T>>>,
    mountpoint: &Path,
) -> Result<td_mount::fuse::FolderMount, String> {
    prepare_mountpoint(mountpoint)?;

    td_mount::fuse::spawn_mount_backend(backend.clone(), mountpoint).map_err(|e| {
        #[cfg(target_os = "macos")]
        {
            format!(
                "Tele Stash folder mount হয়নি: {e}। macOS 26 বা পরের \
                 version এ macFUSE install করে System Settings > General > \
                 Login Items & Extensions > File System Extensions এ \
                 macFUSE চালু করে আবার চেষ্টা করুন।"
            )
        }
        #[cfg(not(target_os = "macos"))]
        {
            format!(
                "Tele Stash folder mount হয়নি: {e}। FUSE (fuse3) install \
                 আছে কিনা দেখে আবার চেষ্টা করুন।"
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{
        AdminPreset, AdminRef, ChannelRef, EngineError, LoginStep, Result, ScannedMessage,
        Settings, RECORD_CAPTION_PREFIX,
    };

    #[derive(Default)]
    struct FakeTransport {
        channels: Vec<ChannelRef>,
        next_message: i64,
        messages: Vec<(i64, i64, String, Vec<u8>)>,
        /// Download আটকে রাখার gate: বড় transfer এর সময়
        /// engine lock মুক্ত থাকে কিনা পরীক্ষায়।
        download_gate: Option<std::sync::Arc<DownloadGate>>,
        fail_uploads: bool,
    }

    #[derive(Default)]
    struct DownloadGate {
        started: std::sync::atomic::AtomicBool,
        released: (Mutex<bool>, std::sync::Condvar),
    }

    impl DownloadGate {
        fn wait(&self) {
            self.started
                .store(true, std::sync::atomic::Ordering::SeqCst);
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

    impl FakeTransport {
        fn post(&mut self, channel_id: i64, caption: String, bytes: Vec<u8>) -> i64 {
            self.next_message += 1;
            let id = self.next_message;
            self.messages.push((channel_id, id, caption, bytes));
            id
        }
    }

    impl ChannelTransport for FakeTransport {
        fn is_authorized(&mut self) -> Result<bool> {
            Ok(true)
        }
        fn request_code(&mut self, _phone: &str) -> Result<LoginStep> {
            Ok(LoginStep::NeedsCode)
        }
        fn submit_code(&mut self, _code: &str) -> Result<LoginStep> {
            Ok(LoginStep::Authorized { name: "T".into() })
        }
        fn submit_password(&mut self, _password: &str) -> Result<LoginStep> {
            Ok(LoginStep::Authorized { name: "T".into() })
        }
        fn create_private_channel(&mut self, title: &str) -> Result<ChannelRef> {
            let channel = ChannelRef {
                id: 101,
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
            if let Some(gate) = &self.download_gate {
                gate.wait();
            }
            let bytes = self.download_part(channel_id, message_id)?;
            writer.write_all(&bytes)?;
            Ok(bytes.len() as u64)
        }
        fn post_record(&mut self, channel_id: i64, kind: &str, bytes: &[u8]) -> Result<i64> {
            Ok(self.post(
                channel_id,
                format!("{RECORD_CAPTION_PREFIX}{kind}"),
                bytes.to_vec(),
            ))
        }
        fn scan_channel(&mut self, channel_id: i64) -> Result<Vec<ScannedMessage>> {
            Ok(self
                .messages
                .iter()
                .filter(|(c, _, _, _)| *c == channel_id)
                .map(|(_, id, caption, bytes)| ScannedMessage {
                    message_id: *id,
                    date_unix: 0,
                    caption: caption.clone(),
                    document: if caption.starts_with(RECORD_CAPTION_PREFIX) {
                        Some(bytes.clone())
                    } else {
                        None
                    },
                })
                .collect())
        }
        fn list_admins(&mut self, _channel_id: i64) -> Result<Vec<AdminRef>> {
            Ok(Vec::new())
        }
        fn add_admin(
            &mut self,
            _channel_id: i64,
            _username: &str,
            _preset: AdminPreset,
        ) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn mount_write_flush_read_rename_remove() {
        let dir = std::env::temp_dir().join(format!("td-mount-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.cache_dir = Some(dir.join("cache"));
        engine.spool_dir = Some(dir.join("spool"));
        engine.check_authorized().unwrap();
        engine.create_channel("Tele Stash").unwrap();
        let codes = engine
            .set_passphrase("river lantern mango bridge cloud")
            .unwrap();
        engine.confirm_codes_written(&codes[0]).unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let mut backend = MountBackend::new(engine.clone(), dir.join("staging"));

        // Folder বানিয়ে তার ভিতরে file লেখা, flush এ queue।
        backend.create("/Docs", true).unwrap();
        backend.create("/Docs/note.txt", false).unwrap();
        backend.write("/Docs/note.txt", 0, b"hello mount").unwrap();
        // Staged plaintext private অধিকারে জন্মায় (0600),
        // cache copy তে permission বদলায় না।
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let staged_path = backend
                .staged_lock()
                .get(&staged_key("/Docs/note.txt"))
                .unwrap()
                .path
                .clone();
            let mode = std::fs::metadata(&staged_path)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(backend.read("/Docs/note.txt", 6, 5).unwrap(), b"mount");
        backend.flush("/Docs/note.txt").unwrap();
        // Flush এর পর upload শেষ না হলেও file mount এ থাকবে:
        // lookup, readdir, read সবই staged রূপ থেকে।
        assert_eq!(backend.lookup("/Docs/note.txt").unwrap().size, 11);
        assert_eq!(backend.readdir("/Docs").unwrap().len(), 1);
        assert_eq!(
            backend.read("/Docs/note.txt", 0, 100).unwrap(),
            b"hello mount"
        );
        {
            let mut engine = engine.lock().unwrap();
            assert_eq!(engine.run_queue(now_unix()).unwrap(), 1);
            assert_eq!(engine.index.files.len(), 1);
        }
        let entries = backend.readdir("/Docs").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "note.txt");
        assert_eq!(entries[0].size, 11);
        assert_eq!(
            backend.read("/Docs/note.txt", 0, 100).unwrap(),
            b"hello mount"
        );

        // Rename আর remove (trash)।
        backend
            .rename("/Docs/note.txt", "/note2.txt", false)
            .unwrap();
        assert!(backend.lookup("/Docs/note.txt").is_err());
        assert_eq!(backend.lookup("/note2.txt").unwrap().size, 11);
        backend.remove("/note2.txt", false).unwrap();
        assert!(backend.lookup("/note2.txt").is_err());
        assert_eq!(backend.readdir("/").unwrap().len(), 1);

        // Atomic save: temp file লিখে আসলটার ওপর rename
        // replace, flush এ নতুন content একই file এর নতুন
        // version হয়ে উঠবে, পুরনো version ইতিহাস একই
        // file এই থাকবে, আসলটা trash এ যাবে না।
        backend.create("/doc.txt", false).unwrap();
        backend.write("/doc.txt", 0, b"old").unwrap();
        backend.flush("/doc.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        let doc_id = engine
            .lock()
            .unwrap()
            .index
            .files
            .values()
            .find(|f| f.name == "doc.txt")
            .unwrap()
            .id;
        backend.create("/.doc.txt.tmp", false).unwrap();
        backend.write("/.doc.txt.tmp", 0, b"new content").unwrap();
        backend.rename("/.doc.txt.tmp", "/doc.txt", true).unwrap();
        // Flush এর আগেই আসল file trash এ যায়নি।
        assert!(!engine.lock().unwrap().index.files[&doc_id].trashed);
        backend.flush("/doc.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert_eq!(backend.read("/doc.txt", 0, 100).unwrap(), b"new content");
        {
            let engine = engine.lock().unwrap();
            let doc = &engine.index.files[&doc_id];
            assert!(!doc.trashed);
            assert_eq!(doc.revision, 2);
            let versions = engine.versions.versions_of(&doc_id);
            assert_eq!(versions.len(), 1);
            assert_eq!(versions[0].manifest.total_plaintext_len, 3);
            assert!(
                !engine
                    .index
                    .files
                    .values()
                    .any(|f| f.name == "doc.txt" && f.trashed),
                "atomic save এ পুরনো file trash এ গেছে"
            );
        }
        assert_eq!(backend.readdir("/").unwrap().len(), 2);
        // শুধু case বদল rename file trash করবে না।
        backend.rename("/doc.txt", "/DOC.txt", false).unwrap();
        assert_eq!(backend.lookup("/doc.txt").unwrap().name, "DOC.txt");
        assert_eq!(backend.read("/DOC.txt", 0, 100).unwrap(), b"new content");
        // ব্যর্থ rename এ staged সম্পাদনা হারাবে না।
        backend.create("/draft.txt", false).unwrap();
        backend.write("/draft.txt", 0, b"draft").unwrap();
        assert!(backend.rename("/draft.txt", "/Nope/x.txt", false).is_err());
        assert_eq!(backend.read("/draft.txt", 0, 100).unwrap(), b"draft");

        // দুটো খালি file আলাদা নামে: hash এক বলে দ্বিতীয়টা
        // আটকাবে না।
        backend.create("/empty-a.txt", false).unwrap();
        backend.flush("/empty-a.txt").unwrap();
        backend.create("/empty-b.txt", false).unwrap();
        backend.flush("/empty-b.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert_eq!(backend.lookup("/empty-a.txt").unwrap().size, 0);
        assert_eq!(backend.lookup("/empty-b.txt").unwrap().size, 0);

        // Queue তে থাকা file rename: পুরনো নামে উঠবে না,
        // flush এ নতুন নামে যাবে। Queue তে থাকা file remove:
        // upload বাতিল, file ফিরবে না।
        backend.create("/queued.txt", false).unwrap();
        backend.write("/queued.txt", 0, b"queued data").unwrap();
        backend.flush("/queued.txt").unwrap();
        backend
            .rename("/queued.txt", "/renamed-queued.txt", false)
            .unwrap();
        backend.flush("/renamed-queued.txt").unwrap();
        backend.create("/gone.txt", false).unwrap();
        backend.write("/gone.txt", 0, b"gone data").unwrap();
        backend.flush("/gone.txt").unwrap();
        backend.remove("/gone.txt", false).unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert!(backend.lookup("/queued.txt").is_err());
        assert_eq!(
            backend.read("/renamed-queued.txt", 0, 100).unwrap(),
            b"queued data"
        );
        assert!(backend.lookup("/gone.txt").is_err());

        // Ino আলাদা আলাদা, id কেটে বানানো নয়।
        assert_ne!(
            backend.lookup("/empty-a.txt").unwrap().ino,
            backend.lookup("/empty-b.txt").unwrap().ino
        );
        // Dirty staged file বাইরে থেকে মুছে গেলে read/flush
        // পরিষ্কার error, খালি file বলে ভান নয়।
        backend.create("/lost.txt", false).unwrap();
        backend.write("/lost.txt", 0, b"lost data").unwrap();
        let staged_path = backend
            .staged_lock()
            .get(&staged_key("/lost.txt"))
            .unwrap()
            .path
            .clone();
        std::fs::remove_file(&staged_path).unwrap();
        assert!(backend.read("/lost.txt", 0, 100).is_err());
        assert!(backend.flush("/lost.txt").is_err());
        assert!(backend.lookup("/lost.txt").is_err());

        // গন্তব্যে flush না হওয়া সম্পাদনা থাকলে replace
        // rename বাতিল, সম্পাদনা চুপচাপ হারাবে না। Staged
        // নতুন উৎস আর index এর উৎস, দুই পথেই।
        backend.create("/victim.txt", false).unwrap();
        backend.write("/victim.txt", 0, b"unflushed").unwrap();
        backend.create("/attacker.txt", false).unwrap();
        backend.write("/attacker.txt", 0, b"new").unwrap();
        assert!(backend
            .rename("/attacker.txt", "/victim.txt", true)
            .is_err());
        assert_eq!(backend.read("/victim.txt", 0, 100).unwrap(), b"unflushed");
        assert_eq!(backend.read("/attacker.txt", 0, 100).unwrap(), b"new");
        assert!(backend.rename("/DOC.txt", "/victim.txt", true).is_err());
        assert_eq!(backend.read("/victim.txt", 0, 100).unwrap(), b"unflushed");
        backend.remove("/victim.txt", false).unwrap();
        backend.remove("/attacker.txt", false).unwrap();

        // Queued staged এর staging file বাইরে থেকে মোছা হলে
        // prune job বাতিল করে, staged dirty থাকে: নাম আটকে
        // থাকে, একই নামে নতুন file বানানো যায় না, read/flush
        // পরিষ্কার error।
        backend.create("/orphan.txt", false).unwrap();
        backend.write("/orphan.txt", 0, b"orphan data").unwrap();
        backend.flush("/orphan.txt").unwrap();
        let orphan_path = backend
            .staged_lock()
            .get(&staged_key("/orphan.txt"))
            .unwrap()
            .path
            .clone();
        std::fs::remove_file(&orphan_path).unwrap();
        assert!(backend.lookup("/orphan.txt").is_err());
        assert!(backend.create("/orphan.txt", false).is_err());
        assert!(backend.flush("/orphan.txt").is_err());
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert!(backend.lookup("/orphan.txt").is_err());
        backend.remove("/orphan.txt", false).unwrap();
        assert!(backend.lookup("/orphan.txt").is_err());

        // একই content অন্য নামে: duplicate flush error দেবে,
        // staged ফেলে দিয়ে নতুন নামটা চুপচাপ হারাবে না।
        backend.create("/dup-a.txt", false).unwrap();
        backend.write("/dup-a.txt", 0, b"same bytes").unwrap();
        backend.flush("/dup-a.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        backend.create("/dup-b.txt", false).unwrap();
        backend.write("/dup-b.txt", 0, b"same bytes").unwrap();
        assert!(backend.flush("/dup-b.txt").is_err());
        // Retry তেও spool বানানো নয়: duplicate hash দিয়েই
        // আগেই ধরা, spool root খালি থাকবে।
        assert!(backend.flush("/dup-b.txt").is_err());
        assert_eq!(std::fs::read_dir(dir.join("spool")).unwrap().count(), 0);
        assert_eq!(backend.read("/dup-b.txt", 0, 100).unwrap(), b"same bytes");
        backend.remove("/dup-b.txt", false).unwrap();
        assert!(backend.lookup("/dup-b.txt").is_err());

        // Lock থাকলে state Locked, handle ReadOnly দেবে।
        engine.lock().unwrap().lock();
        assert_eq!(backend.state(), AppState::Locked);
        let resp = handle(&mut backend, &Request::Lookup { path: "/".into() });
        assert_eq!(resp, Response::Error(VfsError::ReadOnly));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flush_dirty_staged_survives_clear_staged() {
        // Lock/quit পথ: dirty সম্পাদনা flush হয়ে queue
        // তে উঠবে, তারপর clear_staged plaintext মুছলেও
        // upload queue থেকে file ফিরবে। আগে flush ছাড়া
        // clear মানেই সম্পাদনা হারানো ছিল।
        let dir = std::env::temp_dir().join(format!("td-mount-flush-dirty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.cache_dir = Some(dir.join("cache"));
        engine.spool_dir = Some(dir.join("spool"));
        engine.check_authorized().unwrap();
        engine.create_channel("Tele Stash").unwrap();
        let codes = engine
            .set_passphrase("river lantern mango bridge cloud")
            .unwrap();
        engine.confirm_codes_written(&codes[0]).unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let mut backend = MountBackend::new(engine.clone(), dir.join("staging"));
        backend.create("/edit.txt", false).unwrap();
        backend.write("/edit.txt", 0, b"unsaved edit").unwrap();
        // Handle বন্ধের flush হয়নি, সরাসরি lock/quit পথ।
        assert_eq!(backend.flush_dirty_staged().unwrap().0, 1);
        // Flush আর lock এর মাঝে নতুন write ঢুকবে না।
        assert!(backend.write("/edit.txt", 0, b"late").is_err());
        backend.clear_staged().unwrap();
        // Staged plaintext গেছে, কিন্তু queue তে কাজ আছে।
        assert!(engine.lock().unwrap().queue.has_unfinished_work());
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert_eq!(backend.read("/edit.txt", 0, 100).unwrap(), b"unsaved edit");
        // Unlock অবস্থায় gate আবার খোলে, লেখা চলে।
        backend.write("/edit.txt", 0, b"second edit!").unwrap();
        // Locked অবস্থায় flush চেষ্টা আটকায় না, quit পথ
        // এগোতে পারে।
        engine.lock().unwrap().lock();
        assert_eq!(backend.flush_dirty_staged().unwrap().0, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_queued_deletes_dropped_staged_plaintext() {
        // Clean, queue তে নেই, অথচ staging file কাটা/বদলানো:
        // prune entry ফেলে দিলে file টাও মুছতে হবে, নইলে
        // plaintext orphan হয়ে disk এ থেকে যেত।
        let dir = std::env::temp_dir().join(format!("td-prune-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let staged_path = dir.join("stage-orphan");
        std::fs::write(&staged_path, b"secret plaintext").unwrap();
        let engine = Arc::new(Mutex::new(Engine::new(
            FakeTransport::default(),
            Settings::default(),
        )));
        let backend = MountBackend::new(engine, dir.clone());
        backend.staged_lock().insert(
            staged_key("/note.txt"),
            StagedFile {
                path: staged_path.clone(),
                file: std::fs::File::open(&staged_path).unwrap(),
                folder: ROOT_FOLDER_ID,
                name: "note.txt".into(),
                existing: None,
                dirty: false,
                expected_len: 999,
                write_failed: false,
                queued: None,
                flushing: false,
                ino: 42,
            },
        );
        backend.prune_queued();
        assert!(backend.staged_lock().is_empty());
        assert!(!staged_path.exists(), "staged plaintext orphan থেকে গেছে");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn staged_symlink_swap_never_touches_target_and_handle_identity_holds() {
        // Regression (staged handle race): staging path বদলে
        // symlink বসালে read/write/truncate/flush লক্ষ্যে
        // যাবে না, fail-closed। Regular file swap এ content
        // খোলা handle এর একই inode থেকেই পড়া/লেখা/flush
        // হবে, swap file টা অক্ষত থাকবে।
        use std::os::unix::fs::MetadataExt as _;
        let dir = std::env::temp_dir().join(format!(
            "td-staged-swap-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.cache_dir = Some(dir.join("cache"));
        engine.spool_dir = Some(dir.join("spool"));
        engine.check_authorized().unwrap();
        engine.create_channel("Tele Stash").unwrap();
        let codes = engine
            .set_passphrase("river lantern mango bridge cloud")
            .unwrap();
        engine.confirm_codes_written(&codes[0]).unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let mut backend = MountBackend::new(engine.clone(), dir.join("staging"));

        // Symlink swap, লক্ষ্য হুবহু একই মাপের।
        backend.create("/note.txt", false).unwrap();
        backend.write("/note.txt", 0, b"staged secret").unwrap();
        let (staged_path, handle_ino) = {
            let staged_map = backend.staged_lock();
            let staged = staged_map.get(&staged_key("/note.txt")).unwrap();
            (staged.path.clone(), staged.file.metadata().unwrap().ino())
        };
        let target = dir.join("outside.txt");
        std::fs::write(&target, b"outside data!").unwrap();
        std::fs::remove_file(&staged_path).unwrap();
        std::os::unix::fs::symlink(&target, &staged_path).unwrap();
        // Handle পরিচয় একই inode, path এখন অন্য inode।
        {
            let staged_map = backend.staged_lock();
            let staged = staged_map.get(&staged_key("/note.txt")).unwrap();
            assert_eq!(staged.file.metadata().unwrap().ino(), handle_ino);
            assert_ne!(
                std::fs::symlink_metadata(&staged_path).unwrap().ino(),
                handle_ino
            );
        }
        assert!(backend.read("/note.txt", 0, 100).is_err());
        assert!(backend.write("/note.txt", 0, b"PWNED SECRET!").is_err());
        assert!(backend.truncate("/note.txt", 0).is_err());
        assert!(backend.flush("/note.txt").is_err());
        assert!(backend.lookup("/note.txt").is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"outside data!");
        assert_eq!(engine.lock().unwrap().run_queue(now_unix()).unwrap(), 0);
        backend.remove("/note.txt", false).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"outside data!");

        // Regular file swap: একই মাপের অন্য file বসলেও
        // read/write/flush আসল inode এই, swap file অক্ষত।
        backend.create("/swap.txt", false).unwrap();
        backend.write("/swap.txt", 0, b"original").unwrap();
        let swap_path = backend
            .staged_lock()
            .get(&staged_key("/swap.txt"))
            .unwrap()
            .path
            .clone();
        std::fs::remove_file(&swap_path).unwrap();
        std::fs::write(&swap_path, b"attacker").unwrap();
        assert_eq!(backend.read("/swap.txt", 0, 100).unwrap(), b"original");
        backend.write("/swap.txt", 0, b"patched!").unwrap();
        assert_eq!(backend.read("/swap.txt", 0, 100).unwrap(), b"patched!");
        backend.flush("/swap.txt").unwrap();
        assert_eq!(std::fs::read(&swap_path).unwrap(), b"attacker");
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert_eq!(backend.read("/swap.txt", 0, 100).unwrap(), b"patched!");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_write_failure_poisons_flush() {
        // আংশিক লেখা ব্যর্থ হলে poison: পরের সফল লেখা বা
        // truncate poison মোছে না, flush upload করে না।
        let dir = std::env::temp_dir().join(format!(
            "td-poison-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.cache_dir = Some(dir.join("cache"));
        engine.spool_dir = Some(dir.join("spool"));
        engine.check_authorized().unwrap();
        engine.create_channel("Tele Stash").unwrap();
        let codes = engine
            .set_passphrase("river lantern mango bridge cloud")
            .unwrap();
        engine.confirm_codes_written(&codes[0]).unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let mut backend = MountBackend::new(engine.clone(), dir.join("staging"));
        backend.create("/note.txt", false).unwrap();
        backend.write("/note.txt", 0, b"hello").unwrap();
        // ব্যর্থ আংশিক লেখার অবস্থা বসানো হলো।
        backend
            .staged_lock()
            .get_mut(&staged_key("/note.txt"))
            .unwrap()
            .write_failed = true;
        // পরের সফল লেখা আর truncate দুটোই poison মোছে না।
        backend.write("/note.txt", 0, b"HELLO").unwrap();
        assert!(backend.flush("/note.txt").is_err());
        backend.truncate("/note.txt", 5).unwrap();
        assert!(backend.flush("/note.txt").is_err());
        // Queue তে কিছু যায়নি।
        assert_eq!(engine.lock().unwrap().run_queue(now_unix()).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_staged_delete_is_retried_not_forgotten() {
        // মোছা ব্যর্থ হলে path হিসাবে থাকে, পরের চেষ্টায়
        // মোছে; map থেকে সরলেই plaintext ভুলে যাওয়া নয়।
        let dir =
            std::env::temp_dir().join(format!("td-pending-delete-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Arc::new(Mutex::new(Engine::new(
            FakeTransport::default(),
            Settings::default(),
        )));
        let backend = MountBackend::new(engine, dir.clone());
        // Directory কে file বলে মোছা ব্যর্থ হবে।
        let stuck = dir.join("stage-stuck");
        std::fs::create_dir_all(&stuck).unwrap();
        backend.discard_staged_path(stuck.clone());
        assert_eq!(*backend.pending_delete.lock().unwrap(), vec![stuck.clone()]);
        // এবারও ব্যর্থ: হিসাব থাকে, error ফেরে।
        assert!(backend.retry_pending_deletes().is_err());
        assert_eq!(*backend.pending_delete.lock().unwrap(), vec![stuck.clone()]);
        // বাধা সরে গেলে retry তেই মোছে, হিসাব খালি।
        std::fs::remove_dir_all(&stuck).unwrap();
        std::fs::write(&stuck, b"plaintext").unwrap();
        backend.retry_pending_deletes().unwrap();
        assert!(backend.pending_delete.lock().unwrap().is_empty());
        assert!(!stuck.exists());
        // সফল মোছা হিসাবে জমে না।
        let gone = dir.join("stage-gone");
        std::fs::write(&gone, b"x").unwrap();
        backend.discard_staged_path(gone.clone());
        assert!(backend.pending_delete.lock().unwrap().is_empty());
        assert!(!gone.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_replace_staged_survives_until_finalize_and_recovers_on_failure() {
        // Regression: atomic-save replace এ staged entry
        // গন্তব্যের id নেয়, যেটা আগেই index এ আছে। Prune
        // শুধু index দেখে staged সরালে flush এর পর, queue
        // না চালিয়েই read এ পুরনো content ফিরত, আর upload
        // ব্যর্থ হলে নতুন content ফেরার পথ থাকত না।
        let dir = std::env::temp_dir().join(format!(
            "td-atomic-replace-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.cache_dir = Some(dir.join("cache"));
        engine.spool_dir = Some(dir.join("spool"));
        engine.check_authorized().unwrap();
        engine.create_channel("Tele Stash").unwrap();
        let codes = engine
            .set_passphrase("river lantern mango bridge cloud")
            .unwrap();
        engine.confirm_codes_written(&codes[0]).unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let mut backend = MountBackend::new(engine.clone(), dir.join("staging"));

        backend.create("/doc.txt", false).unwrap();
        backend.write("/doc.txt", 0, b"old").unwrap();
        backend.flush("/doc.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert_eq!(backend.read("/doc.txt", 0, 100).unwrap(), b"old");

        // Atomic save: temp লিখে replace rename, তারপর flush।
        backend.create("/.doc.txt.tmp", false).unwrap();
        backend.write("/.doc.txt.tmp", 0, b"new content").unwrap();
        backend.rename("/.doc.txt.tmp", "/doc.txt", true).unwrap();
        backend.flush("/doc.txt").unwrap();
        // Queue না চালিয়ে read/lookup: staged নতুন content ই
        // দেখা যাবে, index এর পুরনো রূপ নয়, staged ও থাকবে।
        assert_eq!(backend.read("/doc.txt", 0, 100).unwrap(), b"new content");
        assert_eq!(backend.lookup("/doc.txt").unwrap().size, 11);
        assert!(backend.staged_lock().contains_key(&staged_key("/doc.txt")));

        // Upload বারবার ব্যর্থ হয়ে job Failed: staged dirty
        // হয়ে ফিরবে, নতুন content তখনো পড়া যাবে।
        engine.lock().unwrap().transport().fail_uploads = true;
        let mut now = now_unix();
        for _ in 0..16 {
            now += 100_000;
            engine.lock().unwrap().run_queue(now).unwrap();
        }
        assert!(engine
            .lock()
            .unwrap()
            .queue
            .jobs
            .iter()
            .any(|j| j.state == td_core::queue::JobState::Failed));
        assert_eq!(backend.read("/doc.txt", 0, 100).unwrap(), b"new content");
        assert!(backend
            .staged_lock()
            .get(&staged_key("/doc.txt"))
            .is_some_and(|s| s.dirty && s.queued.is_none()));

        // Network ফিরলে আবার flush এ উঠবে, একই file এর
        // নতুন version হয়ে, staged তখন সরে যাবে।
        engine.lock().unwrap().transport().fail_uploads = false;
        backend.flush("/doc.txt").unwrap();
        assert_eq!(backend.read("/doc.txt", 0, 100).unwrap(), b"new content");
        engine.lock().unwrap().run_queue(now + 100_000).unwrap();
        assert_eq!(backend.read("/doc.txt", 0, 100).unwrap(), b"new content");
        assert!(!backend.staged_lock().contains_key(&staged_key("/doc.txt")));
        let engine = engine.lock().unwrap();
        let doc = engine
            .index
            .files
            .values()
            .find(|f| f.name == "doc.txt")
            .unwrap();
        assert_eq!(doc.revision, 2);
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_download_does_not_hold_engine_lock() {
        // Download আটকে থাকা অবস্থায় engine lock মুক্ত:
        // UI action চলবে, বড় transfer এ window আটকাবে না।
        let dir = std::env::temp_dir().join(format!("td-dl-lock-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.cache_dir = Some(dir.join("cache"));
        engine.spool_dir = Some(dir.join("spool"));
        engine.check_authorized().unwrap();
        engine.create_channel("Tele Stash").unwrap();
        let codes = engine
            .set_passphrase("river lantern mango bridge cloud")
            .unwrap();
        engine.confirm_codes_written(&codes[0]).unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let backend = Arc::new(RwLock::new(MountBackend::new(
            engine.clone(),
            dir.join("staging"),
        )));
        {
            let mut backend = std::sync::RwLock::write(&*backend).unwrap();
            backend.create("/big.txt", false).unwrap();
            backend.write("/big.txt", 0, b"big content here").unwrap();
            backend.flush("/big.txt").unwrap();
        }
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        engine.lock().unwrap().clear_cache().unwrap();
        let gate = std::sync::Arc::new(DownloadGate::default());
        engine.lock().unwrap().transport().download_gate = Some(gate.clone());
        let reader_backend = backend.clone();
        let reader = std::thread::spawn(move || {
            std::sync::RwLock::read(&*reader_backend)
                .unwrap()
                .read("/big.txt", 0, 100)
        });
        // Download শুরু হওয়া পর্যন্ত অপেক্ষা, তারপর engine
        // lock নেওয়া যাচ্ছে কিনা দেখা।
        for _ in 0..3000 {
            if gate.started.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let started = gate.started.load(std::sync::atomic::Ordering::SeqCst);
        // Download চলার সময় shared lock এ lookup ও
        // আটকায় না (আগে backend Mutex পুরো mount
        // থামিয়ে রাখত)।
        let lookup_free = backend
            .try_read()
            .map(|guard| guard.lookup("/big.txt").is_ok())
            .unwrap_or(false);
        let lock_free = match engine.try_lock() {
            Ok(mut engine) => {
                engine.settings.dark = !engine.settings.dark;
                true
            }
            Err(_) => false,
        };
        // Assert এর আগেই gate ছাড়া: ব্যর্থ হলেও reader
        // thread আটকে থেকে পুরো suite ঝুলবে না।
        gate.release();
        let read = reader.join().unwrap();
        assert!(started, "download gate এ পৌঁছায়নি");
        assert!(lock_free, "download এর সময় engine lock ধরা আছে, UI আটকাবে");
        assert!(lookup_free, "download এর সময় lookup আটকে আছে");
        assert_eq!(read.unwrap(), b"big content here");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_rechecks_after_download_trash() {
        // Download চলার মাঝে file trash হলে পুরনো
        // অনুমতিতে byte ফেরত নয়।
        let dir = std::env::temp_dir().join(format!("td-dl-trash-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.cache_dir = Some(dir.join("cache"));
        engine.spool_dir = Some(dir.join("spool"));
        engine.check_authorized().unwrap();
        engine.create_channel("Tele Stash").unwrap();
        let codes = engine
            .set_passphrase("river lantern mango bridge cloud")
            .unwrap();
        engine.confirm_codes_written(&codes[0]).unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let backend = Arc::new(RwLock::new(MountBackend::new(
            engine.clone(),
            dir.join("staging"),
        )));
        {
            let mut backend = std::sync::RwLock::write(&*backend).unwrap();
            backend.create("/secret.txt", false).unwrap();
            backend.write("/secret.txt", 0, b"secret bytes").unwrap();
            backend.flush("/secret.txt").unwrap();
        }
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        engine.lock().unwrap().clear_cache().unwrap();
        let file_id = engine
            .lock()
            .unwrap()
            .index
            .files
            .values()
            .next()
            .unwrap()
            .id;
        let gate = std::sync::Arc::new(DownloadGate::default());
        engine.lock().unwrap().transport().download_gate = Some(gate.clone());
        let reader_backend = backend.clone();
        let reader = std::thread::spawn(move || {
            std::sync::RwLock::read(&*reader_backend)
                .unwrap()
                .read("/secret.txt", 0, 100)
        });
        for _ in 0..3000 {
            if gate.started.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let started = gate.started.load(std::sync::atomic::Ordering::SeqCst);
        // Trash আলাদা thread এ: download transport lock ধরে
        // gate এ আটকে, trash এর journal ওই lock এর পেছনে
        // সারিতে থাকে। একই thread এ trash করে gate ছাড়তে
        // গেলে দুটোই একে অন্যের জন্য অপেক্ষা করত। Trash
        // thread engine lock নিলেই gate ছাড়া হয়, download
        // শেষে finish যাচাই trash দেখবেই।
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
        let trash_engine = engine.clone();
        let trasher = std::thread::spawn(move || {
            let mut engine = trash_engine.lock().unwrap();
            let _ = ready_tx.send(());
            engine.trash_file(file_id, now_unix()).is_ok()
        });
        let _ = ready_rx.recv();
        gate.release();
        let trashed = trasher.join().unwrap();
        let read = reader.join().unwrap();
        assert!(started, "download gate এ পৌঁছায়নি");
        assert!(trashed, "download এর মাঝে trash হয়নি");
        assert!(read.is_err(), "trash হওয়া file এর byte ফিরেছে: {read:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mount_view_and_staged_permissions_enforced() {
        let dir = std::env::temp_dir().join(format!("td-mount-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.cache_dir = Some(dir.join("cache"));
        engine.spool_dir = Some(dir.join("spool"));
        engine.check_authorized().unwrap();
        engine.create_channel("Tele Stash").unwrap();
        let codes = engine
            .set_passphrase("river lantern mango bridge cloud")
            .unwrap();
        engine.confirm_codes_written(&codes[0]).unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let mut backend = MountBackend::new(engine.clone(), dir.join("staging"));
        backend.create("/Allowed", true).unwrap();
        backend.create("/Secret", true).unwrap();
        backend.create("/Allowed/open.txt", false).unwrap();
        backend.write("/Allowed/open.txt", 0, b"open").unwrap();
        backend.flush("/Allowed/open.txt").unwrap();
        backend.create("/Secret/hidden.txt", false).unwrap();
        backend.write("/Secret/hidden.txt", 0, b"hidden").unwrap();
        backend.flush("/Secret/hidden.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        backend.create("/Secret/draft.txt", false).unwrap();
        backend.write("/Secret/draft.txt", 0, b"draft").unwrap();
        let allowed_id = engine
            .lock()
            .unwrap()
            .index
            .folders
            .values()
            .find(|f| f.name == "Allowed")
            .unwrap()
            .id;
        {
            let mut engine = engine.lock().unwrap();
            for device in engine.devices.devices.values_mut() {
                device.allowed_folders = Some([allowed_id].into_iter().collect());
            }
        }
        let root: Vec<String> = backend
            .readdir("/")
            .unwrap()
            .into_iter()
            .map(|n| n.name)
            .collect();
        assert_eq!(root, vec!["Allowed".to_string()]);
        assert!(backend.lookup("/Secret").is_err());
        assert!(backend.lookup("/Secret/hidden.txt").is_err());
        assert!(backend.read("/Secret/hidden.txt", 0, 10).is_err());
        assert!(backend.read("/Secret/draft.txt", 0, 10).is_err());
        assert!(backend.write("/Secret/draft.txt", 0, b"x").is_err());
        assert!(backend.flush("/Secret/draft.txt").is_err());
        assert!(backend.remove("/Secret/draft.txt", false).is_err());
        assert_eq!(backend.read("/Allowed/open.txt", 0, 10).unwrap(), b"open");
        // Read-only device: staged লেখা আর মালিকের কাজ
        // (recovery code/passphrase) দুটোই আটকাবে।
        {
            let mut engine = engine.lock().unwrap();
            for device in engine.devices.devices.values_mut() {
                device.allowed_folders = None;
                device.read_only = true;
            }
            assert!(engine.add_recovery_code().is_err());
            assert!(engine
                .change_passphrase(
                    "river lantern mango bridge cloud",
                    "forest river stone lantern mango"
                )
                .is_err());
        }
        assert!(backend.write("/Secret/draft.txt", 0, b"y").is_err());
        assert!(backend.flush("/Secret/draft.txt").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn folder_mount_refuses_non_empty_folder() {
        let dir = std::env::temp_dir().join(format!("td-folder-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("mine.txt"), b"mine").unwrap();
        let engine = Arc::new(Mutex::new(Engine::new(
            FakeTransport::default(),
            Settings::default(),
        )));
        let backend = Arc::new(RwLock::new(MountBackend::new(engine, dir.join("staging"))));
        let err = mount_folder(&backend, &dir).unwrap_err();
        assert!(err.contains("নিজের file আছে"), "{err}");
        // নিজের file ছোঁয়া হয়নি।
        assert_eq!(std::fs::read(dir.join("mine.txt")).unwrap(), b"mine");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn mountpoint_falls_back_when_primary_unusable() {
        let home = std::env::temp_dir().join(format!(
            "td-mountpoint-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("TeleStash")).unwrap();
        std::fs::write(home.join("TeleStash").join("mine.txt"), b"mine").unwrap();
        let home_text = home.to_string_lossy().into_owned();
        // Primary তে নিজের file: পরের খালি নাম fallback,
        // নিজের file আড়ালে যায় না।
        assert_eq!(
            folder_mountpoint_from(None, Some(home_text.clone()), None, PathBuf::from("/tmp")),
            home.join("TeleStash-2")
        );
        // Symlink primary ও চলবে না।
        std::fs::remove_dir_all(home.join("TeleStash")).unwrap();
        std::os::unix::fs::symlink(&home, home.join("TeleStash")).unwrap();
        assert_eq!(
            folder_mountpoint_from(None, Some(home_text.clone()), None, PathBuf::from("/tmp")),
            home.join("TeleStash-2")
        );
        assert!(prepare_mountpoint(&home.join("TeleStash")).is_err());
        // Explicit relative path উপেক্ষা, HOME এরটাই।
        std::fs::remove_file(home.join("TeleStash")).unwrap();
        assert_eq!(
            folder_mountpoint_from(
                Some("relative/path".into()),
                Some(home_text),
                None,
                PathBuf::from("/tmp")
            ),
            home.join("TeleStash")
        );
        // HOME নেই/root: shared temp এ user অনুযায়ী নাম।
        assert_eq!(
            folder_mountpoint_from(None, None, Some("sami".into()), PathBuf::from("/tmp")),
            PathBuf::from("/tmp/TeleStash-sami")
        );
        assert_eq!(
            folder_mountpoint_from(
                None,
                Some("/".into()),
                Some("sami".into()),
                PathBuf::from("/tmp")
            ),
            PathBuf::from("/tmp/TeleStash-sami")
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn flush_wakes_worker_and_constrained_write_keeps_eof() {
        let dir = std::env::temp_dir().join(format!(
            "td-mount-wake-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.cache_dir = Some(dir.join("cache"));
        engine.spool_dir = Some(dir.join("spool"));
        engine.check_authorized().unwrap();
        engine.create_channel("Tele Stash").unwrap();
        let codes = engine
            .set_passphrase("river lantern mango bridge cloud")
            .unwrap();
        engine.confirm_codes_written(&codes[0]).unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let mut backend = MountBackend::new(engine.clone(), dir.join("staging"));
        let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let wakes2 = wakes.clone();
        backend.set_flush_wake(Arc::new(move || {
            wakes2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }));

        backend.create("/note.txt", false).unwrap();
        backend.write("/note.txt", 0, b"hello").unwrap();
        // Flush queue তে job দিলেই wake, tick এর অপেক্ষা নয়।
        backend.flush("/note.txt").unwrap();
        assert_eq!(wakes.load(std::sync::atomic::Ordering::SeqCst), 1);
        // Dirty নয় এমন flush এ wake নয়, job ও নয়।
        backend.flush("/note.txt").unwrap();
        assert_eq!(wakes.load(std::sync::atomic::Ordering::SeqCst), 1);
        engine.lock().unwrap().run_queue(now_unix()).unwrap();

        // Constrained (paging) write EOF পেরিয়ে file বাড়ায়
        // না, বাড়তি অংশ কেটে ছোট written ফেরে।
        assert_eq!(
            backend
                .write_constrained("/note.txt", 3, b"0123456789")
                .unwrap(),
            2
        );
        assert_eq!(backend.lookup("/note.txt").unwrap().size, 5);
        assert_eq!(backend.read("/note.txt", 0, 100).unwrap(), b"hel01");
        assert_eq!(backend.write_constrained("/note.txt", 5, b"x").unwrap(), 0);
        assert_eq!(backend.lookup("/note.txt").unwrap().size, 5);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn concurrent_flush_waits_for_claim_and_reads_proceed() {
        let dir = std::env::temp_dir().join(format!(
            "td-mount-flush-claim-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.cache_dir = Some(dir.join("cache"));
        engine.spool_dir = Some(dir.join("spool"));
        engine.check_authorized().unwrap();
        engine.create_channel("Tele Stash").unwrap();
        let codes = engine
            .set_passphrase("river lantern mango bridge cloud")
            .unwrap();
        engine.confirm_codes_written(&codes[0]).unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let mut backend = MountBackend::new(engine, dir.join("staging"));
        backend.create("/note.txt", false).unwrap();
        backend.write("/note.txt", 0, b"hello").unwrap();
        // অন্য flush চলছে বলে claim বসানো: দ্বিতীয় flush
        // একই content আবার queue না দিয়ে অপেক্ষা করবে,
        // কিন্তু lookup/read আটকাবে না।
        backend
            .staged_lock()
            .get_mut(&staged_key("/note.txt"))
            .unwrap()
            .flushing = true;
        let backend = Arc::new(backend);
        let (tx, rx) = std::sync::mpsc::channel();
        let flushing_backend = backend.clone();
        let handle = std::thread::spawn(move || {
            let _ = tx.send(flushing_backend.flush("/note.txt"));
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "claim থাকা অবস্থায় দ্বিতীয় flush শেষ হয়ে গেছে"
        );
        assert_eq!(backend.lookup("/note.txt").unwrap().size, 5);
        assert_eq!(backend.read("/note.txt", 0, 100).unwrap(), b"hello");
        backend
            .staged_lock()
            .get_mut(&staged_key("/note.txt"))
            .unwrap()
            .flushing = false;
        backend.flush_done.notify_all();
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap(),
            Ok(())
        );
        handle.join().unwrap();
        // Claim সরে গেছে, পরের flush no-op।
        assert!(
            !backend
                .staged_lock()
                .get(&staged_key("/note.txt"))
                .unwrap()
                .flushing
        );
        backend.flush("/note.txt").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn append_writes_and_atomic_rename_move_replace() {
        let dir = std::env::temp_dir().join(format!(
            "td-mount-append-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut engine =
            Engine::new(FakeTransport::default(), Settings::default()).with_test_params();
        engine.cache_dir = Some(dir.join("cache"));
        engine.spool_dir = Some(dir.join("spool"));
        engine.check_authorized().unwrap();
        engine.create_channel("Tele Stash").unwrap();
        let codes = engine
            .set_passphrase("river lantern mango bridge cloud")
            .unwrap();
        engine.confirm_codes_written(&codes[0]).unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let mut backend = MountBackend::new(engine.clone(), dir.join("staging"));

        // Append: পরপর দুটো append জোড়া লাগে, আগেরটা
        // overwrite হয় না। Truncate এর পর append নতুন EOF
        // থেকে।
        backend.create("/log.txt", false).unwrap();
        backend.write("/log.txt", 0, b"one").unwrap();
        backend.write_append("/log.txt", b"-two").unwrap();
        backend.write_append("/log.txt", b"-three").unwrap();
        assert_eq!(backend.read("/log.txt", 0, 100).unwrap(), b"one-two-three");
        backend.truncate("/log.txt", 3).unwrap();
        backend.write_append("/log.txt", b"!").unwrap();
        assert_eq!(backend.read("/log.txt", 0, 100).unwrap(), b"one!");
        backend.flush("/log.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        // Index এ ওঠার পরও append staged রূপেই জোড়া লাগে।
        backend.write_append("/log.txt", b"?").unwrap();
        assert_eq!(backend.read("/log.txt", 0, 100).unwrap(), b"one!?");
        backend.flush("/log.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();

        // Move+rename যেখানে পুরনো নাম গন্তব্যে আর নতুন নাম
        // উৎসে দুটোই আটকাত: অস্থায়ী নামের batch এ তবু হয়,
        // আর গন্তব্য replace একই batch এ trash হয়।
        backend.create("/A", true).unwrap();
        backend.create("/B", true).unwrap();
        backend.create("/A/x.txt", false).unwrap();
        backend.write("/A/x.txt", 0, b"src").unwrap();
        backend.flush("/A/x.txt").unwrap();
        backend.create("/A/y.txt", false).unwrap();
        backend.write("/A/y.txt", 0, b"blocker").unwrap();
        backend.flush("/A/y.txt").unwrap();
        backend.create("/B/x.txt", false).unwrap();
        backend.write("/B/x.txt", 0, b"old dest").unwrap();
        backend.flush("/B/x.txt").unwrap();
        backend.create("/B/y.txt", false).unwrap();
        backend.write("/B/y.txt", 0, b"dest").unwrap();
        backend.flush("/B/y.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        backend.rename("/A/x.txt", "/B/y.txt", true).unwrap();
        assert_eq!(backend.read("/B/y.txt", 0, 100).unwrap(), b"src");
        assert!(backend.lookup("/A/x.txt").is_err());
        assert_eq!(backend.read("/A/y.txt", 0, 100).unwrap(), b"blocker");
        assert_eq!(backend.read("/B/x.txt", 0, 100).unwrap(), b"old dest");
        {
            let engine = engine.lock().unwrap();
            // Replace হওয়া গন্তব্য trash এ, উৎস জীবিত।
            assert!(engine
                .index
                .files
                .values()
                .any(|f| f.name == "y.txt" && f.trashed));
            assert!(engine
                .index
                .files
                .values()
                .any(|f| f.name == "y.txt" && !f.trashed));
            assert!(!engine
                .index
                .files
                .values()
                .any(|f| f.name.contains("telestash-move")));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_range_caps_allocation() {
        let dir = std::env::temp_dir().join(format!("td-read-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("big.bin");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len((MAX_READ + 10) as u64).unwrap();
        drop(file);
        // যত বড় size-ই চাওয়া হোক, এক read MAX_READ এর বেশি নয়।
        let data = read_range(&path, 0, usize::MAX).unwrap();
        assert_eq!(data.len(), MAX_READ);
        // EOF এর পরে ফাঁকা, allocation ও নয়।
        assert!(read_range(&path, (MAX_READ + 100) as u64, usize::MAX)
            .unwrap()
            .is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
