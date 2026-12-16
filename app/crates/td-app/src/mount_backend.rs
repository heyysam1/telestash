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

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use td_core::devices::DeviceAction;
use td_core::index::{name_key, names_collide, validate_name, FileId, FolderId, ROOT_FOLDER_ID};
use td_mount::ipc::{
    decode_request, encode_response, read_frame, write_frame, AppState, DriveBackend, Request,
    Response, MAX_FRAME, PROTOCOL_VERSION,
};
use td_mount::{Node, NodeKind, VfsError, ROOT_INO};

use crate::engine::{now_unix, sync_dir, ChannelTransport, Engine, EngineError};

struct StagedFile {
    /// Staging file এর path, লেখা এখানেই জমে।
    path: PathBuf,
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
    /// এই staged file এর স্থির ino, rename হলেও বদলায় না।
    ino: u64,
}

type ChildCache = (
    (usize, usize, u64, u64),
    HashMap<(FolderId, String), Resolved>,
);

pub struct MountBackend<T: ChannelTransport> {
    engine: Arc<Mutex<Engine<T>>>,
    staging_dir: PathBuf,
    staged: HashMap<String, StagedFile>,
    /// File/folder id থেকে ino: id এর প্রথম 8 byte কেটে নিলে
    /// দুটো আলাদা id একই ino পেতে পারত (truncation), তাই
    /// backend নিজে ক্রমিক ino বসায়, এক id এক ino ই থাকে।
    ino_map: RefCell<HashMap<[u8; 16], u64>>,
    next_ino: Cell<u64>,
    /// Path resolve এর child তালিকা cache: প্রতি component এ
    /// পুরো index scan (O(n)) নয়। Index বদলালে journal
    /// counter/length বদলায়, তখন cache আবার বানানো হয়।
    child_cache: RefCell<Option<ChildCache>>,
}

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
            staged: HashMap::new(),
            ino_map: RefCell::new(HashMap::new()),
            next_ino: Cell::new(ROOT_INO + 1),
            child_cache: RefCell::new(None),
        }
    }

    fn lock_engine(engine: &Arc<Mutex<Engine<T>>>) -> std::sync::MutexGuard<'_, Engine<T>> {
        engine.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn ino_for(&self, id: &[u8; 16]) -> u64 {
        if let Some(ino) = self.ino_map.borrow().get(id) {
            return *ino;
        }
        let ino = self.fresh_ino();
        self.ino_map.borrow_mut().insert(*id, ino);
        ino
    }

    fn fresh_ino(&self) -> u64 {
        let ino = self.next_ino.get();
        self.next_ino.set(ino.saturating_add(1).max(ROOT_INO + 1));
        ino
    }

    /// সব staged plaintext ফেলে দেওয়া (lock/quit)। সম্পাদনা
    /// queue তে না গিয়ে থাকলে সেটা হারাবে, কিন্তু lock এর
    /// পর plaintext disk এ পড়ে থাকা তার চেয়ে খারাপ।
    pub fn clear_staged(&mut self) {
        for (_, staged) in self.staged.drain() {
            let _ = std::fs::remove_file(&staged.path);
        }
        // Map এ নেই এমন stage-* file ও (আগের crash এর) যাবে।
        if let Ok(entries) = std::fs::read_dir(&self.staging_dir) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().starts_with("stage-") {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        // মোছা টেকসই: folder fsync না হলে power loss এ
        // staged plaintext entry ফিরে আসতে পারত, lock এর
        // পরিষ্কার তখন কাগজেই থাকত।
        sync_dir(&self.staging_dir);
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
        let engine = Self::lock_engine(engine);
        if engine.is_unlocked() {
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

    /// Queue তে যাওয়া staged file এর হিসাব মেলানো: index এ
    /// ঢুকে গেলে staged রূপ সরে যাবে (আসল file ই দেখা যাবে),
    /// job ব্যর্থ/বাতিল হয়ে file না এলে staged আবার dirty,
    /// পরের flush এ আবার queue তে যাবে, সম্পাদনা হারাবে না।
    /// Dirty staged (queue এর পর আবার লেখা) এখানে ছোঁয়া হয়
    /// না, flush নিজে সেটা সামলায়।
    fn prune_queued(&mut self) {
        // Staging file বাইরে থেকে মোছা হয়ে থাকলে: dirty নয়,
        // queue তেও নেই এমন staged ফেলে দেওয়া (পরের লেখায়
        // আবার stage হবে)। Dirty আর queued টা থাকে: queued
        // ফেলে দিলে job টা হারানো path নিয়ে চলতে থাকত আর
        // একই নামে নতুন file বানালে finalize এ সংঘর্ষ হতো।
        // থাকলে নিচের হিসাব job বাতিল করে dirty করে দেয়,
        // read/write/flush পরিষ্কার error দেয়।
        self.staged.retain(|_, staged| {
            staged.dirty
                || staged.queued.is_some()
                || std::fs::metadata(&staged.path).map(|m| m.len()).ok()
                    == Some(staged.expected_len)
        });
        if !self.staged.values().any(|s| s.queued.is_some() && !s.dirty) {
            return;
        }
        let mut engine = Self::lock_engine(&self.engine);
        if !engine.is_unlocked() {
            return;
        }
        let keys: Vec<String> = self.staged.keys().cloned().collect();
        for key in keys {
            let Some(staged) = self.staged.get(&key) else {
                continue;
            };
            let Some((job_id, file_id)) = staged.queued else {
                continue;
            };
            if staged.dirty {
                continue;
            }
            if engine.index.files.contains_key(&file_id) {
                if let Some(staged) = self.staged.remove(&key) {
                    let _ = std::fs::remove_file(&staged.path);
                }
            } else if !staged.path.exists() && engine.cancel_upload(job_id) {
                // Queued staged এর staging file বাইরে থেকে
                // মোছা: job বাতিল (হারানো path নিয়ে চললে
                // ব্যর্থতা চুপচাপ থাকত, একই নামে নতুন file
                // finalize এ সংঘর্ষ করত), staged dirty থাকে
                // যাতে নামটা আটকে থাকে আর error পরিষ্কার হয়।
                // বাতিল না হলে (finalize বাকি) queued ই থাকে,
                // file index এ এলে ওপরের শাখা সরিয়ে দেবে।
                if let Some(staged) = self.staged.get_mut(&key) {
                    staged.queued = None;
                    staged.dirty = true;
                }
            } else if engine.pending_file_id(job_id).is_none()
                || engine
                    .queue
                    .job(job_id)
                    .is_some_and(|j| j.state == td_core::queue::JobState::Failed)
            {
                // Job শেষ অথচ file index এ নেই: pending সরিয়ে
                // staged আবার dirty, নইলে file টা চিরদিন
                // "উঠছে" বলে দেখাত কিন্তু কখনো উঠত না।
                engine.cancel_upload(job_id);
                if let Some(staged) = self.staged.get_mut(&key) {
                    staged.queued = None;
                    staged.dirty = true;
                }
            }
        }
    }

    fn resolve(&self, engine: &Engine<T>, path: &str) -> Result<Resolved, VfsError> {
        let fingerprint = (
            engine.index.folders.len(),
            engine.index.files.len(),
            engine.index.journal_lamport,
            engine.index.last_journal_sequence,
        );
        if self.child_cache.borrow().as_ref().map(|(fp, _)| *fp) != Some(fingerprint) {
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
            *self.child_cache.borrow_mut() = Some((fingerprint, children));
        }
        let cache = self.child_cache.borrow();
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
        if let Some(staged) = self.staged.get(&staged_key(path)) {
            Self::authorize(engine, DeviceAction::View, &staged.folder)?;
            let size = match std::fs::metadata(&staged.path) {
                Ok(m) if m.len() == staged.expected_len => m.len(),
                // Dirty staged এর file নেই/কাটা মানে সম্পাদনা
                // হারিয়েছে, মাপ ভান করে দেখানো নয়।
                _ if staged.dirty => return Err(VfsError::Io),
                Ok(m) => m.len(),
                Err(_) => 0,
            };
            return Ok(Node {
                ino: staged.ino,
                kind: NodeKind::RegularFile,
                size,
                name: staged.name.clone(),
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
                })
            }
        }
    }

    /// লেখার জন্য staging file তৈরি। আগের file হলে cache থেকে
    /// কপি আসে, যাতে মাঝখানে লিখলেও বাকি byte ঠিক থাকে।
    fn stage(&mut self, path: &str) -> Result<(), VfsError> {
        if let Some(staged) = self.staged.get(&staged_key(path)) {
            {
                let engine = Self::lock_ready_engine(&self.engine)?;
                Self::authorize(&engine, DeviceAction::Modify, &staged.folder)?;
            }
            // Staging file হারিয়েছে বা বাইরে থেকে কাটা:
            // dirty হলে সম্পাদনা গেছে, খালি/কাটা file দিয়ে
            // ভান নয়। Dirty না হলে আবার stage করা যায়।
            let actual = std::fs::metadata(&staged.path).map(|m| m.len()).ok();
            if actual == Some(staged.expected_len) {
                return Ok(());
            }
            if staged.dirty && staged.write_failed {
                if let Some(actual) = actual {
                    let staged = self.staged.get_mut(&staged_key(path)).unwrap();
                    staged.expected_len = actual;
                    staged.write_failed = false;
                    return Ok(());
                }
            }
            if staged.dirty {
                return Err(VfsError::Io);
            }
            self.staged.remove(&staged_key(path));
        }
        let (parent, name) = parent_and_name(path)?;
        validate_name(&name).map_err(|_| VfsError::InvalidName)?;
        // Lock যাচাই এই guard এর ভিতরেই: ensure_ready র পর
        // lock হয়ে গেলে নতুন staged plaintext বানানো নয়।
        let mut engine = Self::lock_ready_engine(&self.engine)?;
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
                let cache = engine
                    .download_to_cache(id, now_unix())
                    .map_err(|_| VfsError::Io)?;
                let cache_len = std::fs::metadata(&cache).map(|m| m.len()).ok();
                let copied = std::fs::File::open(&cache)
                    .and_then(|mut src| io::copy(&mut src, &mut staging_file));
                // সীমার চেয়ে বড় file cache এ পড়ে থাকবে না।
                engine.release_cache_file(&cache);
                match (copied, cache_len) {
                    (Ok(copied), Some(len)) if copied == len => Ok(len),
                    _ => Err(VfsError::Io),
                }
            })(),
            None => Ok(0),
        };
        // Handle বন্ধ তবেই পরের write path দিয়ে খুলতে পারবে
        // (Windows এ share mode 0 ছিল)।
        drop(staging_file);
        let expected_len = match staged_len {
            Ok(len) => len,
            Err(e) => {
                // আংশিক plaintext staging পড়ে থাকবে না।
                let _ = std::fs::remove_file(&staging_path);
                return Err(e);
            }
        };
        let ino = match existing {
            Some(id) => self.ino_for(&id),
            None => self.fresh_ino(),
        };
        self.staged.insert(
            staged_key(path),
            StagedFile {
                path: staging_path,
                folder,
                name,
                existing,
                dirty: false,
                expected_len,
                write_failed: false,
                queued: None,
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
    fn lookup(&mut self, path: &str) -> Result<Node, VfsError> {
        self.ensure_ready()?;
        self.prune_queued();
        let engine = Self::lock_ready_engine(&self.engine)?;
        self.node_for(&engine, path)
    }

    fn readdir(&mut self, path: &str) -> Result<Vec<Node>, VfsError> {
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
            let size = self
                .staged
                .get(&staged_key(&staged_path))
                .and_then(|s| std::fs::metadata(&s.path).ok())
                .map(|m| m.len())
                .unwrap_or(size);
            nodes.push(Node {
                ino: self.ino_for(&id),
                kind: NodeKind::RegularFile,
                size,
                name,
            });
        }
        // এখনো index এ না যাওয়া নতুন staging file।
        let direct = {
            let engine = Self::lock_ready_engine(&self.engine)?;
            engine.device_can_access_folder(&folder, now_unix())
        };
        let staged_nodes: Vec<Node> = self
            .staged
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
                size: std::fs::metadata(&staged.path)
                    .map(|m| m.len())
                    .unwrap_or(0),
                name: staged.name.clone(),
            })
            .collect();
        nodes.extend(staged_nodes);
        nodes.sort_by_key(|n| n.name.to_lowercase());
        Ok(nodes)
    }

    fn read(&mut self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        self.ensure_ready()?;
        self.prune_queued();
        let size = size.min((MAX_FRAME / 2) as u32) as usize;
        if let Some(staged) = self.staged.get(&staged_key(path)) {
            let engine = Self::lock_ready_engine(&self.engine)?;
            Self::authorize(&engine, DeviceAction::Download, &staged.folder)?;
            if std::fs::metadata(&staged.path).map(|m| m.len()).ok() != Some(staged.expected_len) {
                return Err(VfsError::Io);
            }
            return read_range(&staged.path, offset, size);
        }
        let mut engine = Self::lock_engine(&self.engine);
        let id = match self.resolve(&engine, path)? {
            Resolved::File(id) => id,
            Resolved::Folder(_) => return Err(VfsError::IsDirectory),
        };
        if let Some(file) = engine.index.files.get(&id) {
            Self::authorize(&engine, DeviceAction::View, &file.folder)?;
        }
        let cache = engine
            .download_to_cache(id, now_unix())
            .map_err(|_| VfsError::Io)?;
        let data = read_range(&cache, offset, size);
        engine.release_cache_file(&cache);
        data
    }

    fn write(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.ensure_ready()?;
        self.prune_queued();
        self.stage(path)?;
        // Guard ধরে লেখা: ensure_ready র পর lock হয়ে গেলে
        // staged plaintext এ লেখা চলবে না, লেখার মাঝেও lock
        // ঢুকতে পারবে না।
        let _engine = Self::lock_ready_engine(&self.engine)?;
        let staged = self.staged.get_mut(&staged_key(path)).ok_or(VfsError::Io)?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&staged.path)
            .map_err(|_| VfsError::Io)?;
        // আংশিক লেখা ব্যর্থ হলেও dirty: নইলে flush সফল বলে
        // অর্ধেক বদল চুপচাপ হারাত।
        staged.dirty = true;
        let result = file
            .seek(SeekFrom::Start(offset))
            .and_then(|_| file.write_all(data));
        match result {
            Ok(()) => {
                staged.expected_len = staged
                    .expected_len
                    .max(offset.saturating_add(data.len() as u64));
                staged.write_failed = false;
                Ok(data.len() as u32)
            }
            Err(_) => {
                staged.write_failed = true;
                Err(VfsError::Io)
            }
        }
    }

    fn create(&mut self, path: &str, directory: bool) -> Result<Node, VfsError> {
        self.ensure_ready()?;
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
        if self.staged.contains_key(&staged_key(path)) {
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
            let ino = match self.staged.get_mut(&staged_key(path)) {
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
            })
        }
    }

    fn remove(&mut self, path: &str, directory: bool) -> Result<(), VfsError> {
        self.ensure_ready()?;
        self.prune_queued();
        if components(path).is_empty() {
            return Err(VfsError::InvalidName);
        }
        if self.staged.contains_key(&staged_key(path)) {
            if directory {
                return Err(VfsError::NotDirectory);
            }
            let (existing, queued, staged_folder) = self
                .staged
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
            if let Some(staged) = self.staged.remove(&staged_key(path)) {
                let _ = std::fs::remove_file(&staged.path);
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
                    || self.staged.values().any(|staged| staged.folder == id);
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
        self.prune_queued();
        let (to_parent, to_name) = parent_and_name(to)?;
        validate_name(&to_name).map_err(|_| VfsError::InvalidName)?;
        if components(from).is_empty() {
            return Err(VfsError::InvalidName);
        }
        // শুধু case বদল: গন্তব্য নিজেই, trash করা যাবে না।
        if staged_key(from) == staged_key(to) {
            let mut engine = Self::lock_ready_engine(&self.engine)?;
            if let Some(staged) = self.staged.get(&staged_key(from)) {
                Self::authorize(&engine, DeviceAction::Modify, &staged.folder)?;
            }
            // Queue তে থাকা file এর case বদল: pending entry তে
            // পুরনো নাম, finalize এ সেটাই ফিরত। Job বাতিল
            // rename এর আগেই: বাতিল ব্যর্থ হলে নাম বদলে error
            // দেওয়ার অর্ধেক অবস্থা থাকবে না।
            let queued = self.staged.get(&staged_key(from)).and_then(|s| s.queued);
            if let Some((job_id, file_id)) = queued {
                if engine.cancel_upload(job_id) {
                    if let Some(staged) = self.staged.get_mut(&staged_key(from)) {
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
                Err(VfsError::NotFound) if self.staged.contains_key(&staged_key(from)) => {}
                Err(e) => return Err(e),
            }
            if let Some(staged) = self.staged.get_mut(&staged_key(from)) {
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
                .staged
                .get(&staged_key(to))
                .is_some_and(|staged| staged.dirty)
        {
            return Err(VfsError::Io);
        }

        // Staging এ থাকা নতুন file (atomic save এর temp file
        // সহ): সব যাচাই শেষ না হওয়া পর্যন্ত staged সরানো হয়
        // না, ব্যর্থ rename এ সম্পাদনা হারায় না।
        let staged_is_new = self
            .staged
            .get(&staged_key(from))
            .is_some_and(|staged| staged.existing.is_none());
        if staged_is_new {
            let mut engine = Self::lock_ready_engine(&self.engine)?;
            let folder = match self.resolve(&engine, &to_parent)? {
                Resolved::Folder(id) => id,
                Resolved::File(_) => return Err(VfsError::NotDirectory),
            };
            let destination = self.resolve(&engine, to);
            let destination_staged = self.staged.contains_key(&staged_key(to));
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
            if let Some(staged) = self.staged.get(&staged_key(from)) {
                Self::authorize(&engine, DeviceAction::Modify, &staged.folder)?;
            }
            Self::authorize(&engine, DeviceAction::Modify, &folder)?;
            if let Some(staged) = self.staged.get(&staged_key(to)) {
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
                    self.staged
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
                if let Some(staged) = self.staged.get_mut(&key) {
                    staged.queued = None;
                    staged.dirty = true;
                }
            }
            if replace {
                if let Ok(Resolved::File(id)) = destination {
                    // Atomic save: আগেরটা trash এ, নতুনটা তার
                    // জায়গায় flush হয়ে উঠবে।
                    engine
                        .trash_file(id, now_unix())
                        .map_err(|e| map_engine_error(&e))?;
                }
            }
            // Guard ধরে staged সরানো: মাঝপথে lock ঢুকবে না।
            if destination_staged {
                if let Some(old) = self.staged.remove(&staged_key(to)) {
                    let _ = std::fs::remove_file(&old.path);
                }
            }
            let mut staged = self
                .staged
                .remove(&staged_key(from))
                .ok_or(VfsError::NotFound)?;
            staged.folder = folder;
            staged.name = to_name;
            self.staged.insert(staged_key(to), staged);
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
        if let Some(staged) = self.staged.get(&staged_key(from)) {
            Self::authorize(&engine, DeviceAction::Modify, &staged.folder)?;
        }
        if let Some(staged) = self.staged.get(&staged_key(to)) {
            Self::authorize(&engine, DeviceAction::Modify, &staged.folder)?;
        }
        // গন্তব্যে কিছু থাকলে replace ছাড়া নয়। ধরন অমিল আর
        // খালি না থাকা folder আগেই বাতিল, কিছু trash করার আগে।
        let mut trashed_destination: Option<Resolved> = None;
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
                        && !self.staged.values().any(|staged| staged.folder == *id);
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
            if let Some((job_id, _)) = self.staged.get(&staged_key(to)).and_then(|s| s.queued) {
                if !engine.cancel_upload(job_id) {
                    return Err(VfsError::Io);
                }
                if let Some(staged) = self.staged.get_mut(&staged_key(to)) {
                    staged.queued = None;
                    staged.dirty = true;
                }
            }
            match existing {
                Resolved::File(id) => {
                    engine
                        .trash_file(id, now_unix())
                        .map_err(|e| map_engine_error(&e))?;
                    trashed_destination = Some(Resolved::File(id));
                }
                Resolved::Folder(id) => {
                    engine
                        .trash_folder(id, now_unix())
                        .map_err(|e| map_engine_error(&e))?;
                    trashed_destination = Some(Resolved::Folder(id));
                }
            }
        } else if self.staged.contains_key(&staged_key(to)) {
            if !replace {
                return Err(VfsError::AlreadyExists);
            }
            // শুধু staged গন্তব্য (index এ নেই): queued job
            // move এর আগেই বাতিল, ওপরের একই কারণে।
            if let Some((job_id, _)) = self.staged.get(&staged_key(to)).and_then(|s| s.queued) {
                if !engine.cancel_upload(job_id) {
                    return Err(VfsError::Io);
                }
                if let Some(staged) = self.staged.get_mut(&staged_key(to)) {
                    staged.queued = None;
                    staged.dirty = true;
                }
            }
        }
        let now = now_unix();
        let result = match from_resolved {
            Resolved::File(id) => {
                let current = engine
                    .index
                    .files
                    .get(&id)
                    .map(|f| (f.folder, f.name.clone()))
                    .ok_or(VfsError::NotFound)?;
                let mut moved = false;
                let outcome = (|| -> Result<(), VfsError> {
                    if current.0 != to_parent_id {
                        engine
                            .move_file(id, to_parent_id, now)
                            .map_err(|e| map_engine_error(&e))?;
                        moved = true;
                    }
                    if current.1 != to_name {
                        engine
                            .rename_file(id, &to_name, now)
                            .map_err(|e| map_engine_error(&e))?;
                    }
                    Ok(())
                })();
                if outcome.is_err() && moved {
                    let _ = engine.move_file(id, current.0, now);
                }
                outcome
            }
            Resolved::Folder(id) => {
                let current = engine
                    .index
                    .folders
                    .get(&id)
                    .map(|f| (f.parent, f.name.clone()))
                    .ok_or(VfsError::NotFound)?;
                let mut moved = false;
                let outcome = (|| -> Result<(), VfsError> {
                    if current.0 != Some(to_parent_id) {
                        engine
                            .move_folder(id, to_parent_id, now)
                            .map_err(|e| map_engine_error(&e))?;
                        moved = true;
                    }
                    if current.1 != to_name {
                        engine
                            .rename_folder(id, &to_name, now)
                            .map_err(|e| map_engine_error(&e))?;
                    }
                    Ok(())
                })();
                if outcome.is_err() && moved {
                    if let Some(old_parent) = current.0 {
                        let _ = engine.move_folder(id, old_parent, now);
                    }
                }
                outcome
            }
        };
        if let Err(e) = result {
            // গন্তব্য trash হয়ে থাকলে ফিরিয়ে আনা, ব্যর্থ rename
            // এ গন্তব্য হারাবে না।
            match trashed_destination {
                Some(Resolved::File(id)) => {
                    let _ = engine.restore_file(id, now);
                }
                Some(Resolved::Folder(id)) => {
                    let _ = engine.restore_folder(id, now);
                }
                None => {}
            }
            return Err(e);
        }
        // গন্তব্যের queued job ওপরে, trash/move এর আগেই
        // বাতিল হয়েছে। Guard ধরে staged সরানো: মাঝপথে
        // lock ঢুকবে না।
        // গন্তব্যের পুরনো staged সম্পাদনা replace এ বাতিল।
        if let Some(old) = self.staged.remove(&staged_key(to)) {
            let _ = std::fs::remove_file(&old.path);
        }
        // Staged key নতুন path এ: file নিজে, আর folder হলে
        // তার ভিতরের সব staged file এর path prefix।
        let from_key = staged_key(from);
        let to_key = staged_key(to);
        let prefix = format!("{from_key}/");
        let keys: Vec<String> = self
            .staged
            .keys()
            .filter(|key| *key == &from_key || key.starts_with(&prefix))
            .cloned()
            .collect();
        for key in keys {
            if let Some(mut staged) = self.staged.remove(&key) {
                let new_key = if key == from_key {
                    staged.folder = to_parent_id;
                    staged.name = to_name.clone();
                    to_key.clone()
                } else {
                    format!("{to_key}/{}", &key[prefix.len()..])
                };
                self.staged.insert(new_key, staged);
            }
        }
        Ok(())
    }

    fn truncate(&mut self, path: &str, size: u64) -> Result<(), VfsError> {
        self.ensure_ready()?;
        self.prune_queued();
        self.stage(path)?;
        let _engine = Self::lock_ready_engine(&self.engine)?;
        let staged = self.staged.get_mut(&staged_key(path)).ok_or(VfsError::Io)?;
        staged.dirty = true;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&staged.path)
            .map_err(|_| VfsError::Io)?;
        match file.set_len(size) {
            Ok(()) => {
                staged.expected_len = size;
                staged.write_failed = false;
                Ok(())
            }
            Err(_) => {
                staged.write_failed = true;
                Err(VfsError::Io)
            }
        }
    }

    fn flush(&mut self, path: &str) -> Result<(), VfsError> {
        self.ensure_ready()?;
        self.prune_queued();
        let Some(staged) = self.staged.get(&staged_key(path)) else {
            return Ok(());
        };
        if !staged.dirty {
            return Ok(());
        }
        if std::fs::metadata(&staged.path).map(|m| m.len()).ok() != Some(staged.expected_len) {
            return Err(VfsError::Io);
        }
        let (staging_path, folder, mut existing, name, queued) = (
            staged.path.clone(),
            staged.folder,
            staged.existing,
            staged.name.clone(),
            staged.queued,
        );
        let mut engine = Self::lock_ready_engine(&self.engine)?;
        Self::authorize(&engine, DeviceAction::Upload, &folder)?;
        // Queue তে যাওয়ার পর আবার লেখা হয়েছে: আগের job বাতিল
        // করে নতুন content queue তে যাবে। বাতিল না হলে (সব part
        // উঠে finalize বাকি) index এ file এলে সেটার replace
        // হিসেবে যাবে, নইলে এই flush ব্যর্থ, staged dirty থাকে।
        if let Some((job_id, file_id)) = queued {
            if !engine.cancel_upload(job_id) {
                if engine.index.files.contains_key(&file_id) {
                    existing = Some(file_id);
                } else {
                    return Err(VfsError::Io);
                }
            }
        }
        let result = match existing {
            Some(id) => engine.enqueue_replace_upload_file(id, &staging_path, now_unix()),
            None => {
                // নাম staged হিসাব থেকে, rename হয়ে থাকলে
                // সেটাই ঠিক নাম। Staging file আসল নামে কপি
                // করা হয় না, একই নামের অন্য file মুছে যেত।
                engine.enqueue_upload_file_as(folder, &staging_path, &name, now_unix())
            }
        };
        match result {
            Ok(job_id) => {
                // Staged রূপটা থেকে যাবে যতক্ষণ file index এ না
                // ঢোকে: upload শেষ হওয়ার আগেই সরিয়ে দিলে file
                // mount থেকে উধাও দেখাত, flush এর পরের lookup ও
                // ব্যর্থ হতো। Prune সেটা পরে সরায়।
                let file_id = existing.or_else(|| engine.pending_file_id(job_id));
                drop(engine);
                match file_id {
                    Some(file_id) => {
                        if let Some(staged) = self.staged.get_mut(&staged_key(path)) {
                            staged.dirty = false;
                            staged.queued = Some((job_id, file_id));
                            if existing.is_some() {
                                staged.existing = existing;
                            }
                        }
                    }
                    None => {
                        if let Some(staged) = self.staged.remove(&staged_key(path)) {
                            let _ = std::fs::remove_file(&staged.path);
                        }
                    }
                }
                Ok(())
            }
            // Replace এ content হুবহু আগেরটাই হলে ওঠার কিছু
            // নেই, সেটা সফলই, staged ফেলা নিরাপদ।
            Err(EngineError::Unchanged(_)) => {
                drop(engine);
                if let Some(staged) = self.staged.remove(&staged_key(path)) {
                    let _ = std::fs::remove_file(&staged.path);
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

    fn state(&mut self) -> AppState {
        if Self::lock_engine(&self.engine).is_unlocked() {
            AppState::Ready
        } else {
            AppState::Locked
        }
    }
}

fn read_range(path: &Path, offset: u64, size: usize) -> Result<Vec<u8>, VfsError> {
    let mut file = std::fs::File::open(path).map_err(|_| VfsError::Io)?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|_| VfsError::Io)?;
    let mut buf = vec![0u8; size];
    let mut filled = 0;
    while filled < size {
        match file.read(&mut buf[filled..]) {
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

/// Shared backend রূপ: lock শুধু একটা request এর সময়, পুরো
/// connection জুড়ে নয়। নইলে একটা খোলা connection backend
/// ধরে রেখে lock এর সময় staged plaintext মোছা আটকে দিত।
pub fn serve_stream_shared<T: ChannelTransport, S: Read + Write>(
    backend: &Arc<Mutex<MountBackend<T>>>,
    stream: &mut S,
) -> io::Result<()> {
    loop {
        let payload = match read_frame(stream) {
            Ok(payload) => payload,
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err),
        };
        let req = decode_request(&payload)?;
        let resp = {
            let mut guard = backend.lock().unwrap_or_else(|e| e.into_inner());
            handle(&mut guard, &req)
        };
        write_frame(stream, &encode_response(&resp))?;
    }
}

fn handle<T: ChannelTransport>(backend: &mut MountBackend<T>, req: &Request) -> Response {
    if let Request::Hello { .. } = req {
        let state = backend.state();
        if state == AppState::Locked {
            backend.clear_staged();
        }
        return Response::Hello {
            version: PROTOCOL_VERSION,
            state,
        };
    }
    if backend.state() == AppState::Locked {
        // Lock এর পর staged plaintext disk এ থাকবে না।
        backend.clear_staged();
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
            Request::Write { path, offset, data } => {
                Response::Written(backend.write(path, *offset, data)?)
            }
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
) -> Arc<Mutex<MountBackend<T>>> {
    // একটাই pipe instance থাকলে একটা idle/ভুয়া connection
    // service কে চিরদিন আটকে রাখত। এখন একাধিক instance,
    // প্রতিটা নিজের thread এ; backend একটাই, Mutex দিয়ে
    // request একটার পর একটা চলে (single writer নিয়ম)।
    // প্রথম instance FILE_FLAG_FIRST_PIPE_INSTANCE দিয়ে
    // বানানো হয়, যাতে অন্য process আগে থেকে pipe দখল করে
    // থাকলে সেটা ধরা পড়ে আর আমরা তার পেছনে লুকাই না।
    let backend = Arc::new(Mutex::new(MountBackend::new(engine, staging_dir)));
    let server_backend = backend.clone();
    std::thread::spawn(move || {
        let backend = server_backend;
        let mut first = true;
        loop {
            // Pipe নামে এই user এর SID: অন্য user এর app এর
            // pipe আলাদা, service নামের SID এর সাথে server
            // process এর আসল SID মিলিয়ে তবেই জুড়বে।
            let Some(pipe_name) =
                current_user_sid().and_then(|sid| td_mount::ipc::pipe_name_for_sid(&sid))
            else {
                std::thread::sleep(std::time::Duration::from_secs(5));
                continue;
            };
            match accept_pipe(first, &pipe_name) {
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
fn accept_pipe(first: bool, pipe_name: &str) -> io::Result<std::fs::File> {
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
    // OW = owner (এই user)। দুজনকেই full access।
    let sddl: Vec<u16> = "D:P(A;;GA;;;SY)(A;;GA;;;OW)\0".encode_utf16().collect();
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
    backend: &Arc<Mutex<MountBackend<T>>>,
    mountpoint: &Path,
) -> Result<td_mount::fuse::FolderMount, String> {
    prepare_mountpoint(mountpoint)?;

    td_mount::fuse::spawn_mount_backend(backend.clone(), mountpoint).map_err(|e| {
        #[cfg(target_os = "macos")]
        {
            format!(
                "Tele Stash folder mount হয়নি: {e}। macFUSE install করে \
                 System Settings > General > Login Items & Extensions > \
                 File System Extensions এ macFUSE চালু করে আবার চেষ্টা করুন।"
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
            Ok(self.post(channel_id, caption.to_string(), bytes.to_vec()))
        }
        fn download_part(&mut self, channel_id: i64, message_id: i64) -> Result<Vec<u8>> {
            self.messages
                .iter()
                .find(|(c, id, _, _)| *c == channel_id && *id == message_id)
                .map(|(_, _, _, bytes)| bytes.clone())
                .ok_or_else(|| EngineError::Transport("message নেই".into()))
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
            let staged = backend.staged.get(&staged_key("/Docs/note.txt")).unwrap();
            let mode = std::fs::metadata(&staged.path)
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
        // replace, flush এ নতুন content উঠবে, পুরনোটা trash এ।
        backend.create("/doc.txt", false).unwrap();
        backend.write("/doc.txt", 0, b"old").unwrap();
        backend.flush("/doc.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        backend.create("/.doc.txt.tmp", false).unwrap();
        backend.write("/.doc.txt.tmp", 0, b"new content").unwrap();
        backend.rename("/.doc.txt.tmp", "/doc.txt", true).unwrap();
        backend.flush("/doc.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert_eq!(backend.read("/doc.txt", 0, 100).unwrap(), b"new content");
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
            .staged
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
            .staged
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
        let backend = Arc::new(Mutex::new(MountBackend::new(engine, dir.join("staging"))));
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
}
