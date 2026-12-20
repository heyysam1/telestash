use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
#[cfg(not(any(unix, windows)))]
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};

use td_core::devices::DeviceAction;
use td_core::index::{name_key, validate_name, FileId, FolderId, ROOT_FOLDER_ID};
use td_mount::ipc::{
    decode_request, encode_response, entries_page, entries_page_from_sorted, read_frame,
    sort_entries, write_frame, AppState, DriveBackend, Request, Response, MAX_FRAME,
    PROTOCOL_VERSION,
};
use td_mount::{constrained_write_len, Node, NodeKind, VfsError, ROOT_INO};

use crate::engine::{now_unix, sync_dir, CacheDownloadStep, ChannelTransport, Engine, EngineError};

struct StagedFile {
    path: PathBuf,
    file: std::fs::File,
    folder: FolderId,
    name: String,
    existing: Option<FileId>,
    dirty: bool,
    expected_len: u64,
    write_failed: bool,
    queued: Option<(u64, FileId)>,
    flushing: bool,
    ino: u64,
}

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteGate {
    Open,
    Closing,
    ClosedLocked,
}

/// Largest staged file the mount will build. Writes and
/// truncates that would extend a file past this fail instead
/// of building an unbounded sparse staged copy.
const MAX_STAGED_FILE_LEN: u64 = 32 * 1024 * 1024 * 1024;

type ChildCache = (
    (usize, usize, u64, u64),
    HashMap<(FolderId, String), Resolved>,
);

pub struct MountBackend<T: ChannelTransport> {
    engine: Arc<Mutex<Engine<T>>>,
    staging_dir: PathBuf,
    staged: Mutex<HashMap<String, StagedFile>>,
    flush_done: Condvar,
    flush_serial: Mutex<()>,
    pending_delete: Mutex<Vec<PathBuf>>,
    ino_map: Mutex<HashMap<[u8; 16], u64>>,
    ino_used: Mutex<HashSet<u64>>,
    next_ino: AtomicU64,
    /// Serializes mutating operations against each other
    /// (and against flush/clear) now that they run under
    /// the backend RwLock read side: reads and Hello no
    /// longer stall behind a staging download, but two
    /// writes still cannot interleave stage/insert.
    write_serial: Mutex<()>,
    child_cache: Mutex<Option<ChildCache>>,
    on_flush_enqueued: Option<Arc<dyn Fn() + Send + Sync>>,
    write_gate: Mutex<(WriteGate, u64)>,
    flush_dirty_serial: Mutex<()>,
    clear_pending: Arc<Mutex<bool>>,
}

fn staged_modified_unix(file: &std::fs::File) -> i64 {
    file.metadata()
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn staged_path_intact(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let intact = !meta.file_type().is_symlink() && meta.is_file();
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        intact && meta.file_attributes() & 0x400 == 0
    }
    #[cfg(not(windows))]
    {
        intact
    }
}

fn components(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(|c| c.to_string())
        .collect()
}

fn staged_key(path: &str) -> String {
    let parts: Vec<String> = components(path).iter().map(|c| name_key(c)).collect();
    format!("/{}", parts.join("/"))
}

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

/// Stable inode for a stored file/folder id: FNV-1a over
/// the id, splitmix-finalized, kept clear of the root ino.
fn derived_ino(id: &[u8; 16]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in id {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= hash >> 30;
    hash = hash.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash ^= hash >> 27;
    hash = hash.wrapping_mul(0x94d0_49bb_1331_11eb);
    hash ^= hash >> 31;
    hash.max(ROOT_INO + 1)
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
            ino_used: Mutex::new(HashSet::from([ROOT_INO])),
            next_ino: AtomicU64::new(ROOT_INO + 1),
            write_serial: Mutex::new(()),
            child_cache: Mutex::new(None),
            on_flush_enqueued: None,
            write_gate: Mutex::new((WriteGate::Open, 0)),
            flush_dirty_serial: Mutex::new(()),
            clear_pending: Arc::new(Mutex::new(false)),
        }
    }

    pub fn set_flush_wake(&mut self, wake: Arc<dyn Fn() + Send + Sync>) {
        self.on_flush_enqueued = Some(wake);
    }

    fn lock_engine(engine: &Arc<Mutex<Engine<T>>>) -> std::sync::MutexGuard<'_, Engine<T>> {
        engine.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn engine_handle(&self) -> Arc<Mutex<Engine<T>>> {
        self.engine.clone()
    }
    fn wait_not_flushing(&self, keys: &[String]) {
        let mut staged = self.staged_lock();
        while staged.iter().any(|(k, v)| {
            v.flushing
                && (keys.is_empty()
                    || keys
                        .iter()
                        .any(|x| k == x || k.starts_with(&format!("{x}/"))))
        }) {
            staged = self
                .flush_done
                .wait(staged)
                .unwrap_or_else(|e| e.into_inner());
        }
    }
    fn staged_lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, StagedFile>> {
        self.staged.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn ino_for(&self, id: &[u8; 16]) -> u64 {
        let mut map = self.ino_map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ino) = map.get(id) {
            return *ino;
        }
        // Derived from the stable file/folder id, not from
        // encounter order: the same file keeps the same
        // inode across app restarts instead of changing
        // under sync tools and open handles. The used set
        // only has to break the rare hash collision (and
        // keep clear of staged fresh inos), probing
        // forward from the derived value.
        let mut ino = derived_ino(id);
        let mut used = self.ino_used.lock().unwrap_or_else(|e| e.into_inner());
        while !used.insert(ino) {
            ino = ino.wrapping_add(1).max(ROOT_INO + 1);
        }
        map.insert(*id, ino);
        ino
    }

    fn fresh_ino(&self) -> u64 {
        let mut used = self.ino_used.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let ino = self
                .next_ino
                .fetch_add(1, Ordering::Relaxed)
                .max(ROOT_INO + 1);
            if used.insert(ino) {
                return ino;
            }
        }
    }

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

    fn ensure_write_open(&self) -> Result<(), VfsError> {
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

    pub fn reopen_write_gate(&self, generation: u64) {
        if Self::lock_engine(&self.engine).is_unlocked() {
            let mut gate = self.write_gate.lock().unwrap_or_else(|e| e.into_inner());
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
        let generation = {
            let mut gate = self.write_gate.lock().unwrap_or_else(|e| e.into_inner());
            gate.1 = gate.1.wrapping_add(1);
            gate.0 = WriteGate::Closing;
            gate.1
        };
        if !Self::lock_engine(&self.engine).is_unlocked() {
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
            match DriveBackend::flush(self, &key) {
                Ok(()) => flushed += 1,
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(std::io::Error::other(format!(
                            "Could not queue the staged edit ({key}): {e:?}"
                        )));
                    }
                }
            }
        }
        match first_error {
            Some(e) => {
                let reopened = if Self::lock_engine(&self.engine).is_unlocked() {
                    WriteGate::Open
                } else {
                    WriteGate::ClosedLocked
                };
                self.write_gate.lock().unwrap_or_else(|e| e.into_inner()).0 = reopened;
                Err(e)
            }
            None => Ok((flushed, generation)),
        }
    }

    pub fn clear_staged(&self) -> std::io::Result<()> {
        // Close the gate first so no new write starts,
        // then wait out any write/flush already running:
        // draining staged files from under an in-flight
        // flush would delete the only copy of an edit it
        // is queueing. flush_dirty_serial first, matching
        // flush_dirty_staged's lock order.
        self.write_gate.lock().unwrap_or_else(|e| e.into_inner()).0 = WriteGate::ClosedLocked;
        let _flush_dirty = self
            .flush_dirty_serial
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _write = self.write_serial.lock().unwrap_or_else(|e| e.into_inner());
        self.wait_not_flushing(&[]);
        let mut first_error: Option<std::io::Error> = None;
        let mut note = |result: std::io::Result<()>| {
            if let Err(e) = result {
                if e.kind() != std::io::ErrorKind::NotFound && first_error.is_none() {
                    first_error = Some(e);
                }
            }
        };
        note(self.retry_pending_deletes());
        let staged: Vec<StagedFile> = self
            .staged_lock()
            .drain()
            .map(|(_, staged)| staged)
            .collect();
        for staged in staged {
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
        note(sync_dir(&self.staging_dir));
        match first_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn ensure_ready(&self) -> Result<(), VfsError> {
        Self::lock_ready_engine(&self.engine).map(|_| ())
    }

    fn authorize(
        engine: &Engine<T>,
        action: DeviceAction,
        folder: &FolderId,
    ) -> Result<(), VfsError> {
        engine
            .authorize_self(action, Some(folder), now_unix())
            .map_err(|_| VfsError::ReadOnly)
    }

    fn lock_ready_engine(
        engine: &Arc<Mutex<Engine<T>>>,
    ) -> Result<std::sync::MutexGuard<'_, Engine<T>>, VfsError> {
        let mut engine = Self::lock_engine(engine);
        if engine.is_unlocked() {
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

    pub fn used_bytes(&self) -> u64 {
        let engine = Self::lock_engine(&self.engine);
        if engine.is_unlocked() {
            engine.index.total_stored_bytes()
        } else {
            0
        }
    }

    fn touch(&self) {
        Self::lock_engine(&self.engine).mount_activity_unix = now_unix();
    }

    fn download_cache(&self, id: FileId) -> Result<PathBuf, VfsError> {
        let step = {
            let mut engine = Self::lock_ready_engine(&self.engine)?;
            engine
                .prepare_cache_download(id, now_unix())
                .map_err(|e| map_engine_error(&e))?
        };
        match step {
            CacheDownloadStep::Ready(path) => Ok(path),
            CacheDownloadStep::Work(work) => {
                let (work, outcome) = work.execute();
                let step = {
                    let mut engine = Self::lock_engine(&self.engine);
                    engine
                        .finish_cache_download(work, outcome, now_unix())
                        .map_err(|e| map_engine_error(&e))?
                };
                match step {
                    CacheDownloadStep::Ready(path) => Ok(path),
                    CacheDownloadStep::Work(work) => {
                        let (work, outcome) = work.execute();
                        let mut engine = Self::lock_engine(&self.engine);
                        match engine
                            .finish_cache_download(work, outcome, now_unix())
                            .map_err(|e| map_engine_error(&e))?
                        {
                            CacheDownloadStep::Ready(path) => Ok(path),
                            CacheDownloadStep::Work(_) => Err(VfsError::Io),
                        }
                    }
                }
            }
        }
    }

    fn prune_queued(&self) {
        // Never prune from under a mutating operation: a
        // staged file a write is about to dirty, or a
        // queued upload a rename is cancelling, must not
        // be discarded mid-operation. Read operations
        // prune only when no writer is active; mutating
        // operations already hold the serial and call
        // prune_queued_locked directly (their rename /
        // replace logic relies on finalized queued staged
        // files being cleaned up first).
        let Ok(_serial) = self.write_serial.try_lock() else {
            return;
        };
        self.prune_queued_locked();
    }

    fn prune_queued_locked(&self) {
        let _ = self.retry_pending_deletes();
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
                let StagedFile { path, file, .. } = staged;
                drop(file);
                dropped.push(path);
            }
        }
        for path in dropped {
            self.discard_staged_path(path);
        }
        let queued: Vec<(String, u64, FileId, PathBuf, bool)> = self
            .staged_lock()
            .iter()
            .filter_map(|(key, staged)| {
                staged.queued.map(|(job_id, file_id)| {
                    (
                        key.clone(),
                        job_id,
                        file_id,
                        staged.path.clone(),
                        staged.dirty,
                    )
                })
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
            for (key, job_id, file_id, path, dirty) in queued {
                let job_state = engine.queue.job(job_id).map(|j| j.state);
                let pending = engine.pending_file_id(job_id).is_some();
                if dirty {
                    // Edited again after the flush that queued
                    // this job: once the job is finished (or
                    // pruned) it can no longer be cancelled, so
                    // keeping it recorded wedges every later
                    // rename/flush on a cancel that must fail.
                    // Drop the stale reference, adopt the
                    // finalized identity, and keep the dirty
                    // edits for the next flush. A Done job
                    // still awaiting finalize stays recorded:
                    // its pending entry has not landed yet.
                    let finished_or_missing = matches!(
                        job_state,
                        None | Some(
                            td_core::queue::JobState::Done | td_core::queue::JobState::Cancelled
                        )
                    );
                    let awaiting_finalize =
                        job_state == Some(td_core::queue::JobState::Done) && pending;
                    if finished_or_missing && !awaiting_finalize {
                        if let Some(staged) = self.staged_lock().get_mut(&key) {
                            if staged.queued == Some((job_id, file_id)) {
                                staged.queued = None;
                                if staged.existing.is_none()
                                    && engine.index.files.contains_key(&file_id)
                                {
                                    staged.existing = Some(file_id);
                                }
                            }
                        }
                    }
                    continue;
                }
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
                    if let Some(staged) = self.staged_lock().get_mut(&key) {
                        if staged.queued == Some((job_id, file_id)) {
                            staged.queued = None;
                            staged.dirty = true;
                        }
                    }
                } else if job_state == Some(td_core::queue::JobState::Failed) || !pending {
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

    /// Settle a staged file's queued upload before a rename
    /// moves it. An unfinished job is cancelled and the
    /// staged bytes stay dirty for a fresh flush. A finished
    /// or pruned job cannot be cancelled; that is not an
    /// error when nothing is left to apply (already
    /// finalized into the index, or cancelled/discarded),
    /// so the stale reference is dropped and any dirty
    /// edits are preserved. The one blocking case is a
    /// Done job whose finalize is still pending for a file
    /// the index does not have yet: finalizing later would
    /// resurrect the old name/path, so the rename waits.
    fn settle_queued_for_rename(&self, engine: &mut Engine<T>, key: &str) -> Result<(), VfsError> {
        let Some((job_id, file_id)) = self.staged_lock().get(key).and_then(|s| s.queued) else {
            return Ok(());
        };
        let awaiting_finalize = engine
            .queue
            .job(job_id)
            .is_some_and(|j| j.state == td_core::queue::JobState::Done)
            && engine.pending_file_id(job_id).is_some();
        if awaiting_finalize && !engine.index.files.contains_key(&file_id) {
            return Err(VfsError::Io);
        }
        if engine.cancel_upload(job_id) {
            if let Some(staged) = self.staged_lock().get_mut(key) {
                staged.queued = None;
                staged.dirty = true;
            }
        } else if let Some(staged) = self.staged_lock().get_mut(key) {
            staged.queued = None;
            if engine.index.files.contains_key(&file_id) {
                if staged.existing.is_none() {
                    staged.existing = Some(file_id);
                }
            } else {
                // Cancelled or discarded before landing:
                // the staged bytes are the only copy.
                staged.dirty = true;
            }
        }
        Ok(())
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

    fn write_inner(
        &self,
        path: &str,
        offset: Option<u64>,
        data: &[u8],
        constrained: bool,
    ) -> Result<u32, VfsError> {
        let _serial = self.write_serial.lock().unwrap_or_else(|e| e.into_inner());
        self.ensure_ready()?;
        self.ensure_write_open()?;
        self.prune_queued_locked();
        self.wait_not_flushing(&[staged_key(path)]);
        self.stage(path)?;
        let (file, staging_path, folder, data_len, end) = {
            let engine = Self::lock_ready_engine(&self.engine)?;
            let mut staged_map = self.staged_lock();
            let staged = staged_map.get_mut(&staged_key(path)).ok_or(VfsError::Io)?;
            Self::authorize(&engine, DeviceAction::Modify, &staged.folder)?;
            let offset = offset.unwrap_or(staged.expected_len);
            if offset > MAX_STAGED_FILE_LEN {
                return Err(VfsError::Io);
            }
            let data_len =
                constrained_write_len(offset, data.len(), staged.expected_len, constrained);
            if data_len == 0 {
                return Ok(0);
            }
            let end = offset.checked_add(data_len as u64).ok_or(VfsError::Io)?;
            if data_len > u32::MAX as usize
                || (end > MAX_STAGED_FILE_LEN && end > staged.expected_len)
            {
                return Err(VfsError::Io);
            }
            if !staged_path_intact(&staged.path) {
                return Err(VfsError::Io);
            }
            let file = staged.file.try_clone().map_err(|_| VfsError::Io)?;
            staged.dirty = true;
            (file, staged.path.clone(), staged.folder, data_len, end)
        };
        // IO outside engine/staged locks: Hello and reads must not queue behind disk.
        let offset = end - data_len as u64;
        let result = write_all_at(&file, offset, &data[..data_len]);
        let checked = Self::lock_ready_engine(&self.engine)
            .and_then(|engine| Self::authorize(&engine, DeviceAction::Modify, &folder));
        if let Err(e) = checked {
            if let Some(staged) = self.staged_lock().get_mut(&staged_key(path)) {
                if staged.path == staging_path {
                    staged.write_failed = true;
                }
            }
            return Err(e);
        }
        let mut staged_map = self.staged_lock();
        let staged = staged_map
            .get_mut(&staged_key(path))
            .filter(|s| s.path == staging_path)
            .ok_or(VfsError::Io)?;
        match result {
            Ok(()) => {
                staged.expected_len = staged.expected_len.max(end);
                Ok(data_len as u32)
            }
            Err(_) => {
                staged.write_failed = true;
                Err(VfsError::Io)
            }
        }
    }

    fn stage(&self, path: &str) -> Result<(), VfsError> {
        self.stage_for(path, None)
    }

    /// Stage `path` for editing. `truncate_to` is the size
    /// a truncate is about to set: truncating to zero
    /// (the overwrite case) needs none of the old bytes,
    /// so the full download stage() would otherwise do
    /// first is skipped entirely.
    fn stage_for(&self, path: &str, truncate_to: Option<u64>) -> Result<(), VfsError> {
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
            if intact && actual == Some(expected_len) {
                return Ok(());
            }
            if dirty {
                return Err(VfsError::Io);
            }
            let old = self.staged_lock().remove(&staged_key(path));
            if let Some(old) = old {
                let StagedFile { path, file, .. } = old;
                drop(file);
                self.discard_staged_path(path);
            }
        }
        let (parent, name) = parent_and_name(path)?;
        validate_name(&name).map_err(|_| VfsError::InvalidName)?;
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
            Some(_) if truncate_to == Some(0) => Ok(0),
            Some(id) => (|| -> Result<u64, VfsError> {
                let cache = self.download_cache(id)?;
                let cache_len = std::fs::metadata(&cache).map(|m| m.len()).ok();
                let copied = std::fs::File::open(&cache)
                    .and_then(|mut src| io::copy(&mut src, &mut staging_file));
                Self::lock_engine(&self.engine).release_cache_file(&cache);
                match (copied, cache_len) {
                    (Ok(copied), Some(len)) if copied == len => Ok(len),
                    _ => Err(VfsError::Io),
                }
            })(),
            None => Ok(0),
        };
        let sync_result = staging_file.sync_all();
        let dir_sync = sync_dir(&self.staging_dir);
        let expected_len = match staged_len.and_then(|len| {
            sync_result
                .map_err(|_| VfsError::Io)
                .and(dir_sync.map_err(|_| VfsError::Io))
                .map(|()| len)
        }) {
            Ok(len) => len,
            Err(e) => {
                drop(staging_file);
                self.discard_staged_path(staging_path.clone());
                return Err(e);
            }
        };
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

fn hex_random() -> Option<String> {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

impl<T: ChannelTransport> DriveBackend for MountBackend<T> {
    fn lookup(&self, path: &str) -> Result<Node, VfsError> {
        self.ensure_ready()?;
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
            let staged_path = if path == "/" {
                format!("/{name}")
            } else {
                format!("{path}/{name}")
            };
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
        let direct = {
            let engine = Self::lock_ready_engine(&self.engine)?;
            engine.device_can_access_folder(&folder, now_unix())
        };
        let listed_keys: HashSet<String> = nodes.iter().map(|n| name_key(&n.name)).collect();
        let staged_nodes: Vec<Node> = self
            .staged_lock()
            .values()
            .filter(|staged| {
                direct
                    && staged.folder == folder
                    && staged.existing.is_none()
                    && !listed_keys.contains(&name_key(&staged.name))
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
            let data = read_range_file(file, offset, size);
            // Recheck after the read, like the stored-file branch:
            // a lock or restriction change during the read must not
            // hand back staged plaintext.
            {
                let engine = Self::lock_ready_engine(&self.engine)?;
                Self::authorize(&engine, DeviceAction::Download, &folder)?;
            }
            let still_staged = self
                .staged_lock()
                .get(&staged_key(path))
                .is_some_and(|s| s.path == staged_path && s.expected_len == expected_len);
            if !still_staged {
                return Err(VfsError::Io);
            }
            return data;
        }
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

    fn write(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, Some(offset), data, false)
    }

    fn write_constrained(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, Some(offset), data, true)
    }

    fn write_append(&self, path: &str, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, None, data, false)
    }

    fn create(&self, path: &str, directory: bool) -> Result<Node, VfsError> {
        let _serial = self.write_serial.lock().unwrap_or_else(|e| e.into_inner());
        self.ensure_ready()?;
        self.ensure_write_open()?;
        self.prune_queued_locked();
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

    fn remove(&self, path: &str, directory: bool) -> Result<(), VfsError> {
        let _serial = self.write_serial.lock().unwrap_or_else(|e| e.into_inner());
        self.wait_not_flushing(&[staged_key(path)]);
        self.ensure_ready()?;
        self.ensure_write_open()?;
        self.prune_queued_locked();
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
            let mut trash_id = existing;
            if let Some((job_id, file_id)) = queued {
                let mut engine = Self::lock_engine(&self.engine);
                if !engine.cancel_upload(job_id) {
                    if engine.index.files.contains_key(&file_id) {
                        trash_id = Some(file_id);
                    } else {
                        return Err(VfsError::Io);
                    }
                }
            }
            if let Some(id) = trash_id {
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
        let mut engine = Self::lock_ready_engine(&self.engine)?;
        match self.resolve(&engine, path)? {
            Resolved::File(id) => {
                if directory {
                    return Err(VfsError::NotDirectory);
                }
                let folder = engine
                    .index
                    .files
                    .get(&id)
                    .map(|f| f.folder)
                    .ok_or(VfsError::NotFound)?;
                Self::authorize(&engine, DeviceAction::Modify, &folder)?;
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
                Self::authorize(&engine, DeviceAction::Modify, &id)?;
                if let Some(parent) = engine.index.folders.get(&id).and_then(|f| f.parent) {
                    Self::authorize(&engine, DeviceAction::Modify, &parent)?;
                }
                engine
                    .trash_folder(id, now_unix())
                    .map_err(|e| map_engine_error(&e))
            }
        }
    }

    fn rename(&self, from: &str, to: &str, replace: bool) -> Result<(), VfsError> {
        let _serial = self.write_serial.lock().unwrap_or_else(|e| e.into_inner());
        self.wait_not_flushing(&[staged_key(from), staged_key(to)]);
        self.ensure_ready()?;
        self.ensure_write_open()?;
        self.prune_queued_locked();
        let (to_parent, to_name) = parent_and_name(to)?;
        validate_name(&to_name).map_err(|_| VfsError::InvalidName)?;
        if components(from).is_empty() {
            return Err(VfsError::InvalidName);
        }
        if staged_key(from) == staged_key(to) {
            let mut engine = Self::lock_ready_engine(&self.engine)?;
            if let Some(staged) = self.staged_lock().get(&staged_key(from)) {
                Self::authorize(&engine, DeviceAction::Modify, &staged.folder)?;
            }
            self.settle_queued_for_rename(&mut engine, &staged_key(from))?;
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

        if replace
            && self
                .staged_lock()
                .get(&staged_key(to))
                .is_some_and(|staged| staged.dirty)
        {
            return Err(VfsError::Io);
        }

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
            // A new staged file whose upload finished but
            // whose finalize is still pending must wait:
            // this branch only moves the staged entry, so a
            // late finalize would land the old name/path in
            // the index beside it. Finished, cancelled, or
            // pruned jobs with nothing left to apply settle
            // cleanly instead of failing the rename forever.
            if let Some((job_id, _)) = self
                .staged_lock()
                .get(&staged_key(from))
                .and_then(|s| s.queued)
            {
                let awaiting_finalize = engine
                    .queue
                    .job(job_id)
                    .is_some_and(|j| j.state == td_core::queue::JobState::Done)
                    && engine.pending_file_id(job_id).is_some();
                if awaiting_finalize {
                    return Err(VfsError::Io);
                }
            }
            self.settle_queued_for_rename(&mut engine, &staged_key(to))?;
            self.settle_queued_for_rename(&mut engine, &staged_key(from))?;
            let replaced_existing = if replace {
                match destination {
                    Ok(Resolved::File(id)) => Some(id),
                    _ => None,
                }
            } else {
                None
            };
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
        match from_resolved {
            Resolved::File(id) => {
                let folder = engine
                    .index
                    .files
                    .get(&id)
                    .map(|f| f.folder)
                    .ok_or(VfsError::NotFound)?;
                Self::authorize(&engine, DeviceAction::Modify, &folder)?;
            }
            Resolved::Folder(id) => {
                Self::authorize(&engine, DeviceAction::Modify, &id)?;
                if let Some(parent) = engine.index.folders.get(&id).and_then(|f| f.parent) {
                    Self::authorize(&engine, DeviceAction::Modify, &parent)?;
                }
            }
        }
        Self::authorize(&engine, DeviceAction::Modify, &to_parent_id)?;
        if let Ok(existing) = self.resolve(&engine, to) {
            match existing {
                Resolved::File(id) => {
                    let folder = engine
                        .index
                        .files
                        .get(&id)
                        .map(|f| f.folder)
                        .ok_or(VfsError::NotFound)?;
                    Self::authorize(&engine, DeviceAction::Modify, &folder)?;
                }
                Resolved::Folder(id) => Self::authorize(&engine, DeviceAction::Modify, &id)?,
            }
        }
        if let Some(staged) = self.staged_lock().get(&staged_key(from)) {
            Self::authorize(&engine, DeviceAction::Modify, &staged.folder)?;
        }
        if let Some(staged) = self.staged_lock().get(&staged_key(to)) {
            Self::authorize(&engine, DeviceAction::Modify, &staged.folder)?;
        }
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
            self.settle_queued_for_rename(&mut engine, &staged_key(to))?;
            destination_to_trash = Some(existing);
        } else if self.staged_lock().contains_key(&staged_key(to)) {
            if !replace {
                return Err(VfsError::AlreadyExists);
            }
            self.settle_queued_for_rename(&mut engine, &staged_key(to))?;
        }
        if let Resolved::File(_) = from_resolved {
            self.settle_queued_for_rename(&mut engine, &staged_key(from))?;
        }
        let now = now_unix();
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
        let old = self.staged_lock().remove(&staged_key(to));
        if let Some(old) = old {
            let StagedFile { path, file, .. } = old;
            drop(file);
            self.discard_staged_path(path);
        }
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
            // Bind the removed entry first: an if-let
            // scrutinee guard would live across the insert
            // below and deadlock on the staged mutex.
            let removed = self.staged_lock().remove(&key);
            if let Some(mut staged) = removed {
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

    fn truncate(&self, path: &str, size: u64) -> Result<(), VfsError> {
        if size > MAX_STAGED_FILE_LEN {
            return Err(VfsError::Io);
        }
        let _serial = self.write_serial.lock().unwrap_or_else(|e| e.into_inner());
        self.wait_not_flushing(&[staged_key(path)]);
        self.ensure_ready()?;
        self.ensure_write_open()?;
        self.prune_queued_locked();
        self.stage_for(path, Some(size))?;
        let _engine = Self::lock_ready_engine(&self.engine)?;
        let mut staged_map = self.staged_lock();
        let staged = staged_map.get_mut(&staged_key(path)).ok_or(VfsError::Io)?;
        staged.dirty = true;
        // fail-closed.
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
        if file.set_len(size).is_err() {
            staged.write_failed = true;
            return Err(VfsError::Io);
        }
        staged.expected_len = size;
        let staging_path = staged.path.clone();
        drop(staged_map);
        drop(_engine);
        // Sync before reporting success: the staged file is
        // the only copy of the truncated content until the
        // flush queues it, so its new length must be durable
        // on disk, not just in the page cache. Done outside
        // the locks so the fsync does not stall other work;
        // a flush racing it syncs again before queueing.
        if file.sync_all().is_err() {
            if let Some(staged) = self.staged_lock().get_mut(&staged_key(path)) {
                if staged.path == staging_path {
                    staged.write_failed = true;
                }
            }
            return Err(VfsError::Io);
        }
        Ok(())
    }

    fn flush(&self, path: &str) -> Result<(), VfsError> {
        // Exclude writes for the whole enqueue: a write
        // landing mid-flush would set dirty/expected_len
        // on the staged file this flush then marks clean.
        let write_guard = self.write_serial.lock().unwrap_or_else(|e| e.into_inner());
        self.ensure_ready()?;
        self.prune_queued_locked();
        let _serial = self.flush_serial.lock().unwrap_or_else(|e| e.into_inner());
        let key = staged_key(path);
        let (staging_file, staging_path, folder, mut existing, name, queued, expected_len, _claim) = loop {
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
                        return Err(VfsError::Io);
                    }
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
                        staged.path.clone(),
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
        drop(write_guard); // claim/flushing flag excludes same-file mutation; do not deadlock/stall writers during enqueue
        if staging_file.metadata().map(|m| m.len()).ok() != Some(expected_len) {
            return Err(VfsError::Io);
        }
        // The staged bytes are the only copy until the queue
        // takes them; make them durable before hashing and
        // enqueueing so a crash cannot queue a torn file.
        staging_file.sync_all().map_err(|_| VfsError::Io)?;
        let mut cancelled_queued = false;
        let result = (|| -> Result<u64, EngineError> {
            let prepared = {
                let mut engine = Self::lock_ready_engine(&self.engine)
                    .map_err(|_| EngineError::Locked("locked".into()))?;
                Self::authorize(&engine, DeviceAction::Upload, &folder)
                    .map_err(|_| EngineError::Locked("locked".into()))?;
                if let Some((job_id, file_id)) = queued {
                    if engine.cancel_upload(job_id) {
                        cancelled_queued = true;
                    } else if engine.index.files.contains_key(&file_id) {
                        existing = Some(file_id);
                    } else {
                        return Err(EngineError::State("finalize is pending".into()));
                    }
                }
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
        // Completion must only touch the staged file this
        // flush claimed. If the key now holds a different
        // staged file (renamed away and recreated while the
        // enqueue ran), marking it clean or removing it
        // would silently discard its unflushed edits; report
        // the flush as failed instead so the caller retries
        // against the file now at the path.
        let take_claimed = |backend: &Self| -> Option<StagedFile> {
            let mut staged_map = backend.staged_lock();
            if staged_map
                .get(&key)
                .is_some_and(|staged| staged.path == staging_path)
            {
                staged_map.remove(&key)
            } else {
                None
            }
        };
        // If this flush cancelled the previously queued job
        // but the re-enqueue then failed, the staged file
        // must not keep pointing at the cancelled job: the
        // next flush would try to cancel it again, fail,
        // find no finalized file for a new upload, and wedge
        // on "finalize is pending" forever. Clear it (the
        // staged file stays dirty) so a retry enqueues
        // afresh. Matched by staging path, not key, so a
        // rename during the enqueue is covered too.
        let clear_cancelled_queued = |backend: &Self| {
            if cancelled_queued {
                if let Some(old_queued) = queued {
                    for staged in backend.staged_lock().values_mut() {
                        if staged.path == staging_path && staged.queued == Some(old_queued) {
                            staged.queued = None;
                        }
                    }
                }
            }
        };
        match result {
            Ok(job_id) => {
                let file_id =
                    existing.or_else(|| Self::lock_engine(&self.engine).pending_file_id(job_id));
                let claimed = match file_id {
                    Some(file_id) => {
                        let mut staged_map = self.staged_lock();
                        match staged_map.get_mut(&key) {
                            Some(staged) if staged.path == staging_path => {
                                staged.dirty = false;
                                staged.queued = Some((job_id, file_id));
                                if existing.is_some() {
                                    staged.existing = existing;
                                }
                                true
                            }
                            _ => false,
                        }
                    }
                    None => match take_claimed(self) {
                        Some(staged) => {
                            let StagedFile { path, file, .. } = staged;
                            drop(file);
                            self.discard_staged_path(path);
                            true
                        }
                        None => false,
                    },
                };
                if let Some(wake) = &self.on_flush_enqueued {
                    wake();
                }
                if claimed {
                    Ok(())
                } else {
                    Err(VfsError::Io)
                }
            }
            Err(EngineError::Unchanged(_)) => match take_claimed(self) {
                Some(staged) => {
                    let StagedFile { path, file, .. } = staged;
                    drop(file);
                    self.discard_staged_path(path);
                    Ok(())
                }
                None => {
                    clear_cancelled_queued(self);
                    Err(VfsError::Io)
                }
            },
            Err(EngineError::Duplicate(_)) => {
                clear_cancelled_queued(self);
                Err(VfsError::AlreadyExists)
            }
            Err(_) => {
                clear_cancelled_queued(self);
                Err(VfsError::Io)
            }
        }
    }

    fn state(&self) -> AppState {
        if Self::lock_engine(&self.engine).is_unlocked() {
            AppState::Ready
        } else {
            AppState::Locked
        }
    }

    fn used_bytes(&self) -> u64 {
        MountBackend::used_bytes(self)
    }

    fn prune(&self) {
        self.prune_queued();
    }
}

const MAX_READ: usize = MAX_FRAME / 2;

fn read_range(path: &Path, offset: u64, size: usize) -> Result<Vec<u8>, VfsError> {
    let file = std::fs::File::open(path).map_err(|_| VfsError::Io)?;
    read_range_file(file, offset, size)
}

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
    let remaining = file
        .metadata()
        .map(|m| m.len().saturating_sub(offset))
        .map_err(|_| VfsError::Io)?;
    let size = (size.min(MAX_READ) as u64).min(remaining) as usize;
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

pub fn serve_stream_shared<T: ChannelTransport + Send + 'static, S: Read + Write>(
    backend: &Arc<RwLock<MountBackend<T>>>,
    stream: &mut S,
) -> io::Result<()> {
    let mut ctx = {
        let guard = read_guard(backend);
        SharedCtx {
            engine: Some(guard.engine_handle()),
            clear_pending: guard.clear_pending.clone(),
            readdir_cache: None,
        }
    };
    serve_stream_shared_ctx(backend, &mut ctx, stream)
}

/// Per-connection server context. The engine handle lets
/// Hello answer state/used_bytes without taking the
/// backend RwLock at all: a long write (staging download)
/// used to block the read side past the client's 5s
/// Hello timeout, and the service tore the whole backend
/// and client pool down over a healthy app.
struct SharedCtx<T: ChannelTransport> {
    engine: Option<Arc<Mutex<Engine<T>>>>,
    clear_pending: Arc<Mutex<bool>>,
    /// Sorted listing of the folder this connection is
    /// paging through, with the cursor the next page must
    /// present. Serving each page from a fresh readdir +
    /// sort made paging a huge folder quadratic.
    readdir_cache: Option<(String, Arc<Vec<Node>>, Option<String>)>,
}

fn serve_stream_shared_ctx<T: ChannelTransport + Send + 'static, S: Read + Write>(
    backend: &Arc<RwLock<MountBackend<T>>>,
    ctx: &mut SharedCtx<T>,
    stream: &mut S,
) -> io::Result<()> {
    loop {
        let payload = match read_frame(stream) {
            Ok(payload) => payload,
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err),
        };
        let req = decode_request(&payload)?;
        let resp = handle_shared(backend, ctx, &req);
        write_frame(stream, &encode_response(&resp))?;
    }
}

fn handle_shared<T: ChannelTransport + Send + 'static>(
    backend: &Arc<RwLock<MountBackend<T>>>,
    ctx: &mut SharedCtx<T>,
    req: &Request,
) -> Response {
    fn clear_staged_deferred<T: ChannelTransport + Send + 'static>(
        backend: &Arc<RwLock<MountBackend<T>>>,
        clear_pending: &Arc<Mutex<bool>>,
    ) {
        match std::sync::RwLock::try_write(&**backend) {
            Ok(guard) => {
                let _ = guard.clear_staged();
            }
            Err(std::sync::TryLockError::Poisoned(e)) => {
                let _ = e.into_inner().clear_staged();
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                // An operation is still running. Do not
                // block this reply on it, but do not drop
                // the teardown either: staged plaintext
                // must go once the operation finishes, even
                // if no further request ever arrives. One
                // waiter at a time; it rechecks the lock
                // state so an unlock in between keeps the
                // staged edits made after it.
                {
                    let mut pending = clear_pending.lock().unwrap_or_else(|e| e.into_inner());
                    if *pending {
                        return;
                    }
                    *pending = true;
                }
                let backend = backend.clone();
                let clear_pending = clear_pending.clone();
                std::thread::spawn(move || loop {
                    let guard =
                        std::sync::RwLock::write(&*backend).unwrap_or_else(|e| e.into_inner());
                    if guard.state() == AppState::Locked {
                        let _ = guard.clear_staged();
                    }
                    let again = {
                        let mut pending = clear_pending.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.state() == AppState::Locked && !guard.staged_lock().is_empty() {
                            true
                        } else {
                            *pending = false;
                            false
                        }
                    };
                    drop(guard);
                    if !again {
                        break;
                    }
                });
            }
        }
    }
    // State straight from the engine when we have it, so
    // neither Hello nor the locked check queues behind a
    // long operation holding the backend read side.
    let want_used = matches!(req, Request::Hello { .. });
    let engine_state = ctx.engine.as_ref().map(|engine| {
        let engine = engine.lock().unwrap_or_else(|e| e.into_inner());
        if engine.is_unlocked() {
            (
                AppState::Ready,
                if want_used {
                    engine.index.total_stored_bytes()
                } else {
                    0
                },
            )
        } else {
            (AppState::Locked, 0)
        }
    });
    if let Request::Hello { .. } = req {
        let (state, used_bytes) = match engine_state {
            Some(pair) => pair,
            None => {
                let guard = read_guard(backend);
                (guard.state(), guard.used_bytes())
            }
        };
        if state == AppState::Locked {
            clear_staged_deferred(backend, &ctx.clear_pending);
        }
        return Response::Hello {
            version: PROTOCOL_VERSION,
            state,
            used_bytes: if state == AppState::Locked {
                0
            } else {
                used_bytes
            },
        };
    }
    if !matches!(req, Request::ReadDir { .. }) {
        ctx.readdir_cache = None;
    }
    let locked = match engine_state {
        Some((state, _)) => state == AppState::Locked,
        None => read_guard(backend).state() == AppState::Locked,
    };
    if locked {
        clear_staged_deferred(backend, &ctx.clear_pending);
        return Response::Error(VfsError::ReadOnly);
    }
    match &ctx.engine {
        Some(engine) => {
            engine
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .mount_activity_unix = now_unix();
        }
        None => read_guard(backend).touch(),
    }
    let result: Result<Response, VfsError> = (|| {
        Ok(match req {
            Request::Hello { .. } => unreachable!(),
            Request::Lookup { path } => Response::Node(read_guard(backend).lookup(path)?),
            Request::ReadDir { path, after } => {
                let sorted = match &ctx.readdir_cache {
                    Some((cached_path, sorted, next))
                        if after.is_some() && cached_path == path && next == after =>
                    {
                        sorted.clone()
                    }
                    _ => Arc::new(sort_entries(read_guard(backend).readdir(path)?)),
                };
                let (entries, next) = entries_page_from_sorted(&sorted, after.as_deref());
                ctx.readdir_cache = Some((path.clone(), sorted, next.clone()));
                Response::Entries { entries, next }
            }
            Request::Read { path, offset, size } => {
                Response::Data(read_guard(backend).read(path, *offset, *size)?)
            }
            // Mutations run under the read side too: the
            // backend's write_serial excludes them from
            // each other, and lookups/Hello stay live
            // during a staging download.
            Request::Write {
                path,
                offset,
                data,
                constrained,
                append,
            } => {
                let guard = read_guard(backend);
                Response::Written(if *append {
                    guard.write_append(path, data)?
                } else if *constrained {
                    guard.write_constrained(path, *offset, data)?
                } else {
                    guard.write(path, *offset, data)?
                })
            }
            Request::Create { path, directory } => {
                Response::Node(read_guard(backend).create(path, *directory)?)
            }
            Request::Remove { path, directory } => {
                read_guard(backend).remove(path, *directory)?;
                Response::Ok
            }
            Request::Rename { from, to, replace } => {
                read_guard(backend).rename(from, to, *replace)?;
                Response::Ok
            }
            Request::Truncate { path, size } => {
                read_guard(backend).truncate(path, *size)?;
                Response::Ok
            }
            Request::Flush { path } => {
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
            used_bytes: if state == AppState::Locked {
                0
            } else {
                backend.used_bytes()
            },
        };
    }
    if backend.state() == AppState::Locked {
        let _ = backend.clear_staged();
        return Response::Error(VfsError::ReadOnly);
    }
    backend.touch();
    let result: Result<Response, VfsError> = (|| {
        Ok(match req {
            Request::Hello { .. } => unreachable!(),
            Request::Lookup { path } => Response::Node(backend.lookup(path)?),
            Request::ReadDir { path, after } => {
                let (entries, next) = entries_page(backend.readdir(path)?, after.as_deref());
                Response::Entries { entries, next }
            }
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

#[cfg(windows)]
pub fn spawn_pipe_server<T: ChannelTransport + Send + 'static>(
    engine: Arc<Mutex<Engine<T>>>,
    staging_dir: PathBuf,
) -> Arc<RwLock<MountBackend<T>>> {
    let backend = Arc::new(RwLock::new(MountBackend::new(engine.clone(), staging_dir)));
    let clear_pending = std::sync::RwLock::read(&backend)
        .unwrap_or_else(|e| e.into_inner())
        .clear_pending
        .clone();
    let server_backend = backend.clone();
    std::thread::spawn(move || {
        let backend = server_backend;
        let mut first = true;
        loop {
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
                    let mut ctx = SharedCtx {
                        engine: Some(engine.clone()),
                        clear_pending: clear_pending.clone(),
                        readdir_cache: None,
                    };
                    std::thread::spawn(move || {
                        let _ = serve_stream_shared_ctx(&backend, &mut ctx, &mut stream);
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    // A rejected client (not the service):
                    // accept the next connection promptly
                    // instead of leaving the pipe unserved
                    // for the full retry sleep, which would
                    // let idle impostor connections starve
                    // the real service.
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(_) => {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                }
            }
        }
    });
    backend
}

#[cfg(windows)]
fn current_user_sid() -> Option<String> {
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    process_user_sid(unsafe { GetCurrentProcess() })
}

#[cfg(windows)]
fn process_user_sid(process: *mut std::ffi::c_void) -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    unsafe {
        let mut token: *mut std::ffi::c_void = std::ptr::null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 || token.is_null() {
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
        // Strict: a SID is ASCII digits and dashes, and a
        // lossy conversion could only invent a different
        // string that then fails (or worse, matches) the
        // exact compares downstream.
        let sid = String::from_utf16(std::slice::from_raw_parts(sid_string, len)).ok();
        LocalFree(sid_string as _);
        sid
    }
}

/// The pipe DACL admits the owner and LocalSystem, but
/// any process running as the owner could still connect
/// and squat all 8 pipe instances idle, starving the
/// service. Only the installed service exe (sibling of
/// this app), running as the owner or LocalSystem, is a
/// real client; verify that before serving a byte.
#[cfg(windows)]
fn verify_pipe_client(handle: *mut std::ffi::c_void, owner_sid: &str) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let mut pid: u32 = 0;
        if GetNamedPipeClientProcessId(handle, &mut pid) == 0 || pid == 0 {
            return false;
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return false;
        }
        let mut pid_again: u32 = 0;
        let verified =
            GetNamedPipeClientProcessId(handle, &mut pid_again) != 0 && pid_again == pid && {
                let mut buf = vec![0u16; 32768];
                let mut len = buf.len() as u32;
                let ok = QueryFullProcessImageNameW(
                    process,
                    PROCESS_NAME_WIN32,
                    buf.as_mut_ptr(),
                    &mut len,
                );
                let expected: Option<Vec<u16>> = std::env::current_exe().ok().and_then(|exe| {
                    exe.parent().map(|dir| {
                        dir.join("TeleStashService.exe")
                            .as_os_str()
                            .encode_wide()
                            .collect()
                    })
                });
                ok != 0
                    && expected.is_some_and(|expected| {
                        td_mount::ipc::wide_path_eq_ignore_ascii_case(
                            &buf[..len as usize],
                            &expected,
                        )
                    })
                    && process_user_sid(process)
                        .is_some_and(|sid| sid == owner_sid || sid == "S-1-5-18")
            };
        CloseHandle(process);
        verified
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
    if !crate::engine::is_valid_sid_string(owner_sid) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Could not get the pipe owner SID",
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
            if err.raw_os_error() != Some(535) {
                CloseHandle(handle);
                return Err(err);
            }
        }
        if !verify_pipe_client(handle, owner_sid) {
            CloseHandle(handle);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe client is not the Tele Stash service",
            ));
        }
        Ok(std::fs::File::from_raw_handle(handle as _))
    }
}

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

#[cfg(unix)]
fn prepare_mountpoint(mountpoint: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(mountpoint) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "{} is a symlink and cannot be used as the drive folder. \
             Remove the symlink and try again.",
            mountpoint.display()
        )),
        Ok(meta) if !meta.is_dir() => Err(format!(
            "{} is not a folder, it is a file. Move the file away and try again.",
            mountpoint.display()
        )),
        Ok(_) => {
            let mut entries = std::fs::read_dir(mountpoint)
                .map_err(|e| format!("Could not read the {} folder: {e}", mountpoint.display()))?;
            if entries.next().is_some() {
                return Err(format!(
                    "{} folder already contains files of its own; an empty folder is needed. \
                     Move those files away and try again.",
                    mountpoint.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir_all(mountpoint).map_err(|e| {
                format!("Could not create the {} folder: {e}", mountpoint.display())
            })?;
            if std::fs::symlink_metadata(mountpoint)
                .map(|meta| meta.file_type().is_symlink() || !meta.is_dir())
                .unwrap_or(true)
            {
                return Err(format!(
                    "Could not create the {} folder; the location changed. Please try again.",
                    mountpoint.display()
                ));
            }
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(mountpoint, std::fs::Permissions::from_mode(0o700));
            Ok(())
        }
        Err(e) => Err(format!(
            "Could not inspect the {} folder: {e}",
            mountpoint.display()
        )),
    }
}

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
                "The Tele Stash folder did not mount: {e}. On macOS 26 or later, \
                 install macFUSE, enable macFUSE in System Settings > General > \
                 Login Items & Extensions > File System Extensions, \
                 and try again."
            )
        }
        #[cfg(not(target_os = "macos"))]
        {
            format!(
                "The Tele Stash folder did not mount: {e}. Check that FUSE (fuse3) \
                 is installed and try again."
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
                return Err(EngineError::Transport("No network".into()));
            }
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

        backend.create("/Docs", true).unwrap();
        backend.create("/Docs/note.txt", false).unwrap();
        backend.write("/Docs/note.txt", 0, b"hello mount").unwrap();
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

        backend
            .rename("/Docs/note.txt", "/note2.txt", false)
            .unwrap();
        assert!(backend.lookup("/Docs/note.txt").is_err());
        assert_eq!(backend.lookup("/note2.txt").unwrap().size, 11);
        backend.remove("/note2.txt", false).unwrap();
        assert!(backend.lookup("/note2.txt").is_err());
        assert_eq!(backend.readdir("/").unwrap().len(), 1);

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
                "The old file went to trash on atomic save"
            );
        }
        assert_eq!(backend.readdir("/").unwrap().len(), 2);
        backend.rename("/doc.txt", "/DOC.txt", false).unwrap();
        assert_eq!(backend.lookup("/doc.txt").unwrap().name, "DOC.txt");
        assert_eq!(backend.read("/DOC.txt", 0, 100).unwrap(), b"new content");
        backend.create("/draft.txt", false).unwrap();
        backend.write("/draft.txt", 0, b"draft").unwrap();
        assert!(backend.rename("/draft.txt", "/Nope/x.txt", false).is_err());
        assert_eq!(backend.read("/draft.txt", 0, 100).unwrap(), b"draft");

        backend.create("/empty-a.txt", false).unwrap();
        backend.flush("/empty-a.txt").unwrap();
        backend.create("/empty-b.txt", false).unwrap();
        backend.flush("/empty-b.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert_eq!(backend.lookup("/empty-a.txt").unwrap().size, 0);
        assert_eq!(backend.lookup("/empty-b.txt").unwrap().size, 0);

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

        assert_ne!(
            backend.lookup("/empty-a.txt").unwrap().ino,
            backend.lookup("/empty-b.txt").unwrap().ino
        );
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

        backend.create("/dup-a.txt", false).unwrap();
        backend.write("/dup-a.txt", 0, b"same bytes").unwrap();
        backend.flush("/dup-a.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        backend.create("/dup-b.txt", false).unwrap();
        backend.write("/dup-b.txt", 0, b"same bytes").unwrap();
        assert!(backend.flush("/dup-b.txt").is_err());
        assert!(backend.flush("/dup-b.txt").is_err());
        assert_eq!(std::fs::read_dir(dir.join("spool")).unwrap().count(), 0);
        assert_eq!(backend.read("/dup-b.txt", 0, 100).unwrap(), b"same bytes");
        backend.remove("/dup-b.txt", false).unwrap();
        assert!(backend.lookup("/dup-b.txt").is_err());

        let stored = engine.lock().unwrap().index.total_stored_bytes();
        assert!(stored > 0);
        assert_eq!(backend.used_bytes(), stored);
        assert_eq!(
            handle(
                &mut backend,
                &Request::Hello {
                    version: PROTOCOL_VERSION
                }
            ),
            Response::Hello {
                version: PROTOCOL_VERSION,
                state: AppState::Ready,
                used_bytes: stored,
            }
        );
        engine.lock().unwrap().lock();
        assert_eq!(backend.state(), AppState::Locked);
        assert_eq!(backend.used_bytes(), 0, "locked used must be 0");
        assert_eq!(
            handle(
                &mut backend,
                &Request::Hello {
                    version: PROTOCOL_VERSION
                }
            ),
            Response::Hello {
                version: PROTOCOL_VERSION,
                state: AppState::Locked,
                used_bytes: 0,
            }
        );
        let resp = handle(&mut backend, &Request::Lookup { path: "/".into() });
        assert_eq!(resp, Response::Error(VfsError::ReadOnly));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flush_retry_after_cancelled_reenqueue_failure() {
        let dir =
            std::env::temp_dir().join(format!("td-mount-flush-reenqueue-{}", std::process::id()));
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
        let backend = MountBackend::new(engine.clone(), dir.join("staging"));

        // A finalized file whose bytes the edit below will
        // duplicate, so the re-enqueue fails deterministically.
        backend.create("/dup-a.txt", false).unwrap();
        backend.write("/dup-a.txt", 0, b"same bytes!").unwrap();
        backend.flush("/dup-a.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();

        // A new file queued but not yet finalized: its
        // queued file id is not in the index.
        backend.create("/edit.txt", false).unwrap();
        backend.write("/edit.txt", 0, b"first draft").unwrap();
        backend.flush("/edit.txt").unwrap();
        assert!(backend
            .staged_lock()
            .get(&staged_key("/edit.txt"))
            .is_some_and(|s| !s.dirty && s.queued.is_some()));

        // Editing it to the duplicate bytes makes flush
        // cancel the queued job, then fail the re-enqueue.
        backend.write("/edit.txt", 0, b"same bytes!").unwrap();
        assert_eq!(backend.flush("/edit.txt"), Err(VfsError::AlreadyExists));
        // The cancelled job must not stay recorded, or every
        // later flush wedges trying to cancel it again.
        assert!(backend
            .staged_lock()
            .get(&staged_key("/edit.txt"))
            .is_some_and(|s| s.dirty && s.queued.is_none()));

        // A retry with unique bytes enqueues and uploads.
        backend.write("/edit.txt", 0, b"unique text").unwrap();
        backend.flush("/edit.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert_eq!(backend.read("/edit.txt", 0, 100).unwrap(), b"unique text");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rename_after_queued_job_finished_while_dirty() {
        let dir =
            std::env::temp_dir().join(format!("td-mount-rename-finished-{}", std::process::id()));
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
        let backend = MountBackend::new(engine.clone(), dir.join("staging"));

        // New file: edited again while its first upload is
        // queued, then the job finishes and finalizes. The
        // staged entry is dirty with a finished queued job
        // that can no longer be cancelled; rename must
        // still work and keep the later edits.
        backend.create("/red.txt", false).unwrap();
        backend.write("/red.txt", 0, b"red").unwrap();
        backend.flush("/red.txt").unwrap();
        backend.write("/red.txt", 3, b"-blue").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        backend.rename("/red.txt", "/green.txt", false).unwrap();
        assert_eq!(backend.read("/green.txt", 0, 100).unwrap(), b"red-blue");
        backend.flush("/green.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert!(backend.lookup("/red.txt").is_err());
        assert_eq!(backend.read("/green.txt", 0, 100).unwrap(), b"red-blue");

        // Existing file: a queued replace upload finishes
        // while further edits are dirty.
        backend.create("/count.txt", false).unwrap();
        backend.write("/count.txt", 0, b"one").unwrap();
        backend.flush("/count.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        backend.write("/count.txt", 3, b"-two").unwrap();
        backend.flush("/count.txt").unwrap();
        backend.write("/count.txt", 7, b"-three").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        backend.rename("/count.txt", "/tally.txt", false).unwrap();
        assert_eq!(
            backend.read("/tally.txt", 0, 100).unwrap(),
            b"one-two-three"
        );
        backend.flush("/tally.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert!(backend.lookup("/count.txt").is_err());
        assert_eq!(
            backend.read("/tally.txt", 0, 100).unwrap(),
            b"one-two-three"
        );

        // Cancelled queued job: also finished and
        // uncancellable, with dirty edits on top.
        backend.create("/cat.txt", false).unwrap();
        backend.write("/cat.txt", 0, b"cat").unwrap();
        backend.flush("/cat.txt").unwrap();
        backend.write("/cat.txt", 3, b"-dog").unwrap();
        let job_id = backend
            .staged_lock()
            .get(&staged_key("/cat.txt"))
            .and_then(|s| s.queued)
            .map(|(job_id, _)| job_id)
            .unwrap();
        assert!(engine.lock().unwrap().cancel_upload(job_id));
        backend.rename("/cat.txt", "/pet.txt", false).unwrap();
        assert_eq!(backend.read("/pet.txt", 0, 100).unwrap(), b"cat-dog");
        backend.flush("/pet.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert!(backend.lookup("/cat.txt").is_err());
        assert_eq!(backend.read("/pet.txt", 0, 100).unwrap(), b"cat-dog");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flush_dirty_staged_survives_clear_staged() {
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
        let backend = MountBackend::new(engine.clone(), dir.join("staging"));
        backend.create("/edit.txt", false).unwrap();
        backend.write("/edit.txt", 0, b"unsaved edit").unwrap();
        assert_eq!(backend.flush_dirty_staged().unwrap().0, 1);
        assert!(backend.write("/edit.txt", 0, b"late").is_err());
        backend.clear_staged().unwrap();
        assert!(engine.lock().unwrap().queue.has_unfinished_work());
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert_eq!(backend.read("/edit.txt", 0, 100).unwrap(), b"unsaved edit");
        backend.write("/edit.txt", 0, b"second edit!").unwrap();
        engine.lock().unwrap().lock();
        assert_eq!(backend.flush_dirty_staged().unwrap().0, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_queued_deletes_dropped_staged_plaintext() {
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
        assert!(!staged_path.exists(), "A staged plaintext orphan remains");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn staged_symlink_swap_never_touches_target_and_handle_identity_holds() {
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
        let backend = MountBackend::new(engine.clone(), dir.join("staging"));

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
        let backend = MountBackend::new(engine.clone(), dir.join("staging"));
        backend.create("/note.txt", false).unwrap();
        backend.write("/note.txt", 0, b"hello").unwrap();
        backend
            .staged_lock()
            .get_mut(&staged_key("/note.txt"))
            .unwrap()
            .write_failed = true;
        backend.write("/note.txt", 0, b"HELLO").unwrap();
        assert!(backend.flush("/note.txt").is_err());
        backend.truncate("/note.txt", 5).unwrap();
        assert!(backend.flush("/note.txt").is_err());
        assert_eq!(engine.lock().unwrap().run_queue(now_unix()).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_staged_delete_is_retried_not_forgotten() {
        let dir =
            std::env::temp_dir().join(format!("td-pending-delete-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Arc::new(Mutex::new(Engine::new(
            FakeTransport::default(),
            Settings::default(),
        )));
        let backend = MountBackend::new(engine, dir.clone());
        let stuck = dir.join("stage-stuck");
        std::fs::create_dir_all(&stuck).unwrap();
        backend.discard_staged_path(stuck.clone());
        assert_eq!(*backend.pending_delete.lock().unwrap(), vec![stuck.clone()]);
        assert!(backend.retry_pending_deletes().is_err());
        assert_eq!(*backend.pending_delete.lock().unwrap(), vec![stuck.clone()]);
        std::fs::remove_dir_all(&stuck).unwrap();
        std::fs::write(&stuck, b"plaintext").unwrap();
        backend.retry_pending_deletes().unwrap();
        assert!(backend.pending_delete.lock().unwrap().is_empty());
        assert!(!stuck.exists());
        let gone = dir.join("stage-gone");
        std::fs::write(&gone, b"x").unwrap();
        backend.discard_staged_path(gone.clone());
        assert!(backend.pending_delete.lock().unwrap().is_empty());
        assert!(!gone.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_replace_staged_survives_until_finalize_and_recovers_on_failure() {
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
        let backend = MountBackend::new(engine.clone(), dir.join("staging"));

        backend.create("/doc.txt", false).unwrap();
        backend.write("/doc.txt", 0, b"old").unwrap();
        backend.flush("/doc.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert_eq!(backend.read("/doc.txt", 0, 100).unwrap(), b"old");

        backend.create("/.doc.txt.tmp", false).unwrap();
        backend.write("/.doc.txt.tmp", 0, b"new content").unwrap();
        backend.rename("/.doc.txt.tmp", "/doc.txt", true).unwrap();
        backend.flush("/doc.txt").unwrap();
        assert_eq!(backend.read("/doc.txt", 0, 100).unwrap(), b"new content");
        assert_eq!(backend.lookup("/doc.txt").unwrap().size, 11);
        assert!(backend.staged_lock().contains_key(&staged_key("/doc.txt")));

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
    fn derived_ino_is_stable_and_never_root() {
        let a = [7u8; 16];
        let b = [8u8; 16];
        assert_eq!(derived_ino(&a), derived_ino(&a));
        assert_ne!(derived_ino(&a), derived_ino(&b));
        assert!(derived_ino(&[0u8; 16]) > ROOT_INO);
        // Same id through two backend instances (an app
        // restart) keeps the same inode.
        let dir = std::env::temp_dir().join(format!("td-ino-test-{}", std::process::id()));
        let engine = Arc::new(Mutex::new(Engine::new(
            FakeTransport::default(),
            Settings::default(),
        )));
        let first = MountBackend::new(engine.clone(), dir.join("a"));
        let second = MountBackend::new(engine, dir.join("b"));
        assert_eq!(first.ino_for(&a), second.ino_for(&a));
        assert_ne!(first.ino_for(&a), first.ino_for(&b));
    }

    #[test]
    fn truncate_to_zero_does_not_download_the_old_file() {
        let dir = std::env::temp_dir().join(format!("td-trunc0-test-{}", std::process::id()));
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
        let backend = MountBackend::new(engine.clone(), dir.join("staging"));
        backend.create("/big.txt", false).unwrap();
        backend.write("/big.txt", 0, b"big content here").unwrap();
        backend.flush("/big.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        engine.lock().unwrap().clear_cache().unwrap();
        // Any download now would park on the gate forever;
        // truncate-to-zero must not start one. Run it on a
        // thread so a regression fails instead of hanging.
        let gate = std::sync::Arc::new(DownloadGate::default());
        engine.lock().unwrap().transport().download_gate = Some(gate.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        let backend = Arc::new(backend);
        let truncating = {
            let backend = backend.clone();
            std::thread::spawn(move || {
                let _ = tx.send(backend.truncate("/big.txt", 0));
            })
        };
        let result = rx.recv_timeout(std::time::Duration::from_secs(10));
        gate.release();
        let _ = truncating.join();
        assert_eq!(
            result.expect("truncate-to-zero waited on a download"),
            Ok(())
        );
        assert!(
            !gate.started.load(std::sync::atomic::Ordering::SeqCst),
            "truncate-to-zero downloaded the old file"
        );
        assert_eq!(backend.lookup("/big.txt").unwrap().size, 0);
        backend.write("/big.txt", 0, b"new").unwrap();
        backend.flush("/big.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();
        assert_eq!(backend.read("/big.txt", 0, 100).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hello_answers_while_backend_write_lock_is_held() {
        let dir = std::env::temp_dir().join(format!("td-hello-test-{}", std::process::id()));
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
        // Hold the write side the way a long operation
        // used to: Hello must still answer from the
        // engine handle instead of queueing behind it
        // past the client's handshake timeout.
        let write_guard = std::sync::RwLock::write(&*backend).unwrap();
        let mut ctx = SharedCtx {
            engine: Some(engine.clone()),
            clear_pending: Arc::new(Mutex::new(false)),
            readdir_cache: None,
        };
        let resp = handle_shared(
            &backend,
            &mut ctx,
            &Request::Hello {
                version: PROTOCOL_VERSION,
            },
        );
        assert!(matches!(
            resp,
            Response::Hello {
                state: AppState::Ready,
                ..
            }
        ));
        drop(write_guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_download_does_not_hold_engine_lock() {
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
            let backend = std::sync::RwLock::write(&*backend).unwrap();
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
        for _ in 0..3000 {
            if gate.started.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let started = gate.started.load(std::sync::atomic::Ordering::SeqCst);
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
        gate.release();
        let read = reader.join().unwrap();
        assert!(started, "Did not reach the download gate");
        assert!(
            lock_free,
            "The engine lock is held during download; the UI will block"
        );
        assert!(lookup_free, "Lookup is blocked during download");
        assert_eq!(read.unwrap(), b"big content here");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_rechecks_after_download_trash() {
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
            let backend = std::sync::RwLock::write(&*backend).unwrap();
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
        assert!(started, "Did not reach the download gate");
        assert!(trashed, "Not trashed during download");
        assert!(read.is_err(), "Bytes of a trashed file came back: {read:?}");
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
        let backend = MountBackend::new(engine.clone(), dir.join("staging"));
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
        assert!(err.contains("already contains files of its own"), "{err}");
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
        assert_eq!(
            folder_mountpoint_from(None, Some(home_text.clone()), None, PathBuf::from("/tmp")),
            home.join("TeleStash-2")
        );
        std::fs::remove_dir_all(home.join("TeleStash")).unwrap();
        std::os::unix::fs::symlink(&home, home.join("TeleStash")).unwrap();
        assert_eq!(
            folder_mountpoint_from(None, Some(home_text.clone()), None, PathBuf::from("/tmp")),
            home.join("TeleStash-2")
        );
        assert!(prepare_mountpoint(&home.join("TeleStash")).is_err());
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
        backend.flush("/note.txt").unwrap();
        assert_eq!(wakes.load(std::sync::atomic::Ordering::SeqCst), 1);
        backend.flush("/note.txt").unwrap();
        assert_eq!(wakes.load(std::sync::atomic::Ordering::SeqCst), 1);
        engine.lock().unwrap().run_queue(now_unix()).unwrap();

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
        // A write at the staged-size cap must not extend the
        // file past it, and a wrapping offset must fail
        // without changing the file.
        assert!(backend
            .write("/note.txt", MAX_STAGED_FILE_LEN, b"x")
            .is_err());
        assert!(backend.write("/note.txt", u64::MAX, b"x").is_err());
        assert!(backend
            .truncate("/note.txt", MAX_STAGED_FILE_LEN + 1)
            .is_err());
        assert_eq!(backend.lookup("/note.txt").unwrap().size, 5);
        assert_eq!(backend.read("/note.txt", 0, 100).unwrap(), b"hel01");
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
        let backend = MountBackend::new(engine, dir.join("staging"));
        backend.create("/note.txt", false).unwrap();
        backend.write("/note.txt", 0, b"hello").unwrap();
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
            "A second flush finished while a claim was held"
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
        let backend = MountBackend::new(engine.clone(), dir.join("staging"));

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
        backend.write_append("/log.txt", b"?").unwrap();
        assert_eq!(backend.read("/log.txt", 0, 100).unwrap(), b"one!?");
        backend.flush("/log.txt").unwrap();
        engine.lock().unwrap().run_queue(now_unix()).unwrap();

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
        let data = read_range(&path, 0, usize::MAX).unwrap();
        assert_eq!(data.len(), MAX_READ);
        assert!(read_range(&path, (MAX_READ + 100) as u64, usize::MAX)
            .unwrap()
            .is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
