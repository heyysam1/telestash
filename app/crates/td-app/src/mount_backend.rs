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
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use td_core::index::{names_collide, validate_name, FileId, FolderId, ROOT_FOLDER_ID};
use td_mount::ipc::{
    decode_request, encode_response, read_frame, write_frame, AppState, DriveBackend, Request,
    Response, MAX_FRAME, PROTOCOL_VERSION,
};
use td_mount::{Node, NodeKind, VfsError, ROOT_INO};

use crate::engine::{now_unix, ChannelTransport, Engine};

struct StagedFile {
    /// Staging file এর path, লেখা এখানেই জমে।
    path: PathBuf,
    folder: FolderId,
    name: String,
    /// আগের file বদলানো হলে তার id, নতুন হলে None।
    existing: Option<FileId>,
    dirty: bool,
}

pub struct MountBackend<T: ChannelTransport> {
    engine: Arc<Mutex<Engine<T>>>,
    staging_dir: PathBuf,
    staged: HashMap<String, StagedFile>,
}

fn ino_of(id: &[u8; 16]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&id[..8]);
    // Root এর ino 1, কোনো file/folder যেন সেটা না পায়।
    u64::from_be_bytes(bytes).max(2)
}

fn components(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(|c| c.to_string())
        .collect()
}

/// Staged map এর key: Windows case-insensitive, তাই
/// "/Note.txt" আর "/note.txt" একই staged file।
fn staged_key(path: &str) -> String {
    path.to_lowercase()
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
        }
    }

    fn lock_engine(engine: &Arc<Mutex<Engine<T>>>) -> std::sync::MutexGuard<'_, Engine<T>> {
        engine.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn ensure_ready(&self) -> Result<(), VfsError> {
        if self.state() == AppState::Locked {
            return Err(VfsError::ReadOnly);
        }
        Ok(())
    }

    pub fn state(&self) -> AppState {
        if Self::lock_engine(&self.engine).is_unlocked() {
            AppState::Ready
        } else {
            AppState::Locked
        }
    }

    fn resolve(&self, engine: &Engine<T>, path: &str) -> Result<Resolved, VfsError> {
        let parts = components(path);
        let mut folder = ROOT_FOLDER_ID;
        for (i, part) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            if let Some(child) =
                engine.index.folders.values().find(|f| {
                    !f.trashed && f.parent == Some(folder) && names_collide(&f.name, part)
                })
            {
                folder = child.id;
                if last {
                    return Ok(Resolved::Folder(folder));
                }
                continue;
            }
            if let Some(file) = engine
                .index
                .files
                .values()
                .find(|f| !f.trashed && f.folder == folder && names_collide(&f.name, part))
            {
                if last {
                    return Ok(Resolved::File(file.id));
                }
                return Err(VfsError::NotDirectory);
            }
            return Err(VfsError::NotFound);
        }
        Ok(Resolved::Folder(ROOT_FOLDER_ID))
    }

    fn node_for(&self, engine: &Engine<T>, path: &str) -> Result<Node, VfsError> {
        if let Some(staged) = self.staged.get(&staged_key(path)) {
            let size = std::fs::metadata(&staged.path)
                .map(|m| m.len())
                .unwrap_or(0);
            return Ok(Node {
                ino: staged.existing.map(|id| ino_of(&id)).unwrap_or(2),
                kind: NodeKind::RegularFile,
                size,
                name: staged.name.clone(),
            });
        }
        match self.resolve(engine, path)? {
            Resolved::Folder(id) => {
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
                        ino_of(&id)
                    },
                    kind: NodeKind::Directory,
                    size: 0,
                    name,
                })
            }
            Resolved::File(id) => {
                let file = engine.index.files.get(&id).ok_or(VfsError::NotFound)?;
                Ok(Node {
                    ino: ino_of(&id),
                    kind: NodeKind::RegularFile,
                    size: file.manifest.total_plaintext_len,
                    name: file.name.clone(),
                })
            }
        }
    }

    /// লেখার জন্য staging file তৈরি। আগের file হলে cache থেকে
    /// কপি আসে, যাতে মাঝখানে লিখলেও বাকি byte ঠিক থাকে।
    fn stage(&mut self, path: &str) -> Result<(), VfsError> {
        if self.staged.contains_key(&staged_key(path)) {
            return Ok(());
        }
        let (parent, name) = parent_and_name(path)?;
        validate_name(&name).map_err(|_| VfsError::InvalidName)?;
        let mut engine = Self::lock_engine(&self.engine);
        let folder = match self.resolve(&engine, &parent)? {
            Resolved::Folder(id) => id,
            Resolved::File(_) => return Err(VfsError::NotDirectory),
        };
        let existing = match self.resolve(&engine, path) {
            Ok(Resolved::File(id)) => Some(id),
            Ok(Resolved::Folder(_)) => return Err(VfsError::IsDirectory),
            Err(VfsError::NotFound) => None,
            Err(e) => return Err(e),
        };
        std::fs::create_dir_all(&self.staging_dir).map_err(|_| VfsError::Io)?;
        let staging_path = self.staging_dir.join(format!("stage-{}", hex_random()));
        match existing {
            Some(id) => {
                let cache = engine
                    .download_to_cache(id, now_unix())
                    .map_err(|_| VfsError::Io)?;
                std::fs::copy(&cache, &staging_path).map_err(|_| VfsError::Io)?;
            }
            None => {
                std::fs::File::create(&staging_path).map_err(|_| VfsError::Io)?;
            }
        }
        self.staged.insert(
            staged_key(path),
            StagedFile {
                path: staging_path,
                folder,
                name,
                existing,
                dirty: false,
            },
        );
        Ok(())
    }
}

fn hex_random() -> String {
    let mut bytes = [0u8; 8];
    let _ = getrandom::fill(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl<T: ChannelTransport> DriveBackend for MountBackend<T> {
    fn lookup(&mut self, path: &str) -> Result<Node, VfsError> {
        self.ensure_ready()?;
        let engine = Self::lock_engine(&self.engine);
        self.node_for(&engine, path)
    }

    fn readdir(&mut self, path: &str) -> Result<Vec<Node>, VfsError> {
        self.ensure_ready()?;
        let engine = Self::lock_engine(&self.engine);
        let folder = match self.resolve(&engine, path)? {
            Resolved::Folder(id) => id,
            Resolved::File(_) => return Err(VfsError::NotDirectory),
        };
        let mut nodes: Vec<Node> = Vec::new();
        for child in engine
            .index
            .folders
            .values()
            .filter(|f| !f.trashed && f.parent == Some(folder))
        {
            nodes.push(Node {
                ino: ino_of(&child.id),
                kind: NodeKind::Directory,
                size: 0,
                name: child.name.clone(),
            });
        }
        for file in engine
            .index
            .files
            .values()
            .filter(|f| !f.trashed && f.folder == folder)
        {
            // Staging এ থাকা file এর মাপ staging থেকেই, index এর
            // পুরনো মাপ নয়।
            let staged_path = if path == "/" {
                format!("/{}", file.name)
            } else {
                format!("{path}/{}", file.name)
            };
            let size = self
                .staged
                .get(&staged_key(&staged_path))
                .and_then(|s| std::fs::metadata(&s.path).ok())
                .map(|m| m.len())
                .unwrap_or(file.manifest.total_plaintext_len);
            nodes.push(Node {
                ino: ino_of(&file.id),
                kind: NodeKind::RegularFile,
                size,
                name: file.name.clone(),
            });
        }
        // এখনো index এ না যাওয়া নতুন staging file।
        for (staged_path, staged) in &self.staged {
            if staged.folder == folder
                && staged.existing.is_none()
                && !nodes.iter().any(|n| names_collide(&n.name, &staged.name))
            {
                let _ = staged_path;
                nodes.push(Node {
                    ino: 2,
                    kind: NodeKind::RegularFile,
                    size: std::fs::metadata(&staged.path)
                        .map(|m| m.len())
                        .unwrap_or(0),
                    name: staged.name.clone(),
                });
            }
        }
        nodes.sort_by_key(|n| n.name.to_lowercase());
        Ok(nodes)
    }

    fn read(&mut self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        self.ensure_ready()?;
        let size = size.min((MAX_FRAME / 2) as u32) as usize;
        if let Some(staged) = self.staged.get(&staged_key(path)) {
            return read_range(&staged.path, offset, size);
        }
        let mut engine = Self::lock_engine(&self.engine);
        let id = match self.resolve(&engine, path)? {
            Resolved::File(id) => id,
            Resolved::Folder(_) => return Err(VfsError::IsDirectory),
        };
        let cache = engine
            .download_to_cache(id, now_unix())
            .map_err(|_| VfsError::Io)?;
        read_range(&cache, offset, size)
    }

    fn write(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.ensure_ready()?;
        self.stage(path)?;
        let staged = self.staged.get_mut(&staged_key(path)).ok_or(VfsError::Io)?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&staged.path)
            .map_err(|_| VfsError::Io)?;
        // আংশিক লেখা ব্যর্থ হলেও dirty: নইলে flush সফল বলে
        // অর্ধেক বদল চুপচাপ হারাত।
        staged.dirty = true;
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| VfsError::Io)?;
        file.write_all(data).map_err(|_| VfsError::Io)?;
        Ok(data.len() as u32)
    }

    fn create(&mut self, path: &str, directory: bool) -> Result<Node, VfsError> {
        self.ensure_ready()?;
        let (parent, name) = parent_and_name(path)?;
        validate_name(&name).map_err(|_| VfsError::InvalidName)?;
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
                .map_err(|e| map_engine_error(&e.to_string()))?;
            Ok(Node {
                ino: ino_of(&id),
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
            if let Some(staged) = self.staged.get_mut(&staged_key(path)) {
                // খালি file বানানোও একটা বদল, flush এ queue তে যাবে।
                staged.dirty = true;
            }
            Ok(Node {
                ino: 2,
                kind: NodeKind::RegularFile,
                size: 0,
                name,
            })
        }
    }

    fn remove(&mut self, path: &str, directory: bool) -> Result<(), VfsError> {
        self.ensure_ready()?;
        if components(path).is_empty() {
            return Err(VfsError::InvalidName);
        }
        if self.staged.contains_key(&staged_key(path)) {
            if directory {
                return Err(VfsError::NotDirectory);
            }
            let existing = self
                .staged
                .get(&staged_key(path))
                .and_then(|staged| staged.existing);
            if let Some(id) = existing {
                // আগে index trash, সফল হলেই staging ফেলা:
                // ব্যর্থ হলে সম্পাদনা হারাবে না।
                let mut engine = Self::lock_engine(&self.engine);
                engine
                    .trash_file(id, now_unix())
                    .map_err(|e| map_engine_error(&e.to_string()))?;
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
                    .map_err(|e| map_engine_error(&e.to_string()))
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
                    .map_err(|e| map_engine_error(&e.to_string()))
            }
        }
    }

    fn rename(&mut self, from: &str, to: &str, replace: bool) -> Result<(), VfsError> {
        self.ensure_ready()?;
        let (to_parent, to_name) = parent_and_name(to)?;
        validate_name(&to_name).map_err(|_| VfsError::InvalidName)?;
        if components(from).is_empty() {
            return Err(VfsError::InvalidName);
        }
        // শুধু case বদল: গন্তব্য নিজেই, trash করা যাবে না।
        if staged_key(from) == staged_key(to) {
            let mut engine = Self::lock_engine(&self.engine);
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
                            .map_err(|e| map_engine_error(&e.to_string()))?;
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
                            .map_err(|e| map_engine_error(&e.to_string()))?;
                    }
                }
                Err(VfsError::NotFound) if self.staged.contains_key(&staged_key(from)) => {}
                Err(e) => return Err(e),
            }
            drop(engine);
            if let Some(staged) = self.staged.get_mut(&staged_key(from)) {
                staged.name = to_name;
            }
            return Ok(());
        }

        // Staging এ থাকা নতুন file (atomic save এর temp file
        // সহ): সব যাচাই শেষ না হওয়া পর্যন্ত staged সরানো হয়
        // না, ব্যর্থ rename এ সম্পাদনা হারায় না।
        let staged_is_new = self
            .staged
            .get(&staged_key(from))
            .is_some_and(|staged| staged.existing.is_none());
        if staged_is_new {
            let mut engine = Self::lock_engine(&self.engine);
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
            if replace {
                if let Ok(Resolved::File(id)) = destination {
                    // Atomic save: আগেরটা trash এ, নতুনটা তার
                    // জায়গায় flush হয়ে উঠবে।
                    engine
                        .trash_file(id, now_unix())
                        .map_err(|e| map_engine_error(&e.to_string()))?;
                }
            }
            drop(engine);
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

        let mut engine = Self::lock_engine(&self.engine);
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
            match existing {
                Resolved::File(id) => {
                    engine
                        .trash_file(id, now_unix())
                        .map_err(|e| map_engine_error(&e.to_string()))?;
                    trashed_destination = Some(Resolved::File(id));
                }
                Resolved::Folder(id) => {
                    engine
                        .trash_folder(id, now_unix())
                        .map_err(|e| map_engine_error(&e.to_string()))?;
                    trashed_destination = Some(Resolved::Folder(id));
                }
            }
        } else if self.staged.contains_key(&staged_key(to)) && !replace {
            return Err(VfsError::AlreadyExists);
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
                            .map_err(|e| map_engine_error(&e.to_string()))?;
                        moved = true;
                    }
                    if current.1 != to_name {
                        engine
                            .rename_file(id, &to_name, now)
                            .map_err(|e| map_engine_error(&e.to_string()))?;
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
                            .map_err(|e| map_engine_error(&e.to_string()))?;
                        moved = true;
                    }
                    if current.1 != to_name {
                        engine
                            .rename_folder(id, &to_name, now)
                            .map_err(|e| map_engine_error(&e.to_string()))?;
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
        drop(engine);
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
        self.stage(path)?;
        let staged = self.staged.get_mut(&staged_key(path)).ok_or(VfsError::Io)?;
        staged.dirty = true;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&staged.path)
            .map_err(|_| VfsError::Io)?;
        file.set_len(size).map_err(|_| VfsError::Io)?;
        Ok(())
    }

    fn flush(&mut self, path: &str) -> Result<(), VfsError> {
        self.ensure_ready()?;
        let Some(staged) = self.staged.get(&staged_key(path)) else {
            return Ok(());
        };
        if !staged.dirty {
            return Ok(());
        }
        let (staging_path, folder, existing) =
            (staged.path.clone(), staged.folder, staged.existing);
        let mut engine = Self::lock_engine(&self.engine);
        let result = match existing {
            Some(id) => engine.enqueue_replace_upload_file(id, &staging_path, now_unix()),
            None => {
                // নাম path এর শেষ অংশ থেকে, rename হয়ে থাকলে
                // সেটাই ঠিক নাম। Staging file আসল নামে কপি
                // করা হয় না, একই নামের অন্য file মুছে যেত।
                let (_, name) = parent_and_name(path)?;
                engine.enqueue_upload_file_as(folder, &staging_path, &name, now_unix())
            }
        };
        match result {
            Ok(_) => {
                drop(engine);
                if let Some(staged) = self.staged.remove(&staged_key(path)) {
                    let _ = std::fs::remove_file(&staged.path);
                }
                Ok(())
            }
            // Content একই হলে ওঠার কিছু নেই, সেটা সফলই।
            Err(e) if e.to_string().contains("content একই") => {
                drop(engine);
                if let Some(staged) = self.staged.remove(&staged_key(path)) {
                    let _ = std::fs::remove_file(&staged.path);
                }
                Ok(())
            }
            Err(_) => Err(VfsError::Io),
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

fn map_engine_error(message: &str) -> VfsError {
    if message.contains("একই নামে") || message.contains("আগেই আছে") {
        VfsError::AlreadyExists
    } else if message.contains("নেই") {
        VfsError::NotFound
    } else if message.contains("নাম চলবে না") || message.contains("খালি")
    {
        VfsError::InvalidName
    } else if message.contains("locked") || message.contains("read-only") {
        VfsError::ReadOnly
    } else {
        VfsError::Io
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

fn handle<T: ChannelTransport>(backend: &mut MountBackend<T>, req: &Request) -> Response {
    if let Request::Hello { .. } = req {
        return Response::Hello {
            version: PROTOCOL_VERSION,
            state: backend.state(),
        };
    }
    if backend.state() == AppState::Locked {
        return Response::Error(VfsError::ReadOnly);
    }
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
) {
    std::thread::spawn(move || {
        let mut backend = MountBackend::new(engine, staging_dir);
        loop {
            match accept_pipe() {
                Ok(mut stream) => {
                    let _ = serve_stream(&mut backend, &mut stream);
                }
                Err(_) => {
                    // Pipe বানানো না গেলে (আরেকটা app চলছে?)
                    // কিছুক্ষণ অপেক্ষা করে আবার, CPU পোড়ানো নয়।
                    std::thread::sleep(std::time::Duration::from_secs(5));
                }
            }
        }
    });
}

#[cfg(windows)]
fn accept_pipe() -> io::Result<std::fs::File> {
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
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    let name: Vec<u16> = "\\\\.\\pipe\\telegram-drive-app\0".encode_utf16().collect();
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
        let handle = CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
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
        assert_eq!(backend.read("/Docs/note.txt", 6, 5).unwrap(), b"mount");
        backend.flush("/Docs/note.txt").unwrap();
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

        // Lock থাকলে state Locked, handle ReadOnly দেবে।
        engine.lock().unwrap().lock();
        assert_eq!(backend.state(), AppState::Locked);
        let resp = handle(&mut backend, &Request::Lookup { path: "/".into() });
        assert_eq!(resp, Response::Error(VfsError::ReadOnly));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
