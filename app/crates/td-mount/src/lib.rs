//! Mount স্তর: td-core index এর ওপর file manager এর চোখে drive।
//!
//! এই crate এর দুই ভাগ:
//! 1. [`Vfs`] platform-নিরপেক্ষ নিয়ম: folder/file দেখা, পড়া,
//!    লেখা, বানানো, মোছা (trash), নাম বদল। Windows WinFsp, Linux
//!    FUSE, Mac FUSE/FSKit, তিনটাই এই একই নিয়ম ডাকবে, যাতে আচরণ
//!    তিন system এ এক থাকে। Test এখানেই চলে, mount ছাড়াই।
//! 2. `fuse` module (Unix): fuser দিয়ে আসল FUSE mount। Linux এ
//!    /dev/fuse, Mac এ macFUSE এর FSKit backend।
//!
//! File এর আসল byte কোথা থেকে আসবে তা [`ContentStore`] ঠিক করে:
//! আসল app এ Telegram থেকে part নামিয়ে decrypt করে আসবে, লেখা
//! queue তে যাবে। এখানে কোনো dummy data নেই, test এর data test
//! এর ভিতরেই থাকে।

use std::collections::HashMap;

use td_core::index::{
    names_collide, validate_name, DriveIndex, FileEntry, FolderEntry, ROOT_FOLDER_ID,
};
use td_core::parts::Manifest;

#[cfg(unix)]
pub mod fuse;
pub mod ipc;
#[cfg(windows)]
pub mod win;

pub type Ino = u64;
pub const ROOT_INO: Ino = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    Directory,
    RegularFile,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub ino: Ino,
    pub kind: NodeKind,
    pub size: u64,
    pub name: String,
}

/// Windows directory pattern মেলানো (`dir *.txt`,
/// `FindFirstFile("T:\\*.pdf")`): `*` যেকোনো দৈর্ঘ্যের,
/// `?` ঠিক একটা অক্ষর, বাকি অক্ষর case-insensitive।
/// WinFsp pattern টা adapter কেই দেয়, ছাঁকনির দায় adapter এর:
/// pattern ফেলে দিলে সব entry ফিরত, pattern ধরে খোঁজা
/// program ভুল তালিকা পেত।
pub fn wildcard_match(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().flat_map(|c| c.to_lowercase()).collect();
    let name: Vec<char> = name.chars().flat_map(|c| c.to_lowercase()).collect();
    // DP: dp[j] = pattern এর এ পর্যন্ত অংশ name[..j] মেলায় কিনা।
    let mut dp = vec![false; name.len() + 1];
    dp[0] = true;
    for p in pattern {
        let mut next = vec![false; name.len() + 1];
        match p {
            '*' => {
                let mut seen = false;
                for (j, cell) in next.iter_mut().enumerate() {
                    seen = seen || dp[j];
                    *cell = seen;
                }
            }
            '?' => {
                next[1..].copy_from_slice(&dp[..name.len()]);
            }
            c => {
                for j in 1..=name.len() {
                    next[j] = dp[j - 1] && name[j - 1] == c;
                }
            }
        }
        dp = next;
    }
    dp[name.len()]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VfsError {
    NotFound,
    NotDirectory,
    IsDirectory,
    AlreadyExists,
    InvalidName,
    DirectoryNotEmpty,
    ReadOnly,
    Io,
}

/// File এর byte আনা-নেওয়া। আসল app এ এটা Telegram part
/// download/decrypt আর upload queue এর মুখ হবে।
pub trait ContentStore {
    fn read(&mut self, file_id: &[u8; 16], offset: u64, size: u32) -> Result<Vec<u8>, VfsError>;
    fn write(&mut self, file_id: &[u8; 16], offset: u64, data: &[u8]) -> Result<u32, VfsError>;
    fn truncate(&mut self, file_id: &[u8; 16], size: u64) -> Result<(), VfsError>;
    fn size(&mut self, file_id: &[u8; 16]) -> Option<u64>;
}

/// Test আর প্রথম mount পরীক্ষার জন্য memory তে রাখা store।
/// App এর আসল পথে এটা ব্যবহার হবে না।
#[derive(Default)]
pub struct MemoryStore {
    pub files: HashMap<[u8; 16], Vec<u8>>,
}

impl ContentStore for MemoryStore {
    fn read(&mut self, file_id: &[u8; 16], offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        let data = self.files.get(file_id).ok_or(VfsError::NotFound)?;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(data.len());
        let end = data.len().min(start.saturating_add(size as usize));
        Ok(data[start..end].to_vec())
    }

    fn write(&mut self, file_id: &[u8; 16], offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        // Memory store শুধু পরীক্ষার, বিশাল offset এ RAM ভরবে না।
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|end| *end <= 1024 * 1024 * 1024)
            .ok_or(VfsError::Io)?;
        let buf = self.files.entry(*file_id).or_default();
        let start = offset as usize;
        if buf.len() < end as usize {
            buf.resize(end as usize, 0);
        }
        buf[start..end as usize].copy_from_slice(data);
        Ok(data.len() as u32)
    }

    fn truncate(&mut self, file_id: &[u8; 16], size: u64) -> Result<(), VfsError> {
        if size > 1024 * 1024 * 1024 {
            return Err(VfsError::Io);
        }
        let buf = self.files.entry(*file_id).or_default();
        buf.resize(size as usize, 0);
        Ok(())
    }

    fn size(&mut self, file_id: &[u8; 16]) -> Option<u64> {
        self.files.get(file_id).map(|d| d.len() as u64)
    }
}

enum Ref {
    Folder([u8; 16]),
    File([u8; 16]),
}

/// Index + content store মিলিয়ে drive এর মুখ।
pub struct Vfs<S: ContentStore> {
    pub index: DriveIndex,
    pub store: S,
    ino_of: HashMap<[u8; 16], Ino>,
    ref_of: HashMap<Ino, Ref>,
    next_ino: Ino,
    /// যেসব file বদলেছে, upload queue কে জানাতে হবে।
    pub dirty: Vec<[u8; 16]>,
}

impl<S: ContentStore> Vfs<S> {
    pub fn new(index: DriveIndex, store: S) -> Self {
        let mut vfs = Self {
            index,
            store,
            ino_of: HashMap::new(),
            ref_of: HashMap::new(),
            next_ino: ROOT_INO + 1,
            dirty: Vec::new(),
        };
        vfs.ino_of.insert(ROOT_FOLDER_ID, ROOT_INO);
        vfs.ref_of.insert(ROOT_INO, Ref::Folder(ROOT_FOLDER_ID));
        let folder_ids: Vec<_> = vfs.index.folders.keys().copied().collect();
        for id in folder_ids {
            if id != ROOT_FOLDER_ID {
                vfs.assign_ino(id, true);
            }
        }
        let file_ids: Vec<_> = vfs.index.files.keys().copied().collect();
        for id in file_ids {
            vfs.assign_ino(id, false);
        }
        vfs
    }

    fn assign_ino(&mut self, id: [u8; 16], is_folder: bool) -> Ino {
        if let Some(ino) = self.ino_of.get(&id) {
            return *ino;
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        self.ino_of.insert(id, ino);
        self.ref_of.insert(
            ino,
            if is_folder {
                Ref::Folder(id)
            } else {
                Ref::File(id)
            },
        );
        ino
    }

    fn fresh_id(&mut self) -> [u8; 16] {
        // OS random id। ক্রমিক id হলে restart এর পর আগের
        // session এ বানানো file এর id আবার এসে সেটা overwrite
        // করে ফেলত। সংঘর্ষ হলে আবার।
        loop {
            let mut id = [0u8; 16];
            getrandom::fill(&mut id).expect("OS random source unavailable");
            if id != ROOT_FOLDER_ID
                && !self.index.files.contains_key(&id)
                && !self.index.folders.contains_key(&id)
            {
                return id;
            }
        }
    }

    fn folder_id(&self, ino: Ino) -> Result<[u8; 16], VfsError> {
        match self.ref_of.get(&ino) {
            Some(Ref::Folder(id)) => Ok(*id),
            Some(Ref::File(_)) => Err(VfsError::NotDirectory),
            None => Err(VfsError::NotFound),
        }
    }

    fn file_id(&self, ino: Ino) -> Result<[u8; 16], VfsError> {
        match self.ref_of.get(&ino) {
            Some(Ref::File(id)) => Ok(*id),
            Some(Ref::Folder(_)) => Err(VfsError::IsDirectory),
            None => Err(VfsError::NotFound),
        }
    }

    fn node_of_folder(&mut self, id: [u8; 16]) -> Result<Node, VfsError> {
        let folder = self.index.folders.get(&id).ok_or(VfsError::NotFound)?;
        if folder.trashed {
            return Err(VfsError::NotFound);
        }
        let name = folder.name.clone();
        let ino = self.assign_ino(id, true);
        Ok(Node {
            ino,
            kind: NodeKind::Directory,
            size: 0,
            name,
        })
    }

    fn node_of_file(&mut self, id: [u8; 16]) -> Result<Node, VfsError> {
        let file = self.index.files.get(&id).ok_or(VfsError::NotFound)?;
        if file.trashed {
            return Err(VfsError::NotFound);
        }
        let name = file.name.clone();
        let size = self
            .store
            .size(&id)
            .unwrap_or(file.manifest.total_plaintext_len);
        let ino = self.assign_ino(id, false);
        Ok(Node {
            ino,
            kind: NodeKind::RegularFile,
            size,
            name,
        })
    }

    pub fn getattr(&mut self, ino: Ino) -> Result<Node, VfsError> {
        match self.ref_of.get(&ino) {
            Some(Ref::Folder(id)) => {
                let id = *id;
                self.node_of_folder(id)
            }
            Some(Ref::File(id)) => {
                let id = *id;
                self.node_of_file(id)
            }
            None => Err(VfsError::NotFound),
        }
    }

    pub fn lookup(&mut self, parent: Ino, name: &str) -> Result<Node, VfsError> {
        let parent_id = self.folder_id(parent)?;
        if parent_id != ROOT_FOLDER_ID
            && self.index.folders.get(&parent_id).is_none_or(|f| f.trashed)
        {
            return Err(VfsError::NotFound);
        }
        if name == "." {
            return self.node_of_folder(parent_id);
        }
        if name == ".." {
            let up = self
                .index
                .folders
                .get(&parent_id)
                .and_then(|f| f.parent)
                .unwrap_or(ROOT_FOLDER_ID);
            return self.node_of_folder(up);
        }
        for folder in self.index.folders.values() {
            if folder.parent == Some(parent_id)
                && names_collide(&folder.name, name)
                && !folder.trashed
            {
                let id = folder.id;
                return self.node_of_folder(id);
            }
        }
        for file in self.index.files.values() {
            if file.folder == parent_id && names_collide(&file.name, name) && !file.trashed {
                let id = file.id;
                return self.node_of_file(id);
            }
        }
        Err(VfsError::NotFound)
    }

    /// Folder এর ভিতরের সব, "." আর ".." ছাড়া। Mount adapter
    /// ও দুটো নিজে যোগ করে।
    pub fn readdir(&mut self, ino: Ino) -> Result<Vec<Node>, VfsError> {
        let parent_id = self.folder_id(ino)?;
        if parent_id != ROOT_FOLDER_ID
            && self.index.folders.get(&parent_id).is_none_or(|f| f.trashed)
        {
            return Err(VfsError::NotFound);
        }
        let mut out = Vec::new();
        let folder_ids: Vec<_> = self
            .index
            .folders
            .values()
            .filter(|f| f.parent == Some(parent_id) && !f.trashed)
            .map(|f| f.id)
            .collect();
        for id in folder_ids {
            out.push(self.node_of_folder(id)?);
        }
        let file_ids: Vec<_> = self
            .index
            .files
            .values()
            .filter(|f| f.folder == parent_id && !f.trashed)
            .map(|f| f.id)
            .collect();
        for id in file_ids {
            out.push(self.node_of_file(id)?);
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Path দিয়ে node খোঁজা, Windows আর IPC এর জন্য। Path
    /// `/Docs/note.txt` রূপে, `\` দিলেও চলবে, root `/`।
    pub fn resolve_path(&mut self, path: &str) -> Result<Node, VfsError> {
        let path = ipc::normalize_path(path);
        let mut node = self.node_of_folder(ROOT_FOLDER_ID)?;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            if node.kind != NodeKind::Directory {
                return Err(VfsError::NotDirectory);
            }
            node = self.lookup(node.ino, part)?;
        }
        Ok(node)
    }

    /// Path এর parent folder এর ino আর শেষ নামটা। Root এর
    /// parent নেই, InvalidName।
    pub fn parent_of(&mut self, path: &str) -> Result<(Ino, String), VfsError> {
        let path = ipc::normalize_path(path);
        let (parent_path, name) = match path.rfind('/') {
            Some(0) if path.len() > 1 => ("/", &path[1..]),
            Some(idx) => (&path[..idx], &path[idx + 1..]),
            None => return Err(VfsError::InvalidName),
        };
        if name.is_empty() {
            return Err(VfsError::InvalidName);
        }
        let parent = self.resolve_path(parent_path)?;
        if parent.kind != NodeKind::Directory {
            return Err(VfsError::NotDirectory);
        }
        Ok((parent.ino, name.to_string()))
    }

    pub fn read(&mut self, ino: Ino, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        let id = self.file_id(ino)?;
        if self.index.files.get(&id).is_none_or(|f| f.trashed) {
            return Err(VfsError::NotFound);
        }
        self.store.read(&id, offset, size)
    }

    pub fn write(&mut self, ino: Ino, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        let id = self.file_id(ino)?;
        if self.index.files.get(&id).is_none_or(|f| f.trashed) {
            return Err(VfsError::NotFound);
        }
        let written = self.store.write(&id, offset, data)?;
        self.mark_dirty(id);
        Ok(written)
    }

    pub fn truncate(&mut self, ino: Ino, size: u64) -> Result<(), VfsError> {
        let id = self.file_id(ino)?;
        if self.index.files.get(&id).is_none_or(|f| f.trashed) {
            return Err(VfsError::NotFound);
        }
        self.store.truncate(&id, size)?;
        self.mark_dirty(id);
        Ok(())
    }

    fn mark_dirty(&mut self, id: [u8; 16]) {
        // Revision একবারই বাড়বে যতক্ষণ dirty তালিকায় আছে,
        // প্রতিটা write chunk এ নয়। নইলে journal এর
        // base_revision হিসাব গুলিয়ে যেত।
        let first = !self.dirty.contains(&id);
        if let Some(file) = self.index.files.get_mut(&id) {
            if let Some(size) = self.store.size(&id) {
                file.manifest.total_plaintext_len = size;
            }
            if first {
                file.revision = file.revision.saturating_add(1);
            }
        }
        if first {
            self.dirty.push(id);
        }
    }

    fn check_name(&mut self, parent: Ino, name: &str) -> Result<[u8; 16], VfsError> {
        if validate_name(name).is_err() {
            return Err(VfsError::InvalidName);
        }
        let parent_id = self.folder_id(parent)?;
        if parent_id != ROOT_FOLDER_ID
            && self.index.folders.get(&parent_id).is_none_or(|f| f.trashed)
        {
            return Err(VfsError::NotFound);
        }
        if self.lookup(parent, name).is_ok() {
            return Err(VfsError::AlreadyExists);
        }
        Ok(parent_id)
    }

    pub fn mkdir(&mut self, parent: Ino, name: &str) -> Result<Node, VfsError> {
        let parent_id = self.check_name(parent, name)?;
        let id = self.fresh_id();
        self.index.folders.insert(
            id,
            FolderEntry {
                id,
                parent: Some(parent_id),
                name: name.to_string(),
                revision: 1,
                trashed: false,
                trashed_unix: None,
            },
        );
        self.node_of_folder(id)
    }

    pub fn create_file(&mut self, parent: Ino, name: &str) -> Result<Node, VfsError> {
        let parent_id = self.check_name(parent, name)?;
        let id = self.fresh_id();
        self.index.files.insert(
            id,
            FileEntry {
                id,
                folder: parent_id,
                name: name.to_string(),
                manifest: Manifest {
                    file_id: id,
                    total_plaintext_len: 0,
                    part_size: 512 * 1024 * 1024,
                    chunk_size: 1024 * 1024,
                    nonce_prefix: [0u8; 16],
                    plaintext_blake3: [0u8; 32],
                    parts: Vec::new(),
                },
                wrapped_file_key: ([0u8; 24], Vec::new()),
                revision: 0,
                trashed: false,
                trashed_unix: None,
                part_addresses: Vec::new(),
                missing_parts: Vec::new(),
            },
        );
        if let Err(e) = self.store.truncate(&id, 0) {
            // Store ব্যর্থ হলে index এ ভুয়া খালি file থাকবে না,
            // নামটাও আটকে থাকবে না।
            self.index.files.remove(&id);
            return Err(e);
        }
        self.mark_dirty(id);
        self.node_of_file(id)
    }

    /// মোছা মানে trash (tombstone), PLAN.md র নিয়ম। আসল part
    /// মোছা grace period শেষে, এখানে নয়।
    pub fn unlink(&mut self, parent: Ino, name: &str, now_unix: i64) -> Result<(), VfsError> {
        let node = self.lookup(parent, name)?;
        if node.kind == NodeKind::Directory {
            return Err(VfsError::IsDirectory);
        }
        let id = self.file_id(node.ino)?;
        self.index.trash_file(&id, now_unix);
        Ok(())
    }

    pub fn rmdir(&mut self, parent: Ino, name: &str, now_unix: i64) -> Result<(), VfsError> {
        let node = self.lookup(parent, name)?;
        if node.kind != NodeKind::Directory {
            return Err(VfsError::NotDirectory);
        }
        if !self.readdir(node.ino)?.is_empty() {
            return Err(VfsError::DirectoryNotEmpty);
        }
        let id = self.folder_id(node.ino)?;
        if id == ROOT_FOLDER_ID {
            return Err(VfsError::InvalidName);
        }
        if let Some(folder) = self.index.folders.get_mut(&id) {
            folder.trashed = true;
            folder.trashed_unix = Some(now_unix);
            folder.revision = folder.revision.saturating_add(1);
        }
        Ok(())
    }

    /// নাম বদল/সরানো। `replace` হলে গন্তব্যে থাকা file trash এ
    /// যাবে (atomic save এর ধরন: temp file rename করে আসলটার
    /// ওপর বসানো), folder এর ওপর file বা উল্টোটা বসবে না।
    /// একই জায়গায় একই নামে rename কিছুই করে না, সফল।
    pub fn rename(
        &mut self,
        parent: Ino,
        name: &str,
        new_parent: Ino,
        new_name: &str,
        replace: bool,
        now_unix: i64,
    ) -> Result<(), VfsError> {
        if validate_name(new_name).is_err() {
            return Err(VfsError::InvalidName);
        }
        let node = self.lookup(parent, name)?;
        let new_parent_id = self.folder_id(new_parent)?;
        if new_parent_id != ROOT_FOLDER_ID
            && self
                .index
                .folders
                .get(&new_parent_id)
                .is_none_or(|f| f.trashed)
        {
            return Err(VfsError::NotFound);
        }
        if parent == new_parent && names_collide(name, new_name) {
            // শুধু case বদল হলেও নামটা হালনাগাদ হবে।
            match node.kind {
                NodeKind::Directory => {
                    let id = self.folder_id(node.ino)?;
                    if id == ROOT_FOLDER_ID {
                        return Err(VfsError::InvalidName);
                    }
                    if let Some(folder) = self.index.folders.get_mut(&id) {
                        if folder.name != new_name {
                            folder.name = new_name.to_string();
                            folder.revision = folder.revision.saturating_add(1);
                        }
                    }
                }
                NodeKind::RegularFile => {
                    let id = self.file_id(node.ino)?;
                    if let Some(file) = self.index.files.get_mut(&id) {
                        if file.name != new_name {
                            file.name = new_name.to_string();
                            file.revision = file.revision.saturating_add(1);
                        }
                    }
                }
            }
            return Ok(());
        }
        // গন্তব্য যাচাই আগে, কিছু বদলানোর আগেই। ব্যর্থ rename এ
        // গন্তব্যের file trash এ যাবে না।
        let existing = self.lookup(new_parent, new_name).ok();
        if let Some(existing) = &existing {
            if !replace {
                return Err(VfsError::AlreadyExists);
            }
            match (node.kind, existing.kind) {
                (NodeKind::RegularFile, NodeKind::RegularFile) => {}
                (NodeKind::Directory, NodeKind::Directory) => {
                    if !self.readdir(existing.ino)?.is_empty() {
                        return Err(VfsError::DirectoryNotEmpty);
                    }
                }
                (NodeKind::Directory, NodeKind::RegularFile) => return Err(VfsError::NotDirectory),
                (NodeKind::RegularFile, NodeKind::Directory) => return Err(VfsError::IsDirectory),
            }
        }
        if node.kind == NodeKind::Directory {
            let id = self.folder_id(node.ino)?;
            if id == ROOT_FOLDER_ID {
                return Err(VfsError::InvalidName);
            }
            // Folder নিজের ভিতরে সরানো যাবে না।
            let mut cursor = Some(new_parent_id);
            let mut hops = 0usize;
            while let Some(current) = cursor {
                if current == id {
                    return Err(VfsError::InvalidName);
                }
                hops += 1;
                if hops > self.index.folders.len() + 1 {
                    return Err(VfsError::InvalidName);
                }
                cursor = self.index.folders.get(&current).and_then(|f| f.parent);
            }
        }
        if let Some(existing) = existing {
            match existing.kind {
                NodeKind::RegularFile => {
                    let id = self.file_id(existing.ino)?;
                    self.index.trash_file(&id, now_unix);
                }
                NodeKind::Directory => {
                    let id = self.folder_id(existing.ino)?;
                    if let Some(folder) = self.index.folders.get_mut(&id) {
                        folder.trashed = true;
                        folder.trashed_unix = Some(now_unix);
                        folder.revision = folder.revision.saturating_add(1);
                    }
                }
            }
        }
        match node.kind {
            NodeKind::Directory => {
                let id = self.folder_id(node.ino)?;
                if let Some(folder) = self.index.folders.get_mut(&id) {
                    folder.parent = Some(new_parent_id);
                    folder.name = new_name.to_string();
                    folder.revision = folder.revision.saturating_add(1);
                }
            }
            NodeKind::RegularFile => {
                let id = self.file_id(node.ino)?;
                if let Some(file) = self.index.files.get_mut(&id) {
                    file.folder = new_parent_id;
                    file.name = new_name.to_string();
                    file.revision = file.revision.saturating_add(1);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_vfs() -> Vfs<MemoryStore> {
        Vfs::new(DriveIndex::new(), MemoryStore::default())
    }

    #[test]
    fn create_write_read_list() {
        let mut vfs = empty_vfs();
        let docs = vfs.mkdir(ROOT_INO, "Docs").unwrap();
        let file = vfs.create_file(docs.ino, "note.txt").unwrap();
        vfs.write(file.ino, 0, b"hello drive").unwrap();

        let listed = vfs.readdir(ROOT_INO).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "Docs");

        let found = vfs.lookup(docs.ino, "note.txt").unwrap();
        assert_eq!(found.size, 11);
        assert_eq!(vfs.read(found.ino, 6, 5).unwrap(), b"drive");
        assert_eq!(vfs.dirty.len(), 1);
    }

    #[test]
    fn write_at_offset_and_truncate() {
        let mut vfs = empty_vfs();
        let file = vfs.create_file(ROOT_INO, "a.bin").unwrap();
        vfs.write(file.ino, 0, b"abcdef").unwrap();
        vfs.write(file.ino, 2, b"XY").unwrap();
        assert_eq!(vfs.read(file.ino, 0, 100).unwrap(), b"abXYef");
        vfs.truncate(file.ino, 3).unwrap();
        assert_eq!(vfs.getattr(file.ino).unwrap().size, 3);
    }

    #[test]
    fn duplicate_name_rejected() {
        let mut vfs = empty_vfs();
        vfs.create_file(ROOT_INO, "x.txt").unwrap();
        assert_eq!(
            vfs.create_file(ROOT_INO, "x.txt"),
            Err(VfsError::AlreadyExists)
        );
        assert_eq!(vfs.mkdir(ROOT_INO, "x.txt"), Err(VfsError::AlreadyExists));
    }

    #[test]
    fn unlink_goes_to_trash_not_gone() {
        let mut vfs = empty_vfs();
        vfs.create_file(ROOT_INO, "gone.txt").unwrap();
        vfs.unlink(ROOT_INO, "gone.txt", 1_700_000_000).unwrap();
        assert!(vfs.readdir(ROOT_INO).unwrap().is_empty());
        // Index এ tombstone আছে, restore করা যায়।
        let id = *vfs.index.files.keys().next().unwrap();
        assert!(vfs.index.files[&id].trashed);
        assert!(vfs.index.restore_file(&id));
        assert_eq!(vfs.readdir(ROOT_INO).unwrap().len(), 1);
    }

    #[test]
    fn rename_and_move() {
        let mut vfs = empty_vfs();
        let a = vfs.mkdir(ROOT_INO, "A").unwrap();
        let b = vfs.mkdir(ROOT_INO, "B").unwrap();
        vfs.create_file(a.ino, "f.txt").unwrap();
        vfs.rename(a.ino, "f.txt", b.ino, "g.txt", false, 0)
            .unwrap();
        assert!(vfs.readdir(a.ino).unwrap().is_empty());
        assert_eq!(vfs.lookup(b.ino, "g.txt").unwrap().name, "g.txt");
        // Folder নিজের ভিতরে নয়।
        let inner = vfs.mkdir(a.ino, "inner").unwrap();
        assert_eq!(
            vfs.rename(ROOT_INO, "A", inner.ino, "A2", false, 0),
            Err(VfsError::InvalidName)
        );
    }

    #[test]
    fn rmdir_only_when_empty() {
        let mut vfs = empty_vfs();
        let dir = vfs.mkdir(ROOT_INO, "D").unwrap();
        vfs.create_file(dir.ino, "f").unwrap();
        assert_eq!(
            vfs.rmdir(ROOT_INO, "D", 0),
            Err(VfsError::DirectoryNotEmpty)
        );
        vfs.unlink(dir.ino, "f", 0).unwrap();
        vfs.rmdir(ROOT_INO, "D", 0).unwrap();
        assert!(vfs.readdir(ROOT_INO).unwrap().is_empty());
    }

    #[test]
    fn rename_replace_and_same_name() {
        let mut vfs = empty_vfs();
        let old = vfs.create_file(ROOT_INO, "doc.txt").unwrap();
        vfs.write(old.ino, 0, b"old").unwrap();
        let tmp = vfs.create_file(ROOT_INO, ".doc.txt.tmp").unwrap();
        vfs.write(tmp.ino, 0, b"new content").unwrap();
        // Replace ছাড়া হবে না, replace হলে পুরনোটা trash এ।
        assert_eq!(
            vfs.rename(ROOT_INO, ".doc.txt.tmp", ROOT_INO, "doc.txt", false, 10),
            Err(VfsError::AlreadyExists)
        );
        vfs.rename(ROOT_INO, ".doc.txt.tmp", ROOT_INO, "doc.txt", true, 10)
            .unwrap();
        let found = vfs.lookup(ROOT_INO, "DOC.TXT").unwrap();
        assert_eq!(vfs.read(found.ino, 0, 100).unwrap(), b"new content");
        assert_eq!(vfs.readdir(ROOT_INO).unwrap().len(), 1);
        // একই নামে rename নিজেকেই trash করবে না।
        vfs.rename(ROOT_INO, "doc.txt", ROOT_INO, "doc.txt", true, 11)
            .unwrap();
        assert_eq!(vfs.readdir(ROOT_INO).unwrap().len(), 1);
        // Case বদল চলবে।
        vfs.rename(ROOT_INO, "doc.txt", ROOT_INO, "Doc.txt", true, 12)
            .unwrap();
        assert_eq!(vfs.lookup(ROOT_INO, "doc.txt").unwrap().name, "Doc.txt");
        // Windows এ চলবে না এমন নাম বাতিল।
        assert_eq!(
            vfs.create_file(ROOT_INO, "CON.txt"),
            Err(VfsError::InvalidName)
        );
        assert_eq!(
            vfs.create_file(ROOT_INO, "doc.txt"),
            Err(VfsError::AlreadyExists)
        );
    }

    #[test]
    fn wildcard_pattern_matching() {
        assert!(wildcard_match("*.txt", "note.TXT"));
        assert!(wildcard_match("*.txt", ".txt"));
        assert!(!wildcard_match("*.txt", "note.txt.bak"));
        assert!(!wildcard_match("*.pdf", "note.txt"));
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match("a?c", "abc"));
        assert!(!wildcard_match("a?c", "ac"));
        assert!(!wildcard_match("a?c", "abbc"));
        assert!(wildcard_match("doc*", "Document"));
        assert!(!wildcard_match("doc*", "my-doc"));
        assert!(!wildcard_match("*.*", "noext"));
        assert!(wildcard_match("exact", "EXACT"));
        assert!(!wildcard_match("exact", "exact2"));
    }

    #[test]
    fn missing_and_wrong_kind_errors() {
        let mut vfs = empty_vfs();
        assert_eq!(vfs.lookup(ROOT_INO, "nope"), Err(VfsError::NotFound));
        let file = vfs.create_file(ROOT_INO, "f.txt").unwrap();
        assert_eq!(vfs.readdir(file.ino), Err(VfsError::NotDirectory));
        assert_eq!(vfs.read(ROOT_INO, 0, 1), Err(VfsError::IsDirectory));
    }
}
