use std::collections::BTreeMap;

use crate::index::{DeviceId, DriveIndex, FileEntry, FileId, FolderId, MAX_REVISION};
use crate::parts::Manifest;

// ---------------------------------------------------------------------
// Duplicate
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DuplicateDecision {
    Proceed,
    AlreadyExists { file_id: FileId, name: String },
    NameConflict { file_id: FileId },
}

pub fn check_duplicate(
    index: &DriveIndex,
    folder: &FolderId,
    name: &str,
    plaintext_blake3: &[u8; 32],
    total_plaintext_len: u64,
) -> DuplicateDecision {
    for file in index.files.values() {
        if file.trashed || !file.missing_parts.is_empty() || total_plaintext_len == 0 {
            continue;
        }
        if &file.manifest.plaintext_blake3 == plaintext_blake3
            && file.manifest.total_plaintext_len == total_plaintext_len
        {
            return DuplicateDecision::AlreadyExists {
                file_id: file.id,
                name: file.name.clone(),
            };
        }
    }
    for file in index.files.values() {
        if !file.trashed && &file.folder == folder && crate::index::names_collide(&file.name, name)
        {
            return DuplicateDecision::NameConflict { file_id: file.id };
        }
    }
    DuplicateDecision::Proceed
}

// ---------------------------------------------------------------------
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileVersion {
    pub file_id: FileId,
    pub revision: u64,
    pub manifest: Manifest,
    pub wrapped_file_key: ([u8; 24], Vec<u8>),
    pub part_addresses: Vec<(u32, i64)>,
    pub created_unix: i64,
    pub superseded_unix: i64,
    pub device_id: DeviceId,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VersionStore {
    versions: BTreeMap<FileId, Vec<FileVersion>>,
}

impl VersionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_current(
        &mut self,
        current: &FileEntry,
        created_unix: i64,
        now_unix: i64,
        device_id: DeviceId,
    ) {
        let version = FileVersion {
            file_id: current.id,
            revision: current.revision,
            manifest: current.manifest.clone(),
            wrapped_file_key: current.wrapped_file_key.clone(),
            part_addresses: current.part_addresses.clone(),
            created_unix,
            superseded_unix: now_unix,
            device_id,
        };
        let list = self.versions.entry(current.id).or_default();
        if list.iter().any(|v| v.revision == version.revision) {
            return;
        }
        list.push(version);
        list.sort_by_key(|v| v.revision);
    }

    pub fn versions_of(&self, file_id: &FileId) -> Vec<&FileVersion> {
        match self.versions.get(file_id) {
            Some(list) => list.iter().rev().collect(),
            None => Vec::new(),
        }
    }

    pub fn restore_entry(&self, current: &FileEntry, revision: u64) -> Option<FileEntry> {
        if current.revision >= MAX_REVISION {
            return None;
        }
        let version = self
            .versions
            .get(&current.id)?
            .iter()
            .find(|v| v.revision == revision)?;
        let mut restored = current.clone();
        restored.manifest = version.manifest.clone();
        restored.wrapped_file_key = version.wrapped_file_key.clone();
        restored.part_addresses = version.part_addresses.clone();
        restored.revision = current.revision.saturating_add(1);
        restored.trashed = current.trashed;
        restored.trashed_unix = current.trashed_unix;
        let addressed: std::collections::BTreeSet<u32> =
            version.part_addresses.iter().map(|(i, _)| *i).collect();
        restored.missing_parts = version
            .manifest
            .parts
            .iter()
            .map(|part| part.index)
            .filter(|index| !addressed.contains(index))
            .collect();
        Some(restored)
    }

    pub fn part_addresses_except(
        &self,
        except: &std::collections::BTreeSet<FileId>,
    ) -> std::collections::BTreeSet<i64> {
        self.versions
            .iter()
            .filter(|(file_id, _)| !except.contains(*file_id))
            .flat_map(|(_, list)| list.iter())
            .flat_map(|v| v.part_addresses.iter().map(|(_, m)| *m))
            .collect()
    }

    pub fn remove_file(&mut self, file_id: &FileId) {
        self.versions.remove(file_id);
    }

    pub fn is_empty(&self) -> bool {
        self.versions.is_empty()
    }

    pub fn prune(&mut self, now_unix: i64, keep_days: i64, keep_at_least: usize) -> usize {
        let cutoff = now_unix.saturating_sub(keep_days.max(0).saturating_mul(86_400));
        let mut removed = 0;
        for list in self.versions.values_mut() {
            let total = list.len();
            let mut keep: Vec<bool> = vec![false; total];
            for (i, version) in list.iter().enumerate() {
                let rank_from_newest = total - 1 - i;
                keep[i] = version.superseded_unix <= now_unix.saturating_add(300)
                    && (version.superseded_unix >= cutoff || rank_from_newest < keep_at_least);
            }
            let before = list.len();
            let mut index = 0;
            list.retain(|_| {
                let k = keep[index];
                index += 1;
                k
            });
            removed += before - list.len();
        }
        self.versions.retain(|_, list| !list.is_empty());
        removed
    }
}

// ---------------------------------------------------------------------
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictDecision {
    NoConflict,
    TakeRemote,
    KeepLocal,
    AskUser,
}

pub fn decide_conflict(
    base_revision: u64,
    local_revision: u64,
    remote_revision: u64,
    local_blake3: &[u8; 32],
    remote_blake3: &[u8; 32],
) -> ConflictDecision {
    if local_blake3 == remote_blake3 {
        return ConflictDecision::NoConflict;
    }
    let local_changed = local_revision > base_revision;
    let remote_changed = remote_revision > base_revision;
    match (local_changed, remote_changed) {
        (true, true) => ConflictDecision::AskUser,
        (true, false) => ConflictDecision::KeepLocal,
        (false, true) => ConflictDecision::TakeRemote,
        (false, false) => ConflictDecision::AskUser,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictChoice {
    KeepMine,
    KeepTheirs,
    KeepBoth,
}

pub fn conflict_copy_name(name: &str, device_name: &str) -> String {
    let device: String = device_name
        .chars()
        .filter(|c| {
            (*c as u32) >= 0x20
                && !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
        .collect();
    let device: String = device.trim().chars().take(64).collect();
    let device = device.trim();
    let device = if device.is_empty() {
        "other device"
    } else {
        device
    };
    let (stem, ext) = match name.rfind('.') {
        Some(dot) if dot > 0 => (&name[..dot], &name[dot..]),
        _ => (name, ""),
    };
    let suffix = format!(" (from {device}){ext}");
    let mut stem = stem.to_string();
    while stem.encode_utf16().count() + suffix.encode_utf16().count() > 255 && !stem.is_empty() {
        stem.pop();
    }
    let candidate = format!("{stem}{suffix}");
    if candidate.encode_utf16().count() > 255 || stem.is_empty() {
        let mut fallback = format!("conflict copy (from {device})");
        while fallback.encode_utf16().count() > 255 {
            fallback.pop();
        }
        return fallback;
    }
    candidate
}

pub fn unique_conflict_copy_name(
    index: &DriveIndex,
    folder: &FolderId,
    name: &str,
    device_name: &str,
) -> String {
    let base = conflict_copy_name(name, device_name);
    let taken = |candidate: &str| {
        index.files.values().any(|f| {
            !f.trashed && &f.folder == folder && crate::index::names_collide(&f.name, candidate)
        }) || index.folders.values().any(|f| {
            !f.trashed
                && f.parent.as_ref() == Some(folder)
                && crate::index::names_collide(&f.name, candidate)
        })
    };
    if !taken(&base) {
        return base;
    }
    let (stem, ext) = match base.rfind('.') {
        Some(dot) if dot > 0 => (&base[..dot], &base[dot..]),
        _ => (&base[..], ""),
    };
    for attempt in 2.. {
        let suffix = format!(" ({attempt}){ext}");
        let mut stem = stem.to_string();
        while stem.encode_utf16().count() + suffix.encode_utf16().count() > 255 && !stem.is_empty()
        {
            stem.pop();
        }
        let candidate = format!("{stem}{suffix}");
        if !taken(&candidate) {
            return candidate;
        }
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::ROOT_FOLDER_ID;
    use crate::parts::PartMeta;

    fn entry(id: u8, name: &str, revision: u64, hash: u8) -> FileEntry {
        FileEntry {
            id: [id; 16],
            folder: ROOT_FOLDER_ID,
            name: name.into(),
            manifest: Manifest {
                file_id: [id; 16],
                total_plaintext_len: 100,
                part_size: 512,
                chunk_size: 1024,
                nonce_prefix: [0; 16],
                plaintext_blake3: [hash; 32],
                parts: vec![PartMeta {
                    index: 0,
                    ciphertext_len: 120,
                    blake3: [0; 32],
                    first_chunk: 0,
                    chunk_count: 1,
                }],
            },
            wrapped_file_key: ([0; 24], vec![1, 2, 3]),
            revision,
            trashed: false,
            trashed_unix: None,
            part_addresses: vec![(0, 42)],
            missing_parts: vec![],
        }
    }

    #[test]
    fn duplicate_by_content_then_name_conflict() {
        let mut index = DriveIndex::new();
        index.files.insert([1; 16], entry(1, "photo.jpg", 1, 7));
        assert_eq!(
            check_duplicate(&index, &ROOT_FOLDER_ID, "copy.jpg", &[7; 32], 100),
            DuplicateDecision::AlreadyExists {
                file_id: [1; 16],
                name: "photo.jpg".into()
            }
        );
        assert_eq!(
            check_duplicate(&index, &ROOT_FOLDER_ID, "photo.jpg", &[8; 32], 100),
            DuplicateDecision::NameConflict { file_id: [1; 16] }
        );
        assert_eq!(
            check_duplicate(&index, &ROOT_FOLDER_ID, "new.jpg", &[8; 32], 100),
            DuplicateDecision::Proceed
        );
        assert_eq!(
            check_duplicate(&index, &ROOT_FOLDER_ID, "empty.txt", &[7; 32], 0),
            DuplicateDecision::Proceed
        );
        assert_eq!(
            check_duplicate(&index, &ROOT_FOLDER_ID, "photo.jpg", &[7; 32], 0),
            DuplicateDecision::NameConflict { file_id: [1; 16] }
        );
        index.trash_file(&[1; 16], 1000);
        assert_eq!(
            check_duplicate(&index, &ROOT_FOLDER_ID, "photo.jpg", &[7; 32], 100),
            DuplicateDecision::Proceed
        );
    }

    #[test]
    fn versions_record_restore_and_prune() {
        let mut store = VersionStore::new();
        let v1 = entry(1, "doc.txt", 1, 1);
        let v2 = entry(1, "doc.txt", 2, 2);
        let v3 = entry(1, "doc.txt", 3, 3);
        store.record_current(&v1, 100, 200, [1; 16]);
        store.record_current(&v2, 200, 300, [1; 16]);
        store.record_current(&v2, 200, 300, [1; 16]);
        assert_eq!(store.versions_of(&[1; 16]).len(), 2);
        assert_eq!(store.versions_of(&[1; 16])[0].revision, 2);

        let restored = store.restore_entry(&v3, 1).unwrap();
        assert_eq!(restored.revision, 4);
        assert_eq!(restored.manifest.plaintext_blake3, [1; 32]);
        assert!(store.restore_entry(&v3, 99).is_none());
        let mut at_max = v3.clone();
        at_max.revision = MAX_REVISION;
        assert!(store.restore_entry(&at_max, 1).is_none());

        let now = 300 + 40 * 86_400;
        assert_eq!(store.prune(now, 30, 1), 1);
        assert_eq!(store.versions_of(&[1; 16]).len(), 1);
        assert_eq!(store.versions_of(&[1; 16])[0].revision, 2);
    }

    #[test]
    fn conflict_decisions() {
        let a = [1; 32];
        let b = [2; 32];
        assert_eq!(
            decide_conflict(1, 2, 2, &a, &a),
            ConflictDecision::NoConflict
        );
        assert_eq!(
            decide_conflict(1, 2, 1, &a, &b),
            ConflictDecision::KeepLocal
        );
        assert_eq!(
            decide_conflict(1, 1, 2, &a, &b),
            ConflictDecision::TakeRemote
        );
        assert_eq!(decide_conflict(1, 2, 2, &a, &b), ConflictDecision::AskUser);
        assert_eq!(decide_conflict(1, 1, 1, &a, &b), ConflictDecision::AskUser);
    }

    #[test]
    fn conflict_copy_names() {
        assert_eq!(
            conflict_copy_name("report.docx", "Phone"),
            "report (from Phone).docx"
        );
        assert_eq!(
            conflict_copy_name("README", "Laptop"),
            "README (from Laptop)"
        );
        assert_eq!(
            conflict_copy_name(".hidden", "Phone"),
            ".hidden (from Phone)"
        );
        let mut index = DriveIndex::new();
        index
            .files
            .insert([1; 16], entry(1, "report (from Phone).docx", 1, 7));
        assert_eq!(
            unique_conflict_copy_name(&index, &ROOT_FOLDER_ID, "report.docx", "Phone"),
            "report (from Phone) (2).docx"
        );
    }
}
