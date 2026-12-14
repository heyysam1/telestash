//! Index আর recovery: কোন file কোন folder এ, তার part গুলো কোথায়।
//!
//! মূল নীতি (PLAN.md): **channel নিজেই source of truth, PC র index
//! শুধু ফেলে দেওয়ার মতো cache।** তালিকা চার স্তরে থাকে:
//!
//! 1. প্রতিটা part এর caption এ encrypted recovery record, 1024
//!    character সীমার মধ্যে। শুধু caption scan করেই index আবার
//!    বানানো যায়, snapshot না থাকলেও।
//! 2. Append-only journal: folder/file এর প্রতিটা পরিবর্তন একটা
//!    record, পুরনো record edit হয় না। Delete মানে tombstone
//!    (trash), আসল part মোছা অনেক পরে।
//! 3. পুরো তালিকার encrypted snapshot, sequence আর আগের snapshot
//!    এর hash chain সহ, যাতে নষ্ট বা ভুয়া snapshot ধরা পড়ে।
//! 4. Snapshot আর descriptor channel এর বাইরেও copy (দ্বিতীয়
//!    channel, Google Drive, recovery kit), কারণ encrypted বলে
//!    যেকোনো জায়গায় রাখা নিরাপদ।
//!
//! SQLite cache পরে আসবে, এখানে ধরন আর নিয়মগুলো test সহ আছে।
//! সব metadata DMK দিয়ে encrypt হয়ে channel এ যায়, Telegram আসল
//! নাম বা path দেখে না। Encryption আগের `crypto` module দিয়েই,
//! নতুন করে বানানো নয়।

use std::collections::{BTreeMap, BTreeSet};

use crate::crypto::{open_with_master_key, seal_with_master_key, MasterKey};
use crate::error::{Error, Result};
use crate::parts::{Manifest, PartMeta};

pub type FileId = [u8; 16];
pub type FolderId = [u8; 16];
pub type DriveId = [u8; 16];
pub type DeviceId = [u8; 16];

/// Root folder এর নির্দিষ্ট পরিচয়, সব drive এই একই।
pub const ROOT_FOLDER_ID: FolderId = [0u8; 16];

/// Telegram caption এর সীমা free account এ। নকশা এটা ধরেই, Premium
/// এর বড় caption এর ওপর নির্ভর নয়।
pub const CAPTION_LIMIT: usize = 1024;

/// Caption এ নাম রাখার সর্বোচ্চ byte। এর চেয়ে লম্বা নাম caption এ
/// যাবে না, snapshot/journal থেকে ফিরবে, caption-only rebuild এ
/// তখন অস্থায়ী নাম বসবে।
pub const MAX_CAPTION_NAME_BYTES: usize = 200;

/// Trash থেকে আসল মোছার আগে grace period: 30 দিন।
pub const TRASH_GRACE_SECS: i64 = 30 * 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderEntry {
    pub id: FolderId,
    pub parent: Option<FolderId>,
    /// আসল নাম, শুধু decrypt করা অবস্থায় memory তে। Channel এ
    /// নাম কখনো plaintext যাবে না।
    pub name: String,
    /// বদলালে বাড়ে, দুই device এর দ্বন্দ্ব ধরতে লাগে।
    pub revision: u64,
    pub trashed: bool,
    pub trashed_unix: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub id: FileId,
    pub folder: FolderId,
    pub name: String,
    pub manifest: Manifest,
    /// DMK দিয়ে মোড়ানো file key: (nonce, ciphertext)।
    pub wrapped_file_key: ([u8; 24], Vec<u8>),
    /// বদলালে বাড়ে, দুই device এর দ্বন্দ্ব ধরতে লাগে।
    pub revision: u64,
    /// Trash এ আছে কিনা। Delete মানে প্রথমে এটাই, আসল part মোছা
    /// grace period শেষে।
    pub trashed: bool,
    pub trashed_unix: Option<i64>,
    /// Part গুলোর Telegram message_id, part index অনুযায়ী সাজানো।
    /// এটা শুধু ঠিকানা, পরিচয় নয়: channel বদলালে ঠিকানা নতুন
    /// করে মেলানো যায়, file_id একই থাকে।
    pub part_addresses: Vec<(u32, i64)>,
    /// যেসব part channel এ পাওয়া যায়নি। খালি মানেই সম্পূর্ণ।
    pub missing_parts: Vec<u32>,
}

impl FileEntry {
    pub fn is_complete(&self) -> bool {
        self.missing_parts.is_empty()
    }
}

/// পুরো তালিকা। PC তে এটা cache, channel থেকে যেকোনো সময় আবার
/// বানানো যায়।
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriveIndex {
    pub folders: BTreeMap<FolderId, FolderEntry>,
    pub files: BTreeMap<FileId, FileEntry>,
    /// শেষ প্রয়োগ করা journal record এর sequence। Snapshot থেকে
    /// এলে snapshot এর journal_sequence, তারপরের record replay হয়।
    pub last_journal_sequence: u64,
}

impl Default for DriveIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl DriveIndex {
    pub fn new() -> Self {
        let mut folders = BTreeMap::new();
        folders.insert(
            ROOT_FOLDER_ID,
            FolderEntry {
                id: ROOT_FOLDER_ID,
                parent: None,
                name: String::new(),
                revision: 0,
                trashed: false,
                trashed_unix: None,
            },
        );
        Self {
            folders,
            files: BTreeMap::new(),
            last_journal_sequence: 0,
        }
    }

    /// Tombstone: file trash এ যাবে, part মোছা হবে না।
    pub fn trash_file(&mut self, id: &FileId, now_unix: i64) -> bool {
        match self.files.get_mut(id) {
            Some(file) if !file.trashed => {
                file.trashed = true;
                file.trashed_unix = Some(now_unix);
                file.revision += 1;
                true
            }
            _ => false,
        }
    }

    pub fn restore_file(&mut self, id: &FileId) -> bool {
        match self.files.get_mut(id) {
            Some(file) if file.trashed => {
                file.trashed = false;
                file.trashed_unix = None;
                file.revision += 1;
                true
            }
            _ => false,
        }
    }

    /// Grace period পেরিয়ে যাওয়া trashed file, যেগুলোর part এখন
    /// সত্যিই মোছা যায়। মোছার কাজটা caller এর, এখানে শুধু তালিকা।
    pub fn purge_candidates(&self, now_unix: i64) -> Vec<FileId> {
        self.files
            .values()
            .filter(|f| {
                f.trashed
                    && f.trashed_unix
                        .is_some_and(|t| now_unix - t >= TRASH_GRACE_SECS)
            })
            .map(|f| f.id)
            .collect()
    }

    /// Channel এ মোট কত byte আছে (সব part এর ciphertext মিলিয়ে)।
    pub fn total_stored_bytes(&self) -> u64 {
        self.files
            .values()
            .flat_map(|f| f.manifest.parts.iter())
            .map(|p| p.ciphertext_len)
            .sum()
    }
}

// ---------------------------------------------------------------------
// Compact binary codec। Snapshot, journal, caption তিনটাই এই একই
// গঠনে লেখা হয়। বাইরের serialization library নয়, কারণ caption এর
// মাপের ওপর পুরো নিয়ন্ত্রণ দরকার আর format টা আমাদের নিজের।
// প্রতিটা পড়া bounds যাচাই করে, নষ্ট data তে panic নয়, error।
// ---------------------------------------------------------------------

struct Writer(Vec<u8>);

impl Writer {
    fn new() -> Self {
        Self(Vec::new())
    }
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn varint(&mut self, mut v: u64) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.0.push(byte);
                break;
            }
            self.0.push(byte | 0x80);
        }
    }
    fn i64(&mut self, v: i64) {
        // Zigzag: ছোট ঋণাত্মক সংখ্যাও ছোট থাকে।
        self.varint(((v << 1) ^ (v >> 63)) as u64);
    }
    fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }
    fn fixed(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }
    fn bytes(&mut self, v: &[u8]) {
        self.varint(v.len() as u64);
        self.0.extend_from_slice(v);
    }
    fn string(&mut self, v: &str) {
        self.bytes(v.as_bytes());
    }
    fn opt_i64(&mut self, v: Option<i64>) {
        self.bool(v.is_some());
        if let Some(v) = v {
            self.i64(v);
        }
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(Error::Malformed("length overflow"))?;
        if end > self.data.len() {
            return Err(Error::Malformed("truncated record"));
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn varint(&mut self) -> Result<u64> {
        let mut value: u64 = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.u8()?;
            let low = (byte & 0x7f) as u64;
            if shift == 63 && low > 1 {
                return Err(Error::Malformed("varint overflow"));
            }
            value |= low << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Error::Malformed("varint too long"))
    }
    fn i64(&mut self) -> Result<i64> {
        let v = self.varint()?;
        Ok(((v >> 1) as i64) ^ -((v & 1) as i64))
    }
    fn bool(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Malformed("invalid bool")),
        }
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }
    fn bytes(&mut self, max: usize) -> Result<Vec<u8>> {
        let len = self.varint()? as usize;
        if len > max {
            return Err(Error::Malformed("field too large"));
        }
        Ok(self.take(len)?.to_vec())
    }
    fn string(&mut self, max: usize) -> Result<String> {
        let raw = self.bytes(max)?;
        String::from_utf8(raw).map_err(|_| Error::Malformed("invalid utf-8"))
    }
    fn opt_i64(&mut self) -> Result<Option<i64>> {
        if self.bool()? {
            Ok(Some(self.i64()?))
        } else {
            Ok(None)
        }
    }
    fn count(&mut self, max: u64) -> Result<usize> {
        let n = self.varint()?;
        if n > max {
            return Err(Error::Malformed("count too large"));
        }
        Ok(n as usize)
    }
    fn finish(&self) -> Result<()> {
        if self.pos != self.data.len() {
            return Err(Error::Malformed("trailing bytes in record"));
        }
        Ok(())
    }
}

const MAX_NAME_BYTES: usize = 4096;
const MAX_PARTS: u64 = 1_000_000;
const MAX_ENTRIES: u64 = 10_000_000;

fn write_manifest(w: &mut Writer, m: &Manifest) {
    w.fixed(&m.file_id);
    w.varint(m.total_plaintext_len);
    w.varint(m.part_size);
    w.varint(m.chunk_size as u64);
    w.fixed(&m.nonce_prefix);
    w.fixed(&m.plaintext_blake3);
    w.varint(m.parts.len() as u64);
    for part in &m.parts {
        write_part_meta(w, part);
    }
}

fn write_part_meta(w: &mut Writer, p: &PartMeta) {
    w.varint(p.index as u64);
    w.varint(p.ciphertext_len);
    w.fixed(&p.blake3);
    w.varint(p.first_chunk as u64);
    w.varint(p.chunk_count as u64);
}

fn read_part_meta(r: &mut Reader) -> Result<PartMeta> {
    Ok(PartMeta {
        index: r.varint()? as u32,
        ciphertext_len: r.varint()?,
        blake3: r.array()?,
        first_chunk: r.varint()? as u32,
        chunk_count: r.varint()? as u32,
    })
}

fn read_manifest(r: &mut Reader) -> Result<Manifest> {
    let file_id = r.array()?;
    let total_plaintext_len = r.varint()?;
    let part_size = r.varint()?;
    let chunk_size = r.varint()? as u32;
    let nonce_prefix = r.array()?;
    let plaintext_blake3 = r.array()?;
    let count = r.count(MAX_PARTS)?;
    let mut parts = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        parts.push(read_part_meta(r)?);
    }
    Ok(Manifest {
        file_id,
        total_plaintext_len,
        part_size,
        chunk_size,
        nonce_prefix,
        plaintext_blake3,
        parts,
    })
}

fn write_folder(w: &mut Writer, f: &FolderEntry) {
    w.fixed(&f.id);
    w.bool(f.parent.is_some());
    if let Some(parent) = &f.parent {
        w.fixed(parent);
    }
    w.string(&f.name);
    w.varint(f.revision);
    w.bool(f.trashed);
    w.opt_i64(f.trashed_unix);
}

fn read_folder(r: &mut Reader) -> Result<FolderEntry> {
    let id = r.array()?;
    let parent = if r.bool()? { Some(r.array()?) } else { None };
    Ok(FolderEntry {
        id,
        parent,
        name: r.string(MAX_NAME_BYTES)?,
        revision: r.varint()?,
        trashed: r.bool()?,
        trashed_unix: r.opt_i64()?,
    })
}

fn write_file(w: &mut Writer, f: &FileEntry) {
    w.fixed(&f.id);
    w.fixed(&f.folder);
    w.string(&f.name);
    w.varint(f.revision);
    w.bool(f.trashed);
    w.opt_i64(f.trashed_unix);
    w.fixed(&f.wrapped_file_key.0);
    w.bytes(&f.wrapped_file_key.1);
    write_manifest(w, &f.manifest);
    w.varint(f.part_addresses.len() as u64);
    for (index, message_id) in &f.part_addresses {
        w.varint(*index as u64);
        w.i64(*message_id);
    }
    w.varint(f.missing_parts.len() as u64);
    for index in &f.missing_parts {
        w.varint(*index as u64);
    }
}

fn read_file(r: &mut Reader) -> Result<FileEntry> {
    let id = r.array()?;
    let folder = r.array()?;
    let name = r.string(MAX_NAME_BYTES)?;
    let revision = r.varint()?;
    let trashed = r.bool()?;
    let trashed_unix = r.opt_i64()?;
    let nonce = r.array()?;
    let wrapped_ct = r.bytes(1024)?;
    let manifest = read_manifest(r)?;
    let addr_count = r.count(MAX_PARTS)?;
    let mut part_addresses = Vec::with_capacity(addr_count.min(1024));
    for _ in 0..addr_count {
        part_addresses.push((r.varint()? as u32, r.i64()?));
    }
    let missing_count = r.count(MAX_PARTS)?;
    let mut missing_parts = Vec::with_capacity(missing_count.min(1024));
    for _ in 0..missing_count {
        missing_parts.push(r.varint()? as u32);
    }
    Ok(FileEntry {
        id,
        folder,
        name,
        manifest,
        wrapped_file_key: (nonce, wrapped_ct),
        revision,
        trashed,
        trashed_unix,
        part_addresses,
        missing_parts,
    })
}

// ---------------------------------------------------------------------
// Journal: append-only পরিবর্তনের record।
//
// প্রতিটা record এ sequence (পুরো drive এ একটানা নম্বর), কোন device
// থেকে এসেছে, আর বদলের ক্ষেত্রে base_revision থাকে। দুই device একই
// file একসাথে বদলালে দ্বিতীয়টার base_revision মিলবে না, সেটা
// conflict হিসেবে ফিরবে, চুপচাপ overwrite হবে না (PLAN.md র নিয়ম)।
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalRecord {
    FolderCreated {
        entry: FolderEntry,
    },
    FolderRenamed {
        id: FolderId,
        name: String,
        base_revision: u64,
    },
    FolderMoved {
        id: FolderId,
        parent: FolderId,
        base_revision: u64,
    },
    /// Tombstone: trash এ পাঠানো, আসল মোছা নয়।
    FolderTrashed {
        id: FolderId,
        at_unix: i64,
        base_revision: u64,
    },
    FolderRestored {
        id: FolderId,
        base_revision: u64,
    },
    FileAdded {
        entry: Box<FileEntry>,
    },
    /// File এর নতুন version (আবার upload)। Entry র revision হতে
    /// হবে base_revision + 1।
    FileUpdated {
        entry: Box<FileEntry>,
        base_revision: u64,
    },
    FileRenamed {
        id: FileId,
        name: String,
        base_revision: u64,
    },
    FileMoved {
        id: FileId,
        folder: FolderId,
        base_revision: u64,
    },
    FileTrashed {
        id: FileId,
        at_unix: i64,
        base_revision: u64,
    },
    FileRestored {
        id: FileId,
        base_revision: u64,
    },
    /// Grace period শেষে আসল part মোছা হয়েছে, তালিকা থেকেও যাবে।
    /// মোছার আগে owner অনুমতি engine যাচাই করে, journal শুধু
    /// ঘটনাটা সব device এ ছড়ায়।
    FilePurged {
        id: FileId,
        base_revision: u64,
    },
    /// Device যুক্ত/সক্রিয় হওয়ার খবর, অন্য device এর তালিকার জন্য।
    DeviceSeen {
        id: DeviceId,
        name: String,
        at_unix: i64,
    },
    /// Device নিয়ন্ত্রণ: state 0=Active 1=Revoked 2=Blocked
    /// 3=Paused, সাথে read-only আর সীমা। Journal দিয়ে ছড়ায় বলে
    /// অন্য device sync করলেই revoke/block কার্যকর হয়।
    DeviceChanged {
        id: DeviceId,
        state_code: u8,
        read_only: bool,
        upload_limit_bps: Option<u64>,
        download_limit_bps: Option<u64>,
        monthly_limit_bytes: Option<u64>,
        at_unix: i64,
    },
    DeviceRemoved {
        id: DeviceId,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalEnvelope {
    pub sequence: u64,
    pub device_id: DeviceId,
    pub timestamp_unix: i64,
    pub record: JournalRecord,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConflictKind {
    /// একই sequence দুবার, মানে দুজন writer একসাথে লিখেছে।
    DuplicateSequence,
    /// মাঝের record পাওয়া যায়নি। Record টা তবু প্রয়োগ হয়, কিন্তু
    /// ফাঁকটা জানানো হয়, যাতে পরে যাচাই করা যায়।
    SequenceGap {
        expected: u64,
        got: u64,
    },
    /// File/folder এর বর্তমান revision, record যেটা ধরে লিখেছিল
    /// তার সাথে মেলে না। Record প্রয়োগ হয়নি।
    RevisionMismatch {
        expected: u64,
        got: u64,
    },
    MissingFolder,
    MissingFile,
    /// একই id দিয়ে আলাদা জিনিস যোগ করার চেষ্টা।
    DuplicateId,
    /// Folder কে নিজের ভিতরে সরানোর চেষ্টা।
    InvalidMove,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub sequence: u64,
    pub kind: ConflictKind,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayReport {
    pub applied: usize,
    pub conflicts: Vec<Conflict>,
}

impl DriveIndex {
    fn is_descendant(&self, folder: &FolderId, maybe_ancestor: &FolderId) -> bool {
        let mut current = Some(*folder);
        let mut hops = 0;
        while let Some(id) = current {
            if &id == maybe_ancestor {
                return true;
            }
            hops += 1;
            if hops > self.folders.len() + 1 {
                return true; // চক্র থাকলে নিরাপদ দিকে থামা।
            }
            current = self.folders.get(&id).and_then(|f| f.parent);
        }
        false
    }

    /// একটা journal record প্রয়োগ করা। Conflict হলে index বদলায়
    /// না (SequenceGap ছাড়া, ওটা শুধু সতর্কতা) আর Conflict ফেরে।
    pub fn apply_journal(&mut self, env: &JournalEnvelope) -> std::result::Result<(), Conflict> {
        let seq = env.sequence;
        if seq <= self.last_journal_sequence && self.last_journal_sequence > 0 {
            return Err(Conflict {
                sequence: seq,
                kind: ConflictKind::DuplicateSequence,
            });
        }
        let gap = if seq > self.last_journal_sequence + 1 {
            Some(Conflict {
                sequence: seq,
                kind: ConflictKind::SequenceGap {
                    expected: self.last_journal_sequence + 1,
                    got: seq,
                },
            })
        } else {
            None
        };

        let result = self.apply_record(env);
        if result.is_ok() {
            self.last_journal_sequence = seq;
            if let Some(gap) = gap {
                return Err(gap);
            }
        }
        result
    }

    fn apply_record(&mut self, env: &JournalEnvelope) -> std::result::Result<(), Conflict> {
        let seq = env.sequence;
        let conflict = |kind: ConflictKind| Conflict {
            sequence: seq,
            kind,
        };
        match &env.record {
            JournalRecord::FolderCreated { entry } => {
                match self.folders.get(&entry.id) {
                    Some(existing) if existing == entry => Ok(()), // আবার এলে ক্ষতি নেই
                    Some(_) => Err(conflict(ConflictKind::DuplicateId)),
                    None => {
                        self.folders.insert(entry.id, entry.clone());
                        Ok(())
                    }
                }
            }
            JournalRecord::FolderRenamed {
                id,
                name,
                base_revision,
            } => {
                let folder = self
                    .folders
                    .get_mut(id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFolder))?;
                if folder.revision != *base_revision {
                    return Err(conflict(ConflictKind::RevisionMismatch {
                        expected: *base_revision,
                        got: folder.revision,
                    }));
                }
                folder.name = name.clone();
                folder.revision += 1;
                Ok(())
            }
            JournalRecord::FolderMoved {
                id,
                parent,
                base_revision,
            } => {
                if !self.folders.contains_key(parent) {
                    return Err(conflict(ConflictKind::MissingFolder));
                }
                if self.is_descendant(parent, id) {
                    return Err(conflict(ConflictKind::InvalidMove));
                }
                let folder = self
                    .folders
                    .get_mut(id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFolder))?;
                if folder.revision != *base_revision {
                    return Err(conflict(ConflictKind::RevisionMismatch {
                        expected: *base_revision,
                        got: folder.revision,
                    }));
                }
                folder.parent = Some(*parent);
                folder.revision += 1;
                Ok(())
            }
            JournalRecord::FolderTrashed {
                id,
                at_unix,
                base_revision,
            } => {
                let folder = self
                    .folders
                    .get_mut(id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFolder))?;
                if folder.revision != *base_revision {
                    return Err(conflict(ConflictKind::RevisionMismatch {
                        expected: *base_revision,
                        got: folder.revision,
                    }));
                }
                folder.trashed = true;
                folder.trashed_unix = Some(*at_unix);
                folder.revision += 1;
                Ok(())
            }
            JournalRecord::FolderRestored { id, base_revision } => {
                let folder = self
                    .folders
                    .get_mut(id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFolder))?;
                if folder.revision != *base_revision {
                    return Err(conflict(ConflictKind::RevisionMismatch {
                        expected: *base_revision,
                        got: folder.revision,
                    }));
                }
                folder.trashed = false;
                folder.trashed_unix = None;
                folder.revision += 1;
                Ok(())
            }
            JournalRecord::FileAdded { entry } => match self.files.get(&entry.id) {
                Some(existing) if existing == entry.as_ref() => Ok(()),
                Some(_) => Err(conflict(ConflictKind::DuplicateId)),
                None => {
                    self.files.insert(entry.id, (**entry).clone());
                    Ok(())
                }
            },
            JournalRecord::FileUpdated {
                entry,
                base_revision,
            } => {
                let current = self
                    .files
                    .get(&entry.id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFile))?;
                if current.revision != *base_revision || entry.revision != base_revision + 1 {
                    return Err(conflict(ConflictKind::RevisionMismatch {
                        expected: *base_revision,
                        got: current.revision,
                    }));
                }
                self.files.insert(entry.id, (**entry).clone());
                Ok(())
            }
            JournalRecord::FileRenamed {
                id,
                name,
                base_revision,
            } => {
                let file = self
                    .files
                    .get_mut(id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFile))?;
                if file.revision != *base_revision {
                    return Err(conflict(ConflictKind::RevisionMismatch {
                        expected: *base_revision,
                        got: file.revision,
                    }));
                }
                file.name = name.clone();
                file.revision += 1;
                Ok(())
            }
            JournalRecord::FileMoved {
                id,
                folder,
                base_revision,
            } => {
                if !self.folders.contains_key(folder) {
                    return Err(conflict(ConflictKind::MissingFolder));
                }
                let file = self
                    .files
                    .get_mut(id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFile))?;
                if file.revision != *base_revision {
                    return Err(conflict(ConflictKind::RevisionMismatch {
                        expected: *base_revision,
                        got: file.revision,
                    }));
                }
                file.folder = *folder;
                file.revision += 1;
                Ok(())
            }
            JournalRecord::FileTrashed {
                id,
                at_unix,
                base_revision,
            } => {
                let file = self
                    .files
                    .get_mut(id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFile))?;
                if file.revision != *base_revision {
                    return Err(conflict(ConflictKind::RevisionMismatch {
                        expected: *base_revision,
                        got: file.revision,
                    }));
                }
                file.trashed = true;
                file.trashed_unix = Some(*at_unix);
                file.revision += 1;
                Ok(())
            }
            JournalRecord::FileRestored { id, base_revision } => {
                let file = self
                    .files
                    .get_mut(id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFile))?;
                if file.revision != *base_revision {
                    return Err(conflict(ConflictKind::RevisionMismatch {
                        expected: *base_revision,
                        got: file.revision,
                    }));
                }
                file.trashed = false;
                file.trashed_unix = None;
                file.revision += 1;
                Ok(())
            }
            JournalRecord::FilePurged { id, base_revision } => {
                match self.files.get(id) {
                    None => Ok(()), // আগেই মোছা, আবার এলে ক্ষতি নেই
                    Some(file) if file.revision != *base_revision => {
                        Err(conflict(ConflictKind::RevisionMismatch {
                            expected: *base_revision,
                            got: file.revision,
                        }))
                    }
                    Some(_) => {
                        self.files.remove(id);
                        Ok(())
                    }
                }
            }
            // Device ঘটনা তালিকা বদলায় না, engine journal পড়ে
            // device registry তে প্রয়োগ করে।
            JournalRecord::DeviceSeen { .. }
            | JournalRecord::DeviceChanged { .. }
            | JournalRecord::DeviceRemoved { .. } => Ok(()),
        }
    }

    /// অনেক record একসাথে replay: sequence অনুযায়ী সাজিয়ে, প্রতিটা
    /// প্রয়োগের চেষ্টা, conflict গুলো জমা করে ফেরত। একটা conflict
    /// বাকিগুলো আটকায় না, কিন্তু কোনোটাই চুপচাপ হারায় না।
    pub fn replay_journal(&mut self, mut records: Vec<JournalEnvelope>) -> ReplayReport {
        records.sort_by_key(|e| e.sequence);
        let mut report = ReplayReport::default();
        for env in &records {
            match self.apply_journal(env) {
                Ok(()) => report.applied += 1,
                Err(c) if matches!(c.kind, ConflictKind::SequenceGap { .. }) => {
                    // Gap সতর্কতা, record প্রয়োগ হয়েছে।
                    report.applied += 1;
                    report.conflicts.push(c);
                }
                Err(c) => report.conflicts.push(c),
            }
        }
        report
    }
}

fn write_record(w: &mut Writer, record: &JournalRecord) {
    match record {
        JournalRecord::FolderCreated { entry } => {
            w.u8(1);
            write_folder(w, entry);
        }
        JournalRecord::FolderRenamed {
            id,
            name,
            base_revision,
        } => {
            w.u8(2);
            w.fixed(id);
            w.string(name);
            w.varint(*base_revision);
        }
        JournalRecord::FolderMoved {
            id,
            parent,
            base_revision,
        } => {
            w.u8(3);
            w.fixed(id);
            w.fixed(parent);
            w.varint(*base_revision);
        }
        JournalRecord::FolderTrashed {
            id,
            at_unix,
            base_revision,
        } => {
            w.u8(4);
            w.fixed(id);
            w.i64(*at_unix);
            w.varint(*base_revision);
        }
        JournalRecord::FolderRestored { id, base_revision } => {
            w.u8(5);
            w.fixed(id);
            w.varint(*base_revision);
        }
        JournalRecord::FileAdded { entry } => {
            w.u8(6);
            write_file(w, entry);
        }
        JournalRecord::FileUpdated {
            entry,
            base_revision,
        } => {
            w.u8(7);
            write_file(w, entry);
            w.varint(*base_revision);
        }
        JournalRecord::FileRenamed {
            id,
            name,
            base_revision,
        } => {
            w.u8(8);
            w.fixed(id);
            w.string(name);
            w.varint(*base_revision);
        }
        JournalRecord::FileMoved {
            id,
            folder,
            base_revision,
        } => {
            w.u8(9);
            w.fixed(id);
            w.fixed(folder);
            w.varint(*base_revision);
        }
        JournalRecord::FileTrashed {
            id,
            at_unix,
            base_revision,
        } => {
            w.u8(10);
            w.fixed(id);
            w.i64(*at_unix);
            w.varint(*base_revision);
        }
        JournalRecord::FileRestored { id, base_revision } => {
            w.u8(11);
            w.fixed(id);
            w.varint(*base_revision);
        }
        JournalRecord::FilePurged { id, base_revision } => {
            w.u8(12);
            w.fixed(id);
            w.varint(*base_revision);
        }
        JournalRecord::DeviceSeen { id, name, at_unix } => {
            w.u8(13);
            w.fixed(id);
            w.string(name);
            w.i64(*at_unix);
        }
        JournalRecord::DeviceChanged {
            id,
            state_code,
            read_only,
            upload_limit_bps,
            download_limit_bps,
            monthly_limit_bytes,
            at_unix,
        } => {
            w.u8(14);
            w.fixed(id);
            w.u8(*state_code);
            w.bool(*read_only);
            for limit in [upload_limit_bps, download_limit_bps, monthly_limit_bytes] {
                w.bool(limit.is_some());
                if let Some(v) = limit {
                    w.varint(*v);
                }
            }
            w.i64(*at_unix);
        }
        JournalRecord::DeviceRemoved { id } => {
            w.u8(15);
            w.fixed(id);
        }
    }
}

fn read_record(r: &mut Reader) -> Result<JournalRecord> {
    Ok(match r.u8()? {
        1 => JournalRecord::FolderCreated {
            entry: read_folder(r)?,
        },
        2 => JournalRecord::FolderRenamed {
            id: r.array()?,
            name: r.string(MAX_NAME_BYTES)?,
            base_revision: r.varint()?,
        },
        3 => JournalRecord::FolderMoved {
            id: r.array()?,
            parent: r.array()?,
            base_revision: r.varint()?,
        },
        4 => JournalRecord::FolderTrashed {
            id: r.array()?,
            at_unix: r.i64()?,
            base_revision: r.varint()?,
        },
        5 => JournalRecord::FolderRestored {
            id: r.array()?,
            base_revision: r.varint()?,
        },
        6 => JournalRecord::FileAdded {
            entry: Box::new(read_file(r)?),
        },
        7 => {
            let entry = Box::new(read_file(r)?);
            JournalRecord::FileUpdated {
                entry,
                base_revision: r.varint()?,
            }
        }
        8 => JournalRecord::FileRenamed {
            id: r.array()?,
            name: r.string(MAX_NAME_BYTES)?,
            base_revision: r.varint()?,
        },
        9 => JournalRecord::FileMoved {
            id: r.array()?,
            folder: r.array()?,
            base_revision: r.varint()?,
        },
        10 => JournalRecord::FileTrashed {
            id: r.array()?,
            at_unix: r.i64()?,
            base_revision: r.varint()?,
        },
        11 => JournalRecord::FileRestored {
            id: r.array()?,
            base_revision: r.varint()?,
        },
        12 => JournalRecord::FilePurged {
            id: r.array()?,
            base_revision: r.varint()?,
        },
        13 => JournalRecord::DeviceSeen {
            id: r.array()?,
            name: r.string(MAX_NAME_BYTES)?,
            at_unix: r.i64()?,
        },
        14 => {
            let id = r.array()?;
            let state_code = r.u8()?;
            let read_only = r.bool()?;
            let mut limits = [None, None, None];
            for limit in &mut limits {
                if r.bool()? {
                    *limit = Some(r.varint()?);
                }
            }
            JournalRecord::DeviceChanged {
                id,
                state_code,
                read_only,
                upload_limit_bps: limits[0],
                download_limit_bps: limits[1],
                monthly_limit_bytes: limits[2],
                at_unix: r.i64()?,
            }
        }
        15 => JournalRecord::DeviceRemoved { id: r.array()? },
        _ => return Err(Error::Malformed("unknown journal record tag")),
    })
}

const JOURNAL_MAGIC: &[u8; 8] = b"TDJRNL01";
const JOURNAL_AAD: &[u8] = b"telegram-drive/journal/v1";

/// Journal record গুলো batch করে encrypt করা, channel এ এক message
/// এ যাবে। অনেক পরিবর্তন একসাথে হলে message সংখ্যা কমে।
pub fn seal_journal_batch(dmk: &MasterKey, records: &[JournalEnvelope]) -> Vec<u8> {
    let mut plain = Writer::new();
    plain.varint(records.len() as u64);
    for env in records {
        plain.varint(env.sequence);
        plain.fixed(&env.device_id);
        plain.i64(env.timestamp_unix);
        write_record(&mut plain, &env.record);
    }
    let (nonce, ct) = seal_with_master_key(dmk, JOURNAL_AAD, &plain.0);
    let mut out = Vec::with_capacity(8 + 24 + ct.len());
    out.extend_from_slice(JOURNAL_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

pub fn open_journal_batch(dmk: &MasterKey, blob: &[u8]) -> Result<Vec<JournalEnvelope>> {
    if blob.len() < 8 + 24 || &blob[..8] != JOURNAL_MAGIC {
        return Err(Error::Malformed("not a journal batch"));
    }
    let nonce: [u8; 24] = blob[8..32].try_into().unwrap();
    let plain = open_with_master_key(dmk, JOURNAL_AAD, &nonce, &blob[32..])?;
    let mut r = Reader::new(&plain);
    let count = r.count(MAX_ENTRIES)?;
    let mut records = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        records.push(JournalEnvelope {
            sequence: r.varint()?,
            device_id: r.array()?,
            timestamp_unix: r.i64()?,
            record: read_record(&mut r)?,
        });
    }
    r.finish()?;
    Ok(records)
}

// ---------------------------------------------------------------------
// Snapshot: পুরো তালিকার encrypted copy।
//
// গঠন: magic, drive_id, sequence, journal_sequence, তৈরি সময়,
// আগের snapshot এর hash, vault descriptor (মোড়ানো DMK, plaintext
// header এই থাকে কারণ নিজেই encrypted জিনিস, শূন্য PC থেকে এটাই
// প্রথম দরকার), তারপর DMK দিয়ে encrypt করা তালিকা, শেষে পুরো
// blob এর BLAKE3 hash। Hash বা AEAD যেকোনো একটা না মিললেই
// snapshot বাতিল, আগের প্রজন্ম থেকে ফেরা যাবে।
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotMeta {
    pub sequence: u64,
    pub previous_hash: [u8; 32],
    pub hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub meta: SnapshotMeta,
    pub drive_id: DriveId,
    /// এই snapshot পর্যন্ত journal প্রয়োগ করা আছে, এর পরের record
    /// replay করতে হবে।
    pub journal_sequence: u64,
    pub created_unix: i64,
    /// Vault descriptor এর copy, যেমনটা দেওয়া হয়েছিল।
    pub descriptor: Vec<u8>,
    pub index: DriveIndex,
}

const SNAPSHOT_MAGIC: &[u8; 8] = b"TDSNAP01";
const SNAPSHOT_AAD: &[u8] = b"telegram-drive/snapshot/v1";

/// Index থেকে snapshot blob বানানো, channel এ document হিসেবে
/// উঠবে। `previous_hash` আগের snapshot এর hash, প্রথমটায় শূন্য।
#[allow(clippy::too_many_arguments)]
pub fn make_snapshot(
    index: &DriveIndex,
    drive_id: DriveId,
    dmk: &MasterKey,
    sequence: u64,
    previous_hash: [u8; 32],
    created_unix: i64,
    descriptor: &[u8],
) -> (SnapshotMeta, Vec<u8>) {
    let mut plain = Writer::new();
    plain.varint(index.folders.len() as u64);
    for folder in index.folders.values() {
        write_folder(&mut plain, folder);
    }
    plain.varint(index.files.len() as u64);
    for file in index.files.values() {
        write_file(&mut plain, file);
    }
    let (nonce, ct) = seal_with_master_key(dmk, SNAPSHOT_AAD, &plain.0);

    let mut blob = Writer::new();
    blob.fixed(SNAPSHOT_MAGIC);
    blob.u8(1);
    blob.fixed(&drive_id);
    blob.varint(sequence);
    blob.varint(index.last_journal_sequence);
    blob.i64(created_unix);
    blob.fixed(&previous_hash);
    blob.bytes(descriptor);
    blob.fixed(&nonce);
    blob.bytes(&ct);
    let hash = *blake3::hash(&blob.0).as_bytes();
    blob.fixed(&hash);

    (
        SnapshotMeta {
            sequence,
            previous_hash,
            hash,
        },
        blob.0,
    )
}

/// Snapshot blob পড়া আর যাচাই করা। `expected_previous` দিলে hash
/// chain মেলানো হয়। নষ্ট blob এ SnapshotCorrupt, ভুল DMK তে
/// Decrypt, chain না মিললে SnapshotChainMismatch।
pub fn read_snapshot(
    blob: &[u8],
    dmk: &MasterKey,
    expected_previous: Option<&[u8; 32]>,
) -> Result<Snapshot> {
    if blob.len() < 8 + 32 {
        return Err(Error::SnapshotCorrupt);
    }
    let (body, trailer) = blob.split_at(blob.len() - 32);
    let hash = *blake3::hash(body).as_bytes();
    if trailer != hash {
        return Err(Error::SnapshotCorrupt);
    }

    let mut r = Reader::new(body);
    if r.take(8)? != SNAPSHOT_MAGIC || r.u8()? != 1 {
        return Err(Error::SnapshotCorrupt);
    }
    let drive_id = r.array()?;
    let sequence = r.varint()?;
    let journal_sequence = r.varint()?;
    let created_unix = r.i64()?;
    let previous_hash = r.array()?;
    if let Some(expected) = expected_previous {
        if &previous_hash != expected {
            return Err(Error::SnapshotChainMismatch);
        }
    }
    let descriptor = r.bytes(1024 * 1024).map_err(|_| Error::SnapshotCorrupt)?;
    let nonce = r.array()?;
    let ct = r
        .bytes(usize::MAX / 2)
        .map_err(|_| Error::SnapshotCorrupt)?;
    r.finish().map_err(|_| Error::SnapshotCorrupt)?;

    let plain = open_with_master_key(dmk, SNAPSHOT_AAD, &nonce, &ct)?;
    let mut pr = Reader::new(&plain);
    let folder_count = pr.count(MAX_ENTRIES).map_err(|_| Error::SnapshotCorrupt)?;
    let mut index = DriveIndex::new();
    index.folders.clear();
    for _ in 0..folder_count {
        let folder = read_folder(&mut pr).map_err(|_| Error::SnapshotCorrupt)?;
        index.folders.insert(folder.id, folder);
    }
    let file_count = pr.count(MAX_ENTRIES).map_err(|_| Error::SnapshotCorrupt)?;
    for _ in 0..file_count {
        let file = read_file(&mut pr).map_err(|_| Error::SnapshotCorrupt)?;
        index.files.insert(file.id, file);
    }
    pr.finish().map_err(|_| Error::SnapshotCorrupt)?;
    index.last_journal_sequence = journal_sequence;

    Ok(Snapshot {
        meta: SnapshotMeta {
            sequence,
            previous_hash,
            hash,
        },
        drive_id,
        journal_sequence,
        created_unix,
        descriptor,
        index,
    })
}

/// অনেক snapshot প্রজন্ম থেকে সবচেয়ে নতুন বৈধটা বেছে নেওয়া। নতুনটা
/// নষ্ট হলে আগেরটায় ফেরা, এটাই পুরনো প্রজন্ম রাখার কারণ।
pub fn choose_latest_valid_snapshot(blobs: &[Vec<u8>], dmk: &MasterKey) -> Option<Snapshot> {
    blobs
        .iter()
        .filter_map(|blob| read_snapshot(blob, dmk, None).ok())
        .max_by_key(|snap| snap.meta.sequence)
}

// ---------------------------------------------------------------------
// Part caption: প্রতিটা part নিজের পরিচয় বহন করে।
//
// Caption এ থাকে file/folder পরিচয়, revision, part কত নম্বরের মধ্যে
// কত, মোড়ানো file key, manifest এর মাথা আর এই part এর হিসাব, আর
// জায়গা ধরলে নাম। সবটা DMK দিয়ে encrypt করে base64, মোট 1024
// character এর অনেক ভিতরে থাকে। Telegram শুধু অর্থহীন লেখা দেখে।
// ---------------------------------------------------------------------

const CAPTION_PREFIX: &str = "TD1.";
const CAPTION_AAD: &[u8] = b"telegram-drive/part-caption/v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartCaption {
    pub drive_id: DriveId,
    pub file_id: FileId,
    pub folder_id: FolderId,
    pub revision: u64,
    /// নাম, caption এ ধরলে। লম্বা নাম হলে None।
    pub name: Option<String>,
    /// Upload এর সময় trash অবস্থা। পরে trash হলে journal জানে,
    /// caption পুরনো থেকে যায়, তাই rebuild এ journal থাকলে সেটাই
    /// শেষ কথা।
    pub trashed: bool,
    pub wrapped_file_key: ([u8; 24], Vec<u8>),
    pub total_plaintext_len: u64,
    pub part_size: u64,
    pub chunk_size: u32,
    pub nonce_prefix: [u8; 16],
    pub plaintext_blake3: [u8; 32],
    pub part: PartMeta,
    pub part_count: u32,
}

impl PartCaption {
    /// File entry আর তার একটা part থেকে caption record বানানো।
    pub fn from_entry(drive_id: DriveId, entry: &FileEntry, part: &PartMeta) -> Self {
        Self {
            drive_id,
            file_id: entry.id,
            folder_id: entry.folder,
            revision: entry.revision,
            name: Some(entry.name.clone()),
            trashed: entry.trashed,
            wrapped_file_key: entry.wrapped_file_key.clone(),
            total_plaintext_len: entry.manifest.total_plaintext_len,
            part_size: entry.manifest.part_size,
            chunk_size: entry.manifest.chunk_size,
            nonce_prefix: entry.manifest.nonce_prefix,
            plaintext_blake3: entry.manifest.plaintext_blake3,
            part: part.clone(),
            part_count: entry.manifest.parts.len() as u32,
        }
    }
}

/// Caption লেখা বানানো। নাম MAX_CAPTION_NAME_BYTES এর বেশি হলে নাম
/// বাদ দিয়ে বানানো হয়। তবু 1024 পেরোলে error, চুপচাপ কাটা নয়।
pub fn make_caption(dmk: &MasterKey, caption: &PartCaption) -> Result<String> {
    let mut plain = Writer::new();
    plain.u8(1);
    plain.fixed(&caption.drive_id);
    plain.fixed(&caption.file_id);
    plain.fixed(&caption.folder_id);
    plain.varint(caption.revision);
    let name = caption
        .name
        .as_deref()
        .filter(|n| n.len() <= MAX_CAPTION_NAME_BYTES);
    plain.bool(name.is_some());
    if let Some(name) = name {
        plain.string(name);
    }
    plain.bool(caption.trashed);
    plain.fixed(&caption.wrapped_file_key.0);
    plain.bytes(&caption.wrapped_file_key.1);
    plain.varint(caption.total_plaintext_len);
    plain.varint(caption.part_size);
    plain.varint(caption.chunk_size as u64);
    plain.fixed(&caption.nonce_prefix);
    plain.fixed(&caption.plaintext_blake3);
    write_part_meta(&mut plain, &caption.part);
    plain.varint(caption.part_count as u64);

    let (nonce, ct) = seal_with_master_key(dmk, CAPTION_AAD, &plain.0);
    let mut blob = Vec::with_capacity(24 + ct.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    let text = format!("{CAPTION_PREFIX}{}", base64url_encode(&blob));
    if text.len() > CAPTION_LIMIT {
        return Err(Error::CaptionTooLong { len: text.len() });
    }
    Ok(text)
}

/// Caption লেখা পড়া। অন্যের message, ভুল DMK বা নষ্ট লেখা হলে
/// error, scan এর সময় সেগুলো বাদ দিয়ে এগোনো যায়।
pub fn parse_caption(dmk: &MasterKey, text: &str) -> Result<PartCaption> {
    let encoded = text
        .strip_prefix(CAPTION_PREFIX)
        .ok_or(Error::Malformed("not a telegram-drive caption"))?;
    let blob = base64url_decode(encoded)?;
    if blob.len() < 24 {
        return Err(Error::Malformed("caption too short"));
    }
    let nonce: [u8; 24] = blob[..24].try_into().unwrap();
    let plain = open_with_master_key(dmk, CAPTION_AAD, &nonce, &blob[24..])?;
    let mut r = Reader::new(&plain);
    if r.u8()? != 1 {
        return Err(Error::Malformed("unknown caption version"));
    }
    let drive_id = r.array()?;
    let file_id = r.array()?;
    let folder_id = r.array()?;
    let revision = r.varint()?;
    let name = if r.bool()? {
        Some(r.string(MAX_CAPTION_NAME_BYTES)?)
    } else {
        None
    };
    let trashed = r.bool()?;
    let key_nonce = r.array()?;
    let key_ct = r.bytes(1024)?;
    let total_plaintext_len = r.varint()?;
    let part_size = r.varint()?;
    let chunk_size = r.varint()? as u32;
    let nonce_prefix = r.array()?;
    let plaintext_blake3 = r.array()?;
    let part = read_part_meta(&mut r)?;
    let part_count = r.varint()? as u32;
    r.finish()?;
    Ok(PartCaption {
        drive_id,
        file_id,
        folder_id,
        revision,
        name,
        trashed,
        wrapped_file_key: (key_nonce, key_ct),
        total_plaintext_len,
        part_size,
        chunk_size,
        nonce_prefix,
        plaintext_blake3,
        part,
        part_count,
    })
}

// ---------------------------------------------------------------------
// Caption scan থেকে rebuild: snapshot আর journal দুটোই হারালেও
// channel এর message গুলো পড়েই তালিকা ফেরে।
// ---------------------------------------------------------------------

/// Scan এ পাওয়া একটা message: caption লেখা আর তার ঠিকানা।
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedCaption {
    pub text: String,
    pub message_id: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RebuildReport {
    pub index: DriveIndex,
    /// আমাদের নয় বা পড়া যায়নি এমন caption, বাদ দেওয়া হয়েছে।
    pub skipped_captions: usize,
    /// পুরনো revision এর part, নতুন version থাকায় বাদ।
    pub stale_parts: usize,
    /// মিল না খাওয়া তথ্য, মানুষকে দেখানোর জন্য। কোনোটাই চুপচাপ
    /// মেনে নেওয়া হয়নি।
    pub conflicts: Vec<String>,
    /// যেসব file এর সব part পাওয়া যায়নি।
    pub incomplete_files: Vec<FileId>,
}

fn short_hex(id: &[u8; 16]) -> String {
    id[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// Caption গুলো থেকে index আবার বানানো। Folder এর আসল নাম caption
/// এ থাকে না, তাই অজানা folder এর জায়গায় অস্থায়ী নামের folder
/// বসে, journal replay হলে আসল নাম ফিরে আসে। Missing part থাকলে
/// file অসম্পূর্ণ বলে চিহ্নিত থাকে, হারিয়ে যায় না।
pub fn rebuild_from_captions(dmk: &MasterKey, scanned: &[ScannedCaption]) -> RebuildReport {
    let mut report = RebuildReport {
        index: DriveIndex::new(),
        ..Default::default()
    };
    let mut by_file: BTreeMap<FileId, Vec<(PartCaption, i64)>> = BTreeMap::new();
    for item in scanned {
        match parse_caption(dmk, &item.text) {
            Ok(caption) => by_file
                .entry(caption.file_id)
                .or_default()
                .push((caption, item.message_id)),
            Err(_) => report.skipped_captions += 1,
        }
    }

    for (file_id, mut captions) in by_file {
        let latest_revision = captions.iter().map(|(c, _)| c.revision).max().unwrap_or(0);
        let before = captions.len();
        captions.retain(|(c, _)| c.revision == latest_revision);
        report.stale_parts += before - captions.len();
        captions.sort_by_key(|(c, _)| c.part.index);

        let first = captions[0].0.clone();
        // একই revision এর caption গুলোর মধ্যে মিল যাচাই।
        for (caption, _) in &captions[1..] {
            if caption.folder_id != first.folder_id
                || caption.part_count != first.part_count
                || caption.total_plaintext_len != first.total_plaintext_len
                || caption.wrapped_file_key != first.wrapped_file_key
            {
                report.conflicts.push(format!(
                    "file {}: captions of revision {} disagree",
                    short_hex(&file_id),
                    latest_revision
                ));
                break;
            }
        }

        let mut parts: BTreeMap<u32, (PartMeta, i64)> = BTreeMap::new();
        let mut duplicate_conflict = false;
        for (caption, message_id) in &captions {
            match parts.get(&caption.part.index) {
                Some((existing, _)) if existing.blake3 != caption.part.blake3 => {
                    duplicate_conflict = true;
                }
                Some(_) => {}
                None => {
                    parts.insert(caption.part.index, (caption.part.clone(), *message_id));
                }
            }
        }
        if duplicate_conflict {
            report.conflicts.push(format!(
                "file {}: two different parts claim the same index",
                short_hex(&file_id)
            ));
        }

        let present: BTreeSet<u32> = parts.keys().copied().collect();
        let missing_parts: Vec<u32> = (0..first.part_count)
            .filter(|i| !present.contains(i))
            .collect();
        if !missing_parts.is_empty() || duplicate_conflict {
            report.incomplete_files.push(file_id);
        }

        // অজানা folder এর জন্য অস্থায়ী folder, যাতে file হারিয়ে
        // না যায়। Journal থাকলে পরে আসল folder মিলে যাবে।
        if first.folder_id != ROOT_FOLDER_ID && !report.index.folders.contains_key(&first.folder_id)
        {
            report.index.folders.insert(
                first.folder_id,
                FolderEntry {
                    id: first.folder_id,
                    parent: Some(ROOT_FOLDER_ID),
                    name: format!("Recovered folder {}", short_hex(&first.folder_id)),
                    revision: 0,
                    trashed: false,
                    trashed_unix: None,
                },
            );
        }

        let name = first
            .name
            .clone()
            .unwrap_or_else(|| format!("recovered-{}", short_hex(&file_id)));
        let manifest = Manifest {
            file_id,
            total_plaintext_len: first.total_plaintext_len,
            part_size: first.part_size,
            chunk_size: first.chunk_size,
            nonce_prefix: first.nonce_prefix,
            plaintext_blake3: first.plaintext_blake3,
            parts: parts.values().map(|(meta, _)| meta.clone()).collect(),
        };
        let part_addresses = parts
            .iter()
            .map(|(index, (_, message_id))| (*index, *message_id))
            .collect();
        report.index.files.insert(
            file_id,
            FileEntry {
                id: file_id,
                folder: first.folder_id,
                name,
                manifest,
                wrapped_file_key: first.wrapped_file_key.clone(),
                revision: latest_revision,
                trashed: first.trashed,
                trashed_unix: None,
                part_addresses,
                missing_parts,
            },
        );
    }
    report
}

// ---------------------------------------------------------------------
// Base64url, padding ছাড়া। Caption এর জন্য, বাইরের library নয়
// কারণ গঠনটা ছোট আর মাপের হিসাব নিজের হাতে রাখা দরকার।
// ---------------------------------------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(B64[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(B64[n as usize & 63] as char);
        }
    }
    out
}

fn base64url_decode(text: &str) -> Result<Vec<u8>> {
    let mut values = Vec::with_capacity(text.len());
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(Error::Malformed("invalid base64 in caption")),
        };
        values.push(value as u32);
    }
    if values.len() % 4 == 1 {
        return Err(Error::Malformed("invalid base64 length in caption"));
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for chunk in values.chunks(4) {
        let mut n: u32 = 0;
        for (i, value) in chunk.iter().enumerate() {
            n |= value << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_file(id: u8, folder: FolderId, name: &str, part_count: u32) -> FileEntry {
        let file_id = [id; 16];
        let parts = (0..part_count)
            .map(|i| PartMeta {
                index: i,
                ciphertext_len: 1000 + i as u64,
                blake3: [id.wrapping_add(i as u8); 32],
                first_chunk: i * 2,
                chunk_count: 2,
            })
            .collect();
        FileEntry {
            id: file_id,
            folder,
            name: name.to_string(),
            manifest: Manifest {
                file_id,
                total_plaintext_len: 5000,
                part_size: 512 * 1024 * 1024,
                chunk_size: 1024 * 1024,
                nonce_prefix: [9u8; 16],
                plaintext_blake3: [7u8; 32],
                parts,
            },
            wrapped_file_key: ([3u8; 24], vec![4u8; 48]),
            revision: 1,
            trashed: false,
            trashed_unix: None,
            part_addresses: (0..part_count).map(|i| (i, 100 + i as i64)).collect(),
            missing_parts: Vec::new(),
        }
    }

    fn test_folder(id: u8, name: &str) -> FolderEntry {
        FolderEntry {
            id: [id; 16],
            parent: Some(ROOT_FOLDER_ID),
            name: name.to_string(),
            revision: 1,
            trashed: false,
            trashed_unix: None,
        }
    }

    fn envelope(sequence: u64, record: JournalRecord) -> JournalEnvelope {
        JournalEnvelope {
            sequence,
            device_id: [5u8; 16],
            timestamp_unix: 1_700_000_000,
            record,
        }
    }

    #[test]
    fn caption_roundtrip_and_size_limit() {
        let dmk = MasterKey::generate();
        let entry = test_file(1, [2u8; 16], "ছবি ২০২৬.jpg", 3);
        for part in &entry.manifest.parts {
            let caption = PartCaption::from_entry([8u8; 16], &entry, part);
            let text = make_caption(&dmk, &caption).unwrap();
            assert!(text.len() <= CAPTION_LIMIT, "caption len {}", text.len());
            // আসল নাম caption এ plaintext নেই।
            assert!(!text.contains("ছবি"));
            assert_eq!(parse_caption(&dmk, &text).unwrap(), caption);
        }
        // ভুল key আর অন্যের লেখা বাদ পড়ে।
        let caption = PartCaption::from_entry([8u8; 16], &entry, &entry.manifest.parts[0]);
        let text = make_caption(&dmk, &caption).unwrap();
        assert!(parse_caption(&MasterKey::generate(), &text).is_err());
        assert!(parse_caption(&dmk, "hello channel").is_err());
    }

    #[test]
    fn caption_with_very_long_name_still_fits() {
        let dmk = MasterKey::generate();
        let long_name = "ক".repeat(300); // 900 byte, caption সীমার বাইরে
        let entry = test_file(1, ROOT_FOLDER_ID, &long_name, 1);
        let caption = PartCaption::from_entry([8u8; 16], &entry, &entry.manifest.parts[0]);
        let text = make_caption(&dmk, &caption).unwrap();
        assert!(text.len() <= CAPTION_LIMIT, "caption len {}", text.len());
        // নাম বাদ গেছে, বাকি সব ঠিক আছে।
        let parsed = parse_caption(&dmk, &text).unwrap();
        assert_eq!(parsed.name, None);
        assert_eq!(parsed.file_id, entry.id);
    }

    #[test]
    fn snapshot_roundtrip_chain_and_corruption() {
        let dmk = MasterKey::generate();
        let mut index = DriveIndex::new();
        let folder = test_folder(2, "Photos");
        index.folders.insert(folder.id, folder);
        let file = test_file(1, [2u8; 16], "a.jpg", 2);
        index.files.insert(file.id, file);
        index.last_journal_sequence = 42;

        let (meta1, blob1) = make_snapshot(
            &index,
            [8u8; 16],
            &dmk,
            1,
            [0u8; 32],
            100,
            b"descriptor-bytes",
        );
        let snap = read_snapshot(&blob1, &dmk, Some(&[0u8; 32])).unwrap();
        assert_eq!(snap.index, index);
        assert_eq!(snap.journal_sequence, 42);
        assert_eq!(snap.descriptor, b"descriptor-bytes");
        assert_eq!(snap.meta, meta1);

        // Chain: দ্বিতীয় snapshot প্রথমটার hash ধরে, ভুল chain ধরা পড়ে।
        let (_meta2, blob2) = make_snapshot(
            &index,
            [8u8; 16],
            &dmk,
            2,
            meta1.hash,
            200,
            b"descriptor-bytes",
        );
        assert!(read_snapshot(&blob2, &dmk, Some(&meta1.hash)).is_ok());
        assert!(matches!(
            read_snapshot(&blob2, &dmk, Some(&[0u8; 32])),
            Err(Error::SnapshotChainMismatch)
        ));

        // এক byte নষ্ট হলেই ধরা পড়ে, আর নতুনটা নষ্ট হলে আগের
        // প্রজন্ম থেকে ফেরা যায়।
        let mut corrupt = blob2.clone();
        let mid = corrupt.len() / 2;
        corrupt[mid] ^= 0xff;
        assert!(matches!(
            read_snapshot(&corrupt, &dmk, None),
            Err(Error::SnapshotCorrupt)
        ));
        let chosen = choose_latest_valid_snapshot(&[blob1.clone(), corrupt], &dmk).unwrap();
        assert_eq!(chosen.meta.sequence, 1);
        let chosen = choose_latest_valid_snapshot(&[blob1, blob2], &dmk).unwrap();
        assert_eq!(chosen.meta.sequence, 2);
        // ভুল key তে কোনোটাই খোলে না।
        assert!(
            choose_latest_valid_snapshot(&[chosen_index_blob(&dmk)], &MasterKey::generate())
                .is_none()
        );
    }

    fn chosen_index_blob(dmk: &MasterKey) -> Vec<u8> {
        make_snapshot(&DriveIndex::new(), [8u8; 16], dmk, 1, [0u8; 32], 0, b"").1
    }

    #[test]
    fn journal_replay_tombstone_and_conflicts() {
        let mut index = DriveIndex::new();
        let folder = test_folder(2, "Photos");
        let file = test_file(1, folder.id, "a.jpg", 1);
        let records = vec![
            envelope(
                1,
                JournalRecord::FolderCreated {
                    entry: folder.clone(),
                },
            ),
            envelope(
                2,
                JournalRecord::FileAdded {
                    entry: Box::new(file.clone()),
                },
            ),
            envelope(
                3,
                JournalRecord::FileRenamed {
                    id: file.id,
                    name: "b.jpg".to_string(),
                    base_revision: 1,
                },
            ),
            envelope(
                4,
                JournalRecord::FileTrashed {
                    id: file.id,
                    at_unix: 1000,
                    base_revision: 2,
                },
            ),
        ];
        let report = index.replay_journal(records);
        assert_eq!(report.applied, 4);
        assert!(report.conflicts.is_empty());
        let stored = &index.files[&file.id];
        assert_eq!(stored.name, "b.jpg");
        assert!(stored.trashed);
        assert_eq!(stored.revision, 3);
        assert_eq!(index.last_journal_sequence, 4);

        // Tombstone: grace period এর আগে purge নয়, পরে হয়। Restore
        // করলে আবার purge তালিকা থেকে বেরিয়ে যায়।
        assert!(index
            .purge_candidates(1000 + TRASH_GRACE_SECS - 1)
            .is_empty());
        assert_eq!(
            index.purge_candidates(1000 + TRASH_GRACE_SECS),
            vec![file.id]
        );
        let report = index.replay_journal(vec![envelope(
            5,
            JournalRecord::FileRestored {
                id: file.id,
                base_revision: 3,
            },
        )]);
        assert_eq!(report.applied, 1);
        assert!(!index.files[&file.id].trashed);
        assert!(index
            .purge_candidates(1000 + TRASH_GRACE_SECS * 2)
            .is_empty());

        // Conflict: পুরনো base_revision দিয়ে rename, প্রয়োগ হবে না,
        // নাম আগেরটাই থাকবে।
        let report = index.replay_journal(vec![envelope(
            6,
            JournalRecord::FileRenamed {
                id: file.id,
                name: "stolen.jpg".to_string(),
                base_revision: 1,
            },
        )]);
        assert_eq!(report.applied, 0);
        assert_eq!(report.conflicts.len(), 1);
        assert!(matches!(
            report.conflicts[0].kind,
            ConflictKind::RevisionMismatch { .. }
        ));
        assert_eq!(index.files[&file.id].name, "b.jpg");

        // একই sequence আবার এলে duplicate, মাঝে ফাঁক থাকলে gap
        // সতর্কতা কিন্তু record প্রয়োগ হয়।
        let report = index.replay_journal(vec![envelope(
            5,
            JournalRecord::FileRenamed {
                id: file.id,
                name: "x.jpg".to_string(),
                base_revision: 4,
            },
        )]);
        assert!(matches!(
            report.conflicts[0].kind,
            ConflictKind::DuplicateSequence
        ));
        let report = index.replay_journal(vec![envelope(
            9,
            JournalRecord::FolderRenamed {
                id: folder.id,
                name: "Pictures".to_string(),
                base_revision: 1,
            },
        )]);
        assert_eq!(report.applied, 1);
        assert!(matches!(
            report.conflicts[0].kind,
            ConflictKind::SequenceGap {
                expected: 6,
                got: 9
            }
        ));
        assert_eq!(index.folders[&folder.id].name, "Pictures");
    }

    #[test]
    fn journal_batch_seal_open_roundtrip() {
        let dmk = MasterKey::generate();
        let records = vec![
            envelope(
                1,
                JournalRecord::FolderCreated {
                    entry: test_folder(2, "Photos"),
                },
            ),
            envelope(
                2,
                JournalRecord::FileAdded {
                    entry: Box::new(test_file(1, [2u8; 16], "a.jpg", 2)),
                },
            ),
        ];
        let blob = seal_journal_batch(&dmk, &records);
        assert_eq!(open_journal_batch(&dmk, &blob).unwrap(), records);
        assert!(open_journal_batch(&MasterKey::generate(), &blob).is_err());
        assert!(open_journal_batch(&dmk, b"not a journal").is_err());
    }

    #[test]
    fn rebuild_from_captions_without_snapshot() {
        let dmk = MasterKey::generate();
        let folder_id = [2u8; 16];
        let complete = test_file(1, folder_id, "a.jpg", 3);
        let mut incomplete = test_file(3, folder_id, "b.mp4", 3);
        incomplete.revision = 2;

        let mut scanned = Vec::new();
        for part in &complete.manifest.parts {
            let caption = PartCaption::from_entry([8u8; 16], &complete, part);
            scanned.push(ScannedCaption {
                text: make_caption(&dmk, &caption).unwrap(),
                message_id: 100 + part.index as i64,
            });
        }
        // Incomplete file এর মাঝের part channel এ নেই, আর পুরনো
        // revision এর একটা part ও পড়ে আছে।
        for part in [&incomplete.manifest.parts[0], &incomplete.manifest.parts[2]] {
            let caption = PartCaption::from_entry([8u8; 16], &incomplete, part);
            scanned.push(ScannedCaption {
                text: make_caption(&dmk, &caption).unwrap(),
                message_id: 200 + part.index as i64,
            });
        }
        let mut stale = incomplete.clone();
        stale.revision = 1;
        let stale_caption = PartCaption::from_entry([8u8; 16], &stale, &stale.manifest.parts[1]);
        scanned.push(ScannedCaption {
            text: make_caption(&dmk, &stale_caption).unwrap(),
            message_id: 300,
        });
        // অন্যের message scan এ এলে বাদ।
        scanned.push(ScannedCaption {
            text: "just a channel post".to_string(),
            message_id: 400,
        });

        let report = rebuild_from_captions(&dmk, &scanned);
        assert_eq!(report.skipped_captions, 1);
        assert_eq!(report.stale_parts, 1);
        assert!(report.conflicts.is_empty(), "{:?}", report.conflicts);

        let rebuilt = &report.index.files[&complete.id];
        assert_eq!(rebuilt.name, "a.jpg");
        assert_eq!(rebuilt.folder, folder_id);
        assert!(rebuilt.is_complete());
        assert_eq!(rebuilt.manifest.parts.len(), 3);
        assert_eq!(rebuilt.part_addresses.len(), 3);
        assert_eq!(rebuilt.wrapped_file_key, complete.wrapped_file_key);
        // Folder এর আসল নাম caption এ নেই, অস্থায়ী folder বসেছে,
        // file হারায়নি।
        assert!(report.index.folders[&folder_id]
            .name
            .starts_with("Recovered folder"));

        let rebuilt_incomplete = &report.index.files[&incomplete.id];
        assert_eq!(rebuilt_incomplete.missing_parts, vec![1]);
        assert!(!rebuilt_incomplete.is_complete());
        assert_eq!(report.incomplete_files, vec![incomplete.id]);
    }

    #[test]
    fn snapshot_then_journal_replay_restores_latest_state() {
        // শূন্য PC র পথ: snapshot বসানো, তারপরের journal replay।
        let dmk = MasterKey::generate();
        let mut index = DriveIndex::new();
        let folder = test_folder(2, "Photos");
        index.folders.insert(folder.id, folder.clone());
        index.last_journal_sequence = 10;
        let (_meta, blob) = make_snapshot(&index, [8u8; 16], &dmk, 1, [0u8; 32], 0, b"descriptor");

        let mut restored = read_snapshot(&blob, &dmk, None).unwrap().index;
        let file = test_file(1, folder.id, "new.jpg", 1);
        let report = restored.replay_journal(vec![
            envelope(
                11,
                JournalRecord::FileAdded {
                    entry: Box::new(file.clone()),
                },
            ),
            envelope(
                12,
                JournalRecord::FileTrashed {
                    id: file.id,
                    at_unix: 5000,
                    base_revision: 1,
                },
            ),
        ]);
        assert_eq!(report.applied, 2);
        assert!(report.conflicts.is_empty());
        assert!(restored.files[&file.id].trashed);
        assert_eq!(restored.last_journal_sequence, 12);
    }

    #[test]
    fn base64url_roundtrip() {
        for len in 0..64usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(base64url_decode(&base64url_encode(&data)).unwrap(), data);
        }
        assert!(base64url_decode("a").is_err());
        assert!(base64url_decode("a+b/").is_err());
    }
}
