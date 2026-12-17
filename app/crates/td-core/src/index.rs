//! Index আর recovery: কোন file কোন folder এ, তার part গুলো কোথায়।
//!
//! মূল নীতি: **channel নিজেই source of truth, PC র index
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
use crate::parts::{Manifest, PartMeta, MAX_MANIFEST_PARTS};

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

/// Journal counter/revision/lamport এর ঊর্ধ্বসীমা। আসল ব্যবহারে
/// এত বড় মান অসম্ভব; সীমা ছাড়া ভুয়া record counter MAX এ
/// বসিয়ে পরের সব local record একই পরিচয়ে আটকে দিত, আর
/// revision saturating হয়ে দ্বন্দ্ব যাচাই অর্থহীন হতো।
pub const MAX_JOURNAL_SEQUENCE: u64 = 1 << 62;
pub const MAX_REVISION: u64 = 1 << 62;

/// Snapshot এ বসা counter/lamport/sequence এর plausibility
/// সীমা। Snapshot এক লাফে seen/lamport MAX এর কাছে বসিয়ে
/// দিলে পরের local record এর পরিচয়ই আটকে যেত (engine
/// counter সীমায় লেখা বন্ধ করে), অথচ snapshot বাছাইয়ে
/// ওই ভুয়া snapshot ই সবচেয়ে নতুন বলে জিতত। আসল drive এ
/// এক ট্রিলিয়ন journal record অসম্ভব; সীমার বাইরের
/// snapshot নষ্ট ধরে caption/journal rebuild এ ফেরা হয়,
/// লেখা চিরদিনের জন্য আটকায় না। Journal record এর ক্ষেত্রে
/// শুধু এই সীমা যথেষ্ট নয় (সীমায় বসালেই পরেরটা আটকাত),
/// সেখানে `MAX_JOURNAL_JUMP` এর আপেক্ষিক সীমা কাজ করে।
pub const MAX_PLAUSIBLE_SEQUENCE: u64 = 1 << 40;

/// একটা journal record জানা অবস্থা থেকে counter/lamport এ
/// সর্বোচ্চ কতটা লাফ দিতে পারবে। আসল record এ লাফ হয়
/// হারানো journal message বা পোড়ানো counter এর মাপে, আর
/// পুরো ইতিহাস replay তে মান ধাপে ধাপে বাড়ে; snapshot
/// থাকলে ভিত্তি snapshot এর seen/lamport। দশ লাখের বেশি
/// লাফ মানে হয় দশ লাখের বেশি record সত্যিই হারিয়েছে
/// (scan সীমাই তার চেয়ে ছোট, তালিকা তখন এমনিতেই
/// অসম্পূর্ণ), নয়তো ভুয়া record seen/lamport বিষিয়ে
/// পরের সব local লেখা আটকাতে চাইছে। লাফের বাইরের record
/// seen/lamport না ছুঁয়েই বাতিল হয়, তাই একটা ভুয়া record
/// drive brick করতে পারে না; সীমায় পৌঁছাতে হলে আক্রমণকারীকে
/// কার্যত ততগুলো record ই channel এ তুলতে হতো।
pub const MAX_JOURNAL_JUMP: u64 = 1_000_000;

/// Trash সময় record সময় থেকে এতটার বেশি পেছনে/সামনে হলে
/// ভুয়া ধরা হয়: আসল client দুটোতেই একই now বসায়, clock
/// skew এর জন্য দুই দিন ছাড়। Backdate করে grace এড়ানো যাবে না।
pub const TRASH_TIME_SKEW_SECS: i64 = 2 * 24 * 60 * 60;

/// File/folder এর নাম চলবে কিনা। Drive টা Windows Explorer এ
/// T: হিসেবে ওঠে, তাই Windows এ চলবে না এমন নাম (সংরক্ষিত
/// CON/PRN/AUX/NUL/COM1..., শেষে dot বা space, < > : " | ? *
/// আর control character) আগেই বাতিল, নইলে ওই file Explorer এ
/// দেখাই যেত না বা অন্য file এর সাথে গুলিয়ে যেত। Path separator
/// থাকলেও নয়, নাম কখনো path নয়। সর্বোচ্চ 255 UTF-16 unit,
/// NTFS/WinFsp এর component সীমা।
pub fn validate_name(name: &str) -> Result<()> {
    let bad = || Err(Error::Malformed("invalid file or folder name"));
    if name.is_empty() || name.trim() != name || name.ends_with('.') {
        return bad();
    }
    if name == "." || name == ".." {
        return bad();
    }
    if name.encode_utf16().count() > 255 {
        return bad();
    }
    if name.chars().any(|c| {
        (c as u32) < 0x20 || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
    }) {
        return bad();
    }
    // "CON .txt" জাতীয় নামেও Windows stem এর শেষের
    // space/dot ফেলে reserved ধরতে পারে।
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();
    // Windows COM¹/LPT² জাতীয় superscript রূপও reserved ধরে,
    // আর CONIN$/CONOUT$ ও।
    let stem_norm: String = stem
        .chars()
        .map(|c| match c {
            '¹' => '1',
            '²' => '2',
            '³' => '3',
            _ => c,
        })
        .collect();
    if matches!(
        stem_norm.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || (stem_norm.len() == 4
        && (stem_norm.starts_with("COM") || stem_norm.starts_with("LPT"))
        && stem_norm.as_bytes()[3].is_ascii_digit()
        && stem_norm.as_bytes()[3] != b'0')
    {
        return bad();
    }
    Ok(())
}

/// নাম মেলানোর চাবি: NFC normalization এর পর lowercase, আবার
/// NFC। শুধু lowercase এ "café" র NFC (é এক codepoint) আর NFD
/// (e + combining accent) রূপ আলাদা থেকে যেত, অথচ চোখে একই
/// নাম, mount এ path দিয়ে খুঁজতে গেলে কোনটা আসবে ঠিক নেই।
/// NTFS নিজে normalization করে না বলে দুটোই রাখতে পারত, কিন্তু
/// দেখতে একই দুটো file রাখা ব্যবহারকারীর জন্যই ফাঁদ, তাই এখানে
/// canonically equivalent নাম একই ধরা হয়। Compatibility রূপ
/// (ﬁ ligature বনাম fi) আলাদাই থাকে, Windows এও আলাদা।
pub fn name_key(name: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    // শুধু lowercase এ ß/SS আর final sigma ς/Σ আলাদা
    // থেকে যেত, অথচ case-insensitive file system এ একই
    // নাম। Uppercase হয়ে আবার lowercase করলে ওই জোড়া
    // মেলে; compatibility ligature (ﬁ) uppercase এ FI
    // হয়ে যেত বলে সেটা আগেই নিজের রূপে ফেরানো হয়।
    let folded: String = name
        .nfc()
        .collect::<String>()
        .chars()
        .flat_map(|c| match c {
            '\u{fb00}'..='\u{fb06}' => vec![c],
            // ẞ uppercase এ নিজেই থাকে, lowercase এ ß হয়,
            // SS এর সাথে মিলত না: দুটোই ss।
            'ß' | 'ẞ' => vec!['s', 's'],
            _ => c.to_uppercase().collect(),
        })
        .collect::<String>()
        .to_lowercase();
    folded.nfc().collect()
}

/// দুটো নাম একই folder এ গুলিয়ে যাবে কিনা। Windows file system
/// case-insensitive, তাই "Note.txt" আর "note.txt" একই নাম,
/// Unicode normalization এর ভিন্ন রূপও একই নাম।
pub fn names_collide(a: &str, b: &str) -> bool {
    name_key(a) == name_key(b)
}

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
    /// সব device মিলিয়ে দেখা সবচেয়ে বড় journal counter।
    /// পুরনো snapshot header এর journal_sequence এর সাথে মেলাতে
    /// রাখা; আসল dedup নিচের per-device হিসাব দিয়ে হয়, কারণ
    /// দুই device একই counter ব্যবহার করতেই পারে (H1)।
    pub last_journal_sequence: u64,
    /// Per-device watermark: এই counter পর্যন্ত সব record
    /// প্রয়োগ হয়েছে। Record এর পরিচয় (device_id, counter),
    /// শুধু counter নয়।
    pub journal_watermarks: BTreeMap<DeviceId, u64>,
    /// Watermark এর ওপরে প্রয়োগ হওয়া sparse record (মাঝে
    /// conflict/gap থাকলে)। Watermark এগোলে এখান থেকে সরে।
    pub applied_journal: BTreeSet<(DeviceId, u64)>,
    /// Per-device দেখা সবচেয়ে বড় counter, প্রয়োগ হোক বা
    /// conflict হোক। নিজের পরের counter এখান থেকে, যাতে
    /// conflict হওয়া record এর counter আবার ব্যবহার না হয়।
    pub journal_seen: BTreeMap<DeviceId, u64>,
    /// দেখা সবচেয়ে বড় Lamport মান। পরের local record এর
    /// lamport এটা + 1।
    pub journal_lamport: u64,
    /// Purge শুরু হয়েছে কিন্তু শেষ হয়নি এমন file। Entry
    /// তালিকায় থাকে (part ঠিকানা সহ), যাতে crash/snapshot
    /// এর পরও বাকি part মোছা যায় আর restore না হয়।
    pub purging: BTreeSet<FileId>,
    /// Purge শেষ হওয়া file এর tombstone। Entry আর নেই, কিন্তু
    /// পুরনো FileAdded/caption আবার এলে file ফিরবে না।
    pub purged: BTreeSet<FileId>,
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
            journal_watermarks: BTreeMap::new(),
            applied_journal: BTreeSet::new(),
            journal_seen: BTreeMap::new(),
            journal_lamport: 0,
            purging: BTreeSet::new(),
            purged: BTreeSet::new(),
        }
    }

    /// এই (device, counter) record আগেই প্রয়োগ হয়েছে কিনা।
    pub fn journal_applied(&self, device_id: &DeviceId, sequence: u64) -> bool {
        sequence > 0
            && (sequence <= self.journal_watermarks.get(device_id).copied().unwrap_or(0)
                || self.applied_journal.contains(&(*device_id, sequence)))
    }

    /// Record দেখা হয়েছে বলে চিহ্ন, প্রয়োগের আগেই। Counter
    /// আবার ব্যবহার ঠেকাতে।
    pub fn journal_mark_seen(&mut self, device_id: &DeviceId, sequence: u64) {
        let seen = self.journal_seen.entry(*device_id).or_insert(0);
        *seen = (*seen).max(sequence);
        self.last_journal_sequence = self.last_journal_sequence.max(sequence);
    }

    /// প্রয়োগ সফল বলে চিহ্ন। Watermark যতটা পারে এগোয়।
    pub fn journal_mark_applied(&mut self, device_id: &DeviceId, sequence: u64) {
        self.journal_mark_seen(device_id, sequence);
        if sequence == 0 || self.journal_applied(device_id, sequence) {
            return;
        }
        self.applied_journal.insert((*device_id, sequence));
        let watermark = self.journal_watermarks.entry(*device_id).or_insert(0);
        while self
            .applied_journal
            .remove(&(*device_id, watermark.saturating_add(1)))
        {
            *watermark = watermark.saturating_add(1);
        }
    }

    /// এই device এর পরের journal counter। দেখা সবচেয়ে বড়
    /// counter এর পরেরটা, অন্য device এর counter এর সাথে
    /// মিললেও ক্ষতি নেই, পরিচয়ে device_id থাকে।
    pub fn next_journal_counter(&self, device_id: &DeviceId) -> u64 {
        let seen = self.journal_seen.get(device_id).copied().unwrap_or(0);
        let watermark = self.journal_watermarks.get(device_id).copied().unwrap_or(0);
        let sparse = self
            .applied_journal
            .iter()
            .filter(|(id, _)| id == device_id)
            .map(|(_, seq)| *seq)
            .max()
            .unwrap_or(0);
        seen.max(watermark).max(sparse).saturating_add(1)
    }

    /// Tombstone: file trash এ যাবে, part মোছা হবে না।
    /// শুধু local হিসাবের জন্য (test/version): আসল বদল journal
    /// record দিয়েই হয়, নইলে revision দুবার বাড়ত।
    pub fn trash_file(&mut self, id: &FileId, now_unix: i64) -> bool {
        match self.files.get_mut(id) {
            Some(file)
                if !file.trashed
                    && file.revision < MAX_REVISION
                    && !self.purging.contains(id)
                    && !self.purged.contains(id) =>
            {
                file.trashed = true;
                file.trashed_unix = Some(now_unix);
                file.revision = file.revision.saturating_add(1);
                true
            }
            _ => false,
        }
    }

    pub fn restore_file(&mut self, id: &FileId) -> bool {
        match self.files.get_mut(id) {
            Some(file)
                if file.trashed
                    && file.revision < MAX_REVISION
                    && !self.purging.contains(id)
                    && !self.purged.contains(id) =>
            {
                file.trashed = false;
                file.trashed_unix = None;
                file.revision = file.revision.saturating_add(1);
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
                    && !self.purging.contains(&f.id)
                    && !self.purged.contains(&f.id)
                    && f.trashed_unix
                        .is_some_and(|t| now_unix.saturating_sub(t) >= TRASH_GRACE_SECS)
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
            .fold(0u64, u64::saturating_add)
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
        self.varint(((v.wrapping_shl(1)) ^ (v >> 63)) as u64);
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
    fn u32(&mut self) -> Result<u32> {
        u32::try_from(self.varint()?).map_err(|_| Error::Malformed("value too large"))
    }
    fn bytes(&mut self, max: usize) -> Result<Vec<u8>> {
        let len =
            usize::try_from(self.varint()?).map_err(|_| Error::Malformed("field too large"))?;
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
    /// Count এর পাশাপাশি বাকি byte এর হিসাব: প্রতিটা entry
    /// অন্তত `min_each` byte জায়গা নেয়, তাই বাকি byte দিয়ে
    /// সম্ভব নয় এমন count আগেই বাতিল। নইলে ছোট্ট ভুয়া
    /// record বিশাল count দাবি করে পড়ার সময় allocation
    /// আর loop দুটোই ফুলিয়ে তুলত, entry গুলো আসলে না
    /// থাকলেও।
    fn count_min(&mut self, max: u64, min_each: usize) -> Result<usize> {
        let n = self.count(max)?;
        if n > (self.data.len() - self.pos) / min_each.max(1) {
            return Err(Error::Malformed("count exceeds remaining bytes"));
        }
        Ok(n)
    }
    fn finish(&self) -> Result<()> {
        if self.pos != self.data.len() {
            return Err(Error::Malformed("trailing bytes in record"));
        }
        Ok(())
    }
}

const MAX_NAME_BYTES: usize = 4096;
const MAX_PARTS: u64 = MAX_MANIFEST_PARTS as u64;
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
        index: r.u32()?,
        ciphertext_len: r.varint()?,
        blake3: r.array()?,
        first_chunk: r.u32()?,
        chunk_count: r.u32()?,
    })
}

fn read_manifest(r: &mut Reader) -> Result<Manifest> {
    let file_id = r.array()?;
    let total_plaintext_len = r.varint()?;
    let part_size = r.varint()?;
    let chunk_size = r.u32()?;
    let nonce_prefix = r.array()?;
    let plaintext_blake3 = r.array()?;
    let count = r.count_min(MAX_PARTS, 36)?;
    let mut parts = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        parts.push(read_part_meta(r)?);
    }
    // এখানে manifest.validate() নয়: অসম্পূর্ণ file (কিছু part
    // হারানো) র manifest এ শুধু পাওয়া part গুলো থাকে, সেটা
    // validate এ আটকাবে অথচ entry টা snapshot এ রাখতেই হবে,
    // নইলে একটা অসম্পূর্ণ file পুরো snapshot অকেজো করে দিত।
    // গঠন যাচাই entry স্তরে হয় (`file_entry_structure_ok`),
    // সম্পূর্ণ file এ সেখানে পুরো manifest validate হয়।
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

/// Manifest এর মাথা (মোট মাপ, part/chunk মাপ) নিজে ঠিক আছে
/// কিনা, আর ঠিক থাকলে হিসাবের ধ্রুবকগুলো: (chunk, total_chunks,
/// chunks_per_part, last_chunk_plain)। Split এর নিয়ম নির্দিষ্ট
/// বলে গঠনটা অঙ্কেই বের হয়। মাথার হিসাবই না মিললে (part_count
/// অমিল, chunk বিশাল) None।
fn geometry_head(
    total_plaintext_len: u64,
    part_size: u64,
    chunk_size: u32,
    part_count: u32,
) -> Option<(u64, u64, u64, u64)> {
    if part_size == 0 || chunk_size == 0 || chunk_size > 64 * 1024 * 1024 || part_count == 0 {
        return None;
    }
    let chunk = u64::from(chunk_size);
    let total_chunks: u64 = if total_plaintext_len == 0 {
        1
    } else {
        total_plaintext_len.div_ceil(chunk)
    };
    if total_chunks > u64::from(u32::MAX) {
        return None;
    }
    // Part বন্ধ হয় part_plain >= part_size হলেই, পূর্ণ chunk ধরে।
    let chunks_per_part = part_size.div_ceil(chunk).max(1);
    if total_chunks.div_ceil(chunks_per_part) != u64::from(part_count) {
        return None;
    }
    let last_chunk_plain = if total_plaintext_len == 0 {
        0
    } else {
        total_plaintext_len - (total_chunks - 1) * chunk
    };
    Some((chunk, total_chunks, chunks_per_part, last_chunk_plain))
}

/// একটা নির্দিষ্ট part এর প্রত্যাশিত গঠন: (first_chunk,
/// chunk_count, ciphertext_len)। পুরো part_count এর তালিকা
/// বানানো হয় না: ভুয়া caption এ part_count দশ লাখ বসালে
/// প্রতিটা যাচাইয়ে তত বড় Vec allocation হতো, অথচ দরকার
/// শুধু ওই একটা part এর হিসাব, সেটা O(1) অঙ্কেই হয়।
fn expected_part_geometry_at(
    total_plaintext_len: u64,
    part_size: u64,
    chunk_size: u32,
    part_count: u32,
    index: u32,
) -> Option<(u32, u32, u64)> {
    if index >= part_count {
        return None;
    }
    let (chunk, total_chunks, chunks_per_part, last_chunk_plain) =
        geometry_head(total_plaintext_len, part_size, chunk_size, part_count)?;
    let index = u64::from(index);
    let first_chunk = index * chunks_per_part;
    let chunk_count = chunks_per_part.min(total_chunks - first_chunk);
    let is_last_part = index + 1 == u64::from(part_count);
    let plain = if is_last_part {
        (chunk_count - 1) * chunk + last_chunk_plain
    } else {
        chunk_count * chunk
    };
    let ciphertext_len = plain.checked_add(chunk_count * (4 + 16))?;
    Some((
        u32::try_from(first_chunk).ok()?,
        u32::try_from(chunk_count).ok()?,
        ciphertext_len,
    ))
}

/// একটা part এর হিসাব manifest এর মাথার প্রত্যাশিত গঠনের সাথে
/// মেলে কিনা। Caption rebuild এ অসম্পূর্ণ file এর পাওয়া part
/// গুলো এভাবেই যাচাই হয়, পুরো manifest validate তখন চলবে না
/// কারণ হারানো part তালিকায় নেই।
fn part_geometry_ok(
    total_plaintext_len: u64,
    part_size: u64,
    chunk_size: u32,
    part_count: u32,
    part: &PartMeta,
) -> bool {
    expected_part_geometry_at(
        total_plaintext_len,
        part_size,
        chunk_size,
        part_count,
        part.index,
    )
    .is_some_and(|(first, count, len)| {
        part.first_chunk == first && part.chunk_count == count && part.ciphertext_len == len
    })
}

/// File entry র গঠন ঠিক আছে কিনা, journal আর snapshot দুই
/// জায়গাতেই একই নিয়ম। সম্পূর্ণ file (missing খালি) এ পুরো
/// manifest validate হয়। অসম্পূর্ণ file এ manifest এ শুধু
/// পাওয়া part, ঠিকানা ঠিক সেই part গুলোরই, আর ঠিকানা ও
/// missing মিলিয়ে 0..part_count পুরোটা ঢাকা থাকতে হবে, পাওয়া
/// part গুলোর গঠনও মাথার হিসাবের সাথে মিলতে হবে। Message id
/// বৈধ সীমায় আর এক entry তে দুবার নয়।
fn file_entry_structure_ok(entry: &FileEntry) -> bool {
    if entry.manifest.file_id != entry.id || entry.wrapped_file_key.1.len() != 48 {
        return false;
    }
    let manifest_indexes: BTreeSet<u32> = entry.manifest.parts.iter().map(|p| p.index).collect();
    if manifest_indexes.len() != entry.manifest.parts.len() {
        return false;
    }
    let mut address_indexes: BTreeSet<u32> = BTreeSet::new();
    let mut message_ids: BTreeSet<i64> = BTreeSet::new();
    for (index, message_id) in &entry.part_addresses {
        if *message_id <= 0
            || *message_id > i64::from(i32::MAX)
            || !address_indexes.insert(*index)
            || !message_ids.insert(*message_id)
        {
            return false;
        }
    }
    if address_indexes != manifest_indexes {
        return false;
    }
    let missing: BTreeSet<u32> = entry.missing_parts.iter().copied().collect();
    if missing.len() != entry.missing_parts.len() {
        return false;
    }
    // Addressed আর missing disjoint হতে হবে এমন নয়:
    // সন্দেহজনক (geometry/conflict) part ঠিকানা সহই missing
    // চিহ্নিত থাকে, যাতে পরে যাচাই/মোছা যায় আর entry টা
    // snapshot এ লিখে আবার পড়া যায়। Missing অখালি মানেই
    // file অসম্পূর্ণ, download ওই part ব্যবহার করে না।
    let covered: BTreeSet<u32> = address_indexes.union(&missing).copied().collect();
    let part_count = covered.len();
    if part_count == 0
        || part_count as u64 > MAX_PARTS
        || !covered.iter().copied().eq(0..part_count as u32)
    {
        return false;
    }
    if entry.missing_parts.is_empty() {
        return entry.manifest.validate().is_ok();
    }
    // Missing চিহ্নিত part সন্দেহজনক/অব্যবহারযোগ্য বলেই
    // চিহ্নিত: caption geometry না মিললে rebuild সব part
    // missing করে, ঠিকানা তবু থাকে যাতে পরে যাচাই/মোছা যায়।
    // ওই part এর গঠন আবার দাবি করলে এমন entry snapshot এ
    // লেখা যেত কিন্তু পড়া যেত না, পুরো snapshot নষ্ট হতো।
    // Missing নয় এমন পাওয়া part এর গঠন মিলতেই হবে।
    entry
        .manifest
        .parts
        .iter()
        .filter(|part| !missing.contains(&part.index))
        .all(|part| {
            part_geometry_ok(
                entry.manifest.total_plaintext_len,
                entry.manifest.part_size,
                entry.manifest.chunk_size,
                part_count as u32,
                part,
            )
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
    let addr_count = r.count_min(MAX_PARTS, 2)?;
    let mut part_addresses = Vec::with_capacity(addr_count.min(1024));
    for _ in 0..addr_count {
        part_addresses.push((r.u32()?, r.i64()?));
    }
    let missing_count = r.count_min(MAX_PARTS, 1)?;
    let mut missing_parts = Vec::with_capacity(missing_count.min(1024));
    for _ in 0..missing_count {
        missing_parts.push(r.u32()?);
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
// conflict হিসেবে ফিরবে, চুপচাপ overwrite হবে না।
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
    /// Purge শুরু: part মোছার আগেই এই record channel এ যায়।
    /// এটা প্রয়োগ হলেই file তালিকা থেকে সরে, restore আর হয়
    /// না। মাঝে crash হলে part থেকে যেতে পারে, কিন্তু পরের
    /// purge চালালে এই record দেখে বাকি part মুছে FilePurged
    /// দিয়ে শেষ করা যায়। উল্টো ক্রমে (part আগে, record পরে)
    /// crash হলে part নেই অথচ trashed entry থাকে, restore
    /// করলে ভাঙা live file হতো।
    FilePurgeStarted {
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
        upload_limit_bytes_per_sec: Option<u64>,
        download_limit_bytes_per_sec: Option<u64>,
        monthly_limit_bytes: Option<u64>,
        at_unix: i64,
    },
    DeviceRemoved {
        id: DeviceId,
    },
    /// Passphrase দিয়ে আবার যোগ দেওয়া device। DeviceSeen থেকে
    /// আলাদা, কারণ শুধু এটাই revoke/remove তুলতে পারে; সাধারণ
    /// DeviceSeen (keyring session, পুরনো record আবার পড়া)
    /// revoke উল্টে দেবে না (H6)।
    DeviceRejoined {
        id: DeviceId,
        name: String,
        at_unix: i64,
    },
    /// Folder access restriction. Journal is authoritative:
    /// local devices.txt is only a cache, editing it must not
    /// lift a restriction. Separate tag so old batches keep
    /// tag 14 layout.
    DeviceAccessChanged {
        id: DeviceId,
        allowed_folders: Option<Vec<FolderId>>,
        recovery_codes_allowed: bool,
        recovery_folder_id: Option<FolderId>,
        at_unix: i64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalEnvelope {
    /// Per-device counter, পরিচয় (device_id, sequence)।
    pub sequence: u64,
    pub device_id: DeviceId,
    pub timestamp_unix: i64,
    /// Lamport clock: লেখার সময় দেখা সবচেয়ে বড় মান + 1।
    /// Timestamp second মাপের, একই second এ দুই device এর
    /// causal ক্রম (unblock -> rejoin -> revoke) শুধু
    /// timestamp দিয়ে ধরা যায় না; lamport সেটা ধরে। পুরনো
    /// record এ 0, সেগুলো timestamp ক্রমে সাজে।
    pub lamport: u64,
    pub record: JournalRecord,
}

/// Journal record এর মোট ক্রম: lamport, তারপর timestamp,
/// device, counter। একই lamport মানে সত্যিই একসাথে লেখা,
/// তখন device/counter দিয়ে নির্দিষ্ট ক্রম।
pub fn journal_order(a: &JournalEnvelope, b: &JournalEnvelope) -> std::cmp::Ordering {
    a.lamport
        .cmp(&b.lamport)
        .then_with(|| a.timestamp_unix.cmp(&b.timestamp_unix))
        .then_with(|| a.device_id.cmp(&b.device_id))
        .then_with(|| a.sequence.cmp(&b.sequence))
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
    /// Record এর ভিতরের তথ্যই ঠিক নেই: অবৈধ নাম, manifest এর
    /// file_id মেলে না, একই folder এ নামের সংঘর্ষ, root বদলানোর
    /// চেষ্টা। প্রয়োগ হয়নি।
    InvalidRecord,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub sequence: u64,
    /// কোন device এর record, conflict দেখানোর সময় লাগে।
    pub device_id: DeviceId,
    pub kind: ConflictKind,
    /// Record বাতিলের পাশাপাশি মাঝে ফাঁকও থাকলে
    /// (expected, got): দুটোই জানানো হবে, একটা আরেকটাকে
    /// ঢাকবে না।
    pub also_gap: Option<(u64, u64)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayReport {
    pub applied: usize,
    /// প্রয়োগ বাতিল হওয়া record। Gap এ প্রয়োগ হওয়া record
    /// এখানে নয়, `gaps` এ: outcome দুটো আলাদা।
    pub conflicts: Vec<Conflict>,
    /// মাঝের record না পেয়েও প্রয়োগ হওয়া record এর gap
    /// সতর্কতা, আর বাতিল record এর পাশের gap।
    pub gaps: Vec<Conflict>,
}

/// `apply_journal` এর ফলাফল স্পষ্ট আকারে: gap সহ প্রয়োগ
/// হয়েছে কিনা `Err` দেখে অনুমান করতে হবে না।
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyOutcome {
    Applied,
    /// Record প্রয়োগ হয়েছে, কিন্তু মাঝের record পাওয়া যায়নি।
    AppliedWithGap(Conflict),
    /// Record প্রয়োগ হয়নি।
    Rejected(Conflict),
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
    /// Gap সহ প্রয়োগকে `Err` ভেবে `?` দিয়ে ফেলে দেওয়ার ফাঁদ
    /// এড়াতে নতুন caller `apply_journal_outcome` ব্যবহার করবে।
    pub fn apply_journal(&mut self, env: &JournalEnvelope) -> std::result::Result<(), Conflict> {
        match self.apply_journal_outcome(env) {
            ApplyOutcome::Applied => Ok(()),
            ApplyOutcome::AppliedWithGap(c) | ApplyOutcome::Rejected(c) => Err(c),
        }
    }

    pub fn apply_journal_outcome(&mut self, env: &JournalEnvelope) -> ApplyOutcome {
        let seq = env.sequence;
        let conflict = |kind: ConflictKind| Conflict {
            sequence: seq,
            device_id: env.device_id,
            kind,
            also_gap: None,
        };
        if seq == 0 || seq > MAX_JOURNAL_SEQUENCE || env.lamport > MAX_JOURNAL_SEQUENCE {
            // Counter 1 থেকে শুরু। 0 এলে duplicate ধরা যেত না,
            // একই record বারবার প্রয়োগ হতো। ঊর্ধ্বসীমার বাইরের
            // counter/lamport ভুয়া: seen/watermark বিষিয়ে পরের
            // local record এর পরিচয়ই আটকে দিত।
            return ApplyOutcome::Rejected(conflict(ConflictKind::InvalidRecord));
        }
        // Dedup শুধু (device_id, counter) পরিচয়ে। অন্য device
        // এর একই counter আলাদা record, revoke সহ কোনোটাই
        // হারাবে না (H1)।
        if self.journal_applied(&env.device_id, seq) {
            return ApplyOutcome::Rejected(conflict(ConflictKind::DuplicateSequence));
        }
        // Gap শুধু সত্যিই না-দেখা counter এর জন্য। আগের
        // record conflict হয়ে থাকলে সেটা seen, প্রয়োগ হয়নি
        // বলে watermark আটকে থাকে; শুধু watermark ধরে হিসাব
        // করলে পরের প্রতিটা record এই একই ফাঁকের সতর্কতা
        // ফিরত, যদিও মাঝের record দেখা হয়েছে আর তার
        // conflict আগেই জানানো হয়েছে। Seen এর পরের counter
        // এলে নতুন ফাঁক নেই; seen পেরিয়ে লাফ দিলে ফাঁকটা
        // seen+1 থেকে।
        let seen_before = self.journal_seen.get(&env.device_id).copied().unwrap_or(0);
        let watermark = self
            .journal_watermarks
            .get(&env.device_id)
            .copied()
            .unwrap_or(0);
        let sparse = self
            .applied_journal
            .iter()
            .filter(|(id, _)| id == &env.device_id)
            .map(|(_, seq)| *seq)
            .max()
            .unwrap_or(0);
        let contiguous = watermark.max(seen_before).max(sparse);
        let gap = if seq > contiguous.saturating_add(1) {
            Some(conflict(ConflictKind::SequenceGap {
                expected: contiguous.saturating_add(1),
                got: seq,
            }))
        } else {
            None
        };
        // Plausibility লাফ: জানা অবস্থা থেকে counter বা
        // lamport অবিশ্বাস্য দূরে লাফ দিলে record টা
        // seen/lamport ছোঁয়ার আগেই বাতিল। নইলে একটা ভুয়া
        // record (অন্য device এর পরিচয় ধার করেও) seen
        // 2^62 এর কাছে বসিয়ে ওই device এর পরের সব local
        // record আটকে দিত, lamport বসালে সব device এরই।
        // আসল replay তে মান ধাপে ধাপে বাড়ে, snapshot থাকলে
        // ভিত্তি snapshot থেকেই আসে, তাই বৈধ ইতিহাস এতে
        // আটকায় না। ফাঁকটা তবু জানানো হয়, চুপচাপ নয়।
        if seq > contiguous.saturating_add(MAX_JOURNAL_JUMP)
            || env.lamport > self.journal_lamport.saturating_add(MAX_JOURNAL_JUMP)
        {
            let mut rejected = conflict(ConflictKind::InvalidRecord);
            if let Some(gap) = gap {
                if let ConflictKind::SequenceGap { expected, got } = gap.kind {
                    rejected.also_gap = Some((expected, got));
                }
            }
            return ApplyOutcome::Rejected(rejected);
        }
        self.journal_mark_seen(&env.device_id, seq);
        self.journal_lamport = self.journal_lamport.max(env.lamport);

        match self.apply_record(env) {
            Ok(()) => {
                self.journal_mark_applied(&env.device_id, seq);
                match gap {
                    Some(gap) => ApplyOutcome::AppliedWithGap(gap),
                    None => ApplyOutcome::Applied,
                }
            }
            Err(mut conflict) => {
                // Record বাতিল হলেও মাঝের ফাঁকটা আসল: seen
                // এগিয়ে গেছে বলে পরের record এ আর সতর্কতা
                // আসত না, ফাঁক চিরদিন আড়ালে থাকত। দুটোই ফেরে।
                if let Some(gap) = gap {
                    if let ConflictKind::SequenceGap { expected, got } = gap.kind {
                        conflict.also_gap = Some((expected, got));
                    }
                }
                ApplyOutcome::Rejected(conflict)
            }
        }
    }

    /// ওই folder এ ওই নামে অন্য file/folder আছে কিনা (case
    /// মিলিয়ে, Windows এর নিয়মে)। Trash এ থাকা গোনা হয় না।
    fn name_taken(
        &self,
        folder: &FolderId,
        name: &str,
        exclude_file: Option<&FileId>,
        exclude_folder: Option<&FolderId>,
    ) -> bool {
        // চাবি একবারই: আগে প্রতিটা candidate এর জন্য দুই পক্ষের
        // normalization আবার হতো, বড় folder এ replay ধীর হতো।
        // Folder মিললেই শুধু candidate এর চাবি বানানো হয়।
        let key = name_key(name);
        self.files.values().any(|f| {
            !f.trashed
                && &f.folder == folder
                && Some(&f.id) != exclude_file
                && name_key(&f.name) == key
        }) || self.folders.values().any(|f| {
            !f.trashed
                && f.parent.as_ref() == Some(folder)
                && Some(&f.id) != exclude_folder
                && name_key(&f.name) == key
        })
    }

    /// অস্থায়ী recovered folder এর ফাঁকা নাম root এ। শুধু
    /// short_hex বসালে দুটো folder এর প্রথম 4 byte মিললেই
    /// একই নামে দুটো live folder দাঁড়াত, বা আগে থেকে ওই
    /// নামে file/folder থাকলেও সংঘর্ষ হতো; তখন snapshot
    /// এর live-name যাচাই পুরো snapshot বাতিল করত। নামে
    /// চিহ্ন বসিয়ে ফাঁকা নাম নেওয়া হয়, আসল record এলে
    /// নাম এমনিতেই বদলে যায়।
    fn recovered_folder_name(&self, id: &FolderId) -> String {
        let base = format!("Recovered folder {}", short_hex(id));
        if !self.name_taken(&ROOT_FOLDER_ID, &base, None, None) {
            return base;
        }
        // প্রতিটা candidate আলাদা নাম, জীবন্ত entry এর সংখ্যার
        // বেশি চেষ্টা লাগতেই পারে না: bound টা সেই হিসাবেই।
        let limit = self.files.len() + self.folders.len() + 2;
        for attempt in 2..=limit + 2 {
            let candidate = format!("{base} ({attempt})");
            if !self.name_taken(&ROOT_FOLDER_ID, &candidate, None, None) {
                return candidate;
            }
        }
        format!("{base} ({})", short_hex(id))
    }

    /// Entry র নিজের গঠন যাচাই, চারপাশের অবস্থা (folder আছে
    /// কিনা, নাম ফাঁকা কিনা) ছাড়া। Idempotent replay যাচাইয়ে
    /// এটাই লাগে: file যোগ হওয়ার পর folder trash হলে বা
    /// নাম অন্য কেউ নিলে পুরনো FileAdded আবার এলে সেটা
    /// conflict নয়, আগেই প্রয়োগ হওয়া record।
    fn check_file_entry_basic(&self, entry: &FileEntry) -> std::result::Result<(), ConflictKind> {
        // Trash অবস্থা আর সময় একসাথে থাকতে হবে: সময় ছাড়া
        // trashed entry purge candidate কখনো হতো না, চিরদিন
        // আটকে থাকত। Caption rebuild অজানা সময়ে rebuild এর
        // সময় বসিয়ে দেয়, journal এ অজানা সময় আসবে না।
        // File id কোনো folder এর id হলে snapshot এর id গঠন
        // ভাঙে, root এর id ও তাই বাতিল।
        if validate_name(&entry.name).is_err()
            || entry.revision == 0
            || entry.revision > MAX_REVISION
            || !file_entry_structure_ok(entry)
            || entry.trashed != entry.trashed_unix.is_some()
            || self.folders.contains_key(&entry.id)
            || entry.folder == entry.id
        {
            return Err(ConflictKind::InvalidRecord);
        }
        Ok(())
    }

    /// FileAdded/FileUpdated এর entry যাচাই: নাম, folder, manifest
    /// আর part ঠিকানা সব মিলতে হবে, নইলে record প্রয়োগ নয়।
    fn check_file_entry(&self, entry: &FileEntry) -> std::result::Result<(), ConflictKind> {
        self.check_file_entry_basic(entry)?;
        match self.folders.get(&entry.folder) {
            None => return Err(ConflictKind::MissingFolder),
            // Trash folder এ জীবন্ত file ঢুকলে সেটা অদৃশ্য হয়ে
            // যেত, restore ও আটকে যেত।
            Some(folder) if folder.trashed && !entry.trashed => {
                return Err(ConflictKind::InvalidRecord);
            }
            Some(_) => {}
        }
        if self.name_taken(&entry.folder, &entry.name, Some(&entry.id), None) {
            return Err(ConflictKind::InvalidRecord);
        }
        Ok(())
    }

    fn ensure_placeholder_folder(&mut self, id: FolderId) -> bool {
        if self.folders.contains_key(&id) {
            return true;
        }
        if id == ROOT_FOLDER_ID
            || self.files.contains_key(&id)
            || self.purged.contains(&id)
            || self.purging.contains(&id)
        {
            return false;
        }
        let name = self.recovered_folder_name(&id);
        self.folders.insert(
            id,
            FolderEntry {
                id,
                parent: Some(ROOT_FOLDER_ID),
                name,
                revision: 0,
                trashed: false,
                trashed_unix: None,
            },
        );
        true
    }

    fn has_live_descendant(&self, folder: &FolderId) -> bool {
        self.files
            .values()
            .any(|f| !f.trashed && self.is_descendant(&f.folder, folder))
            || self.folders.values().any(|f| {
                f.id != *folder
                    && !f.trashed
                    && f.parent.is_some_and(|p| self.is_descendant(&p, folder))
            })
    }

    fn apply_record(&mut self, env: &JournalEnvelope) -> std::result::Result<(), Conflict> {
        let seq = env.sequence;
        let conflict = |kind: ConflictKind| Conflict {
            sequence: seq,
            device_id: env.device_id,
            kind,
            also_gap: None,
        };
        let base_revision_of = match &env.record {
            JournalRecord::FolderRenamed { base_revision, .. }
            | JournalRecord::FolderMoved { base_revision, .. }
            | JournalRecord::FolderTrashed { base_revision, .. }
            | JournalRecord::FolderRestored { base_revision, .. }
            | JournalRecord::FileUpdated { base_revision, .. }
            | JournalRecord::FileRenamed { base_revision, .. }
            | JournalRecord::FileMoved { base_revision, .. }
            | JournalRecord::FileTrashed { base_revision, .. }
            | JournalRecord::FileRestored { base_revision, .. }
            | JournalRecord::FilePurgeStarted { base_revision, .. }
            | JournalRecord::FilePurged { base_revision, .. } => Some(*base_revision),
            _ => None,
        };
        if base_revision_of.is_some_and(|base| base >= MAX_REVISION) {
            return Err(conflict(ConflictKind::InvalidRecord));
        }
        // Trashed entry সরাসরি বসিয়ে trash সময় পেছানো যাবে
        // না: আসল client trashed entry তৈরি করে না, trash
        // আলাদা record এ আসে। তবু এলে সময় record সময়ের
        // কাছাকাছি হতে হবে।
        let trashed_entry_time = match &env.record {
            JournalRecord::FolderCreated { entry } if entry.trashed => entry.trashed_unix,
            JournalRecord::FileAdded { entry } if entry.trashed => entry.trashed_unix,
            JournalRecord::FileUpdated { entry, .. } if entry.trashed => entry.trashed_unix,
            _ => None,
        };
        if trashed_entry_time
            .is_some_and(|at| at.saturating_sub(env.timestamp_unix).abs() > TRASH_TIME_SKEW_SECS)
        {
            return Err(conflict(ConflictKind::InvalidRecord));
        }
        match &env.record {
            JournalRecord::FolderCreated { entry } => {
                if entry.id == ROOT_FOLDER_ID
                    || entry.revision == 0
                    || entry.revision > MAX_REVISION
                    || validate_name(&entry.name).is_err()
                    || entry.parent.is_none()
                    || entry.parent == Some(entry.id)
                    || entry.trashed != entry.trashed_unix.is_some()
                    || self.files.contains_key(&entry.id)
                    || self.purged.contains(&entry.id)
                    || self.purging.contains(&entry.id)
                    || entry.parent.is_some_and(|parent| {
                        self.purged.contains(&parent) || self.purging.contains(&parent)
                    })
                {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                // আগেই প্রয়োগ হওয়া creation আবার এলে conflict
                // নয়: হুবহু একই entry, বা তারপর rename/move এ
                // revision বেড়ে গিয়ে থাকলে পুরনো record টা
                // stale, চুপচাপ বাদ। একই revision এ আলাদা
                // entry মানেই একই id তে দুটো folder, conflict।
                // Revision 0 অস্থায়ী recovered folder, আসল
                // record এলে সেটা বদলে যাবে, নিচে।
                match self.folders.get(&entry.id) {
                    Some(existing) if existing == entry => return Ok(()),
                    Some(existing) if existing.revision > entry.revision => return Ok(()),
                    Some(existing) if existing.revision != 0 => {
                        return Err(conflict(ConflictKind::DuplicateId));
                    }
                    _ => {}
                }
                if entry.trashed && self.has_live_descendant(&entry.id) {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                let parent = entry.parent.expect("checked above");
                // সব যাচাই mutation এর আগে: conflict হলে index
                // বদলাবে না, অস্থায়ী parent ও বসবে না।
                match self.folders.get(&parent) {
                    None if self.files.contains_key(&parent) => {
                        // Parent id আসলে একটা file এর: ওই id তে
                        // folder বসালে snapshot এর id গঠন ভাঙত।
                        return Err(conflict(ConflictKind::MissingFolder));
                    }
                    Some(p) if p.trashed && !entry.trashed => {
                        return Err(conflict(ConflictKind::InvalidRecord));
                    }
                    _ => {}
                }
                if self.name_taken(&parent, &entry.name, None, Some(&entry.id)) {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                // Placeholder বদলানোর পথে চক্র: C-এর parent
                // অজানা P placeholder, পরে P-এর parent C এলে
                // P<->C চক্র হয়ে subtree root থেকে ছিন্ন হতো।
                if self.is_descendant(&parent, &entry.id) {
                    return Err(conflict(ConflictKind::InvalidMove));
                }
                if !self.folders.contains_key(&parent) && !self.ensure_placeholder_folder(parent) {
                    return Err(conflict(ConflictKind::MissingFolder));
                }
                self.folders.insert(entry.id, entry.clone());
                Ok(())
            }
            JournalRecord::FolderRenamed {
                id,
                name,
                base_revision,
            } => {
                if *id == ROOT_FOLDER_ID || validate_name(name).is_err() {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                // Lost-response duplicate: একই rename আগেই
                // প্রয়োগ হয়ে থাকলে আবার conflict নয়।
                if self.folders.get(id).is_some_and(|f| f.revision == 0) {
                    // Placeholder বদলালে revision বেড়ে আসল
                    // FolderCreated পরে DuplicateId হয়ে হারাত।
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                if self.folders.get(id).is_some_and(|f| {
                    f.name == *name && f.revision == base_revision.saturating_add(1)
                }) {
                    return Ok(());
                }
                let parent = self
                    .folders
                    .get(id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFolder))?
                    .parent;
                if let Some(parent) = parent {
                    if self.name_taken(&parent, name, None, Some(id)) {
                        return Err(conflict(ConflictKind::InvalidRecord));
                    }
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
                folder.name = name.clone();
                folder.revision = folder.revision.saturating_add(1);
                Ok(())
            }
            JournalRecord::FolderMoved {
                id,
                parent,
                base_revision,
            } => {
                if self.folders.get(id).is_some_and(|f| f.revision == 0) {
                    // Placeholder বদলালে revision বেড়ে আসল
                    // FolderCreated পরে DuplicateId হয়ে হারাত।
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                if self.folders.get(id).is_some_and(|f| {
                    f.parent == Some(*parent) && f.revision == base_revision.saturating_add(1)
                }) {
                    return Ok(());
                }
                match self.folders.get(parent) {
                    None => return Err(conflict(ConflictKind::MissingFolder)),
                    Some(p) if p.trashed => {
                        return Err(conflict(ConflictKind::InvalidRecord));
                    }
                    Some(_) => {}
                }
                if self.is_descendant(parent, id) {
                    return Err(conflict(ConflictKind::InvalidMove));
                }
                let name = self
                    .folders
                    .get(id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFolder))?
                    .name
                    .clone();
                if self.name_taken(parent, &name, None, Some(id)) {
                    return Err(conflict(ConflictKind::InvalidRecord));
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
                folder.revision = folder.revision.saturating_add(1);
                Ok(())
            }
            JournalRecord::FolderTrashed {
                id,
                at_unix,
                base_revision,
            } => {
                if *id == ROOT_FOLDER_ID
                    || at_unix.saturating_sub(env.timestamp_unix).abs() > TRASH_TIME_SKEW_SECS
                {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                if self.folders.get(id).is_some_and(|f| f.revision == 0) {
                    // Placeholder বদলালে revision বেড়ে আসল
                    // FolderCreated পরে DuplicateId হয়ে হারাত।
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                if self
                    .folders
                    .get(id)
                    .is_some_and(|f| f.trashed && f.revision == base_revision.saturating_add(1))
                {
                    return Ok(());
                }
                let folder = self
                    .folders
                    .get(id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFolder))?;
                if folder.revision != *base_revision {
                    return Err(conflict(ConflictKind::RevisionMismatch {
                        expected: *base_revision,
                        got: folder.revision,
                    }));
                }
                if folder.trashed {
                    // আবার trash করলে grace period নতুন করে শুরু
                    // হতো, পুরনো tombstone এর সময় হারাত।
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                if self.has_live_descendant(id) {
                    // জীবন্ত সন্তানসহ folder trash হলে সেগুলো
                    // অদৃশ্য হতো, restore ও আটকাত।
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                let folder = self
                    .folders
                    .get_mut(id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFolder))?;
                folder.trashed = true;
                folder.trashed_unix = Some(*at_unix);
                folder.revision = folder.revision.saturating_add(1);
                Ok(())
            }
            JournalRecord::FolderRestored { id, base_revision } => {
                if self.folders.get(id).is_some_and(|f| f.revision == 0) {
                    // Placeholder বদলালে revision বেড়ে আসল
                    // FolderCreated পরে DuplicateId হয়ে হারাত।
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                if self
                    .folders
                    .get(id)
                    .is_some_and(|f| !f.trashed && f.revision == base_revision.saturating_add(1))
                {
                    return Ok(());
                }
                let (parent, name, was_trashed) = {
                    let folder = self
                        .folders
                        .get(id)
                        .ok_or_else(|| conflict(ConflictKind::MissingFolder))?;
                    (folder.parent, folder.name.clone(), folder.trashed)
                };
                if !was_trashed {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                if let Some(parent) = parent {
                    match self.folders.get(&parent) {
                        None => return Err(conflict(ConflictKind::MissingFolder)),
                        Some(p) if p.trashed => {
                            return Err(conflict(ConflictKind::InvalidRecord));
                        }
                        Some(_) => {}
                    }
                    // Trash থাকা অবস্থায় একই নামে নতুন folder/file
                    // এলে restore এ দুটো এক নামে দাঁড়াত।
                    if self.name_taken(&parent, &name, None, Some(id)) {
                        return Err(conflict(ConflictKind::InvalidRecord));
                    }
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
                folder.trashed = false;
                folder.trashed_unix = None;
                folder.revision = folder.revision.saturating_add(1);
                Ok(())
            }
            JournalRecord::FileAdded { entry } => {
                if self.purged.contains(&entry.id) {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                if let Err(kind) = self.check_file_entry_basic(entry) {
                    return Err(conflict(kind));
                }
                // Idempotent: একই addition আবার এলে (lost
                // response, duplicate message নতুন counter এ)
                // conflict নয়, file এর পরের অবস্থা যাই হোক।
                // যোগ হওয়ার পর rename/trash/move এ revision
                // বেড়ে থাকলেও manifest আর মোড়ানো key একই
                // থাকে, তখন পুরনো entry stale replay; নাম/
                // অবস্থার তফাত পরের বদল। Manifest বদলে গিয়ে
                // থাকলে (update) পুরনো addition আর চেনা যায়
                // না, সেটা conflict ই থাকবে, চুপচাপ বাদ নয়। চারপাশের যাচাই
                // (folder trash, নাম অন্যের) এর আগে এই পরীক্ষা,
                // নইলে বৈধ replay ওই কারণে আটকাত। একই id তে
                // আলাদা manifest মানেই দুটো file, conflict।
                match self.files.get(&entry.id) {
                    Some(existing)
                        if (entry.revision < existing.revision
                            && entry.manifest == existing.manifest
                            && entry.wrapped_file_key == existing.wrapped_file_key)
                            || existing == entry.as_ref() =>
                    {
                        return Ok(());
                    }
                    Some(_) => return Err(conflict(ConflictKind::DuplicateId)),
                    None => {}
                }
                // Purge চলমান অথচ তালিকায় নেই এমন file addition
                // দিয়ে ফিরিয়ে আনা যাবে না, part মোছা চলছে।
                if self.purging.contains(&entry.id) {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                // Folder record হারিয়ে থাকলে file বাতিল নয়:
                // placeholder folder এ ফিরবে, আসল record এলে
                // সেটা বদলে যাবে (FolderCreated এর মতোই)।
                let made_placeholder = !self.folders.contains_key(&entry.folder);
                if made_placeholder && !self.ensure_placeholder_folder(entry.folder) {
                    return Err(conflict(ConflictKind::MissingFolder));
                }
                if let Err(kind) = self.check_file_entry(entry) {
                    if made_placeholder {
                        self.folders.remove(&entry.folder);
                    }
                    return Err(conflict(kind));
                }
                self.files.insert(entry.id, (**entry).clone());
                Ok(())
            }
            JournalRecord::FileUpdated {
                entry,
                base_revision,
            } => {
                if self.purged.contains(&entry.id) {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                if let Err(kind) = self.check_file_entry_basic(entry) {
                    return Err(conflict(kind));
                }
                let current = self
                    .files
                    .get(&entry.id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFile))?;
                if current == entry.as_ref() || entry.revision < current.revision {
                    // আগেই প্রয়োগ হওয়া update আবার এলে বা
                    // তার চেয়ে নতুন revision এসে গিয়ে থাকলে
                    // stale replay, conflict নয়।
                    return Ok(());
                }
                // Purge শুরু হওয়া file update করে ফিরিয়ে আনা
                // যাবে না: part মোছা চলছে বা শেষ, নতুন
                // version জীবন্ত দেখালে তার part ই মোছা হতো
                // আর purging চিহ্নও থেকে যেত।
                if self.purging.contains(&entry.id) {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                if current.revision != *base_revision
                    || base_revision.checked_add(1) != Some(entry.revision)
                {
                    return Err(conflict(ConflictKind::RevisionMismatch {
                        expected: *base_revision,
                        got: current.revision,
                    }));
                }
                if let Err(kind) = self.check_file_entry(entry) {
                    return Err(conflict(kind));
                }
                self.files.insert(entry.id, (**entry).clone());
                Ok(())
            }
            JournalRecord::FileRenamed {
                id,
                name,
                base_revision,
            } => {
                if validate_name(name).is_err() {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                if self.files.get(id).is_some_and(|f| {
                    f.name == *name && f.revision == base_revision.saturating_add(1)
                }) {
                    return Ok(());
                }
                let folder = self
                    .files
                    .get(id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFile))?
                    .folder;
                if self.name_taken(&folder, name, Some(id), None) {
                    return Err(conflict(ConflictKind::InvalidRecord));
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
                file.name = name.clone();
                file.revision = file.revision.saturating_add(1);
                Ok(())
            }
            JournalRecord::FileMoved {
                id,
                folder,
                base_revision,
            } => {
                if self.files.get(id).is_some_and(|f| {
                    f.folder == *folder && f.revision == base_revision.saturating_add(1)
                }) {
                    return Ok(());
                }
                match self.folders.get(folder) {
                    None => return Err(conflict(ConflictKind::MissingFolder)),
                    Some(f) if f.trashed => {
                        return Err(conflict(ConflictKind::InvalidRecord));
                    }
                    Some(_) => {}
                }
                let name = self
                    .files
                    .get(id)
                    .ok_or_else(|| conflict(ConflictKind::MissingFile))?
                    .name
                    .clone();
                if self.name_taken(folder, &name, Some(id), None) {
                    return Err(conflict(ConflictKind::InvalidRecord));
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
                file.revision = file.revision.saturating_add(1);
                Ok(())
            }
            JournalRecord::FileTrashed {
                id,
                at_unix,
                base_revision,
            } => {
                if at_unix.saturating_sub(env.timestamp_unix).abs() > TRASH_TIME_SKEW_SECS {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                if self
                    .files
                    .get(id)
                    .is_some_and(|f| f.trashed && f.revision == base_revision.saturating_add(1))
                {
                    return Ok(());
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
                if file.trashed {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                file.trashed = true;
                file.trashed_unix = Some(*at_unix);
                file.revision = file.revision.saturating_add(1);
                Ok(())
            }
            JournalRecord::FileRestored { id, base_revision } => {
                if self
                    .files
                    .get(id)
                    .is_some_and(|f| !f.trashed && f.revision == base_revision.saturating_add(1))
                {
                    return Ok(());
                }
                let (folder, name, was_trashed) = {
                    let file = self
                        .files
                        .get(id)
                        .ok_or_else(|| conflict(ConflictKind::MissingFile))?;
                    (file.folder, file.name.clone(), file.trashed)
                };
                if !was_trashed || self.purging.contains(id) {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                match self.folders.get(&folder) {
                    None => return Err(conflict(ConflictKind::MissingFolder)),
                    Some(f) if f.trashed => {
                        return Err(conflict(ConflictKind::InvalidRecord));
                    }
                    Some(_) => {}
                }
                if self.name_taken(&folder, &name, Some(id), None) {
                    return Err(conflict(ConflictKind::InvalidRecord));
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
                file.trashed = false;
                file.trashed_unix = None;
                file.revision = file.revision.saturating_add(1);
                Ok(())
            }
            JournalRecord::FilePurgeStarted { id, base_revision } => {
                if self.folders.contains_key(id) {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                match self.files.get(id) {
                    None => {
                        // অজানা id তে intent বসালে ভবিষ্যতের
                        // আসল file ওই id তে চিরদিন আটকাত
                        // (tombstone poisoning)। শুধু আগেই শুরু
                        // হওয়া/শেষ হওয়া purge এর duplicate চলবে।
                        if self.purging.contains(id) || self.purged.contains(id) {
                            Ok(())
                        } else {
                            Err(conflict(ConflictKind::InvalidRecord))
                        }
                    }
                    Some(file) if file.revision != *base_revision => {
                        Err(conflict(ConflictKind::RevisionMismatch {
                            expected: *base_revision,
                            got: file.revision,
                        }))
                    }
                    Some(file) if !file.trashed => Err(conflict(ConflictKind::InvalidRecord)),
                    Some(file)
                        if !self.purging.contains(id)
                            && file.trashed_unix.is_none_or(|t| {
                                env.timestamp_unix < t.saturating_add(TRASH_GRACE_SECS)
                            }) =>
                    {
                        // Grace period শেষের আগে purge শুরু নয়,
                        // record টা যেই পাঠাক।
                        Err(conflict(ConflictKind::InvalidRecord))
                    }
                    Some(_) => {
                        // Entry ফেলা হয় না: part ঠিকানা থাকলে
                        // crash এর পর বাকি মোছা শেষ করা যায়।
                        self.purging.insert(*id);
                        Ok(())
                    }
                }
            }
            JournalRecord::FilePurged { id, base_revision } => {
                if self.folders.contains_key(id) {
                    return Err(conflict(ConflictKind::InvalidRecord));
                }
                match self.files.get(id) {
                    None => {
                        // অজানা id তে tombstone নয় (poisoning)।
                        if self.purging.contains(id) || self.purged.contains(id) {
                            self.purging.remove(id);
                            self.purged.insert(*id);
                            Ok(())
                        } else {
                            Err(conflict(ConflictKind::InvalidRecord))
                        }
                    }
                    // Purge শুরু হয়ে থাকলে completion ই শেষ কথা,
                    // resumed purge এর base_revision পুরনো/0 হলেও।
                    Some(file)
                        if self.purging.contains(id)
                            && file.trashed
                            && (*base_revision == 0 || *base_revision == file.revision) =>
                    {
                        self.files.remove(id);
                        self.purging.remove(id);
                        self.purged.insert(*id);
                        Ok(())
                    }
                    Some(file) if file.revision != *base_revision => {
                        Err(conflict(ConflictKind::RevisionMismatch {
                            expected: *base_revision,
                            got: file.revision,
                        }))
                    }
                    Some(file) if !file.trashed => Err(conflict(ConflictKind::InvalidRecord)),
                    Some(file)
                        if file.trashed_unix.is_none_or(|t| {
                            env.timestamp_unix < t.saturating_add(TRASH_GRACE_SECS)
                        }) =>
                    {
                        Err(conflict(ConflictKind::InvalidRecord))
                    }
                    Some(_) => {
                        self.files.remove(id);
                        self.purging.remove(id);
                        self.purged.insert(*id);
                        Ok(())
                    }
                }
            }
            // Device ঘটনা তালিকা বদলায় না, engine journal পড়ে
            // device registry তে প্রয়োগ করে।
            JournalRecord::DeviceSeen { .. }
            | JournalRecord::DeviceChanged { .. }
            | JournalRecord::DeviceAccessChanged { .. }
            | JournalRecord::DeviceRemoved { .. }
            | JournalRecord::DeviceRejoined { .. } => Ok(()),
        }
    }

    /// অনেক record একসাথে replay: lamport/timestamp/device/counter
    /// ক্রমে সাজিয়ে (`journal_order`), প্রতিটা প্রয়োগের চেষ্টা,
    /// conflict গুলো জমা করে ফেরত। একটা conflict বাকিগুলো
    /// আটকায় না, কিন্তু কোনোটাই চুপচাপ হারায় না।
    pub fn replay_journal(&mut self, mut records: Vec<JournalEnvelope>) -> ReplayReport {
        // ক্রম journal_order এর: lamport আগে (causal ক্রম),
        // তারপর timestamp, device, counter।
        records.sort_by(journal_order);
        let mut report = ReplayReport::default();
        // একই batch এ হুবহু একই record আবার এলে (duplicate
        // message) চুপচাপ একবারই। একই পরিচয়ে আলাদা record
        // এলে conflict দেখানো হয়, দ্বিতীয়টা প্রয়োগ হয় না,
        // কিন্তু engine device record গুলো আলাদাভাবে পড়ে বলে
        // revoke হারায় না।
        // Clone নয়, records এর index: বড় batch এ পুরো envelope
        // দ্বিতীয়বার memory তে থাকত।
        let mut seen_in_batch: BTreeMap<(DeviceId, u64), usize> = BTreeMap::new();
        for (position, env) in records.iter().enumerate() {
            let identity = (env.device_id, env.sequence);
            match seen_in_batch.get(&identity) {
                Some(&prev) if &records[prev] == env => continue,
                Some(_) => {
                    report.conflicts.push(Conflict {
                        sequence: env.sequence,
                        device_id: env.device_id,
                        kind: ConflictKind::DuplicateSequence,
                        also_gap: None,
                    });
                    continue;
                }
                None => {
                    seen_in_batch.insert(identity, position);
                }
            }
            match self.apply_journal_outcome(env) {
                ApplyOutcome::Applied => report.applied += 1,
                ApplyOutcome::AppliedWithGap(c) => {
                    report.applied += 1;
                    report.gaps.push(c);
                }
                ApplyOutcome::Rejected(c) => {
                    if let Some((expected, got)) = c.also_gap {
                        report.gaps.push(Conflict {
                            sequence: env.sequence,
                            device_id: env.device_id,
                            kind: ConflictKind::SequenceGap { expected, got },
                            also_gap: None,
                        });
                    }
                    report.conflicts.push(c);
                }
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
            upload_limit_bytes_per_sec,
            download_limit_bytes_per_sec,
            monthly_limit_bytes,
            at_unix,
        } => {
            w.u8(14);
            w.fixed(id);
            w.u8(*state_code);
            w.bool(*read_only);
            for limit in [
                upload_limit_bytes_per_sec,
                download_limit_bytes_per_sec,
                monthly_limit_bytes,
            ] {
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
        JournalRecord::DeviceRejoined { id, name, at_unix } => {
            w.u8(16);
            w.fixed(id);
            w.string(name);
            w.i64(*at_unix);
        }
        JournalRecord::FilePurgeStarted { id, base_revision } => {
            w.u8(17);
            w.fixed(id);
            w.varint(*base_revision);
        }
        JournalRecord::DeviceAccessChanged {
            id,
            allowed_folders,
            recovery_codes_allowed,
            recovery_folder_id,
            at_unix,
        } => {
            w.u8(18);
            w.fixed(id);
            w.bool(allowed_folders.is_some());
            if let Some(folders) = allowed_folders {
                w.varint(folders.len() as u64);
                for folder in folders {
                    w.fixed(folder);
                }
            }
            w.bool(*recovery_codes_allowed);
            w.bool(recovery_folder_id.is_some());
            if let Some(folder) = recovery_folder_id {
                w.fixed(folder);
            }
            w.i64(*at_unix);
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
                upload_limit_bytes_per_sec: limits[0],
                download_limit_bytes_per_sec: limits[1],
                monthly_limit_bytes: limits[2],
                at_unix: r.i64()?,
            }
        }
        15 => JournalRecord::DeviceRemoved { id: r.array()? },
        16 => JournalRecord::DeviceRejoined {
            id: r.array()?,
            name: r.string(MAX_NAME_BYTES)?,
            at_unix: r.i64()?,
        },
        17 => JournalRecord::FilePurgeStarted {
            id: r.array()?,
            base_revision: r.varint()?,
        },
        18 => {
            let id = r.array()?;
            let allowed_folders = if r.bool()? {
                let count = r.varint()?;
                if count > 4096 {
                    return Err(Error::Malformed("too many allowed folders"));
                }
                let mut folders = Vec::new();
                for _ in 0..count {
                    folders.push(r.array()?);
                }
                Some(folders)
            } else {
                None
            };
            let recovery_codes_allowed = r.bool()?;
            let recovery_folder_id = if r.bool()? { Some(r.array()?) } else { None };
            JournalRecord::DeviceAccessChanged {
                id,
                allowed_folders,
                recovery_codes_allowed,
                recovery_folder_id,
                at_unix: r.i64()?,
            }
        }
        _ => return Err(Error::Malformed("unknown journal record tag")),
    })
}

const JOURNAL_MAGIC: &[u8; 8] = b"TDJRNL03";
const JOURNAL_MAGIC_V2: &[u8; 8] = b"TDJRNL02";
const JOURNAL_MAGIC_V1: &[u8; 8] = b"TDJRNL01";
const JOURNAL_AAD: &[u8] = b"telegram-drive/journal/v1";

/// Journal record গুলো batch করে encrypt করা, channel এ এক message
/// এ যাবে। অনেক পরিবর্তন একসাথে হলে message সংখ্যা কমে।
pub fn seal_journal_batch(
    dmk: &MasterKey,
    drive_id: &DriveId,
    records: &[JournalEnvelope],
) -> Result<Vec<u8>> {
    let mut plain = Writer::new();
    plain.fixed(drive_id);
    plain.varint(records.len() as u64);
    for env in records {
        plain.varint(env.sequence);
        plain.fixed(&env.device_id);
        plain.i64(env.timestamp_unix);
        plain.varint(env.lamport);
        write_record(&mut plain, &env.record);
    }
    let mut aad = JOURNAL_AAD.to_vec();
    aad.extend_from_slice(drive_id);
    let (nonce, ct) = seal_with_master_key(dmk, &aad, &plain.0)?;
    let mut out = Vec::with_capacity(8 + 24 + ct.len());
    out.extend_from_slice(JOURNAL_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// V3 batch drive_id তে বাঁধা (AAD + plaintext মাথা): অন্য
/// drive এর batch একই DMK থাকলেও এই drive এ চলবে না। V1/V2
/// পুরনো batch compatibility র জন্য পড়া হয়, সেগুলোতে bind
/// ছিল না।
pub fn open_journal_batch(
    dmk: &MasterKey,
    drive_id: &DriveId,
    blob: &[u8],
) -> Result<Vec<JournalEnvelope>> {
    if blob.len() < 8 + 24
        || (&blob[..8] != JOURNAL_MAGIC
            && &blob[..8] != JOURNAL_MAGIC_V2
            && &blob[..8] != JOURNAL_MAGIC_V1)
    {
        return Err(Error::Malformed("not a journal batch"));
    }
    let v3 = &blob[..8] == JOURNAL_MAGIC;
    let v2 = &blob[..8] == JOURNAL_MAGIC_V2;
    let nonce: [u8; 24] = blob[8..32].try_into().unwrap();
    let plain = if v3 {
        let mut aad = JOURNAL_AAD.to_vec();
        aad.extend_from_slice(drive_id);
        open_with_master_key(dmk, &aad, &nonce, &blob[32..])?
    } else {
        open_with_master_key(dmk, JOURNAL_AAD, &nonce, &blob[32..])?
    };
    let mut r = Reader::new(&plain);
    if v3 && &r.array::<16>()? != drive_id {
        return Err(Error::Malformed("journal batch for another drive"));
    }
    let count = r.count_min(MAX_ENTRIES, 35)?;
    let mut records = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let sequence = r.varint()?;
        let device_id = r.array()?;
        let timestamp_unix = r.i64()?;
        // V1 batch এ lamport ছিল না, 0 ধরা হয়।
        let lamport = if v2 || v3 { r.varint()? } else { 0 };
        records.push(JournalEnvelope {
            sequence,
            device_id,
            timestamp_unix,
            lamport,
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
    /// Blob format version। 2 থেকে header (drive_id, sequence,
    /// journal_sequence, descriptor) AEAD এর AAD তে বাঁধা, তাই
    /// header বদলে পুরনো snapshot কে নতুন বলে চালানো যায় না।
    /// 3 থেকে per-device journal হিসাব payload এ থাকে।
    /// 6 থেকে journal ইতিহাসের checkpoint (device/version
    /// হিসাব) payload এ থাকে, যাতে snapshot এ ঢাকা journal
    /// message মোছা যায়।
    ///
    /// Compatibility note (v6): v6 না চেনা পুরনো build এই
    /// snapshot পড়তে পারবে না, caption/journal rebuild এ
    /// ফিরবে। Checkpoint এর ভরসায় journal prune হয়ে গেলে
    /// পুরনো build এ device/version হিসাব আর পুরো ফিরবে
    /// না। তাই সব device আপডেট না করে পুরনো build এ
    /// ফেরা (downgrade) নিরাপদ নয়; format এখানে বদলানো
    /// হয়নি, শুধু সীমাটা লিখে রাখা হলো।
    /// 1 আর পড়া হয় না, header বাঁধা ছিল না বলে।
    pub version: u8,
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
    /// Version 6 checkpoint: journal ইতিহাস থেকে তৈরি
    /// device/version হিসাবের opaque copy, AEAD payload এর
    /// ভিতরে। খালি মানে checkpoint নেই (পুরনো snapshot বা
    /// cap এর বড়), তখন journal ইতিহাস মোছা যাবে না।
    pub checkpoint: Vec<u8>,
}

const SNAPSHOT_MAGIC: &[u8; 8] = b"TDSNAP01";
/// এই build সবচেয়ে নতুন যে snapshot format পড়তে পারে।
/// Channel এ এর চেয়ে নতুন format এর snapshot থাকলে
/// সেটা নতুন app এর লেখা: পুরনো build (downgrade) ওটা
/// পড়তে না পেরে পুরনো অবস্থা থেকে লিখতে গেলে নতুন
/// device/version হিসাব হারাত। তাই header peek করে
/// লেখা বন্ধ করে update চাওয়া হয় (engine এ)।
pub const MAX_SNAPSHOT_VERSION: u8 = 6;

/// Snapshot header এর প্রথম অংশ (version, drive_id,
/// sequence) decrypt ছাড়াই পড়া, শুধু downgrade
/// যাচাইয়ের জন্য। Header AEAD তে বাঁধা হলেও এই peek
/// যাচাই করা নয়: ভুয়া নতুন-format snapshot channel এ
/// লিখতে পারা কেউ বসালে লেখা বন্ধ হয়ে যাবে, সেটা
/// fail-closed দিকেই ভুল, পুরনো build দিয়ে নতুন
/// হিসাব নষ্ট করার চেয়ে নিরাপদ।
pub fn snapshot_header_peek(blob: &[u8]) -> Option<(u8, DriveId, u64)> {
    let mut r = Reader::new(blob);
    if r.take(8).ok()? != SNAPSHOT_MAGIC {
        return None;
    }
    let version = r.u8().ok()?;
    let drive_id = r.array().ok()?;
    let sequence = r.varint().ok()?;
    Some((version, drive_id, sequence))
}
/// Snapshot header এ descriptor এর সর্বোচ্চ মাপ। আসল
/// descriptor কয়েক KB (সর্বোচ্চ 64 recovery entry ধরলেও
/// 9KB এর নিচে), descriptor message এর scan cap ও 32KiB।
/// Header এ 1MiB পর্যন্ত মেনে নিলে ভুয়া snapshot থেকে
/// বিশাল জঞ্জাল descriptor candidate হিসেবে উঠত, অথচ
/// আসল descriptor কখনোই অত বড় নয়।
pub const MAX_DESCRIPTOR_BYTES: usize = 32 * 1024;
/// Checkpoint এর সর্বোচ্চ মাপ। এর বড় হলে checkpoint বাদ
/// পড়ে snapshot তবু লেখা হয়, শুধু journal prune হবে না।
pub const MAX_CHECKPOINT_BYTES: usize = 32 * 1024 * 1024;
/// Channel scan এ একটা snapshot document নামানোর সর্বোচ্চ
/// মাপ। এর বড় snapshot post করা যাবে না: নিজের scan এই
/// সেটা document=None হয়ে ফিরত আর load অসম্পূর্ণ দেখাত।
/// Checkpoint (32MiB পর্যন্ত) আর index মিলিয়ে এই সীমার
/// ভিতরে থাকতে হবে, নইলে checkpoint বাদ দিয়ে snapshot।
pub const MAX_SNAPSHOT_SCAN_BYTES: usize = 64 * 1024 * 1024;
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
) -> Result<(SnapshotMeta, Vec<u8>)> {
    make_snapshot_with_checkpoint(
        index,
        drive_id,
        dmk,
        sequence,
        previous_hash,
        created_unix,
        descriptor,
        &[],
    )
}

/// Checkpoint সহ snapshot। Checkpoint থাকলেই snapshot এ
/// ঢাকা journal message পরে মোছা নিরাপদ, কারণ device আর
/// version হিসাব journal ছাড়াই এই copy থেকে ফেরে।
#[allow(clippy::too_many_arguments)]
pub fn make_snapshot_with_checkpoint(
    index: &DriveIndex,
    drive_id: DriveId,
    dmk: &MasterKey,
    sequence: u64,
    previous_hash: [u8; 32],
    created_unix: i64,
    descriptor: &[u8],
    checkpoint: &[u8],
) -> Result<(SnapshotMeta, Vec<u8>)> {
    // Writer নিজের reader এর নিয়মেই লিখবে: sequence 0 বা
    // সীমার বাইরে, আর প্রথম snapshot এ অশূন্য previous_hash
    // থাকলে reader পুরো snapshot বাতিল করত, অথচ caller
    // সফল ভেবে post করে দিত। মান সীমায় বেঁধে দেওয়া হয়,
    // meta তেও সেই মানই ফেরে যাতে caller টের পায়।
    let sequence = sequence.clamp(1, MAX_PLAUSIBLE_SEQUENCE);
    let previous_hash = if sequence == 1 {
        [0u8; 32]
    } else {
        previous_hash
    };
    let mut plain = Writer::new();
    plain.varint(index.folders.len() as u64);
    for folder in index.folders.values() {
        write_folder(&mut plain, folder);
    }
    plain.varint(index.files.len() as u64);
    for file in index.files.values() {
        write_file(&mut plain, file);
    }
    // Version 3: per-device journal হিসাব (watermark, sparse
    // applied, seen)। এটা না থাকলে snapshot এর পর কোন record
    // প্রয়োগ হয়েছে তা শুধু একটা scalar দিয়ে বোঝা যেত না,
    // দুই device এর একই counter গুলিয়ে যেত (H1)।
    plain.varint(index.journal_watermarks.len() as u64);
    for (device_id, watermark) in &index.journal_watermarks {
        plain.fixed(device_id);
        plain.varint(*watermark);
    }
    plain.varint(index.applied_journal.len() as u64);
    for (device_id, sequence) in &index.applied_journal {
        plain.fixed(device_id);
        plain.varint(*sequence);
    }
    plain.varint(index.journal_seen.len() as u64);
    for (device_id, seen) in &index.journal_seen {
        plain.fixed(device_id);
        plain.varint(*seen);
    }
    plain.varint(index.journal_lamport);
    // Version 4: purge চলমান file এর তালিকা।
    plain.varint(index.purging.len() as u64);
    for id in &index.purging {
        plain.fixed(id);
    }
    // Version 5: purge শেষ file এর tombstone।
    plain.varint(index.purged.len() as u64);
    for id in &index.purged {
        plain.fixed(id);
    }
    // Version 6: journal ইতিহাসের checkpoint। Cap এর বড়
    // হলে বাদ, নিজের reader ই নইলে snapshot বাতিল করত।
    // Checkpoint না থাকলে (খালি বা cap এর বড়) format
    // version 5 ই লেখা হয়, checkpoint field টাই থাকে
    // না: v6 না চেনা পুরনো build ও snapshot টা পড়তে
    // পারে, downgrade এ তালিকা হারায় না। Checkpoint
    // থাকলেই শুধু v6 দরকার।
    let checkpoint_included = !checkpoint.is_empty() && checkpoint.len() <= MAX_CHECKPOINT_BYTES;
    let version: u8 = if checkpoint_included { 6 } else { 5 };
    if checkpoint_included {
        plain.bytes(checkpoint);
    }
    // Header আগে বানিয়ে AAD তে বাঁধা হয় (version 2)। আগের
    // version এ header শুধু unkeyed hash দিয়ে ছিল, যে কেউ
    // sequence/journal_sequence/descriptor বদলে hash আবার
    // হিসাব করে বসাতে পারত।
    let mut header = Writer::new();
    header.fixed(SNAPSHOT_MAGIC);
    header.u8(version);
    header.fixed(&drive_id);
    header.varint(sequence);
    header.varint(index.last_journal_sequence.min(MAX_PLAUSIBLE_SEQUENCE));
    header.i64(created_unix);
    header.fixed(&previous_hash);
    // Cap এর বড় descriptor লিখলে নিজের reader ই snapshot
    // বাতিল করত। বড়টা বাদ: descriptor message ই আসল
    // anchor, snapshot এর copy শুধু বাড়তি সুরক্ষা।
    header.bytes(if descriptor.len() <= MAX_DESCRIPTOR_BYTES {
        descriptor
    } else {
        &[]
    });
    let mut aad = SNAPSHOT_AAD.to_vec();
    aad.extend_from_slice(&header.0);
    let (nonce, ct) = seal_with_master_key(dmk, &aad, &plain.0)?;

    let mut blob = Writer(header.0);
    blob.fixed(&nonce);
    blob.bytes(&ct);
    let hash = *blake3::hash(&blob.0).as_bytes();
    blob.fixed(&hash);

    Ok((
        SnapshotMeta {
            sequence,
            previous_hash,
            hash,
            version,
        },
        blob.0,
    ))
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
    if r.take(8)? != SNAPSHOT_MAGIC {
        return Err(Error::SnapshotCorrupt);
    }
    let version = r.u8()?;
    // Version 1 আর পড়া হয় না: ওতে payload AEAD দিয়ে বাঁধা
    // থাকলেও header (drive_id, sequence, journal_sequence,
    // descriptor) বাঁধা ছিল না, channel এ লিখতে পারা কেউ
    // journal_sequence বাড়িয়ে trailer hash আবার হিসাব করে
    // বসালে পরের journal record গুলো প্রয়োগ হওয়া বলে ধরে
    // পুরনো অবস্থায় ফিরিয়ে নেওয়া যেত। V1 ই একমাত্র snapshot
    // থাকলে caption+journal rebuild পথ আছে, সেটাই নিরাপদ।
    if !(2..=MAX_SNAPSHOT_VERSION).contains(&version) {
        return Err(Error::SnapshotCorrupt);
    }
    let drive_id = r.array()?;
    let sequence = r.varint()?;
    if sequence == 0 || sequence > MAX_PLAUSIBLE_SEQUENCE {
        return Err(Error::SnapshotCorrupt);
    }
    let journal_sequence = r.varint()?;
    if journal_sequence > MAX_PLAUSIBLE_SEQUENCE {
        return Err(Error::SnapshotCorrupt);
    }
    let created_unix = r.i64()?;
    let previous_hash = r.array()?;
    if sequence == 1 && previous_hash != [0u8; 32] {
        return Err(Error::SnapshotCorrupt);
    }
    if let Some(expected) = expected_previous {
        if &previous_hash != expected {
            return Err(Error::SnapshotChainMismatch);
        }
    }
    let descriptor = r
        .bytes(MAX_DESCRIPTOR_BYTES)
        .map_err(|_| Error::SnapshotCorrupt)?;
    let header_end = r.pos;
    let nonce = r.array()?;
    let ct = r
        .bytes(usize::MAX / 2)
        .map_err(|_| Error::SnapshotCorrupt)?;
    r.finish().map_err(|_| Error::SnapshotCorrupt)?;

    let plain = {
        let mut aad = SNAPSHOT_AAD.to_vec();
        aad.extend_from_slice(&body[..header_end]);
        open_with_master_key(dmk, &aad, &nonce, &ct)?
    };
    let mut pr = Reader::new(&plain);
    let folder_count = pr
        .count_min(MAX_ENTRIES, 21)
        .map_err(|_| Error::SnapshotCorrupt)?;
    let mut index = DriveIndex::new();
    index.folders.clear();
    for _ in 0..folder_count {
        let folder = read_folder(&mut pr).map_err(|_| Error::SnapshotCorrupt)?;
        index.folders.insert(folder.id, folder);
    }
    let file_count = pr
        .count_min(MAX_ENTRIES, 100)
        .map_err(|_| Error::SnapshotCorrupt)?;
    for _ in 0..file_count {
        let file = read_file(&mut pr).map_err(|_| Error::SnapshotCorrupt)?;
        index.files.insert(file.id, file);
    }
    if version >= 3 {
        let watermark_count = pr
            .count_min(MAX_ENTRIES, 17)
            .map_err(|_| Error::SnapshotCorrupt)?;
        for _ in 0..watermark_count {
            let device_id = pr.array().map_err(|_| Error::SnapshotCorrupt)?;
            let watermark = pr.varint().map_err(|_| Error::SnapshotCorrupt)?;
            if watermark > MAX_PLAUSIBLE_SEQUENCE {
                return Err(Error::SnapshotCorrupt);
            }
            if index
                .journal_watermarks
                .insert(device_id, watermark)
                .is_some()
            {
                return Err(Error::SnapshotCorrupt);
            }
        }
        let applied_count = pr
            .count_min(MAX_ENTRIES, 17)
            .map_err(|_| Error::SnapshotCorrupt)?;
        for _ in 0..applied_count {
            let device_id = pr.array().map_err(|_| Error::SnapshotCorrupt)?;
            let sequence = pr.varint().map_err(|_| Error::SnapshotCorrupt)?;
            if sequence == 0
                || sequence > MAX_PLAUSIBLE_SEQUENCE
                || !index.applied_journal.insert((device_id, sequence))
            {
                return Err(Error::SnapshotCorrupt);
            }
        }
        let seen_count = pr
            .count_min(MAX_ENTRIES, 17)
            .map_err(|_| Error::SnapshotCorrupt)?;
        for _ in 0..seen_count {
            let device_id = pr.array().map_err(|_| Error::SnapshotCorrupt)?;
            let seen = pr.varint().map_err(|_| Error::SnapshotCorrupt)?;
            if seen > MAX_PLAUSIBLE_SEQUENCE {
                return Err(Error::SnapshotCorrupt);
            }
            if index.journal_seen.insert(device_id, seen).is_some() {
                return Err(Error::SnapshotCorrupt);
            }
        }
        index.journal_lamport = pr.varint().map_err(|_| Error::SnapshotCorrupt)?;
        if index.journal_lamport > MAX_PLAUSIBLE_SEQUENCE {
            return Err(Error::SnapshotCorrupt);
        }
        if version >= 4 {
            let purging_count = pr
                .count_min(MAX_ENTRIES, 16)
                .map_err(|_| Error::SnapshotCorrupt)?;
            for _ in 0..purging_count {
                let id = pr.array().map_err(|_| Error::SnapshotCorrupt)?;
                if !index.purging.insert(id) {
                    return Err(Error::SnapshotCorrupt);
                }
            }
        }
        if version >= 5 {
            let purged_count = pr
                .count_min(MAX_ENTRIES, 16)
                .map_err(|_| Error::SnapshotCorrupt)?;
            for _ in 0..purged_count {
                let id = pr.array().map_err(|_| Error::SnapshotCorrupt)?;
                if !index.purged.insert(id) {
                    return Err(Error::SnapshotCorrupt);
                }
            }
        }
    }
    let checkpoint = if version >= 6 {
        pr.bytes(MAX_CHECKPOINT_BYTES)
            .map_err(|_| Error::SnapshotCorrupt)?
    } else {
        Vec::new()
    };
    pr.finish().map_err(|_| Error::SnapshotCorrupt)?;
    // গঠন যাচাই: duplicate id চুপচাপ overwrite হবে না, root
    // থাকতে হবে, parent/folder এর ঠিকানা থাকতে হবে, চক্র নয়।
    if index.folders.len() != folder_count || index.files.len() != file_count {
        return Err(Error::SnapshotCorrupt);
    }
    match index.folders.get(&ROOT_FOLDER_ID) {
        Some(root)
            if root.parent.is_none()
                && !root.trashed
                && root.trashed_unix.is_none()
                && root.revision == 0 => {}
        _ => return Err(Error::SnapshotCorrupt),
    }
    for folder in index.folders.values() {
        if folder.id != ROOT_FOLDER_ID {
            match folder.parent {
                Some(parent) if index.folders.contains_key(&parent) => {}
                _ => return Err(Error::SnapshotCorrupt),
            }
        }
        // Parent শৃঙ্খল root এ শেষ হতে হবে, চক্র হলে নষ্ট।
        let mut cursor = folder.parent;
        let mut hops = 0usize;
        while let Some(id) = cursor {
            hops += 1;
            if hops > index.folders.len() {
                return Err(Error::SnapshotCorrupt);
            }
            cursor = index.folders.get(&id).and_then(|f| f.parent);
        }
    }
    for file in index.files.values() {
        if !index.folders.contains_key(&file.folder) || file.manifest.file_id != file.id {
            return Err(Error::SnapshotCorrupt);
        }
    }
    // নাম, ঠিকানা আর id র গঠন: AEAD পেরোলেও ভুল লেখা snapshot
    // mount এ অদৃশ্য/গুলিয়ে যাওয়া file বানাতে পারবে না।
    let mut live_names: BTreeSet<(FolderId, String)> = BTreeSet::new();
    for folder in index.folders.values() {
        if folder.revision > MAX_REVISION {
            return Err(Error::SnapshotCorrupt);
        }
        // Journal জীবন্ত সন্তানসহ folder trash করে না, জীবন্ত
        // folder trashed parent এর ভিতরেও ঢোকে না: snapshot এ
        // ওই অবস্থা থাকলে সেটা journal পথে তৈরি হয়নি।
        if !folder.trashed
            && folder
                .parent
                .and_then(|parent| index.folders.get(&parent))
                .is_some_and(|parent| parent.trashed)
        {
            return Err(Error::SnapshotCorrupt);
        }
        if index.files.contains_key(&folder.id) {
            return Err(Error::SnapshotCorrupt);
        }
        if folder.id == ROOT_FOLDER_ID {
            if !folder.name.is_empty() {
                return Err(Error::SnapshotCorrupt);
            }
        } else {
            if validate_name(&folder.name).is_err() {
                return Err(Error::SnapshotCorrupt);
            }
            if !folder.trashed {
                if let Some(parent) = folder.parent {
                    if !live_names.insert((parent, name_key(&folder.name))) {
                        return Err(Error::SnapshotCorrupt);
                    }
                }
            }
        }
        if !folder.trashed && folder.trashed_unix.is_some() {
            return Err(Error::SnapshotCorrupt);
        }
    }
    for file in index.files.values() {
        // Trashed অথচ সময় নেই এমন পুরনো snapshot entry গ্রহণ
        // হয়, engine load এর সময় বসিয়ে আবার snapshot তোলে,
        // নইলে ওই file চিরদিন purge এর বাইরে থাকত। উল্টোটা
        // (জীবন্ত অথচ trash সময়) নষ্ট হিসাব।
        if validate_name(&file.name).is_err()
            || file.revision == 0
            || file.revision > MAX_REVISION
            || !file_entry_structure_ok(file)
            || (!file.trashed && file.trashed_unix.is_some())
        {
            return Err(Error::SnapshotCorrupt);
        }
        if !file.trashed
            && index
                .folders
                .get(&file.folder)
                .is_some_and(|folder| folder.trashed)
        {
            return Err(Error::SnapshotCorrupt);
        }
        if !file.trashed && !live_names.insert((file.folder, name_key(&file.name))) {
            return Err(Error::SnapshotCorrupt);
        }
    }
    // Purging id এর entry না থাকা বৈধ: engine purge শুরু হলে
    // entry তালিকা থেকে সরিয়ে দেয়, id টা pending হিসেবে
    // থাকে আর checkpoint এ base_revision থাকে। জীবন্ত file
    // purging হওয়া বৈধ নয়।
    if index
        .purging
        .iter()
        .any(|id| index.files.get(id).is_some_and(|file| !file.trashed))
        || index.purging.iter().any(|id| index.purged.contains(id))
        || index.purged.iter().any(|id| index.files.contains_key(id))
        || index.purged.iter().any(|id| index.folders.contains_key(id))
        || index
            .purging
            .iter()
            .any(|id| index.folders.contains_key(id))
    {
        return Err(Error::SnapshotCorrupt);
    }
    for (device_id, seq) in &index.applied_journal {
        let seen = index.journal_seen.entry(*device_id).or_insert(0);
        *seen = (*seen).max(*seq);
    }
    for (device_id, watermark) in &index.journal_watermarks {
        let seen = index.journal_seen.entry(*device_id).or_insert(0);
        *seen = (*seen).max(*watermark);
    }
    // Header এর journal_sequence payload এর seen/watermark
    // এর নিচে হলে rollback floor হিসেবে বড়টাই থাকে।
    index.last_journal_sequence = journal_sequence
        .max(index.journal_seen.values().copied().max().unwrap_or(0))
        .max(
            index
                .journal_watermarks
                .values()
                .copied()
                .max()
                .unwrap_or(0),
        )
        .max(
            index
                .applied_journal
                .iter()
                .map(|(_, seq)| *seq)
                .max()
                .unwrap_or(0),
        );

    Ok(Snapshot {
        meta: SnapshotMeta {
            sequence,
            previous_hash,
            hash,
            version,
        },
        drive_id,
        journal_sequence,
        created_unix,
        descriptor,
        index,
        checkpoint,
    })
}

/// Snapshot header থেকে vault descriptor এর copy বের করা,
/// DMK ছাড়াই। Descriptor message হারিয়ে গেলে এটাই anchor:
/// descriptor নিজেই passphrase দিয়ে মোড়ানো, header এ থাকা
/// নিরাপদ, আর blob এর hash trailer যাচাই হয়। ভুয়া descriptor
/// বসালে passphrase মিলবে না, data র ক্ষতি হয় না (H4)। Version
/// 1 snapshot এর header থেকেও descriptor নেওয়া হয় শুধু এই
/// anchor হিসেবে, snapshot টা নিজে আর পড়া হয় না।
pub fn extract_snapshot_descriptor(blob: &[u8]) -> Option<(DriveId, Vec<u8>)> {
    if blob.len() < 8 + 32 {
        return None;
    }
    let (body, trailer) = blob.split_at(blob.len() - 32);
    if trailer != blake3::hash(body).as_bytes() {
        return None;
    }
    let mut r = Reader::new(body);
    if r.take(8).ok()? != SNAPSHOT_MAGIC {
        return None;
    }
    let version = r.u8().ok()?;
    if !(1..=6).contains(&version) {
        return None;
    }
    let drive_id = r.array::<16>().ok()?;
    let sequence = r.varint().ok()?;
    if sequence == 0 || sequence > MAX_PLAUSIBLE_SEQUENCE {
        return None;
    }
    let _journal_sequence = r.varint().ok()?;
    let _created = r.i64().ok()?;
    let _previous = r.array::<32>().ok()?;
    let descriptor = r.bytes(MAX_DESCRIPTOR_BYTES).ok()?;
    if descriptor.is_empty() {
        return None;
    }
    // Header unauthenticated: drive_id সহ ফেরে, caller
    // descriptor এর নিজের drive_id মিলিয়ে তবেই candidate
    // নেবে। আসল যাচাই unlock এ MAC দিয়েই হয়।
    Some((drive_id, descriptor))
}

/// নির্দিষ্ট drive এর snapshot header থেকেই descriptor নেওয়া:
/// header এর drive_id প্রত্যাশিতটার সাথে না মিললে candidate
/// নয়। Header তবু unauthenticated, আসল যাচাই descriptor এর
/// নিজের MAC দিয়েই unlock এ হয়।
pub fn extract_snapshot_descriptor_for(blob: &[u8], expected: &DriveId) -> Option<Vec<u8>> {
    let (drive_id, descriptor) = extract_snapshot_descriptor(blob)?;
    (drive_id == *expected).then_some(descriptor)
}

/// অনেক snapshot প্রজন্ম থেকে সবচেয়ে নতুন বৈধটা বেছে নেওয়া। নতুনটা
/// নষ্ট হলে আগেরটায় ফেরা, এটাই পুরনো প্রজন্ম রাখার কারণ।
pub fn choose_latest_valid_snapshot(blobs: &[Vec<u8>], dmk: &MasterKey) -> Option<Snapshot> {
    choose_latest_valid_snapshot_for(blobs, dmk, None)
}

/// নির্দিষ্ট drive এর snapshot বাছা। সবচেয়ে নতুন format এর
/// pool থেকেই বাছা হয়, পুরনো format এর ভুয়া বেশি sequence
/// দিয়ে নতুনটাকে হারানো যাবে না (version 1 তো পড়াই হয় না)।
/// একই sequence
/// দুটো থাকলে hash ধরে নির্দিষ্ট একটাই বাছা হয়, scan এর
/// ক্রমের ওপর নির্ভর নয়।
pub fn choose_latest_valid_snapshot_for(
    blobs: &[Vec<u8>],
    dmk: &MasterKey,
    drive_id: Option<&DriveId>,
) -> Option<Snapshot> {
    let valid: Vec<Snapshot> = blobs
        .iter()
        .filter_map(|blob| read_snapshot(blob, dmk, None).ok())
        .filter(|snap| drive_id.is_none_or(|id| &snap.drive_id == id))
        .collect();
    choose_latest_valid_snapshot_from(&valid).cloned()
}

/// আগেই পড়া বৈধ snapshot তালিকা থেকে সবচেয়ে নতুনটা।
/// Caller এর কাছে message id সহ তালিকা থাকলে (prune এর
/// জন্য) একই blob দুবার পড়তে হয় না।
pub fn choose_latest_valid_snapshot_from(valid: &[Snapshot]) -> Option<&Snapshot> {
    let refs: Vec<&Snapshot> = valid.iter().collect();
    choose_latest_valid_snapshot_from_refs(&refs)
}

/// Reference তালিকা থেকে বাছাই, caller এর কাছে message id
/// সহ snapshot থাকলে clone ছাড়াই।
pub fn choose_latest_valid_snapshot_from_refs<'a>(valid: &[&'a Snapshot]) -> Option<&'a Snapshot> {
    // সবচেয়ে নতুন format এর pool ই শুধু: পুরনো format এর
    // ভুয়া বেশি sequence দিয়ে নতুনটাকে হারানো যাবে না।
    let best_version = valid
        .iter()
        .map(|snap| snap.meta.version)
        .max()
        .unwrap_or(0);
    let pool: Vec<&Snapshot> = valid
        .iter()
        .copied()
        .filter(|snap| snap.meta.version == best_version)
        .collect();
    // Hash chain যাচাই: একই sequence এ দুটো fork থাকলে যেটার
    // previous_hash pool এর আসল snapshot কে ধরে (বা প্রথম
    // snapshot হিসেবে শূন্য) সেটাই জিতবে, শুধু hash এর ক্রমে
    // অজানা fork জিতবে না। বেশি sequence এর orphan তবু জেতে:
    // পুরনো snapshot মোছা (cleanup) হলে আসল নতুনটার আগেরটা
    // pool এ থাকে না, আর AEAD ছাড়া বেশি sequence বানানোও
    // যায় না। নতুনটা channel থেকে মুছে ফেললে পুরনোটা ফেরা
    // chain দিয়ে ঠেকানো যায় না, সেটা engine স্থানীয়ভাবে
    // মনে রাখা sequence দিয়ে ধরে।
    // Chain link সব বৈধ snapshot এর hash ধরে, শুধু সেরা
    // version এর pool ধরে নয়: version বদলের পর প্রথম নতুন
    // snapshot এর previous_hash আগের version এর snapshot
    // কে ধরে, pool এ সেটা না থাকলে আসলটাই chain-বিচ্ছিন্ন
    // দেখাত আর একই sequence এর fork জিতে যেত।
    let by_hash: BTreeMap<[u8; 32], &Snapshot> =
        valid.iter().map(|snap| (snap.meta.hash, *snap)).collect();
    let chain_linked = |snap: &Snapshot| {
        (snap.meta.sequence <= 1 && snap.meta.previous_hash == [0u8; 32])
            || by_hash.get(&snap.meta.previous_hash).is_some_and(|prev| {
                prev.drive_id == snap.drive_id
                    && prev.meta.sequence.saturating_add(1) == snap.meta.sequence
            })
    };
    pool.into_iter().max_by(|a, b| {
        a.meta
            .sequence
            .cmp(&b.meta.sequence)
            .then_with(|| chain_linked(a).cmp(&chain_linked(b)))
            .then_with(|| a.meta.hash.cmp(&b.meta.hash))
    })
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
    /// Trash এর সময়, trashed হলে। Caption এর শেষে থাকে,
    /// পুরনো caption এ নেই (তখন None, rebuild এর সময়
    /// থেকে grace ধরা হয়)।
    pub trashed_unix: Option<i64>,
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
            trashed_unix: entry.trashed_unix,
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

fn caption_fields_ok(caption: &PartCaption, check_name: bool) -> bool {
    caption.revision != 0
        && caption.revision <= MAX_REVISION
        && (caption.trashed || caption.trashed_unix.is_none())
        && caption.part_count != 0
        && caption.part_count as u64 <= MAX_PARTS
        && caption.part.index < caption.part_count
        && caption.part.chunk_count != 0
        && caption.chunk_size != 0
        && caption.chunk_size <= 64 * 1024 * 1024
        && caption.part_size != 0
        && caption.wrapped_file_key.1.len() == 48
        // নামের যাচাই শুধু writer এ: পুরনো caption এ অবৈধ নাম
        // থাকলে rebuild নাম বদলে file ফেরায়, বাতিল করে না।
        && (!check_name
            || caption.name.as_deref().is_none_or(|name| {
                name.len() > MAX_CAPTION_NAME_BYTES || validate_name(name).is_ok()
            }))
}

/// Caption লেখা বানানো। নাম MAX_CAPTION_NAME_BYTES এর বেশি হলে নাম
/// বাদ দিয়ে বানানো হয়। তবু 1024 পেরোলে error, চুপচাপ কাটা নয়।
/// Reader যে গঠন বাতিল করে writer সেটা লিখবেই না: নইলে part
/// upload হয়ে যেত, recovery তে caption পড়াই যেত না।
pub fn make_caption(dmk: &MasterKey, caption: &PartCaption) -> Result<String> {
    if !caption_fields_ok(caption, true) {
        return Err(Error::Malformed("caption fields out of range"));
    }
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
    // শেষে trashed_unix: পুরনো caption এ এই অংশ নেই, পড়ার
    // সময় অংশটা থাকলে নেওয়া হয়, না থাকলে None।
    plain.opt_i64(caption.trashed_unix);

    let (nonce, ct) = seal_with_master_key(dmk, CAPTION_AAD, &plain.0)?;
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
    // আসল caption কখনোই CAPTION_LIMIT পেরোয় না (writer
    // নিজেই আটকায়)। সীমার বাইরের লেখা decode/decrypt এর
    // আগেই বাতিল: scan এ ভুয়া TD1. লেখার বন্যা এলে
    // প্রতিটার পেছনে বড় allocation আর AEAD চেষ্টা চলবে না।
    if text.len() > CAPTION_LIMIT {
        return Err(Error::Malformed("caption too long"));
    }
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
    if revision == 0 || revision > MAX_REVISION {
        return Err(Error::Malformed("caption revision out of range"));
    }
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
    let chunk_size = r.u32()?;
    let nonce_prefix = r.array()?;
    let plaintext_blake3 = r.array()?;
    let part = read_part_meta(&mut r)?;
    let part_count = r.u32()?;
    let trashed_unix = if r.pos < r.data.len() {
        r.opt_i64()?
    } else {
        None
    };
    r.finish()?;
    // গঠন যাচাই: part_count বিশাল হলে rebuild এ missing তালিকা
    // বানাতে গিয়ে memory ভরত, index সীমার বাইরে হলে manifest
    // গুলিয়ে যেত। Caption DMK দিয়ে বাঁধা, তবু নষ্ট data তে
    // app আটকাবে না।
    let caption = PartCaption {
        drive_id,
        file_id,
        folder_id,
        revision,
        name,
        trashed,
        trashed_unix,
        wrapped_file_key: (key_nonce, key_ct),
        total_plaintext_len,
        part_size,
        chunk_size,
        nonce_prefix,
        plaintext_blake3,
        part,
        part_count,
    };
    if !caption_fields_ok(&caption, false) {
        return Err(Error::Malformed("caption fields out of range"));
    }
    Ok(caption)
}

// ---------------------------------------------------------------------
// Caption scan থেকে rebuild: snapshot আর journal দুটোই হারালেও
// channel এর message গুলো পড়েই তালিকা ফেরে।
// ---------------------------------------------------------------------

/// Caption rebuild এ সব file মিলিয়ে missing তালিকায়
/// সর্বোচ্চ কত entry রাখা হবে। একটা caption ই part_count
/// সীমা পর্যন্ত দাবি করে তত বড় missing তালিকা বানাতে
/// পারত, অথচ channel এ ওই file এর একটা part থাকলেই
/// চলত; এমন caption অনেকগুলো এলে missing তালিকাতেই
/// memory ভরত। বাজেট পেরোলে ওই file entry বসানো হয় না
/// (কাটা missing তালিকা বসালে snapshot গঠন ভাঙত),
/// conflict আর incomplete চিহ্ন থাকে, part channel এই
/// থাকে। আসল drive এ দশ লাখ missing part মানে scan
/// সীমার অনেক বাইরের ইতিহাস, তালিকা তখন এমনিতেই
/// অসম্পূর্ণ।
const MAX_REBUILD_MISSING_TOTAL: usize = 1_000_000;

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

/// একই revision এর দুই caption এর file-স্তরের তথ্য হুবহু এক
/// কিনা। Part নিজে আলাদা, বাকি সব মিলতে হবে: chunk/part
/// মাপ, nonce, hash, মোড়ানো key, নাম, folder, trash অবস্থা।
/// একটা অমিল মানেই কোন manifest ঠিক জানা নেই, তাই ওই
/// revision সম্পূর্ণ ধরা যাবে না।
fn same_caption_metadata(a: &PartCaption, b: &PartCaption) -> bool {
    a.drive_id == b.drive_id
        && a.folder_id == b.folder_id
        && a.part_count == b.part_count
        && a.total_plaintext_len == b.total_plaintext_len
        && a.part_size == b.part_size
        && a.chunk_size == b.chunk_size
        && a.nonce_prefix == b.nonce_prefix
        && a.plaintext_blake3 == b.plaintext_blake3
        && a.wrapped_file_key == b.wrapped_file_key
        && a.name == b.name
        && a.trashed == b.trashed
        && a.trashed_unix == b.trashed_unix
}

/// Caption গুলো থেকে index আবার বানানো। Folder এর আসল নাম caption
/// এ থাকে না, তাই অজানা folder এর জায়গায় অস্থায়ী নামের folder
/// বসে, journal replay হলে আসল নাম ফিরে আসে। Missing part থাকলে
/// file অসম্পূর্ণ বলে চিহ্নিত থাকে, হারিয়ে যায় না। Trashed file
/// এর সময় caption এ থাকলে সেটাই, না থাকলে (পুরনো caption)
/// `now_unix` থেকে grace period ধরা হয়: trashed অথচ সময়
/// নেই এমন entry বানালে journal যাচাইয়ে আটকাত আর purge
/// candidate কখনোই হতো না।
pub fn rebuild_from_captions(
    dmk: &MasterKey,
    drive_id: &DriveId,
    scanned: &[ScannedCaption],
    now_unix: i64,
) -> RebuildReport {
    let mut report = RebuildReport {
        index: DriveIndex::new(),
        ..Default::default()
    };
    let mut by_file: BTreeMap<FileId, Vec<(PartCaption, i64)>> = BTreeMap::new();
    // একই message_id দুই আলাদা caption দাবি করলে কোনোটাই
    // বিশ্বাসযোগ্য নয়: message একটাই, ঠিকানা গুলিয়ে গেছে।
    // হুবহু একই caption একই id তে আবার এলে সেটা scan এর
    // duplicate, একবারই গোনা হয়।
    let mut caption_by_message: BTreeMap<i64, &str> = BTreeMap::new();
    let mut poisoned_messages: BTreeSet<i64> = BTreeSet::new();
    for item in scanned {
        match caption_by_message.get(&item.message_id) {
            Some(text) if *text != item.text => {
                poisoned_messages.insert(item.message_id);
            }
            Some(_) => {}
            None => {
                caption_by_message.insert(item.message_id, &item.text);
            }
        }
    }
    let mut seen_scanned: BTreeSet<(i64, &str)> = BTreeSet::new();
    for item in scanned {
        // Message id বৈধ সীমার বাইরে হলে ঠিকানাটাই ভুয়া, ওই
        // caption দিয়ে file সম্পূর্ণ দেখানো যাবে না।
        if item.message_id <= 0 || item.message_id > i64::from(i32::MAX) {
            report.skipped_captions += 1;
            continue;
        }
        if poisoned_messages.contains(&item.message_id) {
            report.skipped_captions += 1;
            continue;
        }
        if !seen_scanned.insert((item.message_id, &item.text)) {
            continue;
        }
        match parse_caption(dmk, &item.text) {
            // অন্য drive এর caption (একই DMK অন্য vault এ
            // থাকলেও) এই drive এর তালিকায় ঢুকবে না।
            Ok(caption) if &caption.drive_id == drive_id => by_file
                .entry(caption.file_id)
                .or_default()
                .push((caption, item.message_id)),
            _ => report.skipped_captions += 1,
        }
    }
    if !poisoned_messages.is_empty() {
        report.conflicts.push(format!(
            "{} message id claimed by two different captions, those parts were skipped",
            poisoned_messages.len()
        ));
    }

    // সব file id আগে থেকে জানা: কোনো caption এর folder_id
    // পরে আসা file এর id হলেও ওই id তে recovered folder
    // বসবে না, নইলে পরে file টাই id সংঘর্ষে বাদ পড়ত।
    let all_file_ids: BTreeSet<FileId> = by_file.keys().copied().collect();
    // জীবন্ত নামের হিসাব set এ: প্রতিটা file এর জন্য পুরো
    // তালিকা ঘুরে নাম মেলালে caption বন্যায় rebuild
    // বর্গহারে ধীর হতো। চাবি (folder, name_key), file আর
    // recovered folder দুটোই এতে থাকে, trashed file থাকে না
    // (আগের নাম-সংঘর্ষের নিয়মই)।
    let mut live_names: BTreeSet<(FolderId, String)> = BTreeSet::new();
    let mut missing_budget = MAX_REBUILD_MISSING_TOTAL;
    for (file_id, mut captions) in by_file {
        // সবচেয়ে নতুন সম্পূর্ণ revision টাই জিতবে। নতুন
        // revision এর part অর্ধেক উঠে থাকলে (upload মাঝপথে
        // বন্ধ) আগের সম্পূর্ণ version ফেলে দেওয়া যাবে না (M5)।
        // কোনোটাই সম্পূর্ণ না হলে সবচেয়ে নতুনটাই, missing
        // চিহ্ন সহ।
        // Revision ধরে একবার সাজিয়ে group ভাগ করা হয়।
        // আগে প্রতিটা revision এর সম্পূর্ণতা যাচাই পুরো
        // caption তালিকা আবার ঘুরত: একই file এর অনেক
        // revision এর ভুয়া caption এলে rebuild বর্গহারে
        // আটকে যেত। এখন প্রতিটা caption একবারই যাচাই হয়।
        captions.sort_by_key(|(c, _)| (c.revision, c.part.index));
        let groups: Vec<&[(PartCaption, i64)]> = captions
            .chunk_by(|a, b| a.0.revision == b.0.revision)
            .collect();
        let complete = |group: &[(PartCaption, i64)]| -> bool {
            let Some((first, _)) = group.first() else {
                return false;
            };
            if first.part_count == 0 {
                return false;
            }
            let mut by_index: BTreeMap<u32, &PartMeta> = BTreeMap::new();
            let consistent = group.iter().all(|(c, _)| {
                same_caption_metadata(c, first)
                    && (c.part.index as usize) < first.part_count as usize
                    && match by_index.get(&c.part.index) {
                        // একই part আবার ওঠা সম্পূর্ণতাই, আলাদা
                        // part একই index দাবি করলে দ্বন্দ্ব।
                        Some(existing) => *existing == &c.part,
                        None => {
                            by_index.insert(c.part.index, &c.part);
                            true
                        }
                    }
            }) && by_index.len() == first.part_count as usize;
            if !consistent {
                return false;
            }
            // সব part থাকলেই সম্পূর্ণ নয়: manifest এর হিসাব
            // (মোট মাপ, chunk/part মাপ, প্রতিটা part এর গঠন)
            // মিলতে হবে, নইলে ভুল manifest দিয়ে download
            // চেষ্টা হতো আর snapshot ও নষ্ট হতো।
            Manifest {
                file_id,
                total_plaintext_len: first.total_plaintext_len,
                part_size: first.part_size,
                chunk_size: first.chunk_size,
                nonce_prefix: first.nonce_prefix,
                plaintext_blake3: first.plaintext_blake3,
                parts: by_index.values().map(|part| (*part).clone()).collect(),
            }
            .validate()
            .is_ok()
        };
        let newest = groups.last().map(|g| g[0].0.revision).unwrap_or(0);
        let newest_trashed = groups
            .last()
            .is_some_and(|g| g.iter().any(|(c, _)| c.trashed));
        let latest_revision = if newest_trashed {
            // নতুন revision trash অবস্থায় অসম্পূর্ণ হলেও
            // পুরনো জীবন্ত version ফিরবে না।
            newest
        } else {
            groups
                .iter()
                .rev()
                .find(|group| complete(group))
                .map(|group| group[0].0.revision)
                .unwrap_or(newest)
        };
        if newest > latest_revision {
            report.conflicts.push(format!(
                "file {}: newest revision is incomplete, kept the newest complete revision {}",
                short_hex(&file_id),
                latest_revision
            ));
        }
        let before = captions.len();
        captions.retain(|(c, _)| c.revision == latest_revision);
        report.stale_parts += before - captions.len();
        // সাজানোই আছে: revision এর ভিতরে part index ক্রমে।

        let first = captions[0].0.clone();
        // একই revision এর caption গুলোর মধ্যে মিল যাচাই।
        // অমিল থাকলে কোন manifest ঠিক জানা নেই: conflict
        // দেখানোই যথেষ্ট নয়, file অসম্পূর্ণ চিহ্নিত থাকবে
        // যাতে ভুল manifest দিয়ে download না হয়।
        let metadata_conflict = captions[1..]
            .iter()
            .any(|(caption, _)| !same_caption_metadata(caption, &first));
        if metadata_conflict {
            report.conflicts.push(format!(
                "file {}: captions of revision {} disagree",
                short_hex(&file_id),
                latest_revision
            ));
        }

        let mut parts: BTreeMap<u32, (PartMeta, i64)> = BTreeMap::new();
        let mut duplicate_conflict = false;
        let mut conflicted_indexes: BTreeSet<u32> = BTreeSet::new();
        for (caption, message_id) in &captions {
            match parts.get(&caption.part.index) {
                Some((existing, _)) if *existing != caption.part => {
                    duplicate_conflict = true;
                    conflicted_indexes.insert(caption.part.index);
                }
                // একই part আবার ওঠা থাকলে নতুন message টাই জীবন্ত
                // ধরা হয়, পুরনোটা মোছা থাকতে পারে।
                Some((_, existing_id)) if *message_id > *existing_id => {
                    parts.insert(caption.part.index, (caption.part.clone(), *message_id));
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

        // Manifest এর হিসাব যাচাই: পাওয়া প্রতিটা part এর গঠন
        // মাথার (মোট মাপ, part/chunk মাপ, part_count) হিসাবের
        // সাথে মিলতে হবে। না মিললে কোন হিসাব ঠিক জানা নেই,
        // metadata অমিলের মতোই সব part সন্দেহজনক।
        let manifest_conflict = parts.values().any(|(part, _)| {
            !part_geometry_ok(
                first.total_plaintext_len,
                first.part_size,
                first.chunk_size,
                first.part_count,
                part,
            )
        }) || geometry_head(
            first.total_plaintext_len,
            first.part_size,
            first.chunk_size,
            first.part_count,
        )
        .is_none();
        if manifest_conflict {
            report.conflicts.push(format!(
                "file {}: caption manifest does not add up, marked incomplete",
                short_hex(&file_id)
            ));
        }

        let present: BTreeSet<u32> = parts.keys().copied().collect();
        // দ্বন্দ্বে থাকা part ও missing হিসেবে চিহ্নিত, নইলে
        // is_complete() সত্য বলে ভুল file নামাতে যেত।
        // Metadata/manifest অমিলে সব part ই সন্দেহজনক, তাই
        // সব missing।
        let all_suspect = metadata_conflict || manifest_conflict;
        // তালিকা বানানোর আগেই মাপের হিসাব: part_count এর
        // দাবি দিয়েই বড় allocation হবে না, বাজেটের বাইরে
        // গেলে entry ই বসবে না (নিচে)।
        let missing_count = if all_suspect {
            first.part_count as usize
        } else {
            (first.part_count as usize).saturating_sub(present.len() - conflicted_indexes.len())
        };
        if missing_count > 0 || duplicate_conflict || all_suspect {
            report.incomplete_files.push(file_id);
        }

        // File id root বা আগেই ফেরা folder এর id হলে entry
        // বসালে snapshot এর id গঠন ভাঙত। Part channel এই
        // থাকে, conflict দেখিয়ে বাদ।
        if file_id == ROOT_FOLDER_ID || report.index.folders.contains_key(&file_id) {
            report.conflicts.push(format!(
                "file {}: file id collides with a folder id, skipped on rebuild",
                short_hex(&file_id)
            ));
            if !report.incomplete_files.contains(&file_id) {
                report.incomplete_files.push(file_id);
            }
            continue;
        }
        // Missing বাজেট পেরোলে entry বসানো হয় না: কাটা
        // missing তালিকা snapshot গঠন ভাঙত, আর পুরোটা
        // রাখলে ভুয়া caption এর দাবিতেই memory ভরত।
        // File incomplete চিহ্নিতই থাকে, part channel এ আছে।
        if missing_count > missing_budget {
            report.conflicts.push(format!(
                "file {}: missing part list too large, skipped on rebuild",
                short_hex(&file_id)
            ));
            continue;
        }
        missing_budget -= missing_count;
        let missing_parts: Vec<u32> = (0..first.part_count)
            .filter(|i| all_suspect || !present.contains(i) || conflicted_indexes.contains(i))
            .collect();
        debug_assert_eq!(missing_parts.len(), missing_count);

        // Folder id file এর নিজের বা অন্য file এর id হলে ওই
        // folder বানানো যাবে না, file root এ ফিরবে।
        let folder_id = if first.folder_id == file_id || all_file_ids.contains(&first.folder_id) {
            report.conflicts.push(format!(
                "file {}: folder id collides with a file id, recovered into root",
                short_hex(&file_id)
            ));
            ROOT_FOLDER_ID
        } else {
            first.folder_id
        };

        // অজানা folder এর জন্য অস্থায়ী folder, যাতে file হারিয়ে
        // না যায়। Journal থাকলে পরে আসল folder মিলে যাবে।
        if folder_id != ROOT_FOLDER_ID && !report.index.folders.contains_key(&folder_id) {
            // নাম root এ ফাঁকা দেখে: দুটো recovered folder এর
            // short_hex মিললে বা ওই নামে file থাকলে একই
            // নামে দুটো live জিনিস দাঁড়িয়ে snapshot নষ্ট হতো।
            let base = format!("Recovered folder {}", short_hex(&folder_id));
            let mut folder_name = base.clone();
            if live_names.contains(&(ROOT_FOLDER_ID, name_key(&folder_name))) {
                // প্রতিটা candidate আলাদা নাম, জীবন্ত নামের
                // সংখ্যার বেশি চেষ্টা লাগতেই পারে না।
                let limit = live_names.len() + 2;
                for attempt in 2..=limit + 2 {
                    let candidate = format!("{base} ({attempt})");
                    if !live_names.contains(&(ROOT_FOLDER_ID, name_key(&candidate))) {
                        folder_name = candidate;
                        break;
                    }
                }
                if live_names.contains(&(ROOT_FOLDER_ID, name_key(&folder_name))) {
                    folder_name = format!("{base} ({})", short_hex(&folder_id));
                }
            }
            live_names.insert((ROOT_FOLDER_ID, name_key(&folder_name)));
            report.index.folders.insert(
                folder_id,
                FolderEntry {
                    id: folder_id,
                    parent: Some(ROOT_FOLDER_ID),
                    name: folder_name,
                    revision: 0,
                    trashed: false,
                    trashed_unix: None,
                },
            );
        }

        let mut name = first
            .name
            .clone()
            .filter(|n| validate_name(n).is_ok())
            .unwrap_or_else(|| {
                if first.name.is_some() {
                    report.conflicts.push(format!(
                        "file {}: caption name is not a valid file name, renamed on rebuild",
                        short_hex(&file_id)
                    ));
                }
                format!("recovered-{}", short_hex(&file_id))
            });
        // একই folder এ একই নামে আরেকটা file/folder আগেই ফিরে
        // এলে দুটোই থাকবে, দ্বিতীয়টার নামে চিহ্ন বসবে, একটা
        // আরেকটাকে ঢেকে দেবে না। চিহ্ন বসানো নামটাও আবার
        // সংঘর্ষে পড়লে আবার চিহ্ন, যতক্ষণ না ফাঁকা নাম মেলে।
        let name_taken = |candidate: &str| live_names.contains(&(folder_id, name_key(candidate)));
        if name_taken(&name) {
            report.conflicts.push(format!(
                "file {}: name collides in its folder, renamed on rebuild",
                short_hex(&file_id)
            ));
            let base = name.clone();
            let mut attempt = 0u32;
            while name_taken(&name) || validate_name(&name).is_err() {
                attempt += 1;
                name = if attempt == 1 {
                    format!("{base} (recovered {})", short_hex(&file_id))
                } else {
                    format!("recovered-{}-{attempt}", short_hex(&file_id))
                };
            }
        }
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
        let entry_trashed = captions.iter().any(|(c, _)| c.trashed);
        if !entry_trashed {
            live_names.insert((folder_id, name_key(&name)));
        }
        report.index.files.insert(
            file_id,
            FileEntry {
                id: file_id,
                folder: folder_id,
                name,
                manifest,
                wrapped_file_key: first.wrapped_file_key.clone(),
                revision: latest_revision,
                trashed: entry_trashed,
                // Caption এর trash সময় backdate করা থাকলে
                // rebuild এর পরপরই purge eligible হতো।
                // Grace অন্তত rebuild থেকে আবার গোনা হয়:
                // আসল পুরনো trash এর purge দেরি হবে, আগে
                // মোছা হবে না।
                trashed_unix: if captions.iter().any(|(c, _)| c.trashed) {
                    Some(
                        captions
                            .iter()
                            .filter_map(|(c, _)| c.trashed_unix)
                            .max()
                            .unwrap_or(now_unix)
                            .clamp(
                                now_unix.saturating_sub(TRASH_GRACE_SECS).saturating_add(1),
                                now_unix,
                            ),
                    )
                } else {
                    None
                },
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
                ciphertext_len: 2040,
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
                total_plaintext_len: 2000 * part_count as u64,
                part_size: 2000,
                chunk_size: 1000,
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
            lamport: sequence,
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
        )
        .unwrap();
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
        )
        .unwrap();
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
        make_snapshot(&DriveIndex::new(), [8u8; 16], dmk, 1, [0u8; 32], 0, b"")
            .unwrap()
            .1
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
                    at_unix: 1_700_000_000,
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
            .purge_candidates(1_700_000_000 + TRASH_GRACE_SECS - 1)
            .is_empty());
        assert_eq!(
            index.purge_candidates(1_700_000_000 + TRASH_GRACE_SECS),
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
            .purge_candidates(1_700_000_000 + TRASH_GRACE_SECS * 2)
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
        // 6 নম্বর record দেখা হয়েছে (conflict), তাই ফাঁক
        // 7 থেকে, 6 থেকে নয়।
        assert!(report.conflicts.is_empty());
        assert!(matches!(
            report.gaps[0].kind,
            ConflictKind::SequenceGap {
                expected: 7,
                got: 9
            }
        ));
        assert_eq!(index.folders[&folder.id].name, "Pictures");
        // পরের record এ একই ফাঁকের সতর্কতা আবার নয়, যদিও
        // watermark conflict এর কারণে আটকে আছে।
        let report = index.replay_journal(vec![envelope(
            10,
            JournalRecord::FolderRenamed {
                id: folder.id,
                name: "Photos 2026".to_string(),
                base_revision: 2,
            },
        )]);
        assert_eq!(report.applied, 1);
        assert!(report.conflicts.is_empty(), "{:?}", report.conflicts);
        // Gap সহ record conflict এ বাতিল হলেও ফাঁকের সতর্কতা
        // হারাবে না, applied ও গোনা হবে না।
        let report = index.replay_journal(vec![envelope(
            13,
            JournalRecord::FolderRenamed {
                id: folder.id,
                name: "Stolen".to_string(),
                base_revision: 99,
            },
        )]);
        assert_eq!(report.applied, 0);
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.gaps.len(), 1);
        assert!(matches!(
            report.gaps[0].kind,
            ConflictKind::SequenceGap {
                expected: 11,
                got: 13
            }
        ));
        assert!(matches!(
            report.conflicts[0].kind,
            ConflictKind::RevisionMismatch { .. }
        ));
        assert_eq!(index.folders[&folder.id].name, "Photos 2026");
    }

    #[test]
    fn journal_same_counter_two_devices_both_apply() {
        // H1: দুই device একই counter ব্যবহার করলে দুটো record
        // ই প্রয়োগ হবে, revoke সহ কোনোটা হারাবে না।
        let mut index = DriveIndex::new();
        let folder_a = test_folder(2, "FromA");
        let folder_b = test_folder(3, "FromB");
        let mut env_a = envelope(
            1,
            JournalRecord::FolderCreated {
                entry: folder_a.clone(),
            },
        );
        env_a.device_id = [10u8; 16];
        env_a.timestamp_unix = 100;
        let mut env_b = envelope(
            1,
            JournalRecord::FolderCreated {
                entry: folder_b.clone(),
            },
        );
        env_b.device_id = [11u8; 16];
        env_b.timestamp_unix = 100;
        // Revoke record ও একই counter এ অন্য device থেকে।
        let mut revoke = envelope(
            1,
            JournalRecord::DeviceChanged {
                id: [10u8; 16],
                state_code: 1,
                read_only: false,
                upload_limit_bytes_per_sec: None,
                download_limit_bytes_per_sec: None,
                monthly_limit_bytes: None,
                at_unix: 1_700_000_000,
            },
        );
        revoke.device_id = [12u8; 16];
        revoke.timestamp_unix = 101;
        let report = index.replay_journal(vec![env_b, revoke, env_a.clone(), env_a]);
        assert_eq!(report.applied, 3, "{:?}", report.conflicts);
        assert!(report.conflicts.is_empty(), "{:?}", report.conflicts);
        assert!(index.folders.contains_key(&folder_a.id));
        assert!(index.folders.contains_key(&folder_b.id));
        assert!(index.journal_applied(&[10u8; 16], 1));
        assert!(index.journal_applied(&[12u8; 16], 1));
        assert_eq!(index.next_journal_counter(&[10u8; 16]), 2);
        assert_eq!(index.next_journal_counter(&[99u8; 16]), 1);

        // একই পরিচয়ে আলাদা record: conflict দেখা যাবে,
        // দ্বিতীয়টা চুপচাপ প্রয়োগ হবে না।
        let mut clash = envelope(
            1,
            JournalRecord::FolderCreated {
                entry: test_folder(4, "Clash"),
            },
        );
        clash.device_id = [10u8; 16];
        clash.timestamp_unix = 102;
        let report = index.replay_journal(vec![clash]);
        assert_eq!(report.applied, 0);
        assert!(matches!(
            report.conflicts[0].kind,
            ConflictKind::DuplicateSequence
        ));
        assert_eq!(report.conflicts[0].device_id, [10u8; 16]);
    }

    #[test]
    fn snapshot_v3_keeps_per_device_journal_state() {
        let dmk = MasterKey::generate();
        let mut index = DriveIndex::new();
        index.journal_mark_applied(&[10u8; 16], 1);
        index.journal_mark_applied(&[10u8; 16], 3);
        index.journal_mark_applied(&[11u8; 16], 1);
        index.journal_mark_seen(&[11u8; 16], 5);
        let (meta, blob) =
            make_snapshot(&index, [8u8; 16], &dmk, 1, [0u8; 32], 0, b"desc").unwrap();
        // Checkpoint নেই বলে v5: পুরনো build ও পড়তে পারে।
        assert_eq!(meta.version, 5);
        assert_eq!(snapshot_header_peek(&blob), Some((5, [8u8; 16], 1)));
        let snap = read_snapshot(&blob, &dmk, None).unwrap();
        assert_eq!(snap.index, index);
        assert_eq!(extract_snapshot_descriptor(&blob).unwrap().1, b"desc");
        assert!(snap.index.journal_applied(&[10u8; 16], 1));
        assert!(!snap.index.journal_applied(&[10u8; 16], 2));
        assert_eq!(snap.index.next_journal_counter(&[11u8; 16]), 6);
        assert!(snap.checkpoint.is_empty());
    }

    #[test]
    fn snapshot_checkpoint_round_trips_and_oversize_is_dropped() {
        let dmk = MasterKey::generate();
        let index = DriveIndex::new();
        let (_meta, blob) = make_snapshot_with_checkpoint(
            &index,
            [8u8; 16],
            &dmk,
            1,
            [0u8; 32],
            0,
            b"desc",
            b"checkpoint-bytes",
        )
        .unwrap();
        let snap = read_snapshot(&blob, &dmk, None).unwrap();
        assert_eq!(snap.checkpoint, b"checkpoint-bytes");
        // Checkpoint থাকলেই v6, peek ও সেটাই বলে।
        assert_eq!(snap.meta.version, 6);
        assert_eq!(snapshot_header_peek(&blob), Some((6, [8u8; 16], 1)));
        // Cap এর বড় checkpoint বাদ পড়ে, snapshot তবু পড়া যায়।
        let big = vec![7u8; MAX_CHECKPOINT_BYTES + 1];
        let (_meta, blob) =
            make_snapshot_with_checkpoint(&index, [8u8; 16], &dmk, 1, [0u8; 32], 0, b"desc", &big)
                .unwrap();
        assert!(read_snapshot(&blob, &dmk, None)
            .unwrap()
            .checkpoint
            .is_empty());
    }

    #[test]
    fn rebuild_prefers_newest_complete_revision() {
        // M5: নতুন revision অর্ধেক উঠে থাকলে আগের সম্পূর্ণ
        // version টাই ফিরবে।
        let dmk = MasterKey::generate();
        let mut old = test_file(1, ROOT_FOLDER_ID, "a.jpg", 2);
        old.revision = 1;
        let mut new = test_file(1, ROOT_FOLDER_ID, "a.jpg", 2);
        new.revision = 2;
        new.manifest.plaintext_blake3 = [9u8; 32];
        let mut scanned = Vec::new();
        for part in &old.manifest.parts {
            scanned.push(ScannedCaption {
                text: make_caption(&dmk, &PartCaption::from_entry([8u8; 16], &old, part)).unwrap(),
                message_id: 100 + part.index as i64,
            });
        }
        // নতুন revision এর শুধু প্রথম part উঠেছে।
        scanned.push(ScannedCaption {
            text: make_caption(
                &dmk,
                &PartCaption::from_entry([8u8; 16], &new, &new.manifest.parts[0]),
            )
            .unwrap(),
            message_id: 200,
        });
        let report = rebuild_from_captions(&dmk, &[8u8; 16], &scanned, 1_700_000_000);
        let rebuilt = &report.index.files[&old.id];
        assert_eq!(rebuilt.revision, 1);
        assert!(rebuilt.is_complete());
        assert!(report.incomplete_files.is_empty());
        assert_eq!(report.conflicts.len(), 1);
    }

    #[test]
    fn rebuild_caption_metadata_disagreement_is_incomplete() {
        // একই revision এর caption এ chunk_size অমিল: conflict
        // surface হবে আর file complete বলে ঢুকবে না।
        let dmk = MasterKey::generate();
        let file = test_file(1, ROOT_FOLDER_ID, "a.jpg", 2);
        let mut scanned = Vec::new();
        for part in &file.manifest.parts {
            let mut caption = PartCaption::from_entry([8u8; 16], &file, part);
            if part.index == 1 {
                caption.chunk_size += 1;
                caption.nonce_prefix = [3u8; 16];
            }
            scanned.push(ScannedCaption {
                text: make_caption(&dmk, &caption).unwrap(),
                message_id: 100 + part.index as i64,
            });
        }
        let report = rebuild_from_captions(&dmk, &[8u8; 16], &scanned, 1_700_000_000);
        assert_eq!(report.conflicts.len(), 1, "{:?}", report.conflicts);
        assert_eq!(report.incomplete_files, vec![file.id]);
        let rebuilt = &report.index.files[&file.id];
        assert!(!rebuilt.is_complete());
        assert_eq!(rebuilt.missing_parts, vec![0, 1]);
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
        let blob = seal_journal_batch(&dmk, &[8u8; 16], &records).unwrap();
        assert_eq!(
            open_journal_batch(&dmk, &[8u8; 16], &blob).unwrap(),
            records
        );
        assert!(open_journal_batch(&MasterKey::generate(), &[8u8; 16], &blob).is_err());
        assert!(open_journal_batch(&dmk, &[8u8; 16], b"not a journal").is_err());
        // অন্য drive এ একই DMK দিয়েও খুলবে না।
        assert!(open_journal_batch(&dmk, &[9u8; 16], &blob).is_err());
    }

    #[test]
    fn placeholder_purge_tombstone_and_folder_trash_guard() {
        let mut index = DriveIndex::new();
        let missing_folder = [42u8; 16];
        let file = test_file(1, missing_folder, "a.jpg", 1);
        // Folder record হারানো file placeholder এ ফেরে।
        let report = index.replay_journal(vec![envelope(
            1,
            JournalRecord::FileAdded {
                entry: Box::new(file.clone()),
            },
        )]);
        assert_eq!(report.applied, 1, "{:?}", report.conflicts);
        assert_eq!(index.folders[&missing_folder].revision, 0);
        // Placeholder trash/rename আসল record আটকাত বলে বাতিল।
        let report = index.replay_journal(vec![envelope(
            2,
            JournalRecord::FolderTrashed {
                id: missing_folder,
                at_unix: 1_700_000_000,
                base_revision: 0,
            },
        )]);
        assert_eq!(report.applied, 0);
        // জীবন্ত সন্তানসহ আসল folder ও trash নয়।
        let folder = test_folder(2, "Photos");
        let child = test_file(3, folder.id, "b.jpg", 1);
        index.replay_journal(vec![
            envelope(
                3,
                JournalRecord::FolderCreated {
                    entry: folder.clone(),
                },
            ),
            envelope(
                4,
                JournalRecord::FileAdded {
                    entry: Box::new(child),
                },
            ),
        ]);
        let report = index.replay_journal(vec![envelope(
            5,
            JournalRecord::FolderTrashed {
                id: folder.id,
                at_unix: 1_700_000_000,
                base_revision: 1,
            },
        )]);
        assert_eq!(report.applied, 0);
        assert!(!index.folders[&folder.id].trashed);
        // Purge tombstone: stale FileAdded ফিরবে না, snapshot
        // roundtrip এর পরও নয়।
        let mut trashed = file.clone();
        trashed.trashed = true;
        trashed.trashed_unix = Some(1_700_000_000 - TRASH_GRACE_SECS - 1);
        trashed.revision = 2;
        index.files.insert(trashed.id, trashed);
        index.replay_journal(vec![
            envelope(
                6,
                JournalRecord::FilePurgeStarted {
                    id: file.id,
                    base_revision: 2,
                },
            ),
            envelope(
                7,
                JournalRecord::FilePurged {
                    id: file.id,
                    base_revision: 2,
                },
            ),
        ]);
        assert!(index.purged.contains(&file.id));
        let report = index.replay_journal(vec![envelope(
            8,
            JournalRecord::FileAdded {
                entry: Box::new(file.clone()),
            },
        )]);
        assert_eq!(report.applied, 0);
        assert!(!index.files.contains_key(&file.id));
        let dmk = MasterKey::generate();
        let (_meta, blob) = make_snapshot(&index, [8u8; 16], &dmk, 1, [0u8; 32], 0, b"").unwrap();
        let snap = read_snapshot(&blob, &dmk, None).unwrap();
        assert!(snap.index.purged.contains(&file.id));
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

        let report = rebuild_from_captions(&dmk, &[8u8; 16], &scanned, 1_700_000_000);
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
    fn caption_temp_folder_replaced_by_journal_record() {
        // Caption rebuild এর অস্থায়ী folder (revision 0, root এ)
        // journal এর আসল record এলে নাম/parent/revision আসলটা
        // হবে, তারপর rename ও revision মিলে চলবে।
        let dmk = MasterKey::generate();
        let parent = test_folder(3, "Photos");
        let mut child = test_folder(2, "2026");
        child.parent = Some(parent.id);
        let file = test_file(1, child.id, "a.jpg", 1);
        let scanned: Vec<ScannedCaption> = file
            .manifest
            .parts
            .iter()
            .map(|part| ScannedCaption {
                text: make_caption(&dmk, &PartCaption::from_entry([8u8; 16], &file, part)).unwrap(),
                message_id: 100 + part.index as i64,
            })
            .collect();
        let mut index = rebuild_from_captions(&dmk, &[8u8; 16], &scanned, 1_700_000_000).index;
        assert_eq!(index.folders[&child.id].revision, 0);
        let report = index.replay_journal(vec![
            envelope(
                1,
                JournalRecord::FolderCreated {
                    entry: parent.clone(),
                },
            ),
            envelope(
                2,
                JournalRecord::FolderCreated {
                    entry: child.clone(),
                },
            ),
            envelope(
                3,
                JournalRecord::FolderRenamed {
                    id: child.id,
                    name: "2027".into(),
                    base_revision: 1,
                },
            ),
        ]);
        assert!(report.conflicts.is_empty(), "{:?}", report.conflicts);
        assert_eq!(index.folders[&child.id].name, "2027");
        assert_eq!(index.folders[&child.id].parent, Some(parent.id));
        assert_eq!(index.folders[&child.id].revision, 2);
    }

    #[test]
    fn folder_created_placeholder_replacement_cannot_cycle() {
        let mut index = DriveIndex::new();
        let mut child = test_folder(2, "Child");
        child.parent = Some([99; 16]);
        index
            .apply_journal(&envelope(1, JournalRecord::FolderCreated { entry: child }))
            .unwrap();
        let mut parent = test_folder(99, "Parent");
        parent.parent = Some([2; 16]);
        let err = index
            .apply_journal(&envelope(2, JournalRecord::FolderCreated { entry: parent }))
            .unwrap_err();
        assert_eq!(err.kind, ConflictKind::InvalidMove);
        assert_eq!(index.folders[&[99; 16]].revision, 0);
        assert_eq!(index.folders[&[99; 16]].parent, Some(ROOT_FOLDER_ID));
        assert_eq!(index.folders[&[2; 16]].parent, Some([99; 16]));
    }

    #[test]
    fn snapshot_fork_same_sequence_prefers_chain_linked() {
        let dmk = MasterKey::generate();
        let index = DriveIndex::new();
        let (meta1, blob1) =
            make_snapshot(&index, [8u8; 16], &dmk, 1, [0u8; 32], 100, b"d").unwrap();
        let (meta2, blob2) =
            make_snapshot(&index, [8u8; 16], &dmk, 2, meta1.hash, 200, b"d").unwrap();
        // একই sequence 2, কিন্তু previous_hash অজানা fork।
        let (_fork_meta, fork) =
            make_snapshot(&index, [8u8; 16], &dmk, 2, [9u8; 32], 300, b"d").unwrap();
        let chosen = choose_latest_valid_snapshot(&[blob1, fork, blob2], &dmk).unwrap();
        assert_eq!(chosen.meta.hash, meta2.hash);
    }

    #[test]
    fn snapshot_then_journal_replay_restores_latest_state() {
        // শূন্য PC র পথ: snapshot বসানো, তারপরের journal replay।
        let dmk = MasterKey::generate();
        let mut index = DriveIndex::new();
        let folder = test_folder(2, "Photos");
        index.folders.insert(folder.id, folder.clone());
        index.last_journal_sequence = 10;
        index.journal_watermarks.insert([5u8; 16], 10);
        index.journal_seen.insert([5u8; 16], 10);
        let (_meta, blob) =
            make_snapshot(&index, [8u8; 16], &dmk, 1, [0u8; 32], 0, b"descriptor").unwrap();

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
                    at_unix: 1_700_000_000,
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
    fn name_validation_windows_rules() {
        assert!(validate_name("report (final).docx").is_ok());
        assert!(validate_name("রিপোর্ট.pdf").is_ok());
        for bad in [
            "", " a.txt", "a.txt ", "a.txt.", ".", "..", "a/b.txt", "a\\b.txt", "a:b.txt", "CON",
            "con.txt", "CON .txt", "aux .log", "COM1.log", "LPT9", "a<b>.txt",
        ] {
            assert!(validate_name(bad).is_err(), "{bad:?} চলবে না");
        }
        assert!(validate_name(&"x".repeat(256)).is_err());
        assert!(names_collide("Note.TXT", "note.txt"));
        // NFC বনাম NFD: চোখে একই নাম, normalization আলাদা।
        assert!(names_collide("caf\u{e9}.txt", "cafe\u{301}.txt"));
        assert!(names_collide("CAF\u{c9}.txt", "cafe\u{301}.txt"));
        assert!(!names_collide("caf\u{e9}.txt", "cafe.txt"));
        assert!(names_collide("straße.txt", "STRASSE.txt"));
        assert!(names_collide("Σ.txt", "ς.txt"));
        assert!(!names_collide("\u{fb01}.txt", "fi.txt"));
        assert!(names_collide("ẞ.txt", "ß.txt"));
        assert!(names_collide("ẞ.txt", "SS.txt"));
        assert!(!names_collide("\u{fb05}.txt", "st.txt"));
        assert!(!names_collide("\u{fb06}.txt", "st.txt"));
    }

    #[test]
    fn journal_rejects_zero_sequence_and_bad_records() {
        let mut index = DriveIndex::new();
        let zero = envelope(
            0,
            JournalRecord::FolderCreated {
                entry: test_folder(5, "Docs"),
            },
        );
        assert_eq!(
            index.apply_journal(&zero).unwrap_err().kind,
            ConflictKind::InvalidRecord
        );
        // Parent এর record হারিয়ে থাকলে অস্থায়ী parent বসে,
        // child হারায় না; আসল parent record এলে বদলে যাবে।
        let mut orphan = test_folder(6, "Orphan");
        orphan.parent = Some([99; 16]);
        let env = envelope(1, JournalRecord::FolderCreated { entry: orphan });
        index.apply_journal(&env).unwrap();
        assert_eq!(index.folders[&[99; 16]].revision, 0);
        assert_eq!(index.folders[&[6; 16]].parent, Some([99; 16]));
        // Root rename/trash যাবে না।
        let env = envelope(
            2,
            JournalRecord::FolderRenamed {
                id: ROOT_FOLDER_ID,
                name: "Root".into(),
                base_revision: 0,
            },
        );
        assert!(index.apply_journal(&env).is_err());
        // একই folder এ case মিলিয়ে duplicate নাম যাবে না।
        let env = envelope(
            2,
            JournalRecord::FolderCreated {
                entry: test_folder(5, "Docs"),
            },
        );
        index.apply_journal(&env).unwrap();
        let env = envelope(
            3,
            JournalRecord::FolderCreated {
                entry: test_folder(7, "docs"),
            },
        );
        assert_eq!(
            index.apply_journal(&env).unwrap_err().kind,
            ConflictKind::InvalidRecord
        );
    }

    #[test]
    fn journal_restore_collision_and_live_purge_rejected() {
        let mut index = DriveIndex::new();
        let old = test_file(1, ROOT_FOLDER_ID, "note.txt", 1);
        let folder = test_folder(2, "TrashBin");
        let records = vec![
            envelope(
                1,
                JournalRecord::FileAdded {
                    entry: Box::new(old.clone()),
                },
            ),
            envelope(
                2,
                JournalRecord::FileTrashed {
                    id: old.id,
                    at_unix: 1_700_000_000,
                    base_revision: 1,
                },
            ),
            envelope(
                3,
                JournalRecord::FileAdded {
                    entry: Box::new(test_file(3, ROOT_FOLDER_ID, "NOTE.txt", 1)),
                },
            ),
            envelope(
                4,
                JournalRecord::FolderCreated {
                    entry: folder.clone(),
                },
            ),
            envelope(
                5,
                JournalRecord::FolderTrashed {
                    id: folder.id,
                    at_unix: 1_700_000_000,
                    base_revision: 1,
                },
            ),
        ];
        assert_eq!(index.replay_journal(records).applied, 5);
        // একই নামে জীবন্ত file থাকায় restore নয়, দুটো এক নামে নয়।
        let env = envelope(
            6,
            JournalRecord::FileRestored {
                id: old.id,
                base_revision: 2,
            },
        );
        assert_eq!(
            index.apply_journal(&env).unwrap_err().kind,
            ConflictKind::InvalidRecord
        );
        assert!(index.files[&old.id].trashed);
        // Trash folder এ move নয়।
        let env = envelope(
            6,
            JournalRecord::FileMoved {
                id: [3; 16],
                folder: folder.id,
                base_revision: 1,
            },
        );
        assert!(index.apply_journal(&env).is_err());
        // জীবন্ত file purge নয়, tombstone লাগবে।
        let env = envelope(
            6,
            JournalRecord::FilePurged {
                id: [3; 16],
                base_revision: 1,
            },
        );
        assert_eq!(
            index.apply_journal(&env).unwrap_err().kind,
            ConflictKind::InvalidRecord
        );
        assert!(index.files.contains_key(&[3; 16]));
        // আবার trash করে grace period বাড়ানো নয়।
        let env = envelope(
            6,
            JournalRecord::FileTrashed {
                id: old.id,
                at_unix: 1_700_000_000,
                base_revision: 2,
            },
        );
        assert!(index.apply_journal(&env).is_err());
        assert_eq!(index.files[&old.id].trashed_unix, Some(1_700_000_000));
    }

    #[test]
    fn snapshot_header_tampering_is_detected() {
        let dmk = MasterKey::generate();
        let (_meta, blob) =
            make_snapshot(&DriveIndex::new(), [8; 16], &dmk, 7, [0; 32], 100, b"d").unwrap();
        assert_eq!(read_snapshot(&blob, &dmk, None).unwrap().meta.version, 5);
        // Header এর sequence বদলে trailer hash আবার হিসাব করে
        // বসালেও AEAD AAD মিলবে না।
        let mut forged = blob.clone();
        let body_len = forged.len() - 32;
        // sequence varint magic(8)+version(1)+drive_id(16) এর পর।
        forged[25] = 99;
        let hash = *blake3::hash(&forged[..body_len]).as_bytes();
        forged[body_len..].copy_from_slice(&hash);
        assert!(read_snapshot(&forged, &dmk, None).is_err());
        // অন্য drive এর snapshot বাছা হবে না।
        assert!(choose_latest_valid_snapshot_for(
            std::slice::from_ref(&blob),
            &dmk,
            Some(&[9; 16])
        )
        .is_none());
        assert!(choose_latest_valid_snapshot_for(&[blob], &dmk, Some(&[8; 16])).is_some());
    }

    #[test]
    fn rebuild_rejects_bad_message_ids_and_bad_manifest() {
        let dmk = MasterKey::generate();
        let file = test_file(1, ROOT_FOLDER_ID, "a.jpg", 2);
        let caption = |part: &PartMeta| {
            make_caption(&dmk, &PartCaption::from_entry([8u8; 16], &file, part)).unwrap()
        };
        // বৈধ নয় এমন message id: part টা বাদ, file অসম্পূর্ণ।
        let scanned = vec![
            ScannedCaption {
                text: caption(&file.manifest.parts[0]),
                message_id: 0,
            },
            ScannedCaption {
                text: caption(&file.manifest.parts[1]),
                message_id: i64::from(i32::MAX) + 1,
            },
        ];
        let report = rebuild_from_captions(&dmk, &[8u8; 16], &scanned, 1_700_000_000);
        assert_eq!(report.skipped_captions, 2);
        assert!(report.index.files.is_empty());

        // অন্য drive এর caption এই drive এ ঢুকবে না।
        let scanned = vec![ScannedCaption {
            text: caption(&file.manifest.parts[0]),
            message_id: 100,
        }];
        let report = rebuild_from_captions(&dmk, &[9u8; 16], &scanned, 1_700_000_000);
        assert_eq!(report.skipped_captions, 1);
        assert!(report.index.files.is_empty());

        // একই message id দুই আলাদা caption দাবি করলে দুটোই বাদ।
        let scanned = vec![
            ScannedCaption {
                text: caption(&file.manifest.parts[0]),
                message_id: 100,
            },
            ScannedCaption {
                text: caption(&file.manifest.parts[1]),
                message_id: 100,
            },
        ];
        let report = rebuild_from_captions(&dmk, &[8u8; 16], &scanned, 1_700_000_000);
        assert_eq!(report.skipped_captions, 2);
        assert!(report.index.files.is_empty());
        assert_eq!(report.conflicts.len(), 1);

        // সব part আছে কিন্তু manifest এর হিসাব মেলে না
        // (ciphertext_len ভুল): সম্পূর্ণ নয়, সব part missing।
        let mut bad = file.clone();
        bad.manifest.parts[0].ciphertext_len += 1;
        let scanned: Vec<ScannedCaption> = bad
            .manifest
            .parts
            .iter()
            .map(|part| ScannedCaption {
                text: make_caption(&dmk, &PartCaption::from_entry([8u8; 16], &bad, part)).unwrap(),
                message_id: 100 + i64::from(part.index),
            })
            .collect();
        let report = rebuild_from_captions(&dmk, &[8u8; 16], &scanned, 1_700_000_000);
        let rebuilt = &report.index.files[&file.id];
        assert!(!rebuilt.is_complete());
        assert_eq!(rebuilt.missing_parts, vec![0, 1]);
        assert_eq!(report.incomplete_files, vec![file.id]);
        // সন্দেহজনক part missing চিহ্নিত entry snapshot এ
        // লিখে আবার পড়া যাবে, পুরো snapshot নষ্ট হবে না।
        let (_meta, blob) =
            make_snapshot(&report.index, [8u8; 16], &dmk, 1, [0u8; 32], 0, b"d").unwrap();
        let snap = read_snapshot(&blob, &dmk, None).unwrap();
        assert_eq!(snap.index, report.index);
    }

    #[test]
    fn incomplete_file_survives_snapshot_roundtrip() {
        // মাঝের part হারানো file snapshot এ গেলেও snapshot
        // পড়া যাবে, একটা অসম্পূর্ণ file পুরোটা নষ্ট করবে না।
        let dmk = MasterKey::generate();
        let mut file = test_file(1, ROOT_FOLDER_ID, "a.jpg", 3);
        file.manifest.parts.retain(|part| part.index != 1);
        file.part_addresses.retain(|(index, _)| *index != 1);
        file.missing_parts = vec![1];
        let mut index = DriveIndex::new();
        index.files.insert(file.id, file);
        let (_meta, blob) = make_snapshot(&index, [8u8; 16], &dmk, 1, [0u8; 32], 0, b"d").unwrap();
        let snap = read_snapshot(&blob, &dmk, None).unwrap();
        assert_eq!(snap.index, index);
        assert!(!snap.index.files[&[1u8; 16]].is_complete());
    }

    #[test]
    fn journal_rejects_inconsistent_entries() {
        let mut index = DriveIndex::new();
        // Trashed অথচ সময় নেই: purge কখনো হতো না।
        let mut entry = test_file(1, ROOT_FOLDER_ID, "a.jpg", 1);
        entry.trashed = true;
        entry.trashed_unix = None;
        let env = envelope(
            1,
            JournalRecord::FileAdded {
                entry: Box::new(entry),
            },
        );
        assert_eq!(
            index.apply_journal(&env).unwrap_err().kind,
            ConflictKind::InvalidRecord
        );
        // একই message id দুই part এ।
        let mut entry = test_file(1, ROOT_FOLDER_ID, "a.jpg", 2);
        entry.part_addresses[1].1 = entry.part_addresses[0].1;
        let env = envelope(
            1,
            JournalRecord::FileAdded {
                entry: Box::new(entry),
            },
        );
        assert_eq!(
            index.apply_journal(&env).unwrap_err().kind,
            ConflictKind::InvalidRecord
        );
        // Missing তালিকায় ভুয়া index।
        let mut entry = test_file(1, ROOT_FOLDER_ID, "a.jpg", 1);
        entry.missing_parts = vec![7];
        let env = envelope(
            1,
            JournalRecord::FileAdded {
                entry: Box::new(entry),
            },
        );
        assert_eq!(
            index.apply_journal(&env).unwrap_err().kind,
            ConflictKind::InvalidRecord
        );
        assert!(index.files.is_empty());
    }

    #[test]
    fn snapshot_v1_header_is_not_trusted() {
        // হাতে বানানো version 1 blob: payload ঠিকঠাক encrypt
        // করা, কিন্তু header বাঁধা নয় বলে পড়া হবে না।
        // Descriptor anchor হিসেবে তবু বের করা যাবে।
        let dmk = MasterKey::generate();
        let index = DriveIndex::new();
        let mut plain = Writer::new();
        plain.varint(index.folders.len() as u64);
        for folder in index.folders.values() {
            write_folder(&mut plain, folder);
        }
        plain.varint(0);
        let (nonce, ct) = seal_with_master_key(&dmk, SNAPSHOT_AAD, &plain.0).unwrap();
        let mut blob = Writer::new();
        blob.fixed(SNAPSHOT_MAGIC);
        blob.u8(1);
        blob.fixed(&[8u8; 16]);
        blob.varint(99);
        blob.varint(u64::MAX);
        blob.i64(0);
        blob.fixed(&[0u8; 32]);
        blob.bytes(b"descriptor-bytes");
        blob.fixed(&nonce);
        blob.bytes(&ct);
        let hash = *blake3::hash(&blob.0).as_bytes();
        blob.fixed(&hash);
        assert!(read_snapshot(&blob.0, &dmk, None).is_err());
        assert!(choose_latest_valid_snapshot(&[blob.0.clone()], &dmk).is_none());
        assert_eq!(
            extract_snapshot_descriptor(&blob.0).unwrap().1,
            b"descriptor-bytes"
        );
    }

    #[test]
    fn file_added_replay_is_idempotent_after_later_changes() {
        let mut index = DriveIndex::new();
        let folder = test_folder(2, "Photos");
        let file = test_file(1, folder.id, "a.jpg", 1);
        let report = index.replay_journal(vec![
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
                    at_unix: 1_700_000_000,
                    base_revision: 2,
                },
            ),
            envelope(
                5,
                JournalRecord::FolderTrashed {
                    id: folder.id,
                    at_unix: 1_700_000_000,
                    base_revision: 1,
                },
            ),
        ]);
        assert_eq!(report.applied, 5, "{:?}", report.conflicts);
        // একই addition নতুন counter এ আবার: file rename/trash
        // হয়েছে, folder ও trash, তবু conflict নয় আর বর্তমান
        // অবস্থা বদলায় না।
        let report = index.replay_journal(vec![envelope(
            6,
            JournalRecord::FileAdded {
                entry: Box::new(file.clone()),
            },
        )]);
        assert_eq!(report.applied, 1, "{:?}", report.conflicts);
        assert!(report.conflicts.is_empty());
        let stored = &index.files[&file.id];
        assert_eq!(stored.name, "b.jpg");
        assert!(stored.trashed);
        assert_eq!(stored.revision, 3);
        // একই id তে আলাদা manifest মানেই আলাদা file, conflict।
        let mut other = file.clone();
        other.manifest.plaintext_blake3 = [42u8; 32];
        let report = index.replay_journal(vec![envelope(
            7,
            JournalRecord::FileAdded {
                entry: Box::new(other),
            },
        )]);
        assert_eq!(report.applied, 0);
        assert_eq!(report.conflicts[0].kind, ConflictKind::DuplicateId);
    }

    #[test]
    fn file_updated_cannot_resurrect_purging_file() {
        let mut index = DriveIndex::new();
        let file = test_file(1, ROOT_FOLDER_ID, "a.jpg", 1);
        let report = index.replay_journal(vec![
            envelope(
                1,
                JournalRecord::FileAdded {
                    entry: Box::new(file.clone()),
                },
            ),
            envelope(
                2,
                JournalRecord::FileTrashed {
                    id: file.id,
                    at_unix: 1_700_000_000,
                    base_revision: 1,
                },
            ),
            JournalEnvelope {
                timestamp_unix: 1_700_000_000 + TRASH_GRACE_SECS,
                ..envelope(
                    3,
                    JournalRecord::FilePurgeStarted {
                        id: file.id,
                        base_revision: 2,
                    },
                )
            },
        ]);
        assert_eq!(report.applied, 3, "{:?}", report.conflicts);
        assert!(index.purging.contains(&file.id));
        // Purge চলমান file এর নতুন live version: বাতিল, entry
        // trashed ই থাকে, purging চিহ্নও থাকে।
        let mut updated = file.clone();
        updated.revision = 3;
        let report = index.replay_journal(vec![envelope(
            4,
            JournalRecord::FileUpdated {
                entry: Box::new(updated),
                base_revision: 2,
            },
        )]);
        assert_eq!(report.applied, 0);
        assert_eq!(report.conflicts[0].kind, ConflictKind::InvalidRecord);
        assert!(index.files[&file.id].trashed);
        assert!(index.purging.contains(&file.id));
    }

    #[test]
    fn rebuild_trashed_file_gets_trash_time_and_recovered_names_do_not_collide() {
        let dmk = MasterKey::generate();
        // দুটো folder id র প্রথম 4 byte এক, recovered নামের
        // short_hex একই হবে; তবু দুটো live folder এক নামে
        // দাঁড়াবে না।
        let folder_a: FolderId = [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let folder_b: FolderId = [1, 2, 3, 4, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut trashed = test_file(1, folder_a, "old.jpg", 1);
        trashed.trashed = true;
        trashed.trashed_unix = Some(1234);
        let live = test_file(2, folder_b, "new.jpg", 1);
        let scanned = vec![
            ScannedCaption {
                text: make_caption(
                    &dmk,
                    &PartCaption::from_entry([8u8; 16], &trashed, &trashed.manifest.parts[0]),
                )
                .unwrap(),
                message_id: 100,
            },
            ScannedCaption {
                text: make_caption(
                    &dmk,
                    &PartCaption::from_entry([8u8; 16], &live, &live.manifest.parts[0]),
                )
                .unwrap(),
                message_id: 101,
            },
        ];
        let report = rebuild_from_captions(&dmk, &[8u8; 16], &scanned, 1_700_000_000);
        // Caption এর পুরনো trash সময় backdate হতে পারে বলে
        // grace rebuild থেকে আবার গোনা হয়।
        let rebuilt = &report.index.files[&trashed.id];
        assert!(rebuilt.trashed);
        assert_eq!(
            rebuilt.trashed_unix,
            Some(1_700_000_000 - TRASH_GRACE_SECS + 1)
        );
        assert!(report.index.purge_candidates(1_700_000_000).is_empty());
        assert_eq!(
            report.index.purge_candidates(1_700_000_000 + 1),
            vec![trashed.id]
        );
        let name_a = &report.index.folders[&folder_a].name;
        let name_b = &report.index.folders[&folder_b].name;
        assert_ne!(name_a, name_b);
        // Snapshot এ লিখে পড়া যায়, নাম সংঘর্ষে নষ্ট নয়।
        let (_meta, blob) =
            make_snapshot(&report.index, [8u8; 16], &dmk, 1, [0u8; 32], 0, b"d").unwrap();
        assert_eq!(
            read_snapshot(&blob, &dmk, None).unwrap().index,
            report.index
        );

        // পুরনো caption (trashed_unix অংশ নেই) হাতে বানালে
        // rebuild এর সময় থেকে grace ধরা হয়, সময়হীন trashed
        // entry হয় না।
        let mut caption = PartCaption::from_entry([8u8; 16], &trashed, &trashed.manifest.parts[0]);
        caption.trashed_unix = None;
        let scanned = vec![ScannedCaption {
            text: make_caption(&dmk, &caption).unwrap(),
            message_id: 100,
        }];
        let report = rebuild_from_captions(&dmk, &[8u8; 16], &scanned, 5555);
        assert_eq!(report.index.files[&trashed.id].trashed_unix, Some(5555));
    }

    #[test]
    fn snapshot_descriptor_size_is_bounded() {
        let dmk = MasterKey::generate();
        let big = vec![7u8; MAX_DESCRIPTOR_BYTES + 1];
        let (_meta, blob) =
            make_snapshot(&DriveIndex::new(), [8u8; 16], &dmk, 1, [0u8; 32], 0, &big).unwrap();
        // বড় descriptor বাদ পড়ে, snapshot তবু পড়া যায়।
        assert!(read_snapshot(&blob, &dmk, None).is_ok());
        assert!(extract_snapshot_descriptor(&blob).is_none());
        let ok = vec![7u8; MAX_DESCRIPTOR_BYTES];
        let (_meta, blob) =
            make_snapshot(&DriveIndex::new(), [8u8; 16], &dmk, 1, [0u8; 32], 0, &ok).unwrap();
        assert_eq!(extract_snapshot_descriptor(&blob).unwrap().1, ok);
    }

    #[test]
    fn snapshot_chain_link_counts_across_versions() {
        // হাতে বানানো version 3 snapshot, তার hash ধরে version
        // 4 এর আসলটা, একই sequence এ অজানা previous_hash এর
        // fork। Chain link আগের version এ থাকলেও আসলটাই
        // জিতবে।
        let dmk = MasterKey::generate();
        let index = DriveIndex::new();
        let mut plain = Writer::new();
        plain.varint(index.folders.len() as u64);
        for folder in index.folders.values() {
            write_folder(&mut plain, folder);
        }
        plain.varint(0); // files
        plain.varint(0); // watermarks
        plain.varint(0); // applied
        plain.varint(0); // seen
        plain.varint(0); // lamport
        let mut header = Writer::new();
        header.fixed(SNAPSHOT_MAGIC);
        header.u8(3);
        header.fixed(&[8u8; 16]);
        header.varint(1);
        header.varint(0);
        header.i64(100);
        header.fixed(&[0u8; 32]);
        header.bytes(b"d");
        let mut aad = SNAPSHOT_AAD.to_vec();
        aad.extend_from_slice(&header.0);
        let (nonce, ct) = seal_with_master_key(&dmk, &aad, &plain.0).unwrap();
        let mut v3 = Writer(header.0);
        v3.fixed(&nonce);
        v3.bytes(&ct);
        let v3_hash = *blake3::hash(&v3.0).as_bytes();
        v3.fixed(&v3_hash);

        let (_meta, genuine) =
            make_snapshot(&index, [8u8; 16], &dmk, 2, v3_hash, 200, b"d").unwrap();
        let (_meta, fork) =
            make_snapshot(&index, [8u8; 16], &dmk, 2, [9u8; 32], 300, b"d").unwrap();
        let chosen = choose_latest_valid_snapshot(&[v3.0, fork, genuine], &dmk).unwrap();
        assert_eq!(chosen.meta.sequence, 2);
        assert_eq!(chosen.meta.previous_hash, v3_hash);
    }

    #[test]
    fn part_geometry_at_huge_part_count_is_constant_work() {
        // দশ লাখ part এর শেষ part এর হিসাব সরাসরি অঙ্কে,
        // পুরো তালিকা allocation ছাড়া।
        let geometry = expected_part_geometry_at(2_000_000_000, 2000, 1000, 1_000_000, 999_999);
        assert_eq!(geometry, Some((1_999_998, 2, 2040)));
        assert_eq!(
            expected_part_geometry_at(2_000_000_000, 2000, 1000, 1_000_000, 1_000_000),
            None
        );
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

    #[test]
    fn snapshot_validation_purging_state_live_in_trashed_and_bad_root() {
        let dmk = MasterKey::generate();
        // Purging id এর entry নেই: engine এর pending-purge
        // অবস্থা, roundtrip চলবে। জীবন্ত file purging হলে নষ্ট।
        let mut index = DriveIndex::new();
        index.purging.insert([9u8; 16]);
        let (_m, blob) = make_snapshot(&index, [8u8; 16], &dmk, 1, [0u8; 32], 0, b"d").unwrap();
        assert_eq!(read_snapshot(&blob, &dmk, None).unwrap().index, index);
        let mut index = DriveIndex::new();
        let file = test_file(1, ROOT_FOLDER_ID, "a.jpg", 1);
        index.purging.insert(file.id);
        index.files.insert(file.id, file);
        let (_m, blob) = make_snapshot(&index, [8u8; 16], &dmk, 1, [0u8; 32], 0, b"d").unwrap();
        assert!(matches!(
            read_snapshot(&blob, &dmk, None),
            Err(Error::SnapshotCorrupt)
        ));
        // জীবন্ত file trashed folder এ।
        let mut index = DriveIndex::new();
        let mut folder = test_folder(2, "Photos");
        folder.trashed = true;
        folder.trashed_unix = Some(10);
        index.folders.insert(folder.id, folder);
        let file = test_file(1, [2u8; 16], "a.jpg", 1);
        index.files.insert(file.id, file);
        let (_m, blob) = make_snapshot(&index, [8u8; 16], &dmk, 1, [0u8; 32], 0, b"d").unwrap();
        assert!(matches!(
            read_snapshot(&blob, &dmk, None),
            Err(Error::SnapshotCorrupt)
        ));
        // Root revision শূন্য নয়।
        let mut index = DriveIndex::new();
        index.folders.get_mut(&ROOT_FOLDER_ID).unwrap().revision = 1;
        let (_m, blob) = make_snapshot(&index, [8u8; 16], &dmk, 1, [0u8; 32], 0, b"d").unwrap();
        assert!(matches!(
            read_snapshot(&blob, &dmk, None),
            Err(Error::SnapshotCorrupt)
        ));
    }

    #[test]
    fn snapshot_writer_never_writes_what_reader_rejects() {
        let dmk = MasterKey::generate();
        let index = DriveIndex::new();
        let (meta, blob) = make_snapshot(&index, [8u8; 16], &dmk, 0, [7u8; 32], 0, b"d").unwrap();
        assert_eq!(meta.sequence, 1);
        assert_eq!(meta.previous_hash, [0u8; 32]);
        assert!(read_snapshot(&blob, &dmk, None).is_ok());
        let (meta, blob) =
            make_snapshot(&index, [8u8; 16], &dmk, u64::MAX, [7u8; 32], 0, b"d").unwrap();
        assert_eq!(meta.sequence, MAX_PLAUSIBLE_SEQUENCE);
        assert!(read_snapshot(&blob, &dmk, None).is_ok());
        // Descriptor anchor drive মিলিয়ে।
        assert_eq!(
            extract_snapshot_descriptor_for(&blob, &[8u8; 16]),
            Some(b"d".to_vec())
        );
        assert_eq!(extract_snapshot_descriptor_for(&blob, &[9u8; 16]), None);
    }

    #[test]
    fn caption_writer_rejects_unreadable_fields_and_apply_outcome_is_explicit() {
        let dmk = MasterKey::generate();
        let entry = test_file(1, ROOT_FOLDER_ID, "a.jpg", 1);
        let mut caption = PartCaption::from_entry([8u8; 16], &entry, &entry.manifest.parts[0]);
        caption.revision = 0;
        assert!(make_caption(&dmk, &caption).is_err());
        caption.revision = 1;
        caption.part_count = 0;
        assert!(make_caption(&dmk, &caption).is_err());
        caption.part_count = 1;
        caption.name = Some("bad/name".to_string());
        assert!(make_caption(&dmk, &caption).is_err());

        // Gap সহ প্রয়োগ AppliedWithGap, Rejected নয়।
        let mut index = DriveIndex::new();
        let folder = test_folder(2, "Photos");
        let outcome = index
            .apply_journal_outcome(&envelope(3, JournalRecord::FolderCreated { entry: folder }));
        assert!(matches!(outcome, ApplyOutcome::AppliedWithGap(_)));
        assert_eq!(index.folders.len(), 2);
    }

    #[test]
    fn file_added_same_revision_different_entry_is_conflict() {
        let mut index = DriveIndex::new();
        let file = test_file(1, ROOT_FOLDER_ID, "a.jpg", 1);
        index
            .apply_journal(&envelope(
                1,
                JournalRecord::FileAdded {
                    entry: Box::new(file.clone()),
                },
            ))
            .unwrap();
        let mut other = file.clone();
        other.name = "b.jpg".to_string();
        let outcome = index.apply_journal_outcome(&envelope(
            2,
            JournalRecord::FileAdded {
                entry: Box::new(other),
            },
        ));
        assert!(matches!(
            outcome,
            ApplyOutcome::Rejected(Conflict {
                kind: ConflictKind::DuplicateId,
                ..
            })
        ));
        assert_eq!(index.files[&file.id].name, "a.jpg");
    }

    #[test]
    fn hostile_counter_and_lamport_jump_do_not_poison_index() {
        // একটা ভুয়া record counter/lamport 2^62 এর কাছে
        // বসিয়ে পরের local লেখা আটকাতে পারবে না: seen আর
        // lamport দুটোই অছোঁয়া থাকবে, পরের আসল record চলবে।
        let mut index = DriveIndex::new();
        let mut hostile = envelope(
            MAX_JOURNAL_SEQUENCE,
            JournalRecord::FolderCreated {
                entry: test_folder(5, "Docs"),
            },
        );
        hostile.lamport = MAX_JOURNAL_SEQUENCE;
        let outcome = index.apply_journal_outcome(&hostile);
        assert!(matches!(
            outcome,
            ApplyOutcome::Rejected(Conflict {
                kind: ConflictKind::InvalidRecord,
                also_gap: Some((1, MAX_JOURNAL_SEQUENCE)),
                ..
            })
        ));
        assert!(index.journal_seen.is_empty());
        assert_eq!(index.journal_lamport, 0);
        assert_eq!(index.next_journal_counter(&[5u8; 16]), 1);
        assert!(!index.folders.contains_key(&[5u8; 16]));

        // শুধু lamport লাফ, counter ঠিক থাকলেও একই।
        let mut hostile = envelope(
            1,
            JournalRecord::FolderCreated {
                entry: test_folder(5, "Docs"),
            },
        );
        hostile.lamport = MAX_JOURNAL_SEQUENCE;
        assert!(matches!(
            index.apply_journal_outcome(&hostile),
            ApplyOutcome::Rejected(_)
        ));
        assert!(index.journal_seen.is_empty());
        assert_eq!(index.journal_lamport, 0);

        // পরের আসল record স্বাভাবিকভাবে প্রয়োগ হয়।
        let env = envelope(
            1,
            JournalRecord::FolderCreated {
                entry: test_folder(5, "Docs"),
            },
        );
        assert_eq!(index.apply_journal_outcome(&env), ApplyOutcome::Applied);
        assert_eq!(index.next_journal_counter(&[5u8; 16]), 2);
    }

    #[test]
    fn legitimate_gap_and_snapshot_base_replay_still_apply() {
        // হারানো message এর ফাঁক (লাফের সীমার ভিতরে) আগের
        // মতোই AppliedWithGap।
        let mut index = DriveIndex::new();
        let env = envelope(
            500,
            JournalRecord::FolderCreated {
                entry: test_folder(5, "Docs"),
            },
        );
        assert!(matches!(
            index.apply_journal_outcome(&env),
            ApplyOutcome::AppliedWithGap(_)
        ));

        // Snapshot থেকে আসা বড় ভিত্তি: seen/lamport আগেই
        // অনেক এগিয়ে থাকলে পরের record লাফ নয়, ধাপ।
        let mut index = DriveIndex::new();
        index.journal_mark_seen(&[5u8; 16], 5_000_000);
        index.journal_lamport = 5_000_000;
        let mut env = envelope(
            5_000_001,
            JournalRecord::FolderCreated {
                entry: test_folder(5, "Docs"),
            },
        );
        env.lamport = 5_000_001;
        assert_eq!(index.apply_journal_outcome(&env), ApplyOutcome::Applied);

        // ধাপে ধাপে বেড়ে মোট লাফ সীমা পেরোলেও চলবে:
        // পুরো ইতিহাস replay তে মান এভাবেই বাড়ে।
        let mut index = DriveIndex::new();
        let records: Vec<JournalEnvelope> = (1..=3u64)
            .map(|i| {
                let mut env = envelope(
                    i,
                    JournalRecord::FolderCreated {
                        entry: test_folder(10 + i as u8, &format!("F{i}")),
                    },
                );
                env.lamport = i * (MAX_JOURNAL_JUMP - 1);
                env
            })
            .collect();
        assert_eq!(index.replay_journal(records).applied, 3);
        assert_eq!(index.journal_lamport, 3 * (MAX_JOURNAL_JUMP - 1));
    }

    #[test]
    fn snapshot_with_implausible_counters_is_rejected() {
        // Snapshot এক লাফে seen/lamport বিষিয়ে দিতে পারবে
        // না: plausibility সীমার বাইরে হলে snapshot নষ্ট,
        // caption/journal rebuild পথে ফেরা যাবে।
        let dmk = MasterKey::generate();
        let mut index = DriveIndex::new();
        index.journal_mark_seen(&[5u8; 16], MAX_JOURNAL_SEQUENCE);
        index.journal_lamport = MAX_JOURNAL_SEQUENCE;
        let (_meta, blob) =
            make_snapshot(&index, [8u8; 16], &dmk, 2, [1u8; 32], 100, b"d").unwrap();
        assert!(matches!(
            read_snapshot(&blob, &dmk, None),
            Err(Error::SnapshotCorrupt)
        ));
        // সীমার ভিতরের বড় মান ঠিকঠাক ফেরে।
        let mut index = DriveIndex::new();
        index.journal_mark_seen(&[5u8; 16], MAX_PLAUSIBLE_SEQUENCE);
        index.journal_lamport = MAX_PLAUSIBLE_SEQUENCE;
        let (_meta, blob) =
            make_snapshot(&index, [8u8; 16], &dmk, 2, [1u8; 32], 100, b"d").unwrap();
        let snap = read_snapshot(&blob, &dmk, None).unwrap();
        assert_eq!(snap.index.journal_lamport, MAX_PLAUSIBLE_SEQUENCE);
    }

    #[test]
    fn caption_oversized_and_part_count_cap_rejected() {
        let dmk = MasterKey::generate();
        let entry = test_file(1, ROOT_FOLDER_ID, "a.jpg", 1);
        let caption = PartCaption::from_entry([8u8; 16], &entry, &entry.manifest.parts[0]);
        let text = make_caption(&dmk, &caption).unwrap();
        // সীমার বাইরের লেখা decode এর আগেই বাতিল।
        let oversized = format!("{text}{}", "A".repeat(CAPTION_LIMIT));
        assert!(parse_caption(&dmk, &oversized).is_err());
        // Part count সীমার বাইরে writer ই লিখবে না।
        let mut caption = caption;
        caption.part_count = MAX_MANIFEST_PARTS as u32 + 1;
        assert!(make_caption(&dmk, &caption).is_err());
    }

    #[test]
    fn rebuild_missing_budget_bounds_forged_captions() {
        // প্রতিটা caption part_count সীমা পর্যন্ত দাবি করে,
        // অথচ একটা part ই আছে আর geometry ও মেলে না: আগে
        // প্রতিটা file এর জন্য সীমা মাপের missing তালিকা
        // জমত। এখন মোট বাজেটের বাইরের file entry বসে না,
        // incomplete চিহ্ন থাকে।
        let dmk = MasterKey::generate();
        let mut scanned = Vec::new();
        for id in 1..=5u8 {
            let caption = PartCaption {
                drive_id: [8u8; 16],
                file_id: [id; 16],
                folder_id: ROOT_FOLDER_ID,
                revision: 1,
                name: Some(format!("f{id}.bin")),
                trashed: false,
                trashed_unix: None,
                wrapped_file_key: ([3u8; 24], vec![4u8; 48]),
                total_plaintext_len: 0,
                part_size: 1,
                chunk_size: 1,
                nonce_prefix: [9u8; 16],
                plaintext_blake3: [7u8; 32],
                part: PartMeta {
                    index: 0,
                    ciphertext_len: 20,
                    blake3: [1u8; 32],
                    first_chunk: 0,
                    chunk_count: 1,
                },
                part_count: MAX_MANIFEST_PARTS as u32,
            };
            scanned.push(ScannedCaption {
                text: make_caption(&dmk, &caption).unwrap(),
                message_id: 100 + id as i64,
            });
        }
        let report = rebuild_from_captions(&dmk, &[8u8; 16], &scanned, 1_700_000_000);
        let retained: usize = report
            .index
            .files
            .values()
            .map(|f| f.missing_parts.len())
            .sum();
        assert!(retained <= MAX_REBUILD_MISSING_TOTAL, "retained {retained}");
        assert!(report.index.files.len() < 5);
        assert_eq!(report.incomplete_files.len(), 5);
        assert!(report
            .conflicts
            .iter()
            .any(|c| c.contains("missing part list too large")));
    }

    #[test]
    fn rebuild_many_revisions_picks_newest_complete() {
        // একই file এর অনেক revision: সবচেয়ে নতুন সম্পূর্ণটাই
        // জিতবে, অসম্পূর্ণ নতুন revision পুরনোটা ফেলবে না।
        let dmk = MasterKey::generate();
        let mut scanned = Vec::new();
        for revision in 1..=50u64 {
            let mut entry = test_file(1, ROOT_FOLDER_ID, "a.jpg", 1);
            entry.revision = revision;
            if revision == 50 {
                // নতুন revision অসম্পূর্ণ: part_count 2, part একটা।
                let mut caption =
                    PartCaption::from_entry([8u8; 16], &entry, &entry.manifest.parts[0]);
                caption.part_count = 2;
                caption.total_plaintext_len = 4000;
                scanned.push(ScannedCaption {
                    text: make_caption(&dmk, &caption).unwrap(),
                    message_id: 1000 + revision as i64,
                });
            } else {
                let caption = PartCaption::from_entry([8u8; 16], &entry, &entry.manifest.parts[0]);
                scanned.push(ScannedCaption {
                    text: make_caption(&dmk, &caption).unwrap(),
                    message_id: 1000 + revision as i64,
                });
            }
        }
        let report = rebuild_from_captions(&dmk, &[8u8; 16], &scanned, 1_700_000_000);
        let file = &report.index.files[&[1u8; 16]];
        assert_eq!(file.revision, 49);
        assert!(file.is_complete());
        assert_eq!(report.stale_parts, 49);
    }
}
