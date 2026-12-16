//! Activity হিসাব, log entry, storage হিসাব।
//!
//! নিয়মগুলো এখানে code আকারে:
//! - প্রতিটা কাজের রেকর্ডে থাকবে কী হয়েছে, কখন, কোন device থেকে,
//!   কত বড়। Log app এর ভিতরের page নয়, বাইরের app এ খুলবে বলে
//!   প্রতিটা entry এক লাইনের JSON হিসেবেও লেখা যায়।
//! - Heatmap: দিন/মাস ধরে upload আর download, রঙের গাঢ়ত্ব ধাপে
//!   ধাপে, সবচেয়ে ব্যস্ত দিন, device অনুযায়ী ভাগ।
//! - Storage: মোট কত, এই মাসে কত উঠল/নামল, folder/file সংখ্যা,
//!   trash এ কত, শেষ sync কখন। Telegram এ সীমা নেই বলে কোনো
//!   শতাংশ বা ভুয়া সীমা এখানে নেই, শুধু আসল সংখ্যা।
//!
//! দিনের সীমানা ব্যবহারকারীর timezone অনুযায়ী, তাই সব হিসাবে
//! timestamp অনুযায়ী offset দেওয়ার closure লাগে: DST বদল বা
//! ভ্রমণে একটাই স্থির offset ধরলে পুরনো entry ভুল দিনে পড়ত।
//! তারিখ বের করা নিজের হিসাবেই, বাইরের date library নয়, যাতে
//! core হালকা থাকে; আসল local offset app বসিয়ে দেয়।

use std::collections::BTreeMap;

use crate::index::{DeviceId, DriveIndex, FileId};

// ---------------------------------------------------------------------
// তারিখের হিসাব (unix second থেকে বছর-মাস-দিন)
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    pub year: i32,
    pub month: u32, // 1..=12
    pub day: u32,   // 1..=31
}

const SECS_PER_DAY: i64 = 86_400;

/// Days-from-civil এর উল্টো হিসাব (Howard Hinnant এর algorithm)।
/// 1970-01-01 থেকে দিন সংখ্যা দিলে তারিখ ফেরে, ঋণাত্মক হলেও।
fn civil_from_days(days: i64) -> Date {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    let year = if month <= 2 { y + 1 } else { y } as i32;
    Date { year, month, day }
}

/// Civil-from-days: তারিখ থেকে 1970-01-01 এর দিন সংখ্যা।
fn days_from_civil(date: Date) -> i64 {
    let y = if date.month <= 2 {
        date.year as i64 - 1
    } else {
        date.year as i64
    };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = if date.month > 2 {
        date.month as i64 - 3
    } else {
        date.month as i64 + 9
    }; // [0, 11]
    let doy = (153 * mp + 2) / 5 + date.day as i64 - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// কোনো unix timestamp এ স্থানীয় timezone এর UTC থেকে সরে
/// থাকা সেকেন্ডে। Timestamp অনুযায়ী, স্থির সংখ্যা নয়।
pub type TzOffset<'a> = &'a dyn Fn(i64) -> i64;

/// Unix second কে স্থানীয় তারিখে ভাঙা।
pub fn date_of(unix: i64, tz_offset_secs: i64) -> Date {
    civil_from_days(unix.saturating_add(tz_offset_secs).div_euclid(SECS_PER_DAY))
}

pub fn days_in_month(year: i32, month: u32) -> u32 {
    if !(1..=12).contains(&month) {
        return 0;
    }
    let first = days_from_civil(Date {
        year,
        month,
        day: 1,
    });
    let next = if month == 12 {
        days_from_civil(Date {
            year: year + 1,
            month: 1,
            day: 1,
        })
    } else {
        days_from_civil(Date {
            year,
            month: month + 1,
            day: 1,
        })
    };
    (next - first) as u32
}

// ---------------------------------------------------------------------
// Log entry
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogKind {
    Upload,
    Download,
    Delete,
    Restore,
    Rename,
    Move,
    FolderCreate,
    TrashEmpty,
    Conflict,
    DeviceEvent,
    /// Channel sync সফলভাবে শেষ হওয়ার চিহ্ন। File activity
    /// নয়; Last sync indicator শুধু এটাই দেখবে।
    Sync,
}

impl LogKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            LogKind::Upload => "upload",
            LogKind::Download => "download",
            LogKind::Delete => "delete",
            LogKind::Restore => "restore",
            LogKind::Rename => "rename",
            LogKind::Move => "move",
            LogKind::FolderCreate => "folder_create",
            LogKind::TrashEmpty => "trash_empty",
            LogKind::Conflict => "conflict",
            LogKind::DeviceEvent => "device",
            LogKind::Sync => "sync",
        }
    }

    fn code(&self) -> u8 {
        match self {
            LogKind::Upload => 1,
            LogKind::Download => 2,
            LogKind::Delete => 3,
            LogKind::Restore => 4,
            LogKind::Rename => 5,
            LogKind::Move => 6,
            LogKind::FolderCreate => 7,
            LogKind::TrashEmpty => 8,
            LogKind::Conflict => 9,
            LogKind::DeviceEvent => 10,
            LogKind::Sync => 11,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => LogKind::Upload,
            2 => LogKind::Download,
            3 => LogKind::Delete,
            4 => LogKind::Restore,
            5 => LogKind::Rename,
            6 => LogKind::Move,
            7 => LogKind::FolderCreate,
            8 => LogKind::TrashEmpty,
            9 => LogKind::Conflict,
            10 => LogKind::DeviceEvent,
            11 => LogKind::Sync,
            _ => return None,
        })
    }
}

/// একটা কাজের রেকর্ড। নাম থাকলে সেটা শুধু স্থানীয় log এই থাকে,
/// channel এ নাম কখনো plaintext যায় না।
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub at_unix: i64,
    pub device_id: DeviceId,
    pub kind: LogKind,
    pub file_id: Option<FileId>,
    pub name: Option<String>,
    /// Upload/download এ কত byte গেছে, অন্য কাজে file এর আকার
    /// বা 0।
    pub bytes: u64,
    pub success: bool,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // U+2028/U+2029 JSON এ বৈধ হলেও অনেক parser/
            // viewer এ line break ধরা হয়, এক লাইনের log
            // ভেঙে যেত। Escape করলে সব জায়গায় নিরাপদ।
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

impl LogEntry {
    /// বাইরের log file এর জন্য এক লাইনের JSON। Notepad বা JSON
    /// দেখার app এ খুললেই পড়া যাবে।
    pub fn to_json_line(&self) -> String {
        let file = match &self.file_id {
            Some(id) => format!("\"{}\"", hex(id)),
            None => "null".to_string(),
        };
        let name = match &self.name {
            Some(name) => format!("\"{}\"", json_escape(name)),
            None => "null".to_string(),
        };
        format!(
            "{{\"at\":{},\"device\":\"{}\",\"kind\":\"{}\",\"file\":{},\"name\":{},\"bytes\":{},\"ok\":{}}}",
            self.at_unix,
            hex(&self.device_id),
            self.kind.as_str(),
            file,
            name,
            self.bytes,
            self.success
        )
    }
}

/// Log এর পুরো তালিকা byte আকারে রাখা আর ফেরানো, যাতে app বন্ধ
/// হলেও heatmap এর হিসাব থেকে যায়। Format নিজের, version সহ,
/// নষ্ট data তে panic নয়, None ফেরে।
/// Log entry র সর্বোচ্চ সংখ্যা: heatmap/মাসের হিসাবের জন্য
/// যথেষ্ট, অথচ log.bin সীমাহীন বাড়ে না। প্রতিটা entry
/// সর্বোচ্চ 52 byte, তাই file এর cap ও এখান থেকে।
pub const MAX_LOG_ENTRIES: usize = 50_000;
pub const MAX_LOG_FILE_BYTES: u64 = 5 + MAX_LOG_ENTRIES as u64 * 52;

pub fn encode_log(entries: &[LogEntry]) -> Vec<u8> {
    // শেষ রক্ষা: caller prune ভুললেও file cap ছাড়াবে না,
    // নতুন entry গুলোই থাকবে।
    let entries = if entries.len() > MAX_LOG_ENTRIES {
        &entries[entries.len() - MAX_LOG_ENTRIES..]
    } else {
        entries
    };
    let mut out = Vec::new();
    out.push(1u8); // version
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for e in entries {
        out.extend_from_slice(&e.at_unix.to_be_bytes());
        out.extend_from_slice(&e.device_id);
        out.push(e.kind.code());
        match &e.file_id {
            Some(id) => {
                out.push(1);
                out.extend_from_slice(id);
            }
            None => out.push(0),
        }
        // নাম disk এ plaintext নয় (log.bin lock অবস্থাতেও
        // থাকে)। file_id থাকে, নাম দরকার হলে index থেকে।
        // পুরনো format এর নাম decode এ পড়া হয়, পরের save
        // এই মুছে যায়।
        out.push(0);
        out.extend_from_slice(&e.bytes.to_be_bytes());
        out.push(e.success as u8);
    }
    out
}

pub fn decode_log(bytes: &[u8]) -> Option<Vec<LogEntry>> {
    let mut pos = 0usize;
    fn take<'a>(bytes: &'a [u8], pos: &mut usize, n: usize) -> Option<&'a [u8]> {
        let end = pos.checked_add(n)?;
        let slice = bytes.get(*pos..end)?;
        *pos += n;
        Some(slice)
    }
    if take(bytes, &mut pos, 1)?[0] != 1 {
        return None;
    }
    let count = u32::from_be_bytes(take(bytes, &mut pos, 4)?.try_into().ok()?) as usize;
    // প্রতিটা entry অন্তত 36 byte: count দাবি দিয়েই বিশাল
    // Vec reserve করা যাবে না, আসল byte থাকতে হবে।
    if count > MAX_LOG_ENTRIES || count > bytes.len().saturating_sub(pos) / 36 {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let at_unix = i64::from_be_bytes(take(bytes, &mut pos, 8)?.try_into().ok()?);
        let mut device_id = [0u8; 16];
        device_id.copy_from_slice(take(bytes, &mut pos, 16)?);
        let kind = LogKind::from_code(take(bytes, &mut pos, 1)?[0])?;
        let file_id = match take(bytes, &mut pos, 1)?[0] {
            0 => None,
            1 => {
                let mut id = [0u8; 16];
                id.copy_from_slice(take(bytes, &mut pos, 16)?);
                Some(id)
            }
            _ => return None,
        };
        let name = match take(bytes, &mut pos, 1)?[0] {
            0 => None,
            1 => {
                let len = u32::from_be_bytes(take(bytes, &mut pos, 4)?.try_into().ok()?) as usize;
                if len > 4096 {
                    return None;
                }
                let raw = take(bytes, &mut pos, len)?;
                Some(String::from_utf8(raw.to_vec()).ok()?)
            }
            _ => return None,
        };
        let bytes_count = u64::from_be_bytes(take(bytes, &mut pos, 8)?.try_into().ok()?);
        let success = match take(bytes, &mut pos, 1)?[0] {
            0 => false,
            1 => true,
            _ => return None,
        };
        entries.push(LogEntry {
            at_unix,
            device_id,
            kind,
            file_id,
            name,
            bytes: bytes_count,
            success,
        });
    }
    if pos != bytes.len() {
        return None;
    }
    Some(entries)
}

// ---------------------------------------------------------------------
// Heatmap আর মাসের হিসাব
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivityFilter {
    All,
    Uploads,
    Downloads,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DayTotal {
    pub day: u32,
    pub uploaded: u64,
    pub downloaded: u64,
}

impl DayTotal {
    pub fn total(&self, filter: ActivityFilter) -> u64 {
        match filter {
            ActivityFilter::All => self.uploaded.saturating_add(self.downloaded),
            ActivityFilter::Uploads => self.uploaded,
            ActivityFilter::Downloads => self.downloaded,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonthActivity {
    pub year: i32,
    pub month: u32,
    /// মাসের প্রতিটা দিন, 1 থেকে শেষ দিন পর্যন্ত, খালি দিনও আছে।
    pub days: Vec<DayTotal>,
    pub uploaded: u64,
    pub downloaded: u64,
    /// সবচেয়ে ব্যস্ত দিন (filter অনুযায়ী), কিছুই না থাকলে None।
    pub busiest_day: Option<DayTotal>,
}

/// এক মাসের হিসাব। `device` দিলে শুধু ওই device এর কাজ গুনবে।
/// শুধু সফল upload/download গোনা হয়, fail হওয়া চেষ্টা নয়।
pub fn month_activity(
    entries: &[LogEntry],
    year: i32,
    month: u32,
    tz_offset: TzOffset,
    device: Option<&DeviceId>,
    filter: ActivityFilter,
) -> MonthActivity {
    let mut days: Vec<DayTotal> = (1..=days_in_month(year, month))
        .map(|day| DayTotal {
            day,
            uploaded: 0,
            downloaded: 0,
        })
        .collect();
    for entry in entries {
        if !entry.success {
            continue;
        }
        if let Some(device) = device {
            if &entry.device_id != device {
                continue;
            }
        }
        let date = date_of(entry.at_unix, tz_offset(entry.at_unix));
        if date.year != year || date.month != month {
            continue;
        }
        let slot = &mut days[(date.day - 1) as usize];
        match entry.kind {
            LogKind::Upload => slot.uploaded = slot.uploaded.saturating_add(entry.bytes),
            LogKind::Download => slot.downloaded = slot.downloaded.saturating_add(entry.bytes),
            _ => {}
        }
    }
    let uploaded = days
        .iter()
        .map(|d| d.uploaded)
        .fold(0u64, u64::saturating_add);
    let downloaded = days
        .iter()
        .map(|d| d.downloaded)
        .fold(0u64, u64::saturating_add);
    let busiest_day = days
        .iter()
        .copied()
        .filter(|d| d.total(filter) > 0)
        .max_by_key(|d| d.total(filter));
    MonthActivity {
        year,
        month,
        days,
        uploaded,
        downloaded,
        busiest_day,
    }
}

/// Heatmap এর রঙের ধাপ: 0 মানে কিছু নেই, 1 হালকা, 4 সবচেয়ে গাঢ়।
/// মাসের সবচেয়ে ব্যস্ত দিনের তুলনায় ধাপ, GitHub এর map এর মতো।
pub fn heat_level(day_bytes: u64, month_max_bytes: u64) -> u8 {
    if day_bytes == 0 || month_max_bytes == 0 {
        return 0;
    }
    // চার ভাগে ভাগ: উপরের সীমা ধরেই ধাপ, ব্যস্ততম দিন সবসময় 4।
    let ratio_x4 = (day_bytes as u128 * 4).div_ceil(month_max_bytes as u128);
    ratio_x4.clamp(1, 4) as u8
}

/// একটা নির্দিষ্ট দিনের হিসাব, heatmap এ দিন বেছে নিলে দেখানোর জন্য।
pub fn day_activity(
    entries: &[LogEntry],
    date: Date,
    tz_offset: TzOffset,
    device: Option<&DeviceId>,
) -> DayTotal {
    let mut total = DayTotal {
        day: date.day,
        uploaded: 0,
        downloaded: 0,
    };
    for entry in entries {
        if !entry.success {
            continue;
        }
        if let Some(device) = device {
            if &entry.device_id != device {
                continue;
            }
        }
        if date_of(entry.at_unix, tz_offset(entry.at_unix)) != date {
            continue;
        }
        match entry.kind {
            LogKind::Upload => total.uploaded = total.uploaded.saturating_add(entry.bytes),
            LogKind::Download => total.downloaded = total.downloaded.saturating_add(entry.bytes),
            _ => {}
        }
    }
    total
}

/// Device অনুযায়ী মোট upload/download, device page এর জন্য।
pub fn totals_by_device(entries: &[LogEntry]) -> BTreeMap<DeviceId, (u64, u64)> {
    let mut totals: BTreeMap<DeviceId, (u64, u64)> = BTreeMap::new();
    for entry in entries {
        if !entry.success {
            continue;
        }
        let slot = totals.entry(entry.device_id).or_default();
        match entry.kind {
            LogKind::Upload => slot.0 = slot.0.saturating_add(entry.bytes),
            LogKind::Download => slot.1 = slot.1.saturating_add(entry.bytes),
            _ => {}
        }
    }
    totals
}

/// এক device এর এই মাসের ওঠানামা, মাসের সীমা যাচাইয়ে লাগে।
pub fn device_month_bytes(
    entries: &[LogEntry],
    device: &DeviceId,
    year: i32,
    month: u32,
    tz_offset: TzOffset,
) -> (u64, u64) {
    let activity = month_activity(
        entries,
        year,
        month,
        tz_offset,
        Some(device),
        ActivityFilter::All,
    );
    (activity.uploaded, activity.downloaded)
}

// ---------------------------------------------------------------------
// Storage হিসাব
// ---------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageStats {
    /// Channel এ মোট কত byte আছে (ciphertext, trash সহ), মূল
    /// window র বড় সংখ্যাটা এটাই।
    pub total_stored_bytes: u64,
    /// আসল file গুলোর মোট আকার (plaintext, trash বাদে)।
    pub total_file_bytes: u64,
    pub file_count: usize,
    /// Root বাদে, trash বাদে।
    pub folder_count: usize,
    pub trash_bytes: u64,
    pub trash_count: usize,
    pub uploaded_this_month: u64,
    pub downloaded_this_month: u64,
    /// শেষ সফল কাজের সময়, কিছু না থাকলে None।
    pub last_sync_unix: Option<i64>,
}

pub fn storage_stats(
    index: &DriveIndex,
    entries: &[LogEntry],
    now_unix: i64,
    tz_offset: TzOffset,
) -> StorageStats {
    let mut stats = StorageStats {
        total_stored_bytes: index.total_stored_bytes(),
        ..Default::default()
    };
    for file in index.files.values() {
        let stored: u64 = file
            .manifest
            .parts
            .iter()
            .map(|p| p.ciphertext_len)
            .fold(0u64, u64::saturating_add);
        if file.trashed {
            stats.trash_bytes = stats.trash_bytes.saturating_add(stored);
            stats.trash_count += 1;
        } else {
            stats.file_count += 1;
            stats.total_file_bytes = stats
                .total_file_bytes
                .saturating_add(file.manifest.total_plaintext_len);
        }
    }
    stats.folder_count = index
        .folders
        .values()
        .filter(|f| f.parent.is_some() && !f.trashed)
        .count();
    let today = date_of(now_unix, tz_offset(now_unix));
    let month = month_activity(
        entries,
        today.year,
        today.month,
        tz_offset,
        None,
        ActivityFilter::All,
    );
    stats.uploaded_this_month = month.uploaded;
    stats.downloaded_this_month = month.downloaded;
    // Upload/download হলেই channel sync হয়েছে বলা যাবে না:
    // শেষ সফল channel sync এর আলাদা Sync entry ই প্রমাণ।
    stats.last_sync_unix = entries
        .iter()
        .filter(|e| e.success && e.kind == LogKind::Sync)
        .map(|e| e.at_unix)
        .max();
    stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::{FileEntry, FolderEntry, ROOT_FOLDER_ID};
    use crate::parts::{Manifest, PartMeta};

    const DHAKA: i64 = 6 * 3600;
    // 2026-12-14 12:00 Dhaka = 2026-12-14 06:00 UTC
    fn ts(year: i32, month: u32, day: u32, hour_utc: i64) -> i64 {
        days_from_civil(Date { year, month, day }) * SECS_PER_DAY + hour_utc * 3600
    }

    fn entry(at: i64, device: u8, kind: LogKind, bytes: u64) -> LogEntry {
        LogEntry {
            at_unix: at,
            device_id: [device; 16],
            kind,
            file_id: Some([9; 16]),
            name: Some("photo.jpg".into()),
            bytes,
            success: true,
        }
    }

    #[test]
    fn date_conversion_round_trip_and_timezone() {
        assert_eq!(
            date_of(0, 0),
            Date {
                year: 1970,
                month: 1,
                day: 1
            }
        );
        // Dhaka তে সন্ধ্যা 7টা UTC মানেই পরের দিন রাত 1টা।
        assert_eq!(
            date_of(ts(2026, 12, 14, 19), DHAKA),
            Date {
                year: 2026,
                month: 12,
                day: 15
            }
        );
        assert_eq!(days_in_month(2026, 12), 31);
        assert_eq!(days_in_month(2024, 2), 29); // leap year
        assert_eq!(days_in_month(2026, 2), 28);
        for (y, m, d) in [(2026, 12, 14), (2000, 2, 29), (1999, 12, 31), (2031, 1, 1)] {
            let date = Date {
                year: y,
                month: m,
                day: d,
            };
            assert_eq!(civil_from_days(days_from_civil(date)), date);
        }
    }

    #[test]
    fn month_activity_uses_offset_at_each_timestamp() {
        // DST শেষ: 2026-11-01 06:00 UTC থেকে offset -4h বদলে
        // -5h। তার আগের 04:30 UTC স্থানীয় 00:30, অর্থাৎ
        // নভেম্বরেই; স্থির -5h ধরলে অক্টোবরে পড়ে যেত।
        let transition = ts(2026, 11, 1, 6);
        let offset = move |at: i64| {
            if at < transition {
                -4 * 3600
            } else {
                -5 * 3600
            }
        };
        let entries = vec![entry(ts(2026, 11, 1, 4) + 1800, 1, LogKind::Upload, 70)];
        let november = month_activity(&entries, 2026, 11, &offset, None, ActivityFilter::All);
        assert_eq!(november.uploaded, 70);
        assert_eq!(november.days[0].uploaded, 70);
        let october = month_activity(&entries, 2026, 10, &offset, None, ActivityFilter::All);
        assert_eq!(october.uploaded, 0);
    }

    #[test]
    fn month_activity_counts_days_busiest_and_device_split() {
        let entries = vec![
            entry(ts(2026, 12, 9, 6), 1, LogKind::Upload, 600),
            entry(ts(2026, 12, 9, 7), 1, LogKind::Download, 40),
            entry(ts(2026, 12, 14, 6), 1, LogKind::Upload, 100),
            entry(ts(2026, 12, 14, 6), 2, LogKind::Upload, 50),
            entry(ts(2026, 11, 30, 6), 1, LogKind::Upload, 999), // আগের মাস
            LogEntry {
                success: false,
                ..entry(ts(2026, 12, 9, 8), 1, LogKind::Upload, 5000)
            },
        ];
        let month = month_activity(&entries, 2026, 12, &|_| DHAKA, None, ActivityFilter::All);
        assert_eq!(month.days.len(), 31);
        assert_eq!(month.uploaded, 750);
        assert_eq!(month.downloaded, 40);
        assert_eq!(month.busiest_day.unwrap().day, 9);
        assert_eq!(month.days[13].uploaded, 150);

        let only_uploads = month_activity(
            &entries,
            2026,
            12,
            &|_| DHAKA,
            None,
            ActivityFilter::Uploads,
        );
        assert_eq!(
            only_uploads
                .busiest_day
                .unwrap()
                .total(ActivityFilter::Uploads),
            600
        );

        let device1 = [1u8; 16];
        let mine = month_activity(
            &entries,
            2026,
            12,
            &|_| DHAKA,
            Some(&device1),
            ActivityFilter::All,
        );
        assert_eq!(mine.uploaded, 700);

        let by_device = totals_by_device(&entries);
        assert_eq!(by_device[&[1u8; 16]], (1699, 40));
        assert_eq!(by_device[&[2u8; 16]], (50, 0));
        assert_eq!(
            device_month_bytes(&entries, &[2u8; 16], 2026, 12, &|_| DHAKA),
            (50, 0)
        );

        let day = day_activity(
            &entries,
            Date {
                year: 2026,
                month: 12,
                day: 9,
            },
            &|_| DHAKA,
            None,
        );
        assert_eq!((day.uploaded, day.downloaded), (600, 40));
    }

    #[test]
    fn heat_levels_are_four_steps() {
        assert_eq!(heat_level(0, 100), 0);
        assert_eq!(heat_level(10, 0), 0);
        assert_eq!(heat_level(1, 100), 1);
        assert_eq!(heat_level(25, 100), 1);
        assert_eq!(heat_level(26, 100), 2);
        assert_eq!(heat_level(50, 100), 2);
        assert_eq!(heat_level(75, 100), 3);
        assert_eq!(heat_level(100, 100), 4);
    }

    #[test]
    fn log_json_line_and_binary_round_trip() {
        let mut e = entry(ts(2026, 12, 14, 6), 1, LogKind::Upload, 1234);
        e.name = Some("a \"quoted\" \\ নাম\u{2028}line\u{2029}break.jpg".into());
        let line = e.to_json_line();
        assert!(line.contains("\"kind\":\"upload\""));
        assert!(line.contains("\\\"quoted\\\""));
        // U+2028/U+2029 raw থাকবে না, escape হয়ে এক লাইন থাকবে।
        assert!(!line.contains('\u{2028}') && !line.contains('\u{2029}'));
        assert!(line.contains("\\u2028") && line.contains("\\u2029"));
        assert!(line.contains("\"bytes\":1234"));

        let entries = vec![
            e,
            LogEntry {
                file_id: None,
                name: None,
                success: false,
                ..entry(0, 2, LogKind::Delete, 0)
            },
        ];
        let encoded = encode_log(&entries);
        // নাম disk এ যায় না, বাকি সব ফেরে।
        let mut expected = entries.clone();
        for e in &mut expected {
            e.name = None;
        }
        assert_eq!(decode_log(&encoded), Some(expected));
        assert!(!encoded.windows("নাম".len()).any(|w| w == "নাম".as_bytes()));
        assert_eq!(decode_log(&encoded[..encoded.len() - 1]), None);
        assert_eq!(decode_log(&[]), None);
        assert_eq!(decode_log(&[9, 0, 0, 0, 0]), None);
        // Count দাবি অনুযায়ী আগাম বিশাল allocation নয়।
        assert_eq!(decode_log(&[1, 0xff, 0xff, 0xff, 0xff]), None);
    }

    fn file(id: u8, folder: [u8; 16], plain: u64, stored: u64, trashed: bool) -> FileEntry {
        FileEntry {
            id: [id; 16],
            folder,
            name: format!("f{id}"),
            manifest: Manifest {
                file_id: [id; 16],
                total_plaintext_len: plain,
                part_size: 512,
                chunk_size: 1024,
                nonce_prefix: [0; 16],
                plaintext_blake3: [id; 32],
                parts: vec![PartMeta {
                    index: 0,
                    ciphertext_len: stored,
                    blake3: [0; 32],
                    first_chunk: 0,
                    chunk_count: 1,
                }],
            },
            wrapped_file_key: ([0; 24], vec![]),
            revision: 1,
            trashed,
            trashed_unix: trashed.then_some(0),
            part_addresses: vec![],
            missing_parts: vec![],
        }
    }

    #[test]
    fn storage_stats_counts_files_folders_trash_and_month() {
        let mut index = DriveIndex::new();
        index.folders.insert(
            [5; 16],
            FolderEntry {
                id: [5; 16],
                parent: Some(ROOT_FOLDER_ID),
                name: "Photos".into(),
                revision: 1,
                trashed: false,
                trashed_unix: None,
            },
        );
        index
            .files
            .insert([1; 16], file(1, ROOT_FOLDER_ID, 1000, 1100, false));
        index
            .files
            .insert([2; 16], file(2, [5; 16], 2000, 2100, false));
        index
            .files
            .insert([3; 16], file(3, ROOT_FOLDER_ID, 500, 550, true));

        let entries = vec![
            entry(ts(2026, 12, 1, 6), 1, LogKind::Upload, 300),
            entry(ts(2026, 12, 14, 6), 1, LogKind::Download, 70),
            entry(ts(2026, 12, 13, 6), 1, LogKind::Sync, 0),
            LogEntry {
                success: false,
                ..entry(ts(2026, 12, 14, 7), 1, LogKind::Sync, 0)
            },
        ];
        let stats = storage_stats(&index, &entries, ts(2026, 12, 14, 12), &|_| DHAKA);
        assert_eq!(stats.total_stored_bytes, 3750);
        assert_eq!(stats.total_file_bytes, 3000);
        assert_eq!(stats.file_count, 2);
        assert_eq!(stats.folder_count, 1);
        assert_eq!(stats.trash_bytes, 550);
        assert_eq!(stats.trash_count, 1);
        assert_eq!(stats.uploaded_this_month, 300);
        assert_eq!(stats.downloaded_this_month, 70);
        assert_eq!(stats.last_sync_unix, Some(ts(2026, 12, 13, 6)));
    }
}
