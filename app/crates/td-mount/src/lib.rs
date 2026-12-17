//! Mount স্তর: file manager এর চোখে drive এর মুখ।
//!
//! আসল নিয়ম মূল app এর MountBackend এ (index, Telegram,
//! encryption সব ওখানে), এখানে শুধু অনুবাদ আর বহন:
//! - `ipc`: Windows service আর মূল app এর মধ্যে path-ভিত্তিক
//!   protocol, [`ipc::DriveBackend`] তার মুখ।
//! - `win` (Windows): WinFsp adapter, T: drive।
//! - `fuse` (Unix): fuser adapter, Mac/Linux folder mount।
//!
//! আগে এখানে আলাদা `Vfs`/`ContentStore` স্তরও ছিল, কিন্তু
//! আসল পথ কখনো সেটা দিয়ে যায়নি, শুধু demo binary আর test
//! বাঁচিয়ে রেখেছিল। দুই রকম নিয়ম থাকলে আচরণ আলাদা হওয়ার
//! ঝুঁকি থাকে বলে সেটা সরানো হয়েছে (F14)।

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
    /// শেষ বদলের unix সময়, 0 মানে অজানা। Index entry তে
    /// এখনো এই সময় সংরক্ষিত হয় না, তাই channel এর file এ
    /// 0 থাকে; staged (সম্পাদনা চলমান) file এ আসল mtime
    /// আসে। বানানো সময় বসানো হয় না: ভুল সময় backup/sync
    /// tool কে ভুল সিদ্ধান্ত নেওয়াত।
    pub modified_unix: i64,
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

/// WinFsp ডাক দেওয়া process owner user এর কিনা, তার হিসাব
/// মনে রাখা (F03)। প্রতি read/write chunk এ process খুলে
/// token থেকে SID বের করা খরচের, অথচ একই process এর user
/// তার জীবনকালে বদলায় না। তাই (pid, process তৈরির সময়)
/// জোড়া ধরে সিদ্ধান্ত মনে থাকে: PID আবার ব্যবহার হলে
/// তৈরির সময় আলাদা হবে, পুরনো অনুমতি নতুন process পাবে
/// না। Owner বদলালে পুরো হিসাব ফেলে দেওয়া হয়। তৈরির সময়
/// জানা না গেলে (0) কিছুই মনে থাকে না, প্রতিবার পুরো যাচাই।
#[derive(Default)]
pub struct CallerCache {
    owner: Option<String>,
    entries: Vec<(u32, u64, bool)>,
}

impl CallerCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&mut self, owner: &str, pid: u32, created: u64) -> Option<bool> {
        if created == 0 {
            return None;
        }
        if self.owner.as_deref() != Some(owner) {
            self.owner = Some(owner.to_string());
            self.entries.clear();
            return None;
        }
        self.entries
            .iter()
            .find(|(p, c, _)| *p == pid && *c == created)
            .map(|(_, _, allowed)| *allowed)
    }

    pub fn put(&mut self, owner: &str, pid: u32, created: u64, allowed: bool) {
        if created == 0 {
            return;
        }
        if self.owner.as_deref() != Some(owner) {
            self.owner = Some(owner.to_string());
            self.entries.clear();
        }
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|(p, c, _)| *p == pid && *c == created)
        {
            entry.2 = allowed;
            return;
        }
        // হিসাব ছোটই থাকবে: ভরে গেলে সবচেয়ে পুরনোটা যাবে।
        if self.entries.len() >= 32 {
            self.entries.remove(0);
        }
        self.entries.push((pid, created, allowed));
    }
}

/// WinFsp ডাক দেওয়া process এর অনুমতি অবস্থা। সাধারণ
/// ডাকে শুধু Allowed চলবে। Cleanup আলাদা: process id
/// জানা না গেলে (kernel/system প্রসঙ্গে handle বন্ধ)
/// delete/flush জমা রাখা যায়, নইলে staged সম্পাদনা
/// হারাত; কিন্তু জানা অন্য user (Denied) এর cleanup
/// জমলে সেটা owner এর পরের ডাকে owner এর অনুমতিতে
/// চলত, তাই সেটা ফেলে দেওয়া হয়।
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerGate {
    Allowed,
    Denied,
    UnknownPid,
}

impl CallerGate {
    pub fn may_act(self) -> bool {
        matches!(self, CallerGate::Allowed)
    }

    pub fn may_enqueue_cleanup(self) -> bool {
        !matches!(self, CallerGate::Denied)
    }
}

/// WinFsp constrained (paging) write এ কত byte লেখা যাবে:
/// EOF এর বাইরে file বাড়ানো যাবে না, EOF পেরিয়ে থাকা অংশ
/// কেটে যায়, offset EOF এ বা তার পরে হলে শূন্য byte। সাধারণ
/// write এ পুরো buffer ই যাবে, file বাড়তে পারে।
pub fn constrained_write_len(
    offset: u64,
    data_len: usize,
    file_size: u64,
    constrained: bool,
) -> usize {
    if !constrained {
        return data_len;
    }
    let room = file_size.saturating_sub(offset);
    data_len.min(room.min(usize::MAX as u64) as usize)
}

/// Cleanup এ ব্যর্থ delete/flush এর জমা তালিকা। Cleanup এর
/// error ফেরত দেওয়ার পথ WinFsp এ নেই বলে পরের অনুমোদিত
/// ডাকে আবার চেষ্টা হয়। একই path বারবার জমবে না (ব্যর্থ
/// delete এর handle বারবার বন্ধ হলেও তালিকা বাড়বে না), আর
/// drive এর owner বদলালে আগের owner এর জমা কাজ নতুন owner
/// এর drive এ চলবে না বলে পুরোটা ফেলে দেওয়া হয়।
const MAX_PENDING_CLEANUP: usize = 1024;

#[derive(Default)]
pub struct PendingCleanup {
    deletes: Vec<(String, bool)>,
    flushes: Vec<String>,
}

impl PendingCleanup {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enqueue_delete(&mut self, path: String, directory: bool) {
        // সীমা: ব্যর্থ cleanup বারবার এলে তালিকা অনন্ত
        // বাড়বে না। সীমা পেরোলে নতুনটা জমে না, পুরনো
        // জমা কাজ আগে শেষ হওয়ার সুযোগ পায়।
        if self.deletes.len() < MAX_PENDING_CLEANUP
            && !self.deletes.contains(&(path.clone(), directory))
        {
            self.deletes.push((path, directory));
        }
    }

    pub fn enqueue_flush(&mut self, path: String) {
        if self.flushes.len() < MAX_PENDING_CLEANUP && !self.flushes.contains(&path) {
            self.flushes.push(path);
        }
    }

    pub fn clear(&mut self) {
        self.deletes.clear();
        self.flushes.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.deletes.is_empty() && self.flushes.is_empty()
    }

    /// জমা delete আবার চেষ্টা: সফলগুলো সরে, ব্যর্থ থাকে।
    /// Flush এর আগে delete: মুছতে চাওয়া file আগে upload
    /// queue তে উঠে যাবে না।
    pub fn retry_deletes(&mut self, mut remove: impl FnMut(&str, bool) -> bool) {
        self.deletes
            .retain(|(path, directory)| !remove(path, *directory));
    }

    /// জমা flush আবার চেষ্টা: সফলগুলো সরে, ব্যর্থ থাকে।
    pub fn retry_flushes(&mut self, mut flush: impl FnMut(&str) -> bool) {
        self.flushes.retain(|path| !flush(path));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn caller_cache_keys_on_pid_and_creation_time() {
        // F03: একই process এ সিদ্ধান্ত মনে থাকে, PID আবার
        // ব্যবহার হলে (তৈরির সময় আলাদা) পুরনো অনুমতি নয়।
        let mut cache = CallerCache::new();
        assert_eq!(cache.get("S-1-5-21-1", 42, 100), None);
        cache.put("S-1-5-21-1", 42, 100, true);
        assert_eq!(cache.get("S-1-5-21-1", 42, 100), Some(true));
        assert_eq!(cache.get("S-1-5-21-1", 42, 200), None);
        cache.put("S-1-5-21-1", 42, 200, false);
        assert_eq!(cache.get("S-1-5-21-1", 42, 200), Some(false));
        assert_eq!(cache.get("S-1-5-21-1", 42, 100), Some(true));
        // Owner বদলালে আগের হিসাব চলবে না।
        assert_eq!(cache.get("S-1-5-21-2", 42, 100), None);
        // তৈরির সময় অজানা হলে কিছুই মনে থাকে না।
        cache.put("S-1-5-21-2", 7, 0, true);
        assert_eq!(cache.get("S-1-5-21-2", 7, 0), None);
    }

    #[test]
    fn constrained_write_never_extends_past_eof() {
        // Paging write EOF পেরোলে কেটে যায়, file বাড়ে না।
        assert_eq!(constrained_write_len(8, 10, 12, true), 4);
        assert_eq!(constrained_write_len(12, 10, 12, true), 0);
        assert_eq!(constrained_write_len(99, 10, 12, true), 0);
        assert_eq!(constrained_write_len(0, 10, 12, true), 10);
        // সাধারণ write এ সীমা নেই।
        assert_eq!(constrained_write_len(99, 10, 12, false), 10);
    }

    #[test]
    fn pending_cleanup_dedups_retries_and_clears() {
        let mut pending = PendingCleanup::new();
        pending.enqueue_delete("/a.txt".into(), false);
        pending.enqueue_delete("/a.txt".into(), false);
        pending.enqueue_flush("/b.txt".into());
        pending.enqueue_flush("/b.txt".into());
        // Delete সফল, flush ব্যর্থ: শুধু flush টা থাকে।
        pending.retry_deletes(|_, _| true);
        pending.retry_flushes(|_| false);
        assert!(!pending.is_empty());
        pending.retry_flushes(|_| true);
        assert!(pending.is_empty());
        // Owner বদলালে আগের জমা কাজ ফেলে দেওয়া হয়।
        pending.enqueue_delete("/c.txt".into(), false);
        pending.clear();
        assert!(pending.is_empty());
        // সীমার বেশি জমে না।
        for i in 0..MAX_PENDING_CLEANUP + 10 {
            pending.enqueue_flush(format!("/f{i}.txt"));
        }
        assert_eq!(pending.flushes.len(), MAX_PENDING_CLEANUP);
    }

    #[test]
    fn caller_gate_cleanup_rules() {
        assert!(CallerGate::Allowed.may_act());
        assert!(CallerGate::Allowed.may_enqueue_cleanup());
        assert!(!CallerGate::Denied.may_act());
        assert!(!CallerGate::Denied.may_enqueue_cleanup());
        // Pid অজানা হলে সরাসরি কাজ নয়, কিন্তু cleanup জমা
        // রাখা যায় যাতে সম্পাদনা না হারায়।
        assert!(!CallerGate::UnknownPid.may_act());
        assert!(CallerGate::UnknownPid.may_enqueue_cleanup());
    }
}
