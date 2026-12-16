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
}
