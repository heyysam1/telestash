//! - `win` (Windows): WinFsp adapter, T: drive.
//! - `fuse` (Unix): fuser adapter, Mac/Linux folder mount.

#[cfg(unix)]
pub mod fuse;
pub mod ipc;
#[cfg(windows)]
pub mod win;

pub type Ino = u64;
pub const ROOT_INO: Ino = 1;

/// Reported volume size: the channel has no real quota, so the
/// drive advertises at least 1 TiB and always keeps headroom
/// above what is stored, so Explorer never shows a full drive
/// (or a copy dialog refusing for lack of space) just because
/// stored bytes passed the advertised size.
pub const VOLUME_MIN_CAPACITY: u64 = 1024 * 1024 * 1024 * 1024;
pub const VOLUME_HEADROOM: u64 = 64 * 1024 * 1024 * 1024;

pub fn volume_capacity(used_bytes: u64) -> u64 {
    VOLUME_MIN_CAPACITY.max(used_bytes.saturating_add(VOLUME_HEADROOM))
}

pub fn volume_free(used_bytes: u64) -> u64 {
    volume_capacity(used_bytes).saturating_sub(used_bytes)
}

/// Windows FILETIME (100ns ticks since 1601) for a Unix
/// timestamp. Unknown/pre-epoch times clamp to the Unix
/// epoch itself: returning 0 showed 1601 in Explorer,
/// while the FUSE side showed 1970 for the same node.
pub fn unix_to_filetime(unix: i64) -> u64 {
    (unix.max(0) as u64)
        .saturating_add(11_644_473_600)
        .saturating_mul(10_000_000)
}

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
    pub modified_unix: i64,
}

fn fold_for_match(text: &str) -> Vec<char> {
    use unicode_normalization::UnicodeNormalization;
    let folded: String = text
        .nfc()
        .collect::<String>()
        .chars()
        .flat_map(|c| match c {
            '\u{fb00}'..='\u{fb06}' => vec![c],
            'ß' | 'ẞ' => vec!['s', 's'],
            'ς' | 'σ' | 'Σ' => vec!['σ'],
            _ => c.to_uppercase().collect(),
        })
        .collect::<String>()
        .to_lowercase();
    folded.nfc().collect()
}

pub fn wildcard_match(pattern: &str, name: &str) -> bool {
    let mut pattern = fold_for_match(pattern);
    let name = fold_for_match(name);
    pattern.dedup_by(|a, b| *a == '*' && *b == '*');
    if pattern.iter().filter(|c| **c != '*').count() > name.len() {
        return false;
    }
    let (mut p, mut n) = (0usize, 0usize);
    let (mut star, mut star_name) = (None::<usize>, 0usize);
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            star_name = n;
            p += 1;
        } else if let Some(s) = star {
            p = s + 1;
            star_name += 1;
            n = star_name;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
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
    PermissionDenied,
    Io,
}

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
        if self.entries.len() >= 32 {
            self.entries.remove(0);
        }
        self.entries.push((pid, created, allowed));
    }
}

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

/// A directory continuation page serves entries cached by the
/// first page, so it must re-check what the first page checked:
/// if the drive locked (backend off) or the caller is no longer
/// allowed since then, the cached names must not leak.
pub fn continuation_allowed(backend_off: bool, caller: CallerGate) -> bool {
    !backend_off && caller.may_act()
}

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

    pub fn retry_deletes(&mut self, mut remove: impl FnMut(&str, bool) -> bool) {
        self.deletes
            .retain(|(path, directory)| !remove(path, *directory));
    }

    pub fn retry_flushes(&mut self, mut flush: impl FnMut(&str) -> bool) {
        self.flushes.retain(|path| !flush(path));
    }

    /// Take the whole queue out so a retry can run its
    /// (slow, IPC-bound) removes/flushes without holding
    /// the queue lock and stalling every enqueue behind
    /// it. Failures go back through `merge`.
    pub fn take_all(&mut self) -> PendingCleanup {
        std::mem::take(self)
    }

    /// Put back the entries a retry could not finish,
    /// keeping dedup and the cap against anything queued
    /// while the retry ran.
    pub fn merge(&mut self, other: PendingCleanup) {
        for (path, directory) in other.deletes {
            self.enqueue_delete(path, directory);
        }
        for path in other.flushes {
            self.enqueue_flush(path);
        }
    }
}

#[derive(Default)]
pub struct OpenPaths {
    entries: Vec<OpenPathEntry>,
    delete_pending: Vec<(String, bool)>,
}

struct OpenPathEntry {
    shared: std::sync::Weak<std::sync::Mutex<Option<String>>>,
    cleaned: bool,
}

/// What a WinFsp cleanup must do with its file. Delete-on-close
/// is only carried out by the last handle to clean up: while
/// another handle is still open the delete is recorded as
/// pending (blocking new opens and renames of the path) and
/// that handle's cleanup performs it instead of flushing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupAction {
    Flush,
    Delete,
    DeferDelete,
}

pub(crate) fn fold_component(name: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let folded: String = name
        .nfc()
        .collect::<String>()
        .chars()
        .flat_map(|c| match c {
            '\u{fb00}'..='\u{fb06}' => vec![c],
            'ß' | 'ẞ' => vec!['s', 's'],
            'ς' | 'σ' | 'Σ' => vec!['σ'],
            _ => c.to_uppercase().collect(),
        })
        .collect::<String>()
        .to_lowercase();
    folded.nfc().collect()
}

fn path_components(path: &str) -> Vec<&str> {
    path.split('/').filter(|part| !part.is_empty()).collect()
}

fn path_at_or_under(path: &str, root: &str) -> bool {
    let path = path_components(path);
    let root = path_components(root);
    path.len() >= root.len()
        && path
            .iter()
            .zip(root.iter())
            .all(|(a, b)| fold_component(a) == fold_component(b))
}

impl OpenPaths {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, path: String) -> std::sync::Arc<std::sync::Mutex<Option<String>>> {
        self.entries.retain(|entry| entry.shared.strong_count() > 0);
        let shared = std::sync::Arc::new(std::sync::Mutex::new(Some(path)));
        self.entries.push(OpenPathEntry {
            shared: std::sync::Arc::downgrade(&shared),
            cleaned: false,
        });
        shared
    }

    fn mark_cleaned(&mut self, handle: &std::sync::Arc<std::sync::Mutex<Option<String>>>) {
        for entry in &mut self.entries {
            if entry
                .shared
                .upgrade()
                .is_some_and(|shared| std::sync::Arc::ptr_eq(&shared, handle))
            {
                entry.cleaned = true;
            }
        }
    }

    /// Record that this handle's cleanup ran without acting on
    /// the file (for example a denied caller), so it no longer
    /// blocks a pending delete as an open handle.
    pub fn note_cleanup(&mut self, handle: &std::sync::Arc<std::sync::Mutex<Option<String>>>) {
        self.mark_cleaned(handle);
    }

    pub fn mark_delete_pending(&mut self, path: &str, directory: bool) {
        if !self.is_delete_pending(path) {
            self.delete_pending.push((path.to_string(), directory));
        }
    }

    pub fn clear_delete_pending(&mut self, path: &str) {
        self.delete_pending.retain(|(pending, _)| {
            !path_at_or_under(pending, path) || !path_at_or_under(path, pending)
        });
    }

    /// Exact-path delete pending (a pending parent directory
    /// does not make this path itself delete-pending).
    pub fn is_delete_pending(&self, path: &str) -> bool {
        self.delete_pending
            .iter()
            .any(|(pending, _)| path_at_or_under(pending, path) && path_at_or_under(path, pending))
    }

    /// A new open/create at `path` must fail while it, or a
    /// parent directory, is delete-pending.
    pub fn delete_pending_blocks(&self, path: &str) -> bool {
        self.delete_pending
            .iter()
            .any(|(pending, _)| path_at_or_under(path, pending))
    }

    /// A rename of `path` must fail while it, a parent, or
    /// anything under it is delete-pending.
    pub fn delete_pending_blocks_rename(&self, path: &str) -> bool {
        self.delete_pending
            .iter()
            .any(|(pending, _)| path_at_or_under(path, pending) || path_at_or_under(pending, path))
    }

    /// Decide one handle's cleanup atomically: mark this
    /// handle cleaned, then delete only when no other
    /// not-yet-cleaned handle has the path (or a child of it)
    /// open. A deferred or proceeding delete stays recorded
    /// as pending until the caller reports the remove done
    /// via `clear_delete_pending`, so opens and renames stay
    /// blocked while the remove is in flight or queued for
    /// retry.
    /// A recorded pending delete whose last open handle has
    /// cleaned up, ready to be carried out or queued for
    /// retry by whoever notices first.
    pub fn pending_delete_ready(&self, path: &str) -> bool {
        self.is_delete_pending(path)
            && !self.entries.iter().any(|entry| {
                !entry.cleaned
                    && entry.shared.upgrade().is_some_and(|shared| {
                        shared
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .as_deref()
                            .is_some_and(|current| path_at_or_under(current, path))
                    })
            })
    }

    /// A pending delete of `path` or a parent directory that
    /// became ready when the last handle under it cleaned
    /// up, so the caller can queue the remove even though
    /// this cleanup was for a child path.
    pub fn ready_pending_delete(&self, path: &str) -> Option<(String, bool)> {
        self.delete_pending
            .iter()
            .find(|(pending, _)| {
                path_at_or_under(path, pending) && self.pending_delete_ready(pending)
            })
            .cloned()
    }

    /// Every pending delete whose last open handle has
    /// cleaned up, for cleanups that do not know their own
    /// path any more (detached handle) or only know a child
    /// path (parent directory waiting on its last child).
    pub fn any_ready_pending_deletes(&self) -> Vec<(String, bool)> {
        self.delete_pending
            .iter()
            .filter(|(pending, _)| self.pending_delete_ready(pending))
            .cloned()
            .collect()
    }

    pub fn cleanup_action(
        &mut self,
        path: &str,
        handle: &std::sync::Arc<std::sync::Mutex<Option<String>>>,
        own_delete_pending: bool,
        directory: bool,
    ) -> CleanupAction {
        self.mark_cleaned(handle);
        if !own_delete_pending && !self.is_delete_pending(path) {
            return CleanupAction::Flush;
        }
        self.mark_delete_pending(path, directory);
        let other_open = self.entries.iter().any(|entry| {
            if entry.cleaned {
                return false;
            }
            let Some(shared) = entry.shared.upgrade() else {
                return false;
            };
            if std::sync::Arc::ptr_eq(&shared, handle) {
                return false;
            }
            let current = shared.lock().unwrap_or_else(|e| e.into_inner()).clone();
            current
                .as_deref()
                .is_some_and(|current| path_at_or_under(current, path))
        });
        if other_open {
            CleanupAction::DeferDelete
        } else {
            CleanupAction::Delete
        }
    }

    pub fn rename(&mut self, from: &str, to: &str, replace: bool) {
        if path_at_or_under(from, to) && path_at_or_under(to, from) {
            return;
        }
        let from_depth = path_components(from).len();
        if from_depth == 0 {
            return;
        }
        self.entries.retain(|entry| entry.shared.strong_count() > 0);
        for entry in &self.entries {
            let Some(shared) = entry.shared.upgrade() else {
                continue;
            };
            let mut slot = shared.lock().unwrap_or_else(|e| e.into_inner());
            let Some(path) = slot.clone() else {
                continue;
            };
            if replace && path_at_or_under(&path, to) {
                *slot = None;
            } else if path_at_or_under(&path, from) {
                let suffix = path_components(&path)[from_depth..].join("/");
                *slot = Some(if suffix.is_empty() {
                    to.to_string()
                } else {
                    format!("{to}/{suffix}")
                });
            }
        }
    }

    pub fn detach(&mut self, path: &str) {
        self.detach_except(path, None);
    }

    pub fn detach_except(
        &mut self,
        path: &str,
        except: Option<&std::sync::Arc<std::sync::Mutex<Option<String>>>>,
    ) {
        self.entries.retain(|entry| entry.shared.strong_count() > 0);
        for entry in &self.entries {
            let Some(shared) = entry.shared.upgrade() else {
                continue;
            };
            if except.is_some_and(|keep| std::sync::Arc::ptr_eq(keep, &shared)) {
                continue;
            }
            let mut slot = shared.lock().unwrap_or_else(|e| e.into_inner());
            if slot
                .as_deref()
                .is_some_and(|current| path_at_or_under(current, path))
            {
                *slot = None;
            }
        }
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
        assert!(wildcard_match("strasse*", "straße.txt"));
        assert!(wildcard_match("STRASSE*", "Straße.txt"));
        assert!(wildcard_match("οδοσ*", "ΟΔΟΣ.txt"));
        assert!(wildcard_match("cafe\u{301}*", "café.txt"));
        assert!(!wildcard_match("fi*", "ﬁle.txt"));
        assert!(wildcard_match(&"*".repeat(10_000), "anything"));
        assert!(!wildcard_match(&"*a".repeat(5_000), "bbbb"));
    }

    #[test]
    fn caller_cache_keys_on_pid_and_creation_time() {
        let mut cache = CallerCache::new();
        assert_eq!(cache.get("S-1-5-21-1", 42, 100), None);
        cache.put("S-1-5-21-1", 42, 100, true);
        assert_eq!(cache.get("S-1-5-21-1", 42, 100), Some(true));
        assert_eq!(cache.get("S-1-5-21-1", 42, 200), None);
        cache.put("S-1-5-21-1", 42, 200, false);
        assert_eq!(cache.get("S-1-5-21-1", 42, 200), Some(false));
        assert_eq!(cache.get("S-1-5-21-1", 42, 100), Some(true));
        assert_eq!(cache.get("S-1-5-21-2", 42, 100), None);
        cache.put("S-1-5-21-2", 7, 0, true);
        assert_eq!(cache.get("S-1-5-21-2", 7, 0), None);
    }

    #[test]
    fn constrained_write_never_extends_past_eof() {
        assert_eq!(constrained_write_len(8, 10, 12, true), 4);
        assert_eq!(constrained_write_len(12, 10, 12, true), 0);
        assert_eq!(constrained_write_len(99, 10, 12, true), 0);
        assert_eq!(constrained_write_len(0, 10, 12, true), 10);
        assert_eq!(constrained_write_len(99, 10, 12, false), 10);
    }

    #[test]
    fn pending_cleanup_dedups_retries_and_clears() {
        let mut pending = PendingCleanup::new();
        pending.enqueue_delete("/a.txt".into(), false);
        pending.enqueue_delete("/a.txt".into(), false);
        pending.enqueue_flush("/b.txt".into());
        pending.enqueue_flush("/b.txt".into());
        pending.retry_deletes(|_, _| true);
        pending.retry_flushes(|_| false);
        assert!(!pending.is_empty());
        pending.retry_flushes(|_| true);
        assert!(pending.is_empty());
        pending.enqueue_delete("/c.txt".into(), false);
        pending.clear();
        assert!(pending.is_empty());
        for i in 0..MAX_PENDING_CLEANUP + 10 {
            pending.enqueue_flush(format!("/f{i}.txt"));
        }
        assert_eq!(pending.flushes.len(), MAX_PENDING_CLEANUP);

        // Take/merge: a retry runs unlocked, failures come
        // back without duplicating what queued meanwhile.
        let mut pending = PendingCleanup::new();
        pending.enqueue_delete("/a.txt".into(), false);
        pending.enqueue_flush("/b.txt".into());
        let mut taken = pending.take_all();
        assert!(pending.is_empty());
        pending.enqueue_delete("/a.txt".into(), false);
        taken.retry_deletes(|_, _| false);
        taken.retry_flushes(|_| false);
        pending.merge(taken);
        assert_eq!(pending.deletes.len(), 1);
        assert_eq!(pending.flushes.len(), 1);
    }

    #[test]
    fn filetime_clamps_unknown_to_unix_epoch() {
        assert_eq!(unix_to_filetime(0), 116_444_736_000_000_000);
        assert_eq!(unix_to_filetime(-5), unix_to_filetime(0));
        assert_eq!(
            unix_to_filetime(1_700_000_000),
            (1_700_000_000 + 11_644_473_600) * 10_000_000
        );
        assert_eq!(unix_to_filetime(i64::MAX), u64::MAX);
    }

    #[test]
    fn volume_capacity_keeps_headroom_above_used() {
        assert_eq!(volume_capacity(0), VOLUME_MIN_CAPACITY);
        assert_eq!(volume_free(0), VOLUME_MIN_CAPACITY);
        let small = 5 * 1024 * 1024 * 1024;
        assert_eq!(volume_capacity(small), VOLUME_MIN_CAPACITY);
        assert_eq!(volume_free(small), VOLUME_MIN_CAPACITY - small);
        let big = 2 * VOLUME_MIN_CAPACITY;
        assert_eq!(volume_capacity(big), big + VOLUME_HEADROOM);
        assert_eq!(volume_free(big), VOLUME_HEADROOM);
        assert_eq!(volume_free(u64::MAX), 0);
    }

    #[test]
    fn continuation_page_rechecks_locked_and_caller() {
        assert!(continuation_allowed(false, CallerGate::Allowed));
        assert!(!continuation_allowed(true, CallerGate::Allowed));
        assert!(!continuation_allowed(false, CallerGate::Denied));
        assert!(!continuation_allowed(false, CallerGate::UnknownPid));
        assert!(!continuation_allowed(true, CallerGate::Denied));
    }

    #[test]
    fn caller_gate_cleanup_rules() {
        assert!(CallerGate::Allowed.may_act());
        assert!(CallerGate::Allowed.may_enqueue_cleanup());
        assert!(!CallerGate::Denied.may_act());
        assert!(!CallerGate::Denied.may_enqueue_cleanup());
        assert!(!CallerGate::UnknownPid.may_act());
        assert!(CallerGate::UnknownPid.may_enqueue_cleanup());
    }

    #[test]
    fn open_paths_rename_moves_all_handles_and_detaches_replaced() {
        let mut open = OpenPaths::new();
        let a = open.register("/Docs/a.txt".into());
        let b = open.register("/docs/A.TXT".into());
        let dest = open.register("/Docs/b.txt".into());
        let child = open.register("/Docs/sub/c.txt".into());
        let other = open.register("/Elsewhere/a.txt".into());
        open.rename("/Docs/a.txt", "/Docs/b.txt", true);
        assert_eq!(a.lock().unwrap().as_deref(), Some("/Docs/b.txt"));
        assert_eq!(b.lock().unwrap().as_deref(), Some("/Docs/b.txt"));
        assert_eq!(dest.lock().unwrap().as_deref(), None);
        assert_eq!(other.lock().unwrap().as_deref(), Some("/Elsewhere/a.txt"));
        open.rename("/Docs", "/Papers", false);
        assert_eq!(child.lock().unwrap().as_deref(), Some("/Papers/sub/c.txt"));
        assert_eq!(a.lock().unwrap().as_deref(), Some("/Papers/b.txt"));
        open.detach_except("/Papers/b.txt", Some(&a));
        assert_eq!(a.lock().unwrap().as_deref(), Some("/Papers/b.txt"));
        assert_eq!(b.lock().unwrap().as_deref(), None);
        assert_eq!(child.lock().unwrap().as_deref(), Some("/Papers/sub/c.txt"));
        open.detach("/Papers/b.txt");
        assert_eq!(a.lock().unwrap().as_deref(), None);
        let kelvin = open.register("/\u{212a}/a.txt".to_string());
        open.rename("/K", "/Moved", false);
        assert_eq!(kelvin.lock().unwrap().as_deref(), Some("/Moved/a.txt"));
        let sharp = open.register("/SS/b.txt".to_string());
        open.rename("/ß", "/Sharp", false);
        assert_eq!(sharp.lock().unwrap().as_deref(), Some("/Sharp/b.txt"));
        let nfd = open.register("/cafe\u{301}/c.txt".to_string());
        open.rename("/caf\u{e9}", "/Cafe", false);
        assert_eq!(nfd.lock().unwrap().as_deref(), Some("/Cafe/c.txt"));
        drop(other);
        open.rename("/Papers", "/Docs", false);
        assert_eq!(child.lock().unwrap().as_deref(), Some("/Docs/sub/c.txt"));
    }

    #[test]
    fn delete_on_close_waits_for_last_cleanup() {
        let mut open = OpenPaths::new();
        let writer = open.register("/Docs/a.txt".into());
        let deleter = open.register("/docs/A.TXT".into());
        // First cleanup asks for delete while the writer is
        // still open: defer, and block new opens/renames.
        assert_eq!(
            open.cleanup_action("/docs/A.TXT", &deleter, true, false),
            CleanupAction::DeferDelete
        );
        assert!(open.is_delete_pending("/Docs/a.txt"));
        assert!(open.delete_pending_blocks("/Docs/a.txt"));
        assert!(open.delete_pending_blocks_rename("/Docs"));
        assert!(!open.delete_pending_blocks("/Docs/other.txt"));
        // The writer's cleanup is the last one: it deletes
        // instead of flushing, even though it never asked.
        assert_eq!(
            open.cleanup_action("/Docs/a.txt", &writer, false, false),
            CleanupAction::Delete
        );
        // Still recorded until the remove is reported done.
        assert!(open.is_delete_pending("/Docs/a.txt"));
        open.clear_delete_pending("/Docs/a.txt");
        assert!(!open.is_delete_pending("/Docs/a.txt"));

        // A handle that already cleaned up (flush) does not
        // block a later delete cleanup.
        let first = open.register("/b.txt".into());
        let second = open.register("/b.txt".into());
        assert_eq!(
            open.cleanup_action("/b.txt", &first, false, false),
            CleanupAction::Flush
        );
        assert_eq!(
            open.cleanup_action("/b.txt", &second, true, false),
            CleanupAction::Delete
        );
        open.clear_delete_pending("/b.txt");

        // A pending parent blocks children but is not itself
        // the child's exact pending delete.
        open.mark_delete_pending("/Docs", true);
        assert!(open.delete_pending_blocks("/Docs/new.txt"));
        assert!(!open.is_delete_pending("/Docs/new.txt"));
        open.clear_delete_pending("/Docs");
        assert!(!open.delete_pending_blocks("/Docs/new.txt"));

        // A directory delete deferred by an open child
        // becomes ready at the child's cleanup.
        let dir = open.register("/Dir".into());
        let child = open.register("/Dir/a.txt".into());
        assert_eq!(
            open.cleanup_action("/Dir", &dir, true, true),
            CleanupAction::DeferDelete
        );
        assert_eq!(open.ready_pending_delete("/Dir/a.txt"), None);
        assert_eq!(
            open.cleanup_action("/Dir/a.txt", &child, true, false),
            CleanupAction::Delete
        );
        assert_eq!(
            open.ready_pending_delete("/Dir/a.txt"),
            Some(("/Dir".to_string(), true))
        );
        open.clear_delete_pending("/Dir");
        open.clear_delete_pending("/Dir/a.txt");

        // The last child closing normally (plain flush, no
        // delete of its own) also makes the pending parent
        // ready; the caller queues it from this scan.
        let dir = open.register("/Dir2".into());
        let child = open.register("/Dir2/a.txt".into());
        assert_eq!(
            open.cleanup_action("/Dir2", &dir, true, true),
            CleanupAction::DeferDelete
        );
        assert!(open.any_ready_pending_deletes().is_empty());
        assert_eq!(
            open.cleanup_action("/Dir2/a.txt", &child, false, false),
            CleanupAction::Flush
        );
        assert_eq!(
            open.any_ready_pending_deletes(),
            vec![("/Dir2".to_string(), true)]
        );
        open.clear_delete_pending("/Dir2");
    }
}
