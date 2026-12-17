//! একটাই app process: state folder এর lock file এ OS
//! file lock ধরে রাখা। দুটো instance একসাথে চললে একই
//! queue/session/staging নিয়ে টানাটানি করে হিসাব নষ্ট
//! হতো, আর দ্বিতীয়টার startup sweep প্রথমটার staged
//! plaintext মুছে দিত। Lock টা process মরলেই OS ছেড়ে
//! দেয়, crash এর পর আটকে থাকা lock file এর ঝামেলা
//! নেই। File টা মোছা হয় না: মুছলে দুটো process দুটো
//! আলাদা file এ lock ধরে দুজনেই নিজেকে একমাত্র ভাবত।
//!
//! Platform অনুযায়ী lock এর ধরন:
//! - Windows: `LockFileEx` byte-range lock, fail-immediately।
//!   অন্য handle ধরে থাকলে ERROR_LOCK_VIOLATION (33),
//!   সেটাই দ্বিতীয় instance এর চিহ্ন। Handle বন্ধ বা
//!   process শেষ হলেই OS ছাড়ে।
//! - Linux/macOS (unix): `flock(LOCK_EX | LOCK_NB)`, খোলা
//!   file description এর lock। Lock file symlink ধরে খোলা
//!   হয় না (`O_NOFOLLOW`) আর অধিকার শুধু মালিকের (0600)।
//!   Windows এ এই symlink/mode সুরক্ষা নেই, সেখানে state
//!   folder এর নিজের ACL ই ভরসা।
//! - অন্য platform: lock এর পথ নেই, চেষ্টা সবসময় সফল
//!   ধরা হয়, অর্থাৎ singleton সুরক্ষা সেখানে নেই। App
//!   আটকে দেওয়ার চেয়ে আগের আচরণ রাখা হয়েছে, তবে
//!   নতুন platform যোগ হলে এখানে আসল lock বসাতে হবে।
//!
//! Lock টা state folder প্রতি: আলাদা state folder (আলাদা
//! user, বা আলাদা `TD_HOME`) মানে আলাদা lock, সেখানে
//! দুটো instance একসাথে চলতে পারে। দ্বিতীয় instance
//! নিজে থেকে বন্ধ হয়ে যায়, আর uninstall এর cache/state
//! মোছা lock ধরা থাকলে থেমে যায়, চলা app এর নিচ থেকে
//! state মোছা হয় না।

use std::fs::File;
use std::io;
use std::path::Path;

/// ধরে রাখা instance lock। Drop হলেই (বা process
/// শেষ হলেই) lock ছাড়ে।
pub struct InstanceLock {
    _file: File,
}

/// State folder এ instance lock নেওয়ার চেষ্টা। অন্য
/// process ইতিমধ্যে ধরে থাকলে `Ok(None)`, নেওয়া গেলে
/// `Ok(Some(lock))`। আসল IO ব্যর্থতা error: lock
/// ছাড়া চুপচাপ এগিয়ে যাওয়া নয়।
pub fn acquire_instance_lock(dir: &Path) -> io::Result<Option<InstanceLock>> {
    let path = dir.join("instance.lock");
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Symlink ধরে অন্য file এ lock নয়, আর অধিকার
        // শুধু মালিকের।
        options.custom_flags(libc::O_NOFOLLOW).mode(0o600);
    }
    let file = options.open(&path)?;
    if try_lock_exclusive(&file)? {
        Ok(Some(InstanceLock { _file: file }))
    } else {
        Ok(None)
    }
}

#[cfg(unix)]
fn try_lock_exclusive(file: &File) -> io::Result<bool> {
    use std::os::unix::io::AsRawFd;
    // flock: খোলা file description এর lock, process
    // মরলে OS নিজেই ছাড়ে। LOCK_NB: অপেক্ষা নয়,
    // অন্য instance থাকলে তখনই জানা যাবে।
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(error)
    }
}

#[cfg(windows)]
fn try_lock_exclusive(file: &File) -> io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;
    // LockFileEx: byte range lock, handle বন্ধ/process
    // শেষ হলেই ছাড়ে। প্রথম byte টাই যথেষ্ট।
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        LockFileEx(
            file.as_raw_handle() as _,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    };
    if ok != 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    // ERROR_LOCK_VIOLATION (33): অন্য handle/process
    // ধরে আছে। সেটা ব্যর্থতা নয়, দ্বিতীয় instance।
    if error.raw_os_error() == Some(33) {
        Ok(false)
    } else {
        Err(error)
    }
}

#[cfg(not(any(unix, windows)))]
fn try_lock_exclusive(_file: &File) -> io::Result<bool> {
    // অজানা platform এ lock এর পথ নেই: app আটকানো
    // নয়, আগের আচরণই থাকে।
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("telestash-singleton-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn second_instance_is_refused_until_first_releases() {
        let dir = temp_dir("refused");
        let first = acquire_instance_lock(&dir).unwrap();
        assert!(first.is_some());
        // একই process এর দ্বিতীয় চেষ্টাও আটকাবে: lock
        // file description/handle ভিত্তিক, process ভিত্তিক
        // নয়।
        assert!(acquire_instance_lock(&dir).unwrap().is_none());
        drop(first);
        // ছাড়ার পর আবার নেওয়া যায়, crash এর পরের
        // start ও এভাবেই এগোবে।
        assert!(acquire_instance_lock(&dir).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
