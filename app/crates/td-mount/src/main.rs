//! Mount পরীক্ষার মুখ: খালি index নিয়ে FUSE mount।
//!
//! আসল app এ index channel থেকে আসবে আর content store হবে
//! Telegram part download/decrypt। এখানে কোনো dummy data নেই,
//! mount হলে খালি drive দেখাবে, file বানালে memory তে থাকবে
//! শুধু পরীক্ষার জন্য।

#[cfg(unix)]
fn main() {
    let mountpoint = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("ব্যবহার: td-mount <mountpoint>");
        std::process::exit(2);
    });
    // Mac এ /dev/fuse নেই, macFUSE নিজের পথে mount করে।
    #[cfg(target_os = "linux")]
    if !std::path::Path::new("/dev/fuse").exists() {
        eprintln!(
            "/dev/fuse নেই, এই system এ FUSE mount করা যাবে না। \
             Linux এ fuse3 package আর /dev/fuse device লাগবে, \
             container হলে --device /dev/fuse --cap-add SYS_ADMIN।"
        );
        std::process::exit(1);
    }
    let vfs = td_mount::Vfs::new(
        td_core::index::DriveIndex::new(),
        td_mount::MemoryStore::default(),
    );
    if let Err(e) = td_mount::fuse::mount(vfs, std::path::Path::new(&mountpoint)) {
        eprintln!("mount ব্যর্থ: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("td-mount FUSE পথ Unix এর জন্য, Windows এ WinFsp adapter আসবে।");
}
