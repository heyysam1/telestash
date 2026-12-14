//! Telegram Drive ছোট service।
//!
//! দায়িত্ব একটাই: T: drive টা Explorer এ সবসময় ধরে রাখা, খুব কম
//! RAM এ। মূল app চললে named pipe IPC দিয়ে আসল file দেখায়,
//! মূল app বন্ধ বা lock থাকলে ভিতরে একটাই "app বন্ধ আছে" লেখা
//! file। UI, Telegram, encryption কিছুই এতে নেই, সব মূল app এ।
//!
//! চালানো: `td-service [--mount T:]`। Installer এটাকে Windows
//! service হিসেবে বসাবে যাতে PC চালু হলেই drive থাকে; SCM এর
//! সাথে জোড়া আর আসল mount আচরণ Windows এই যাচাই করতে হবে,
//! এই Linux VM এ তা সম্ভব নয়।

#[cfg(windows)]
fn main() {
    let mut mount_point = "T:".to_string();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--mount" => match args.next() {
                Some(value) => mount_point = value,
                None => {
                    eprintln!("td-service: --mount এর পরে drive letter লাগবে, যেমন T:");
                    std::process::exit(2);
                }
            },
            "--help" | "-h" => {
                println!("td-service [--mount T:]");
                println!("Telegram Drive এর T: drive ধরে রাখে। মূল app না চললে ভিতরে বন্ধের লেখা দেখায়।");
                return;
            }
            other => {
                eprintln!("td-service: অজানা option {other}");
                std::process::exit(2);
            }
        }
    }

    let _host = match td_mount::win::mount_drive(&mount_point) {
        Ok(host) => host,
        Err(err) => {
            eprintln!(
                "td-service: {mount_point} mount করা গেল না ({err:?})। \
                 WinFsp install আছে কিনা আর drive letter ফাঁকা কিনা দেখুন।"
            );
            std::process::exit(1);
        }
    };
    println!("td-service: {mount_point} mount হয়েছে, Telegram Drive ধরে রাখা আছে");

    // Dispatcher নিজের thread এ চলে, মূল thread শুধু অপেক্ষা করে।
    // Windows service হিসেবে চললে stop signal এ এখান থেকে বের
    // হতে হবে, সেই জোড়া installer এর ধাপে Windows এ যাচাই হবে।
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

#[cfg(not(windows))]
fn main() {
    println!("td-service: Windows-only component, nothing to do on this platform");
}
