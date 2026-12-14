//! Telegram Drive core library.
//!
//! এখানে থাকে platform-নিরপেক্ষ আসল কাজ: encryption, file টুকরো করা
//! আর জোড়া লাগানো, checksum যাচাই, recovery code, index এর ধরন,
//! আর Telegram transport এর trait (আসল grammers adapter td-app এ)।
//! Windows এর WinFsp, tray, DPAPI এসব এখানে নেই, সেগুলো td-app আর
//! td-service এ থাকবে, যাতে core Linux এও test করা যায়।

pub mod activity;
pub mod crypto;
pub mod devices;
pub mod error;
pub mod index;
pub mod parts;
pub mod queue;
pub mod recovery;
pub mod telegram;
pub mod versions;

pub use error::{Error, Result};
