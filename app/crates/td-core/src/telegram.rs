//! Telegram transport এর trait, আসল adapter td-app এ।
//!
//! সিদ্ধান্ত: প্রথমে grammers (পুরো Rust, হালকা,
//! MIT/Apache) দিয়ে ছোট পরীক্ষা, login, channel বানানো, admin যোগ,
//! file ওঠানামা, history scan। আটকালে tdlib-rs, তখন RAM মেপে
//! জানাতে হবে। Bot API চলবে না, সীমা 50MB/20MB।
//!
//! এই trait টা রাখা হয়েছে যাতে core এর বাকি অংশ Telegram library
//! না জেনেই test করা যায়, আর adapter বদলালে core বদলাতে না হয়।
//! আসল adapter td-app এ আছে, আসল account এ পরীক্ষা বাকি।

use crate::error::Result;

/// Channel এ একটা part message এর ঠিকানা। পরিচয় নয়, শুধু ঠিকানা,
/// পরিচয় file_id + part নম্বর + hash দিয়ে হয়।
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MessageRef {
    pub channel_id: i64,
    pub message_id: i64,
    /// Telegram server এর message সময়, 0 মানে জানা নেই।
    /// Journal record এর নিজের দাবি করা সময়ের সাথে মিলিয়ে
    /// backdated trash/purge ধরা হয়: record লেখক সময়
    /// পেছাতে পারে, server সময় পারে না।
    pub date_unix: i64,
}

/// Part ওঠানামা আর caption পড়ার কাজ। Async adapter এলে এই trait
/// এর async রূপ আসবে, এখন গঠনটা ঠিক করে রাখা হলো।
pub trait TelegramTransport {
    /// Encrypted part document হিসেবে তোলা, caption এ encrypted
    /// recovery record সহ। FLOOD_WAIT এলে পুরো সময় অপেক্ষা করতে
    /// হবে, এটা adapter এর দায়িত্ব।
    fn upload_part(&mut self, part_bytes: &[u8], encrypted_caption: &str) -> Result<MessageRef>;

    /// Part নামানো। বড় part টুকরো ধরে নামাতে হবে যাতে RAM না ভরে,
    /// সেই streaming রূপ adapter এর সাথে আসবে।
    fn download_part(&mut self, message: MessageRef) -> Result<Vec<u8>>;

    /// Channel history scan করে caption গুলো পড়া, index rebuild এর
    /// জন্য। File download না করেই শুধু message পড়া।
    fn scan_captions(&mut self, channel_id: i64) -> Result<Vec<(MessageRef, String)>>;
}
