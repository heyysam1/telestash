use crate::error::Result;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MessageRef {
    pub channel_id: i64,
    pub message_id: i64,
    pub date_unix: i64,
}

pub trait TelegramTransport {
    fn upload_part(&mut self, part_bytes: &[u8], encrypted_caption: &str) -> Result<MessageRef>;

    fn download_part(&mut self, message: MessageRef) -> Result<Vec<u8>>;

    fn scan_captions(&mut self, channel_id: i64) -> Result<Vec<(MessageRef, String)>>;
}
