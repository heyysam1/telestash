use std::io;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] io::Error),

    #[error("decryption failed: wrong key, wrong passphrase, or corrupted data")]
    Decrypt,

    #[error("checksum mismatch in part {index}: data is corrupted or was tampered with")]
    PartChecksum { index: u32 },

    #[error("whole-file checksum mismatch after reassembly")]
    FileChecksum,

    #[error("part {index} is missing")]
    MissingPart { index: u32 },

    #[error("duplicate part {index}")]
    DuplicatePart { index: u32 },

    #[error("part {index} has wrong length: expected {expected}, got {got}")]
    PartLength { index: u32, expected: u64, got: u64 },

    #[error("malformed part data: {0}")]
    Malformed(&'static str),

    #[error("recovery code not found in the list")]
    RecoveryCodeNotFound,

    #[error("recovery code was already used")]
    RecoveryCodeUsed,

    #[error("deleting an unused recovery code needs explicit confirmation")]
    RecoveryDeleteNeedsConfirm,

    #[error("key derivation failed")]
    Kdf,

    #[error("operating system random source unavailable")]
    Random,

    #[error("part caption is {len} characters, over the 1024 character Telegram limit")]
    CaptionTooLong { len: usize },

    #[error("snapshot is corrupted or was tampered with")]
    SnapshotCorrupt,

    #[error("snapshot hash chain does not match the previous snapshot")]
    SnapshotChainMismatch,
}

pub type Result<T> = std::result::Result<T, Error>;
