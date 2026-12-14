//! বড় file টুকরো করা, checksum যাচাই, জোড়া লাগানো।
//!
//! নিয়ম (PLAN.md থেকে):
//! - Part এর আকার default 512MiB plaintext, Telegram এর 2GB সীমার
//!   অনেক নিচে, যাতে একটা part fail করলে কম আবার নামাতে হয় আর
//!   resume ভালো হয়।
//! - প্রতিটা part এর BLAKE3 checksum manifest এ থাকে, পুরো file এর
//!   plaintext BLAKE3 ও থাকে। যাচাই না মিললে file সম্পূর্ণ বলে
//!   দেখানো হবে না।
//! - Part এর ভিতরে 1MiB chunk ধরে encryption, তাই মাঝখান থেকে
//!   range read সম্ভব আর RAM এ পুরো file ওঠে না।
//!
//! Part এর byte গঠন: পরপর chunk record, প্রতিটা
//! `[ciphertext দৈর্ঘ্য u32 big-endian][ciphertext]`।

use std::collections::HashMap;
use std::io::{Read, Write};

use crate::crypto::{ChunkCipher, FileKey, CHUNK_SIZE, TAG_LEN};
use crate::error::{Error, Result};

/// Default part আকার: 512MiB plaintext।
pub const DEFAULT_PART_SIZE: u64 = 512 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartMeta {
    pub index: u32,
    /// Part এর ciphertext byte সংখ্যা (channel এ যা উঠবে)।
    pub ciphertext_len: u64,
    /// Ciphertext এর BLAKE3 hash, কাঁচা 32 byte।
    pub blake3: [u8; 32],
    /// এই part এ প্রথম chunk এর নম্বর।
    pub first_chunk: u32,
    pub chunk_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub file_id: [u8; 16],
    pub total_plaintext_len: u64,
    pub part_size: u64,
    pub chunk_size: u32,
    /// Chunk nonce এর random prefix, decrypt এ লাগে।
    pub nonce_prefix: [u8; 16],
    /// পুরো plaintext এর BLAKE3।
    pub plaintext_blake3: [u8; 32],
    pub parts: Vec<PartMeta>,
}

impl Manifest {
    /// সব part hash মিলিয়ে একটা root hash। Snapshot বা caption এ
    /// শুধু এটা রাখলেই পুরো manifest বদলানো ধরা পড়ে।
    pub fn merkle_root(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        for part in &self.parts {
            hasher.update(&part.blake3);
        }
        *hasher.finalize().as_bytes()
    }
}

fn read_up_to<R: Read>(reader: &mut R, max: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; max];
    let mut filled = 0;
    while filled < max {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}

/// File পড়ে encrypt করে part ধরে sink এ দেওয়া।
///
/// Sink প্রতিটা part পেয়ে channel এ তুলবে বা অস্থায়ী file এ লিখবে।
/// RAM এ একবারে একটা chunk আর একটা part এর ciphertext থাকে, তাই
/// আসল upload এ part_size ই RAM এর ব্যবহারিক সীমা ঠিক করে দেয়,
/// বড় part হলে sink কে disk এ লিখতে হবে।
pub fn split_and_encrypt<R: Read>(
    mut reader: R,
    file_id: [u8; 16],
    file_key: &FileKey,
    part_size: u64,
    chunk_size: usize,
    mut sink: impl FnMut(&PartMeta, &[u8]) -> Result<()>,
) -> Result<Manifest> {
    assert!(part_size > 0, "part_size must be positive");
    assert!(chunk_size > 0, "chunk_size must be positive");
    let cipher = ChunkCipher::new(file_key, file_id);
    let mut whole_hash = blake3::Hasher::new();
    let mut parts: Vec<PartMeta> = Vec::new();
    let mut total: u64 = 0;
    let mut chunk_index: u32 = 0;

    let mut part_buf: Vec<u8> = Vec::new();
    let mut part_plain: u64 = 0;
    let mut part_first_chunk: u32 = 0;
    let mut part_chunks: u32 = 0;

    // এক chunk আগাম পড়ে রাখা, যাতে শেষ chunk কোনটা তা জানা যায়।
    // খালি file হলেও একটা খালি শেষ chunk থাকবে, যাতে কেটে ফেলা
    // আর খালি file আলাদা করা যায়।
    let mut current = read_up_to(&mut reader, chunk_size)?;
    loop {
        let next = if current.is_empty() {
            Vec::new()
        } else {
            read_up_to(&mut reader, chunk_size)?
        };
        let is_last = next.is_empty();

        whole_hash.update(&current);
        total += current.len() as u64;
        let ciphertext = cipher.encrypt_chunk(chunk_index, is_last, &current);
        part_buf.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
        part_buf.extend_from_slice(&ciphertext);
        part_plain += current.len() as u64;
        part_chunks += 1;
        chunk_index += 1;

        if is_last || part_plain >= part_size {
            let meta = PartMeta {
                index: parts.len() as u32,
                ciphertext_len: part_buf.len() as u64,
                blake3: *blake3::hash(&part_buf).as_bytes(),
                first_chunk: part_first_chunk,
                chunk_count: part_chunks,
            };
            sink(&meta, &part_buf)?;
            parts.push(meta);
            part_buf = Vec::new();
            part_plain = 0;
            part_first_chunk = chunk_index;
            part_chunks = 0;
        }

        if is_last {
            break;
        }
        current = next;
    }

    Ok(Manifest {
        file_id,
        total_plaintext_len: total,
        part_size,
        chunk_size: chunk_size as u32,
        nonce_prefix: cipher.prefix(),
        plaintext_blake3: *whole_hash.finalize().as_bytes(),
        parts,
    })
}

/// একটা part এর checksum আর দৈর্ঘ্য manifest এর সাথে মেলানো।
/// Download এর পর decrypt শুরুর আগেই এটা চালাতে হবে।
pub fn verify_part(meta: &PartMeta, data: &[u8]) -> Result<()> {
    if data.len() as u64 != meta.ciphertext_len {
        return Err(Error::PartLength {
            index: meta.index,
            expected: meta.ciphertext_len,
            got: data.len() as u64,
        });
    }
    if blake3::hash(data).as_bytes() != &meta.blake3 {
        return Err(Error::PartChecksum { index: meta.index });
    }
    Ok(())
}

/// Part গুলো জোড়া লাগিয়ে decrypt করে writer এ লেখা।
///
/// Part যেকোনো ক্রমে আসতে পারে, index দিয়ে সাজানো হয়। কোনো part
/// missing, duplicate, checksum ভুল বা শেষে পুরো file এর hash না
/// মিললে error ফিরবে। Error হলে writer এ আংশিক data থাকতে পারে,
/// তাই আসল কাজে writer হবে অস্থায়ী file, সফল হলেই atomic rename
/// করে আসল জায়গায় বসবে (PLAN.md র নিয়ম)।
pub fn reassemble_and_decrypt<W: Write>(
    manifest: &Manifest,
    file_key: &FileKey,
    parts: &HashMap<u32, Vec<u8>>,
    mut writer: W,
) -> Result<u64> {
    let cipher = ChunkCipher::with_prefix(file_key, manifest.file_id, manifest.nonce_prefix);
    let total_chunks: u32 = manifest.parts.iter().map(|p| p.chunk_count).sum();
    let mut whole_hash = blake3::Hasher::new();
    let mut written: u64 = 0;
    let mut expected_chunk: u32 = 0;

    for meta in &manifest.parts {
        let data = parts
            .get(&meta.index)
            .ok_or(Error::MissingPart { index: meta.index })?;
        verify_part(meta, data)?;
        if meta.first_chunk != expected_chunk {
            return Err(Error::Malformed("part chunk numbering is not contiguous"));
        }

        let mut offset = 0usize;
        for i in 0..meta.chunk_count {
            if offset + 4 > data.len() {
                return Err(Error::Malformed("truncated chunk record header"));
            }
            let len = u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;
            if offset + len > data.len() {
                return Err(Error::Malformed("truncated chunk record body"));
            }
            if len < TAG_LEN || len > manifest.chunk_size as usize + TAG_LEN {
                return Err(Error::Malformed("chunk length out of range"));
            }
            let chunk_index = meta.first_chunk + i;
            let is_last = chunk_index + 1 == total_chunks;
            let plain = cipher.decrypt_chunk(chunk_index, is_last, &data[offset..offset + len])?;
            offset += len;
            whole_hash.update(&plain);
            writer.write_all(&plain)?;
            written += plain.len() as u64;
            expected_chunk += 1;
        }
        if offset != data.len() {
            return Err(Error::Malformed("trailing bytes in part"));
        }
    }

    if written != manifest.total_plaintext_len
        || whole_hash.finalize().as_bytes() != &manifest.plaintext_blake3
    {
        return Err(Error::FileChecksum);
    }
    writer.flush()?;
    Ok(written)
}

/// Default মাপে split করা, আসল কাজের জন্য।
pub fn split_default<R: Read>(
    reader: R,
    file_id: [u8; 16],
    file_key: &FileKey,
    sink: impl FnMut(&PartMeta, &[u8]) -> Result<()>,
) -> Result<Manifest> {
    split_and_encrypt(
        reader,
        file_id,
        file_key,
        DEFAULT_PART_SIZE,
        CHUNK_SIZE,
        sink,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Cursor;

    fn roundtrip(
        data: &[u8],
        part_size: u64,
        chunk_size: usize,
    ) -> (Manifest, HashMap<u32, Vec<u8>>, FileKey) {
        let fk = FileKey::generate();
        let mut parts = HashMap::new();
        let manifest = split_and_encrypt(
            Cursor::new(data.to_vec()),
            [3u8; 16],
            &fk,
            part_size,
            chunk_size,
            |meta, bytes| {
                parts.insert(meta.index, bytes.to_vec());
                Ok(())
            },
        )
        .unwrap();
        (manifest, parts, fk)
    }

    #[test]
    fn empty_file_roundtrip() {
        let (manifest, parts, fk) = roundtrip(b"", 1024, 256);
        assert_eq!(manifest.parts.len(), 1);
        let mut out = Vec::new();
        let n = reassemble_and_decrypt(&manifest, &fk, &parts, &mut out).unwrap();
        assert_eq!(n, 0);
        assert!(out.is_empty());
    }

    #[test]
    fn small_file_single_part() {
        let data = b"hello telegram drive";
        let (manifest, parts, fk) = roundtrip(data, 1024, 256);
        assert_eq!(manifest.parts.len(), 1);
        let mut out = Vec::new();
        reassemble_and_decrypt(&manifest, &fk, &parts, &mut out).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn large_file_many_parts_out_of_order() {
        // 3 MiB এর বেশি data, ছোট part/chunk দিয়ে বহু part বানানো।
        let data: Vec<u8> = (0..3_500_000u32).map(|i| (i % 251) as u8).collect();
        let (manifest, parts, fk) = roundtrip(&data, 512 * 1024, 64 * 1024);
        assert!(manifest.parts.len() >= 6, "parts: {}", manifest.parts.len());
        assert_eq!(manifest.total_plaintext_len, data.len() as u64);
        let mut out = Vec::new();
        reassemble_and_decrypt(&manifest, &fk, &parts, &mut out).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn exact_part_boundary() {
        let data = vec![9u8; 2048];
        let (manifest, parts, fk) = roundtrip(&data, 1024, 512);
        assert_eq!(manifest.parts.len(), 2);
        let mut out = Vec::new();
        reassemble_and_decrypt(&manifest, &fk, &parts, &mut out).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn corrupted_part_is_caught_by_checksum() {
        let data = vec![5u8; 5000];
        let (manifest, mut parts, fk) = roundtrip(&data, 1024, 256);
        parts.get_mut(&1).unwrap()[10] ^= 0xff;
        let mut out = Vec::new();
        let err = reassemble_and_decrypt(&manifest, &fk, &parts, &mut out).unwrap_err();
        assert!(matches!(err, Error::PartChecksum { index: 1 }));
    }

    #[test]
    fn missing_part_is_reported() {
        let data = vec![5u8; 5000];
        let (manifest, mut parts, fk) = roundtrip(&data, 1024, 256);
        parts.remove(&2);
        let mut out = Vec::new();
        let err = reassemble_and_decrypt(&manifest, &fk, &parts, &mut out).unwrap_err();
        assert!(matches!(err, Error::MissingPart { index: 2 }));
    }

    #[test]
    fn wrong_file_key_fails() {
        let (manifest, parts, _fk) = roundtrip(b"secret data here", 1024, 256);
        let wrong = FileKey::generate();
        let mut out = Vec::new();
        assert!(reassemble_and_decrypt(&manifest, &wrong, &parts, &mut out).is_err());
    }

    #[test]
    fn merkle_root_changes_with_parts() {
        let (m1, _, _) = roundtrip(b"aaaa", 1024, 256);
        let (m2, _, _) = roundtrip(b"bbbb", 1024, 256);
        assert_ne!(m1.merkle_root(), m2.merkle_root());
    }
}
