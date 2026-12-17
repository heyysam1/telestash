use std::collections::HashMap;
use std::io::{Read, Write};

use crate::crypto::{ChunkCipher, FileKey, TAG_LEN};
use crate::error::{Error, Result};

pub const DEFAULT_PART_SIZE: u64 = 512 * 1024 * 1024;

pub const MAX_MANIFEST_PARTS: usize = 262_144;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartMeta {
    pub index: u32,
    pub ciphertext_len: u64,
    pub blake3: [u8; 32],
    pub first_chunk: u32,
    pub chunk_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub file_id: [u8; 16],
    pub total_plaintext_len: u64,
    pub part_size: u64,
    pub chunk_size: u32,
    pub nonce_prefix: [u8; 16],
    pub plaintext_blake3: [u8; 32],
    pub parts: Vec<PartMeta>,
}

impl Manifest {
    pub fn merkle_root(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        for part in &self.parts {
            hasher.update(&part.blake3);
        }
        *hasher.finalize().as_bytes()
    }

    pub fn validate(&self) -> Result<()> {
        let bad = |msg: &'static str| Err(Error::Malformed(msg));
        if self.chunk_size == 0 || self.chunk_size > 64 * 1024 * 1024 {
            return bad("chunk size out of range");
        }
        if self.part_size == 0 {
            return bad("part size is zero");
        }
        if self.parts.is_empty() {
            return bad("manifest has no parts");
        }
        if self.parts.len() > MAX_MANIFEST_PARTS {
            return bad("manifest has too many parts");
        }
        let chunk = self.chunk_size as u64;
        let total_chunks: u64 = if self.total_plaintext_len == 0 {
            1
        } else {
            self.total_plaintext_len.div_ceil(chunk)
        };
        if total_chunks > u32::MAX as u64 {
            return bad("too many chunks");
        }
        let last_chunk_plain = if self.total_plaintext_len == 0 {
            0
        } else {
            self.total_plaintext_len - (total_chunks - 1) * chunk
        };
        let mut expected_first: u64 = 0;
        for (position, part) in self.parts.iter().enumerate() {
            if part.index as usize != position {
                return bad("part indexes are not sequential");
            }
            if part.chunk_count == 0 {
                return bad("part has no chunks");
            }
            if part.first_chunk as u64 != expected_first {
                return bad("part chunk numbering is not contiguous");
            }
            let part_end_chunk = expected_first + part.chunk_count as u64;
            if part_end_chunk > total_chunks {
                return bad("part chunks exceed file size");
            }
            let full_chunks = if part_end_chunk == total_chunks {
                part.chunk_count as u64 - 1
            } else {
                part.chunk_count as u64
            };
            let part_plain = full_chunks
                .checked_mul(chunk)
                .and_then(|v| {
                    v.checked_add(if part_end_chunk == total_chunks {
                        last_chunk_plain
                    } else {
                        0
                    })
                })
                .ok_or(Error::Malformed("part plaintext size overflow"))?;
            let expected_len = part_plain
                .checked_add(part.chunk_count as u64 * (4 + TAG_LEN as u64))
                .ok_or(Error::Malformed("part ciphertext size overflow"))?;
            if part.ciphertext_len != expected_len {
                return bad("part ciphertext length does not match manifest");
            }
            if part_plain >= self.part_size.saturating_add(chunk)
                || (position + 1 < self.parts.len() && part_plain < self.part_size)
            {
                return bad("part plaintext size does not match part size");
            }
            expected_first = part_end_chunk;
        }
        if expected_first != total_chunks {
            return bad("manifest chunks do not cover the file");
        }
        Ok(())
    }
}

fn read_up_to<R: Read>(reader: &mut R, max: usize) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut buf = zeroize::Zeroizing::new(vec![0u8; max]);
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

pub enum PartSinkEvent<'a> {
    Record { part_index: u32, bytes: &'a [u8] },
    Finished(&'a PartMeta),
}

pub fn split_and_encrypt_streaming<R: Read>(
    mut reader: R,
    file_id: [u8; 16],
    file_key: &FileKey,
    part_size: u64,
    chunk_size: usize,
    mut sink: impl FnMut(PartSinkEvent<'_>) -> Result<()>,
) -> Result<Manifest> {
    if part_size == 0 || chunk_size == 0 || chunk_size > 64 * 1024 * 1024 {
        return Err(Error::Malformed("part/chunk size out of range"));
    }
    let mut cipher = ChunkCipher::new(file_key, file_id)?;
    let mut whole_hash = blake3::Hasher::new();
    let mut parts: Vec<PartMeta> = Vec::new();
    let mut total: u64 = 0;
    let mut chunk_index: u32 = 0;

    let mut part_hasher = blake3::Hasher::new();
    let mut part_ciphertext_len: u64 = 0;
    let mut part_plain: u64 = 0;
    let mut part_first_chunk: u32 = 0;
    let mut part_chunks: u32 = 0;

    let mut current = read_up_to(&mut reader, chunk_size)?;
    loop {
        let next = if current.is_empty() {
            zeroize::Zeroizing::new(Vec::new())
        } else {
            read_up_to(&mut reader, chunk_size)?
        };
        let is_last = next.is_empty();

        whole_hash.update(&current);
        total = total
            .checked_add(current.len() as u64)
            .ok_or(Error::Malformed("file too large"))?;
        let ciphertext = cipher.encrypt_chunk(chunk_index, is_last, &current)?;
        let mut record = Vec::with_capacity(4 + ciphertext.len());
        record.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
        record.extend_from_slice(&ciphertext);
        part_hasher.update(&record);
        part_ciphertext_len += record.len() as u64;
        sink(PartSinkEvent::Record {
            part_index: u32::try_from(parts.len())
                .map_err(|_| Error::Malformed("too many parts"))?,
            bytes: &record,
        })?;
        part_plain += current.len() as u64;
        part_chunks = part_chunks
            .checked_add(1)
            .ok_or(Error::Malformed("too many chunks in part"))?;
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(Error::Malformed("too many chunks"))?;

        if is_last || part_plain >= part_size {
            let meta = PartMeta {
                index: u32::try_from(parts.len())
                    .map_err(|_| Error::Malformed("too many parts"))?,
                ciphertext_len: part_ciphertext_len,
                blake3: *part_hasher.finalize().as_bytes(),
                first_chunk: part_first_chunk,
                chunk_count: part_chunks,
            };
            sink(PartSinkEvent::Finished(&meta))?;
            parts.push(meta);
            part_hasher = blake3::Hasher::new();
            part_ciphertext_len = 0;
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

pub fn split_and_encrypt<R: Read>(
    reader: R,
    file_id: [u8; 16],
    file_key: &FileKey,
    part_size: u64,
    chunk_size: usize,
    mut sink: impl FnMut(&PartMeta, &[u8]) -> Result<()>,
) -> Result<Manifest> {
    let mut part_buf: Vec<u8> = Vec::new();
    split_and_encrypt_streaming(reader, file_id, file_key, part_size, chunk_size, |event| {
        match event {
            PartSinkEvent::Record { bytes, .. } => {
                part_buf.extend_from_slice(bytes);
                Ok(())
            }
            PartSinkEvent::Finished(meta) => {
                let result = sink(meta, &part_buf);
                part_buf = Vec::new();
                result
            }
        }
    })
}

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

pub struct PartDecryptor<'a> {
    manifest: &'a Manifest,
    cipher: ChunkCipher,
    total_chunks: u32,
    next_part: usize,
    whole_hash: blake3::Hasher,
    written: u64,
}

impl<'a> PartDecryptor<'a> {
    pub fn new(manifest: &'a Manifest, file_key: &FileKey) -> Result<Self> {
        manifest.validate()?;
        let total_chunks = manifest
            .parts
            .iter()
            .try_fold(0u32, |acc, p| acc.checked_add(p.chunk_count))
            .ok_or(Error::Malformed("too many chunks"))?;
        Ok(Self {
            manifest,
            cipher: ChunkCipher::with_prefix(file_key, manifest.file_id, manifest.nonce_prefix),
            total_chunks,
            next_part: 0,
            whole_hash: blake3::Hasher::new(),
            written: 0,
        })
    }

    pub fn decrypt_part<W: Write>(&mut self, data: &[u8], writer: &mut W) -> Result<()> {
        let meta = self
            .manifest
            .parts
            .get(self.next_part)
            .ok_or(Error::Malformed("more parts than the manifest has"))?;
        verify_part(meta, data)?;
        let mut offset = 0usize;
        for i in 0..meta.chunk_count {
            if offset + 4 > data.len() {
                return Err(Error::Malformed("truncated chunk record header"));
            }
            let len = u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;
            if offset.checked_add(len).is_none_or(|end| end > data.len()) {
                return Err(Error::Malformed("truncated chunk record body"));
            }
            if len < TAG_LEN || len > self.manifest.chunk_size as usize + TAG_LEN {
                return Err(Error::Malformed("chunk length out of range"));
            }
            let chunk_index = meta.first_chunk + i;
            let is_last = chunk_index + 1 == self.total_chunks;
            let plain = zeroize::Zeroizing::new(self.cipher.decrypt_chunk(
                chunk_index,
                is_last,
                &data[offset..offset + len],
            )?);
            offset += len;
            self.whole_hash.update(&plain);
            writer.write_all(&plain)?;
            self.written += plain.len() as u64;
        }
        if offset != data.len() {
            return Err(Error::Malformed("trailing bytes in part"));
        }
        self.next_part += 1;
        Ok(())
    }

    pub fn decrypt_part_reader<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<()> {
        let meta = self
            .manifest
            .parts
            .get(self.next_part)
            .cloned()
            .ok_or(Error::Malformed("more parts than the manifest has"))?;
        let mut part_hash = blake3::Hasher::new();
        let mut total_read = 0u64;
        for i in 0..meta.chunk_count {
            let mut header = [0u8; 4];
            reader.read_exact(&mut header)?;
            part_hash.update(&header);
            total_read += 4;
            let len = u32::from_be_bytes(header) as usize;
            if len < TAG_LEN || len > self.manifest.chunk_size as usize + TAG_LEN {
                return Err(Error::Malformed("chunk length out of range"));
            }
            let mut record = vec![0u8; len];
            reader.read_exact(&mut record)?;
            part_hash.update(&record);
            total_read += len as u64;
            let chunk_index = meta.first_chunk + i;
            let is_last = chunk_index + 1 == self.total_chunks;
            let plain = zeroize::Zeroizing::new(self.cipher.decrypt_chunk(
                chunk_index,
                is_last,
                &record,
            )?);
            self.whole_hash.update(&plain);
            writer.write_all(&plain)?;
            self.written += plain.len() as u64;
        }
        let mut extra = [0u8; 1];
        if reader.read(&mut extra)? != 0 {
            return Err(Error::Malformed("trailing bytes in part"));
        }
        if total_read != meta.ciphertext_len || part_hash.finalize().as_bytes() != &meta.blake3 {
            return Err(Error::PartChecksum { index: meta.index });
        }
        self.next_part += 1;
        Ok(())
    }

    pub fn finish<W: Write>(self, writer: &mut W) -> Result<u64> {
        if self.next_part != self.manifest.parts.len() {
            return Err(Error::MissingPart {
                index: self.next_part as u32,
            });
        }
        if self.written != self.manifest.total_plaintext_len
            || self.whole_hash.finalize().as_bytes() != &self.manifest.plaintext_blake3
        {
            return Err(Error::FileChecksum);
        }
        writer.flush()?;
        Ok(self.written)
    }
}

pub fn reassemble_and_decrypt<W: Write>(
    manifest: &Manifest,
    file_key: &FileKey,
    parts: &HashMap<u32, Vec<u8>>,
    mut writer: W,
) -> Result<u64> {
    let mut decryptor = PartDecryptor::new(manifest, file_key)?;
    if parts
        .keys()
        .any(|index| *index as usize >= manifest.parts.len())
    {
        return Err(Error::Malformed("extra part not in the manifest"));
    }
    for meta in &manifest.parts {
        let data = parts
            .get(&meta.index)
            .ok_or(Error::MissingPart { index: meta.index })?;
        decryptor.decrypt_part(data, &mut writer)?;
    }
    decryptor.finish(&mut writer)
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
    fn streaming_records_reassemble_to_same_parts() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let fk = FileKey::generate();
        let mut parts: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut finished = 0;
        let manifest = split_and_encrypt_streaming(
            Cursor::new(data.clone()),
            [9u8; 16],
            &fk,
            1024,
            256,
            |event| match event {
                PartSinkEvent::Record { part_index, bytes } => {
                    assert!(bytes.len() <= 4 + 256 + TAG_LEN);
                    parts
                        .entry(part_index)
                        .or_default()
                        .extend_from_slice(bytes);
                    Ok(())
                }
                PartSinkEvent::Finished(meta) => {
                    finished += 1;
                    let bytes = parts.get(&meta.index).unwrap();
                    assert_eq!(bytes.len() as u64, meta.ciphertext_len);
                    assert_eq!(*blake3::hash(bytes).as_bytes(), meta.blake3);
                    Ok(())
                }
            },
        )
        .unwrap();
        assert_eq!(finished, manifest.parts.len());
        assert!(manifest.parts.len() > 1);
        let mut out = Vec::new();
        reassemble_and_decrypt(&manifest, &fk, &parts, &mut out).unwrap();
        assert_eq!(out, data);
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
    fn streaming_decryptor_and_manifest_validation() {
        let data = vec![7u8; 5000];
        let (manifest, parts, fk) = roundtrip(&data, 1024, 256);
        manifest.validate().unwrap();
        let mut decryptor = PartDecryptor::new(&manifest, &fk).unwrap();
        let mut out = Vec::new();
        for meta in &manifest.parts {
            decryptor
                .decrypt_part(&parts[&meta.index], &mut out)
                .unwrap();
        }
        assert_eq!(decryptor.finish(&mut out).unwrap(), 5000);
        assert_eq!(out, data);

        let mut bad = manifest.clone();
        bad.chunk_size = 0;
        assert!(bad.validate().is_err());
        let mut bad = manifest.clone();
        bad.parts.clear();
        assert!(bad.validate().is_err());
        let mut bad = manifest.clone();
        bad.parts[0].ciphertext_len += 1;
        assert!(bad.validate().is_err());
        let mut bad = manifest.clone();
        bad.parts[1].first_chunk += 1;
        assert!(bad.validate().is_err());
        let mut extra = parts.clone();
        extra.insert(99, vec![1, 2, 3]);
        let mut out = Vec::new();
        assert!(reassemble_and_decrypt(&manifest, &fk, &extra, &mut out).is_err());
        assert!(
            split_and_encrypt(Cursor::new(vec![1u8; 10]), [1; 16], &fk, 0, 256, |_, _| Ok(
                ()
            ))
            .is_err()
        );
    }

    #[test]
    fn validate_rejects_huge_chunk_count_without_looping() {
        let manifest = Manifest {
            file_id: [1; 16],
            total_plaintext_len: u32::MAX as u64,
            part_size: 512,
            chunk_size: 1,
            nonce_prefix: [0; 16],
            plaintext_blake3: [0; 32],
            parts: vec![PartMeta {
                index: 0,
                ciphertext_len: 20,
                blake3: [0; 32],
                first_chunk: 0,
                chunk_count: u32::MAX,
            }],
        };
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn validate_rejects_oversized_final_part() {
        let (mut manifest, _parts, _fk) = roundtrip(&vec![7u8; 5000], 8192, 256);
        assert_eq!(manifest.parts.len(), 1);
        manifest.validate().unwrap();
        manifest.part_size = 1024;
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn validate_rejects_too_many_parts() {
        let part = PartMeta {
            index: 0,
            ciphertext_len: 20,
            blake3: [0; 32],
            first_chunk: 0,
            chunk_count: 1,
        };
        let manifest = Manifest {
            file_id: [1; 16],
            total_plaintext_len: 0,
            part_size: 512,
            chunk_size: 256,
            nonce_prefix: [0; 16],
            plaintext_blake3: [0; 32],
            parts: vec![part; MAX_MANIFEST_PARTS + 1],
        };
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn merkle_root_changes_with_parts() {
        let (m1, _, _) = roundtrip(b"aaaa", 1024, 256);
        let (m2, _, _) = roundtrip(b"bbbb", 1024, 256);
        assert_ne!(m1.merkle_root(), m2.merkle_root());
    }
}
