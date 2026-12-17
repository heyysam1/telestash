//! - File data: XChaCha20-Poly1305 (RustCrypto `chacha20poly1305`),

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const CHUNK_SIZE: usize = 1024 * 1024;
pub const TAG_LEN: usize = 16;

fn try_random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    let mut last_error = None;
    for _ in 0..4 {
        match getrandom::fill(&mut buf) {
            Ok(()) => return Ok(buf),
            Err(e) => last_error = Some(e),
        }
    }
    let _ = last_error;
    Err(Error::Random)
}

fn random_bytes<const N: usize>() -> [u8; N] {
    match try_random_bytes() {
        Ok(buf) => buf,
        Err(_) => panic!("OS random source unavailable after retries"),
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey(pub [u8; KEY_LEN]);

impl MasterKey {
    pub fn try_generate() -> Result<Self> {
        Ok(Self(try_random_bytes()?))
    }

    pub fn generate() -> Self {
        Self(random_bytes())
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct FileKey(pub [u8; KEY_LEN]);

impl FileKey {
    pub fn try_generate() -> Result<Self> {
        Ok(Self(try_random_bytes()?))
    }

    pub fn generate() -> Self {
        Self(random_bytes())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
        }
    }
}

impl KdfParams {
    #[cfg(test)]
    pub(crate) fn weak_for_tests() -> Self {
        Self {
            memory_kib: 19 * 1024,
            iterations: 2,
            parallelism: 1,
        }
    }
}

impl KdfParams {
    pub fn validate(&self) -> Result<()> {
        let ok = (19 * 1024..=256 * 1024).contains(&self.memory_kib)
            && (2..=8).contains(&self.iterations)
            && (1..=8).contains(&self.parallelism)
            && u64::from(self.memory_kib) * u64::from(self.iterations) <= 1024 * 1024;
        if ok {
            Ok(())
        } else {
            Err(Error::Kdf)
        }
    }
}

fn derive_kek(
    secret: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    params.validate()?;
    let params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|_| Error::Kdf)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(secret, salt, &mut *kek)
        .map_err(|_| Error::Kdf)?;
    Ok(kek)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedKey {
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
    pub kdf: KdfParams,
}

fn wrap_aad(salt: &[u8; SALT_LEN], kdf: KdfParams) -> Vec<u8> {
    let mut aad = b"telegram-drive/wrapped-master-key/v2".to_vec();
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&kdf.memory_kib.to_be_bytes());
    aad.extend_from_slice(&kdf.iterations.to_be_bytes());
    aad.extend_from_slice(&kdf.parallelism.to_be_bytes());
    aad
}

pub fn wrap_master_key(secret: &[u8], dmk: &MasterKey, kdf: KdfParams) -> Result<WrappedKey> {
    let salt = try_random_bytes::<SALT_LEN>()?;
    let nonce = try_random_bytes::<24>()?;
    let kek = derive_kek(secret, &salt, kdf)?;
    let cipher = XChaCha20Poly1305::new((&*kek).into());
    let aad = wrap_aad(&salt, kdf);
    let ciphertext = cipher.encrypt(
        XNonce::from_slice(&nonce),
        Payload {
            msg: &dmk.0,
            aad: &aad,
        },
    );
    drop(kek);
    let ciphertext = ciphertext.map_err(|_| Error::Decrypt)?;
    Ok(WrappedKey {
        salt,
        nonce,
        ciphertext,
        kdf,
    })
}

pub fn unwrap_master_key(secret: &[u8], wrapped: &WrappedKey) -> Result<MasterKey> {
    if wrapped.ciphertext.len() != KEY_LEN + TAG_LEN {
        return Err(Error::Decrypt);
    }
    let kek = derive_kek(secret, &wrapped.salt, wrapped.kdf)?;
    let cipher = XChaCha20Poly1305::new((&*kek).into());
    let aad = wrap_aad(&wrapped.salt, wrapped.kdf);
    let plain = cipher.decrypt(
        XNonce::from_slice(&wrapped.nonce),
        Payload {
            msg: &wrapped.ciphertext,
            aad: &aad,
        },
    );
    drop(kek);
    let mut plain = plain.map_err(|_| Error::Decrypt)?;
    let key: [u8; KEY_LEN] = match plain.as_slice().try_into() {
        Ok(key) => key,
        Err(_) => {
            plain.zeroize();
            return Err(Error::Decrypt);
        }
    };
    plain.zeroize();
    Ok(MasterKey(key))
}

pub fn wrap_file_key(dmk: &MasterKey, file_key: &FileKey) -> Result<([u8; 24], Vec<u8>)> {
    let nonce = try_random_bytes::<24>()?;
    let cipher = XChaCha20Poly1305::new((&dmk.0).into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &file_key.0,
                aad: b"telegram-drive/wrapped-file-key/v1",
            },
        )
        .map_err(|_| Error::Decrypt)?;
    Ok((nonce, ct))
}

pub fn seal_with_master_key(
    dmk: &MasterKey,
    aad: &[u8],
    plain: &[u8],
) -> Result<([u8; 24], Vec<u8>)> {
    let nonce = try_random_bytes::<24>()?;
    let cipher = XChaCha20Poly1305::new((&dmk.0).into());
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad })
        .map_err(|_| Error::Decrypt)?;
    Ok((nonce, ct))
}

pub fn open_with_master_key(
    dmk: &MasterKey,
    aad: &[u8],
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new((&dmk.0).into());
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::Decrypt)
}

pub fn unwrap_file_key(dmk: &MasterKey, nonce: &[u8; 24], ciphertext: &[u8]) -> Result<FileKey> {
    if ciphertext.len() != KEY_LEN + TAG_LEN {
        return Err(Error::Decrypt);
    }
    let cipher = XChaCha20Poly1305::new((&dmk.0).into());
    let mut plain = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: b"telegram-drive/wrapped-file-key/v1",
            },
        )
        .map_err(|_| Error::Decrypt)?;
    let key: [u8; KEY_LEN] = match plain.as_slice().try_into() {
        Ok(key) => key,
        Err(_) => {
            plain.zeroize();
            return Err(Error::Decrypt);
        }
    };
    plain.zeroize();
    Ok(FileKey(key))
}

pub struct ChunkCipher {
    cipher: XChaCha20Poly1305,
    prefix: [u8; 16],
    file_id: [u8; 16],
    last_encrypted: Option<u32>,
    encrypt_finished: bool,
}

impl ChunkCipher {
    pub fn new(file_key: &FileKey, file_id: [u8; 16]) -> Result<Self> {
        Ok(Self {
            cipher: XChaCha20Poly1305::new((&file_key.0).into()),
            prefix: try_random_bytes()?,
            file_id,
            last_encrypted: None,
            encrypt_finished: false,
        })
    }

    pub fn with_prefix(file_key: &FileKey, file_id: [u8; 16], prefix: [u8; 16]) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new((&file_key.0).into()),
            prefix,
            file_id,
            last_encrypted: None,
            encrypt_finished: false,
        }
    }

    pub fn prefix(&self) -> [u8; 16] {
        self.prefix
    }

    fn nonce(&self, index: u32, is_last: bool) -> [u8; 24] {
        let mut nonce = [0u8; 24];
        nonce[..16].copy_from_slice(&self.prefix);
        nonce[16..20].copy_from_slice(&index.to_be_bytes());
        nonce[20] = u8::from(is_last);
        nonce
    }

    fn aad(&self, index: u32) -> Vec<u8> {
        let mut aad = Vec::with_capacity(16 + 4);
        aad.extend_from_slice(&self.file_id);
        aad.extend_from_slice(&index.to_be_bytes());
        aad
    }

    pub fn encrypt_chunk(&mut self, index: u32, is_last: bool, plain: &[u8]) -> Result<Vec<u8>> {
        if self.encrypt_finished || self.last_encrypted.is_some_and(|last| index <= last) {
            return Err(Error::Malformed("chunk nonce reuse refused"));
        }
        let ciphertext = self
            .cipher
            .encrypt(
                XNonce::from_slice(&self.nonce(index, is_last)),
                Payload {
                    msg: plain,
                    aad: &self.aad(index),
                },
            )
            .map_err(|_| Error::Malformed("chunk encryption failed"))?;
        self.last_encrypted = Some(index);
        self.encrypt_finished = is_last;
        Ok(ciphertext)
    }

    pub fn decrypt_chunk(&self, index: u32, is_last: bool, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.cipher
            .decrypt(
                XNonce::from_slice(&self.nonce(index, is_last)),
                Payload {
                    msg: ciphertext,
                    aad: &self.aad(index),
                },
            )
            .map_err(|_| Error::Decrypt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_unwrap_roundtrip_and_wrong_secret_fails() {
        let dmk = MasterKey::generate();
        let wrapped = wrap_master_key(
            b"correct horse battery staple",
            &dmk,
            KdfParams::weak_for_tests(),
        )
        .unwrap();
        let back = unwrap_master_key(b"correct horse battery staple", &wrapped).unwrap();
        assert_eq!(back.0, dmk.0);
        assert!(unwrap_master_key(b"wrong passphrase", &wrapped).is_err());
        let mut tampered = wrapped.clone();
        tampered.kdf.iterations += 1;
        assert!(unwrap_master_key(b"correct horse battery staple", &tampered).is_err());
        let mut tampered = wrapped;
        tampered.salt[0] ^= 1;
        assert!(unwrap_master_key(b"correct horse battery staple", &tampered).is_err());
    }

    #[test]
    fn legacy_v1_wrap_is_rejected() {
        let dmk = MasterKey::generate();
        let kdf = KdfParams::weak_for_tests();
        let salt = [3u8; SALT_LEN];
        let nonce = [4u8; 24];
        let kek = derive_kek(b"correct horse battery staple", &salt, kdf).unwrap();
        let cipher = XChaCha20Poly1305::new((&*kek).into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &dmk.0,
                    aad: b"telegram-drive/wrapped-master-key/v1",
                },
            )
            .unwrap();
        let wrapped = WrappedKey {
            salt,
            nonce,
            ciphertext,
            kdf,
        };
        assert!(unwrap_master_key(b"correct horse battery staple", &wrapped).is_err());
    }

    #[test]
    fn absurd_kdf_params_are_rejected_before_argon2() {
        let dmk = MasterKey::generate();
        let mut wrapped =
            wrap_master_key(b"pass phrase here", &dmk, KdfParams::weak_for_tests()).unwrap();
        wrapped.kdf.memory_kib = u32::MAX;
        assert!(matches!(
            unwrap_master_key(b"pass phrase here", &wrapped),
            Err(Error::Kdf)
        ));
        wrapped.kdf = KdfParams {
            memory_kib: 64 * 1024,
            iterations: 0,
            parallelism: 1,
        };
        assert!(unwrap_master_key(b"pass phrase here", &wrapped).is_err());
        let kdf = |memory_kib, iterations, parallelism| KdfParams {
            memory_kib,
            iterations,
            parallelism,
        };
        assert!(kdf(1024 * 1024, 1, 1).validate().is_err());
        assert!(kdf(256 * 1024, 4, 4).validate().is_ok());
        assert!(kdf(256 * 1024, 8, 1).validate().is_err());
        assert!(kdf(64 * 1024, 3, 9).validate().is_err());
        assert!(kdf(8 * 1024, 1, 1).validate().is_err());
        assert!(kdf(19 * 1024, 1, 1).validate().is_err());
        assert!(kdf(18 * 1024, 2, 1).validate().is_err());
        assert!(kdf(19 * 1024, 2, 1).validate().is_ok());
        assert!(KdfParams::default().validate().is_ok());
        wrapped.kdf = KdfParams::weak_for_tests();
        wrapped.ciphertext.truncate(10);
        assert!(unwrap_master_key(b"pass phrase here", &wrapped).is_err());
    }

    #[test]
    fn file_key_wrap_roundtrip() {
        let dmk = MasterKey::generate();
        let fk = FileKey::generate();
        let (nonce, ct) = wrap_file_key(&dmk, &fk).unwrap();
        assert_eq!(unwrap_file_key(&dmk, &nonce, &ct).unwrap().0, fk.0);
        let other = MasterKey::generate();
        assert!(unwrap_file_key(&other, &nonce, &ct).is_err());
    }

    #[test]
    fn chunk_order_and_truncation_are_detected() {
        let fk = FileKey::generate();
        let mut enc = ChunkCipher::new(&fk, [7u8; 16]).unwrap();
        let c0 = enc.encrypt_chunk(0, false, b"hello ").unwrap();
        assert!(enc.encrypt_chunk(0, false, b"again!").is_err());
        let c1 = enc.encrypt_chunk(1, true, b"world").unwrap();
        assert!(enc.encrypt_chunk(2, true, b"extra").is_err());
        let dec = ChunkCipher::with_prefix(&fk, [7u8; 16], enc.prefix());
        assert_eq!(dec.decrypt_chunk(0, false, &c0).unwrap(), b"hello ");
        assert!(dec.decrypt_chunk(0, false, &c1).is_err());
        assert!(dec.decrypt_chunk(1, false, &c1).is_err());
        let mut bad = c0.clone();
        bad[0] ^= 1;
        assert!(dec.decrypt_chunk(0, false, &bad).is_err());
    }
}
