//! Wordlist: EFF large wordlist, 7776 word, CC BY 3.0 US,

use std::sync::OnceLock;

use crate::crypto::{unwrap_master_key, wrap_master_key, KdfParams, MasterKey, WrappedKey};
use crate::error::{Error, Result};

pub const WORDS_PER_CODE: usize = 5;
pub const CODES_PER_LIST: usize = 6;

const WORDLIST: &str = include_str!("../assets/eff_large_wordlist.txt");

fn words() -> &'static Vec<&'static str> {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        WORDLIST
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect()
    })
}

pub fn wordlist_len() -> usize {
    words().len()
}

pub fn generate_code() -> Result<String> {
    let list = words();
    let mut picked: Vec<&str> = Vec::with_capacity(WORDS_PER_CODE);
    for _ in 0..WORDS_PER_CODE {
        picked.push(list[random_index(list.len())?]);
    }
    Ok(picked.join("-"))
}

fn random_index(len: usize) -> Result<usize> {
    let len = len as u32;
    let limit = u32::MAX - (u32::MAX % len);
    loop {
        let mut buf = [0u8; 4];
        let mut filled = false;
        for _ in 0..4 {
            if getrandom::fill(&mut buf).is_ok() {
                filled = true;
                break;
            }
        }
        if !filled {
            return Err(Error::Random);
        }
        let value = u32::from_le_bytes(buf);
        if value < limit {
            return Ok((value % len) as usize);
        }
    }
}

pub fn normalize_code(input: &str) -> String {
    input
        .trim()
        .to_lowercase()
        .split(|c: char| c == '-' || c.is_whitespace())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryEntry {
    pub wrapped: WrappedKey,
    pub used: bool,
}

#[derive(Clone, Debug)]
pub struct RecoveryCodeSet {
    pub entries: Vec<RecoveryEntry>,
}

impl RecoveryCodeSet {
    pub fn generate(dmk: &MasterKey, kdf: KdfParams) -> Result<(Self, Vec<String>)> {
        let mut entries = Vec::with_capacity(CODES_PER_LIST);
        let mut codes = Vec::with_capacity(CODES_PER_LIST);
        for _ in 0..CODES_PER_LIST {
            let mut code = generate_code()?;
            while codes.contains(&code) {
                code = generate_code()?;
            }
            let wrapped = wrap_master_key(code.as_bytes(), dmk, kdf)?;
            entries.push(RecoveryEntry {
                wrapped,
                used: false,
            });
            codes.push(code);
        }
        Ok((Self { entries }, codes))
    }

    pub fn remaining(&self) -> usize {
        self.entries.iter().filter(|e| !e.used).count()
    }

    pub fn redeem(&mut self, input: &str) -> Result<MasterKey> {
        let code = zeroize::Zeroizing::new(normalize_code(input));
        for pass_used in [false, true] {
            for entry in &mut self.entries {
                if entry.used != pass_used {
                    continue;
                }
                if let Ok(dmk) = unwrap_master_key(code.as_bytes(), &entry.wrapped) {
                    if entry.used {
                        return Err(Error::RecoveryCodeUsed);
                    }
                    entry.used = true;
                    return Ok(dmk);
                }
            }
        }
        Err(Error::RecoveryCodeNotFound)
    }

    pub fn delete(&mut self, index: usize, confirmed: bool) -> Result<()> {
        let entry = self.entries.get(index).ok_or(Error::RecoveryCodeNotFound)?;
        if !entry.used && !confirmed {
            return Err(Error::RecoveryDeleteNeedsConfirm);
        }
        self.entries.remove(index);
        Ok(())
    }

    pub fn add_code(&mut self, dmk: &MasterKey, kdf: KdfParams) -> Result<String> {
        if self.entries.len() >= 64 {
            return Err(Error::Malformed("too many recovery codes"));
        }
        let code = generate_code()?;
        let wrapped = wrap_master_key(code.as_bytes(), dmk, kdf)?;
        self.entries.push(RecoveryEntry {
            wrapped,
            used: false,
        });
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordlist_is_complete() {
        assert_eq!(wordlist_len(), 7776);
    }

    #[test]
    fn generated_code_shape() {
        let code = generate_code().unwrap();
        let parts: Vec<&str> = code.split('-').collect();
        assert_eq!(parts.len(), WORDS_PER_CODE);
        assert!(parts.iter().all(|w| words().contains(w)));
        assert_eq!(code, code.to_lowercase());
    }

    #[test]
    fn codes_are_not_all_the_same() {
        let codes: Vec<String> = (0..20).map(|_| generate_code().unwrap()).collect();
        let unique: std::collections::HashSet<_> = codes.iter().collect();
        assert!(unique.len() > 15);
    }

    #[test]
    fn normalize_handles_typing_variants() {
        assert_eq!(
            normalize_code("  River Lantern  MANGO-bridge cloud "),
            "river-lantern-mango-bridge-cloud"
        );
    }

    #[test]
    fn set_redeem_once_then_used() {
        let dmk = MasterKey::generate();
        let (mut set, codes) =
            RecoveryCodeSet::generate(&dmk, KdfParams::weak_for_tests()).unwrap();
        assert_eq!(codes.len(), CODES_PER_LIST);
        assert_eq!(set.remaining(), CODES_PER_LIST);

        assert!(set.redeem("wrong-wrong-wrong-wrong-wrong").is_err());
        assert_eq!(set.remaining(), CODES_PER_LIST);

        let typed = codes[2].replace('-', " ").to_uppercase();
        let back = set.redeem(&typed).unwrap();
        assert_eq!(back.0, dmk.0);
        assert_eq!(set.remaining(), CODES_PER_LIST - 1);

        assert!(matches!(
            set.redeem(&codes[2]),
            Err(Error::RecoveryCodeUsed)
        ));

        assert!(set.redeem(&codes[5]).is_ok());
    }

    #[test]
    fn delete_rules() {
        let dmk = MasterKey::generate();
        let (mut set, codes) =
            RecoveryCodeSet::generate(&dmk, KdfParams::weak_for_tests()).unwrap();
        assert!(matches!(
            set.delete(0, false),
            Err(Error::RecoveryDeleteNeedsConfirm)
        ));
        assert_eq!(set.entries.len(), CODES_PER_LIST);
        set.delete(0, true).unwrap();
        set.redeem(&codes[1]).unwrap();
        let used_index = set.entries.iter().position(|e| e.used).unwrap();
        set.delete(used_index, false).unwrap();
    }
}
