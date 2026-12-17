//! Recovery code তালিকা।
//!
//! সিদ্ধান্ত: একটা নয়, ছয়টা code এর তালিকা, প্রতিটা পাঁচটা
//! আসল word দিয়ে, app random বানাবে। একটা হারালে পরেরটা চলবে।
//! প্রতিটা code একবারই ব্যবহার করা যাবে, ব্যবহার হলে Used চিহ্ন।
//! Right click এ delete আসবে আসল app এ: ব্যবহার না হওয়া code
//! মুছতে warning লাগবে, Used code মুছতে লাগবে না।
//!
//! Wordlist: EFF large wordlist, 7776 word, CC BY 3.0 US,
//! assets/eff_large_wordlist.txt তে attribution সহ রাখা আছে।
//! পাঁচ word মানে প্রায় 64.6 bit, Argon2id র ধীরগতির সাথে offline
//! অনুমান কার্যত অসম্ভব।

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

/// একটা recovery code বানানো, যেমন `river-lantern-mango-bridge-cloud`।
/// Index বাছাই OS random দিয়ে rejection sampling করে, তাই কোনো
/// word এর দিকে পক্ষপাত নেই।
pub fn generate_code() -> Result<String> {
    let list = words();
    let mut picked: Vec<&str> = Vec::with_capacity(WORDS_PER_CODE);
    for _ in 0..WORDS_PER_CODE {
        picked.push(list[random_index(list.len())?]);
    }
    Ok(picked.join("-"))
}

/// OS random দিয়ে পক্ষপাতহীন index, rejection sampling সহ।
fn random_index(len: usize) -> Result<usize> {
    let len = len as u32;
    // u32 এর পরিসরকে len দিয়ে ভাগ করে বাড়তি অংশ বাদ দেওয়া হয়,
    // নইলে প্রথম দিকের word গুলো সামান্য বেশি আসত।
    let limit = u32::MAX - (u32::MAX % len);
    loop {
        let mut buf = [0u8; 4];
        // ক্ষণিক ব্যর্থতায় আবার চেষ্টা; তবু না হলে দুর্বল
        // random দিয়ে code বানানো নয়, থেমে যাওয়া।
        let mut filled = false;
        for _ in 0..4 {
            if getrandom::fill(&mut buf).is_ok() {
                filled = true;
                break;
            }
        }
        if !filled {
            // দুর্বল random দিয়ে code নয়, error ফেরত।
            return Err(Error::Random);
        }
        let value = u32::from_le_bytes(buf);
        if value < limit {
            return Ok((value % len) as usize);
        }
    }
}

/// ব্যবহারকারীর type করা code স্বাভাবিক রূপে আনা: ছোট হাতের,
/// ফাঁকা জায়গা hyphen, বাড়তি hyphen একটা।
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
    /// এই code দিয়ে মোড়ানো Master Key। Code নিজে কোথাও জমা থাকে না,
    /// শুধু setup এর সময় ব্যবহারকারীকে দেখানো হয় লিখে রাখার জন্য।
    pub wrapped: WrappedKey,
    pub used: bool,
}

/// ছয়টা code এর তালিকা। Setup এ code গুলো একবার দেখিয়ে ব্যবহারকারীকে
/// লিখে রাখতে বা download করতে দিতে হবে, তারপর app শুধু মোড়কগুলো
/// রাখে, আসল code আর ফেরত দেখানো যায় না।
#[derive(Clone, Debug)]
pub struct RecoveryCodeSet {
    pub entries: Vec<RecoveryEntry>,
}

impl RecoveryCodeSet {
    /// নতুন তালিকা বানানো, code গুলো ফেরত দেওয়া হয় একবার দেখানোর
    /// জন্য। Caller এর দায়িত্ব সেগুলো ব্যবহারকারীকে দেখিয়ে ভুলে যাওয়া।
    pub fn generate(dmk: &MasterKey, kdf: KdfParams) -> Result<(Self, Vec<String>)> {
        let mut entries = Vec::with_capacity(CODES_PER_LIST);
        let mut codes = Vec::with_capacity(CODES_PER_LIST);
        for _ in 0..CODES_PER_LIST {
            // একই code দুবার এলে একটা ব্যবহারে অন্যটাও Used
            // বলে ধরা পড়ত, তাই তালিকার ভিতরে duplicate নয়।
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

    /// Code দিয়ে Master Key খোলা। সফল হলে ওই code Used হয়ে যায়,
    /// দ্বিতীয়বার আর চলবে না। ভুল code এ কোনো entry বদলায় না।
    pub fn redeem(&mut self, input: &str) -> Result<MasterKey> {
        let code = zeroize::Zeroizing::new(normalize_code(input));
        // আগে ব্যবহার না হওয়া code গুলো, তারপর Used গুলো শুধু
        // "আগেই ব্যবহার হয়েছে" বলার জন্য।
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

    /// তালিকা থেকে একটা entry মোছা (right click Delete)।
    /// Used entry মুছতে confirmation লাগে না, ব্যবহার না হওয়া
    /// entry মুছতে `confirmed` true হতে হবে, নইলে warning এর
    /// জন্য error ফিরবে আর UI সতর্ক লেখা দেখাবে।
    pub fn delete(&mut self, index: usize, confirmed: bool) -> Result<()> {
        let entry = self.entries.get(index).ok_or(Error::RecoveryCodeNotFound)?;
        if !entry.used && !confirmed {
            return Err(Error::RecoveryDeleteNeedsConfirm);
        }
        self.entries.remove(index);
        Ok(())
    }

    /// নতুন একটা code যোগ করা, code টা একবার দেখানোর জন্য ফেরত।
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

        // ভুল code এ কিছু বদলায় না।
        assert!(set.redeem("wrong-wrong-wrong-wrong-wrong").is_err());
        assert_eq!(set.remaining(), CODES_PER_LIST);

        // ঠিক code একবার চলবে, type করার ধরন আলাদা হলেও।
        let typed = codes[2].replace('-', " ").to_uppercase();
        let back = set.redeem(&typed).unwrap();
        assert_eq!(back.0, dmk.0);
        assert_eq!(set.remaining(), CODES_PER_LIST - 1);

        // একই code দ্বিতীয়বার চলবে না।
        assert!(matches!(
            set.redeem(&codes[2]),
            Err(Error::RecoveryCodeUsed)
        ));

        // বাকি code গুলো তখনো চলে, একটা হারালে পরেরটা।
        assert!(set.redeem(&codes[5]).is_ok());
    }

    #[test]
    fn delete_rules() {
        let dmk = MasterKey::generate();
        let (mut set, codes) =
            RecoveryCodeSet::generate(&dmk, KdfParams::weak_for_tests()).unwrap();
        // ব্যবহার না হওয়া code confirmation ছাড়া মোছা যাবে না।
        assert!(matches!(
            set.delete(0, false),
            Err(Error::RecoveryDeleteNeedsConfirm)
        ));
        assert_eq!(set.entries.len(), CODES_PER_LIST);
        set.delete(0, true).unwrap();
        // Used code confirmation ছাড়াই মোছা যায়।
        set.redeem(&codes[1]).unwrap();
        let used_index = set.entries.iter().position(|e| e.used).unwrap();
        set.delete(used_index, false).unwrap();
    }
}
