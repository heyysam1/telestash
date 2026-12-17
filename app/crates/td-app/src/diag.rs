//! Bug report এর জন্য plain text diagnostic log।
//!
//! এখানে শুধু event এর নাম আর পরিষ্কার করা error লেখা যায়:
//! file এর নাম, path, phone, passphrase, code, token কখনো নয়।
//! Detail লেখার আগে sanitize হয়, report বানানোর সময় আবার হয়।

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const LOG_FILE: &str = "diagnostic.log";
pub const REPORT_FILE: &str = "problem-report.txt";
const MAX_LOG_BYTES: u64 = 256 * 1024;
const KEEP_TAIL_BYTES: usize = 128 * 1024;

/// Secret বা নাম হতে পারে এমন অংশ বাদ দিয়ে detail পরিষ্কার।
/// Path, quote করা লেখা, লম্বা token, email, লম্বা সংখ্যা
/// (phone/code) সব `[redacted]` হয়ে যায়।
pub fn sanitize(detail: &str) -> String {
    // Quote করা অংশ বাদ। Single quote এর ক্ষেত্রে don't জাতীয়
    // contraction quote নয়: আগের অক্ষর আর পরের শব্দাংশ দেখে
    // আলাদা করা হয়, নইলে 'don't secret' এর ভিতরের apostrophe
    // quote শেষ করে secret বাইরে বেরিয়ে যেত। যেকোনো
    // punctuation এর পরের quote ও quote: শুধু নির্দিষ্ট কয়েকটা
    // চিহ্ন ধরলে error;'secret' জাতীয় লেখা ফাঁকি দিত।
    // Backslash-escaped quote ভিতরে শেষ চিহ্ন নয়, তবে খোলাটাই
    // escaped হলে বন্ধটাও escaped আকারেই আসে। Curly quote ও ধরা হয়।
    let detail: String = detail
        .chars()
        .filter_map(|c| match c {
            '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{0300}'..='\u{036f}' => None,
            '\u{2215}' | '\u{2044}' | '\u{29f5}' | '\u{fe68}' => Some('/'),
            '\u{0430}' => Some('a'),
            '\u{0435}' => Some('e'),
            '\u{043e}' => Some('o'),
            '\u{0440}' => Some('p'),
            '\u{0441}' => Some('c'),
            '\u{0445}' => Some('x'),
            '\u{0443}' => Some('y'),
            '\u{0410}' => Some('A'),
            '\u{0415}' => Some('E'),
            '\u{041e}' => Some('O'),
            '\u{0420}' => Some('P'),
            '\u{0421}' => Some('C'),
            '\u{0425}' => Some('X'),
            '\u{0423}' => Some('Y'),
            '\u{03b1}' => Some('a'),
            '\u{03bf}' => Some('o'),
            '\u{0585}' => Some('o'),
            '\u{043a}' => Some('k'),
            '\u{0391}' => Some('A'),
            '\u{0555}' => Some('O'),
            'ä' | 'à' | 'á' | 'â' | 'ã' | 'å' => Some('a'),
            'ë' | 'è' | 'é' | 'ê' => Some('e'),
            'ï' | 'ì' | 'í' | 'î' => Some('i'),
            'ö' | 'ò' | 'ó' | 'ô' | 'õ' => Some('o'),
            'ü' | 'ù' | 'ú' | 'û' => Some('u'),
            'Ä' | 'À' | 'Á' | 'Â' | 'Ã' | 'Å' => Some('A'),
            'Ë' | 'È' | 'É' | 'Ê' => Some('E'),
            'Ï' | 'Ì' | 'Í' | 'Î' => Some('I'),
            'Ö' | 'Ò' | 'Ó' | 'Ô' | 'Õ' => Some('O'),
            'Ü' | 'Ù' | 'Ú' | 'Û' => Some('U'),
            'ø' => Some('o'),
            'Ø' => Some('O'),
            'ç' => Some('c'),
            'Ç' => Some('C'),
            '\u{0455}' => Some('s'),
            '\u{0405}' => Some('S'),
            '\u{0456}' => Some('i'),
            '\u{0406}' => Some('I'),
            '\u{ff1a}' | '\u{fe55}' | '\u{2236}' | '\u{02d0}' | '\u{205a}' | '\u{a789}' => {
                Some(':')
            }
            '\u{ff1d}' => Some('='),
            '\u{2010}'..='\u{2015}' | '\u{2212}' => Some('-'),
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xff01 + 0x21),
            _ => Some(c),
        })
        .collect();
    let chars: Vec<char> = detail.chars().collect();
    let contraction = |i: usize| -> bool {
        if i == 0 || !chars[i - 1].is_alphabetic() {
            return false;
        }
        let mut j = i + 1;
        while j < chars.len() && chars[j].is_alphabetic() {
            j += 1;
        }
        if j == i + 1 {
            return false;
        }
        let suffix: String = chars[i + 1..j].iter().collect::<String>().to_lowercase();
        matches!(
            suffix.as_str(),
            "t" | "s" | "re" | "ve" | "ll" | "d" | "m" | "em" | "cause"
        )
    };
    // (খোলার চিহ্ন, বন্ধের চিহ্ন) জোড়া; single quote এ দুটোই এক।
    let quote_pair = |c: char| -> Option<(char, char)> {
        match c {
            '"' => Some(('"', '"')),
            '`' => Some(('`', '`')),
            '\u{201c}' => Some(('\u{201c}', '\u{201d}')),
            '\u{2018}' => Some(('\u{2018}', '\u{2019}')),
            '\u{00ab}' => Some(('\u{00ab}', '\u{00bb}')),
            '\u{300c}' => Some(('\u{300c}', '\u{300d}')),
            '\u{2039}' => Some(('\u{2039}', '\u{203a}')),
            '\u{300e}' => Some(('\u{300e}', '\u{300f}')),
            '\u{201e}' => Some(('\u{201e}', '\u{201c}')),
            '\u{201a}' => Some(('\u{201a}', '\u{2018}')),
            '\u{00bb}' => Some(('\u{00bb}', '\u{00ab}')),
            '\u{203a}' => Some(('\u{203a}', '\u{2039}')),
            '\u{300d}' => Some(('\u{300d}', '\u{300c}')),
            '\u{300f}' => Some(('\u{300f}', '\u{300e}')),
            '\u{3008}' => Some(('\u{3008}', '\u{3009}')),
            '\u{300a}' => Some(('\u{300a}', '\u{300b}')),
            '\u{3010}' => Some(('\u{3010}', '\u{3011}')),
            '\u{3014}' => Some(('\u{3014}', '\u{3015}')),
            '\u{00b4}' => Some(('\u{00b4}', '\u{00b4}')),
            '\u{2032}' => Some(('\u{2032}', '\u{2032}')),
            '\u{201b}' => Some(('\u{201b}', '\u{201b}')),
            '\u{301d}' => Some(('\u{301d}', '\u{301e}')),
            '\u{ff62}' => Some(('\u{ff62}', '\u{ff63}')),
            '\u{2e02}' => Some(('\u{2e02}', '\u{2e03}')),
            '\u{276e}' => Some(('\u{276e}', '\u{276f}')),
            '\u{2033}' => Some(('\u{2033}', '\u{2033}')),
            _ => None,
        }
    };
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let escaped_open = c == '\\'
            && i + 1 < chars.len()
            && (quote_pair(chars[i + 1]).is_some()
                || chars[i + 1] == '\''
                || chars[i + 1] == '\u{2019}');
        let single_open = (c == '\'' || c == '\u{2019}')
            && !contraction(i)
            // users' জাতীয় possessive: আগে অক্ষর, পরে ফাঁক হলে
            // খোলা নয়। নামের গায়ে লেগে থাকা name'secret' খোলা।
            && !(i > 0
                && chars[i - 1].is_alphanumeric()
                && chars.get(i + 1).is_none_or(|n| n.is_whitespace()));
        let pair = if escaped_open {
            let q = chars[i + 1];
            if q == '\'' || q == '\u{2019}' {
                Some((q, q))
            } else {
                quote_pair(q)
            }
        } else if single_open {
            Some((c, c))
        } else {
            quote_pair(c)
        };
        if let Some((open, close)) = pair {
            let single = open == '\'' || open == '\u{2019}' || open == '\u{2018}';
            let mut j = i + if escaped_open { 2 } else { 1 };
            while j < chars.len() {
                if chars[j] == '\\' && j + 1 < chars.len() && chars[j + 1] == close {
                    if escaped_open {
                        j += 2;
                        break;
                    }
                    // ভিতরের escaped quote শেষ চিহ্ন নয়।
                    j += 2;
                    continue;
                }
                if chars[j] == close {
                    if single && contraction(j) {
                        j += 1;
                        continue;
                    }
                    // 'users' secret' এর possessive এ থামলে বাকিটা
                    // বেরিয়ে যেত: পরে আরেকটা বন্ধ চিহ্ন থাকলে
                    // possessive টা পেরিয়ে যাওয়া হয়।
                    if single
                        && j > 0
                        && matches!(chars[j - 1], 's' | 'S')
                        && chars.get(j + 1).is_some_and(|n| n.is_whitespace())
                        && chars[j + 1..].contains(&close)
                    {
                        j += 1;
                        continue;
                    }
                    j += 1;
                    break;
                }
                j += 1;
            }
            out.push_str("[redacted]");
            i = j;
            continue;
        }
        out.push(c);
        i += 1;
    }
    // বাংলা digit ও digit: শুধু ASCII ধরলে বাংলা হরফে
    // লেখা phone/code (০১৭১২...) report এ বেরিয়ে যেত।
    // কাছের script এর digit ও একই কারণে।
    let is_digit = |c: char| c.is_numeric();
    // Fullwidth colon/equal ও separator: "name：photo" যেন
    // label যাচাই ফাঁকি না দেয়।
    let out: String = out
        .chars()
        .filter_map(|c| match c {
            '\u{ff1a}' | '\u{fe55}' | '\u{2236}' => Some(':'),
            '\u{ff1d}' => Some('='),
            '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}' => None,
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xff01 + 0x21),
            _ => Some(c),
        })
        .collect();
    let words: Vec<&str> = out.split_whitespace().collect();
    let mut result: Vec<String> = Vec::new();
    // "password: hunter2", "passphrase river lantern ...",
    // "username sami" জাতীয় label এর পরের মান নিজে থেকে
    // token/extension নয় বলে আগের নিয়মে বেরিয়ে যেত।
    // Label দেখলে পরের শব্দগুলো বাদ; passphrase/code এ
    // বাকি সব, অন্য label এ একটা মান।
    let mut secret_words_left = 0usize;
    // ফাঁকওয়ালা path: "C:\\Users\\Sami\\My Documents\\x"
    // এ slash ওয়ালা শব্দের পরের অংশগুলোও path এরই অংশ।
    let mut path_words_left = 0usize;
    let mut i = 0;
    while i < words.len() {
        // ফাঁক দিয়ে লেখা phone/code: পরপর সংখ্যার দল মিলে
        // 5+ digit হলে পুরো দলটাই বাদ। Telegram login code
        // 5 digit, 6 ধরলে সেটাই report এ বেরিয়ে যেত।
        let digit_word = |w: &str| {
            let t = w.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')'));
            !t.is_empty() && t.chars().all(|c| is_digit(c) || c == '+')
        };
        if digit_word(words[i]) {
            let mut j = i;
            let mut digits = 0;
            while j < words.len() && (digit_word(words[j]) || words[j] == "-") {
                digits += words[j].chars().filter(|c| is_digit(*c)).count();
                j += 1;
            }
            if digits >= 5 {
                result.push("[redacted]".into());
                i = j;
                continue;
            }
        }
        let word = words[i];
        let label = word
            .trim_matches(|c: char| !c.is_alphanumeric())
            .to_lowercase();
        let label = label
            .strip_suffix("'s")
            .or_else(|| label.strip_suffix("\u{2019}s"))
            .unwrap_or(&label)
            .to_string();
        if secret_words_left > 0
            && i + 1 == words.len()
            && secret_words_left < usize::MAX / 2
            && matches!(
                label.as_str(),
                "failed"
                    | "failure"
                    | "error"
                    | "froze"
                    | "opened"
                    | "closed"
                    | "now"
                    | "then"
                    | "again"
            )
        {
            // মানের পর বাক্যের ক্রিয়া থাকে: "secret key
            // hunter2 failed" এ failed বাদ নয়। Passphrase
            // জাতীয় MAX sentinel এ এই ছাড় নেই।
            secret_words_left = 0;
        }
        if secret_words_left > 0 {
            // "password = hunter2" এ মাঝের চিহ্ন মান নয়:
            // সেটা গুনলে আসল মান বেরিয়ে যেত।
            if matches!(word, "=" | ":" | "==" | "->" | "-")
                || matches!(
                    word.to_lowercase().as_str(),
                    "is" | "was" | "are" | "be" | "becomes" | "equals" | "equal"
                )
            {
                result.push(word.to_string());
                i += 1;
                continue;
            }
            // Label এর পর extension ওয়ালা শব্দ এলে সেটা
            // নামও হতে পারে ("password file.txt"): label
            // শব্দটাও বাদ, নইলে নামের অংশ বেরিয়ে যেত।
            if word.contains('.') {
                // শুধু ঠিক আগের label শব্দটাই, বাক্যের ক্রিয়া
                // নয় ("failed to upload secret plans.txt")।
                if let Some(prev) = result.last_mut() {
                    if matches!(
                        prev.to_lowercase().as_str(),
                        "password"
                            | "passwd"
                            | "pwd"
                            | "token"
                            | "api-key"
                            | "api_key"
                            | "apikey"
                            | "authorization"
                            | "passphrase"
                            | "bearer"
                            | "username"
                            | "user"
                            | "phone"
                            | "email"
                            | "mail"
                    ) {
                        *prev = "[redacted]".into();
                    }
                }
            }
            result.push("[redacted]".into());
            secret_words_left -= 1;
            i += 1;
            continue;
        }
        // ফাঁকওয়ালা path এর লেজ: stop-word (error/failed)
        // folder এর নামও হতে পারে, সেখানে থামলে বাকি
        // path বেরিয়ে যেত। শুধু একদম শেষ শব্দ হলে সেটা
        // বাক্যের শেষ ধরে রাখা হয়।
        if path_words_left > 0
            && !(i + 1 == words.len()
                && matches!(
                    label.as_str(),
                    "failed" | "failure" | "error" | "now" | "then" | "again" | "opened" | "closed"
                ))
        {
            result.push("[redacted]".into());
            path_words_left -= 1;
            i += 1;
            continue;
        }
        path_words_left = 0;
        // "secret file.txt" জাতীয় নামে secret শুধু নামের
        // শব্দ, label নয়: colon/equal ছাড়া ওই শব্দগুলো
        // label ধরলে extension এর backtrack ভেঙে নামের
        // আগের অংশ বেরিয়ে যেত। Passphrase/bearer জাতীয়
        // শব্দ নামে আসে না, সেগুলো এমনিতেই label।
        // "name = photo" আকারে চিহ্ন আলাদা শব্দ হলেও label।
        let labelled = word.ends_with([':', '=', '|', ';', '#', '~', '+', '>', '<', '-'])
            || word.ends_with("->")
            || words.get(i + 1).is_some_and(|next| {
                next.starts_with(['=', ':', '|', ';', '#', '~', '+', '>', '<', '-'])
                    || (!next.is_empty() && next.chars().all(|c| !c.is_alphanumeric()))
                    || matches!(
                        next.to_lowercase().as_str(),
                        "is" | "was" | "are" | "be" | "becomes" | "equals" | "equal"
                    )
            });
        let mut redact_label = false;
        match label.as_str() {
            "passphrase" | "bearer" => {
                secret_words_left = usize::MAX;
            }
            "password" | "passwd" | "pwd" | "secret" | "token" | "api-key" | "api_key"
            | "apikey" | "authorization" | "code" | "otp" | "pin"
                if labelled =>
            {
                secret_words_left = usize::MAX / 2;
            }
            // Colon/equal ছাড়াও "password hunter2",
            // "token abc123", "api_key abc123" label: পরের
            // একটা মান বাদ। Secret/code জাতীয় শব্দ নামে
            // আসে বলে সেগুলো এখানে নয়।
            "password" | "passwd" | "pwd" | "token" | "api-key" | "api_key" | "apikey"
            | "authorization" => {
                secret_words_left = usize::MAX / 2;
            }
            // "secret hunter2", "code 123456" colon ছাড়াও
            // label; শব্দটা নামের অংশও হতে পারে বলে label
            // নিজেও বাদ, নইলে বহু-শব্দের নামে ওটা থেকে যেত।
            "secret" | "code" | "otp" | "pin" | "passcode" | "api" | "pass" => {
                secret_words_left = usize::MAX / 2;
                redact_label = true;
            }
            "username" | "user" => {
                secret_words_left = usize::MAX / 2;
            }
            "phone" | "email" | "mail" => {
                secret_words_left = usize::MAX / 2;
            }
            // "name: photo", "folder: Dhaka" জাতীয় label এর
            // মান extension ছাড়া ছোট নাম হলেও বাদ। Colon/
            // equal ছাড়া নয়: "file failed" বাক্যের শব্দ।
            "name" | "names" | "file" | "files" | "filename" | "file_name" | "folder"
            | "folders" | "foldername" | "folder_name" | "path" | "filepath" | "place" | "city"
            | "device" | "channel" | "channel_name" | "user_name" | "title" | "location"
            | "dir" | "directory" | "chat" | "group" | "account" | "address" | "album"
                if labelled =>
            {
                // মান বহু-শব্দের নাম হতে পারে ("name: my
                // photo"), এক শব্দে থামলে বাকিটা বেরিয়ে যেত।
                secret_words_left = usize::MAX / 2;
            }
            // Separator ছাড়াও "name photo", "folder dhaka":
            // পরের শব্দ বাক্যের ক্রিয়া/অবস্থা না হলে মান ধরে
            // বাদ। "file failed" জাতীয় বাক্য থাকে।
            "name" | "names" | "filename" | "file_name" | "file" | "files" | "folder"
            | "folders" | "foldername" | "folder_name" | "city" | "channel" | "channel_name"
            | "place" | "title" | "location" | "account" | "group" | "chat" | "album"
            | "address" | "dir" | "directory" | "directories" | "path" | "paths" | "filepath"
            | "device" | "devices" | "channels" | "users" | "filenames" | "user_name"
            | "file-name" | "folder-name" | "channel-name" | "user-name" | "display-name"
            | "full-name" | "display_name" | "full_name" | "first_name" | "displayname"
            | "fullname" | "firstname" | "dirname" | "pathname" | "named" | "called" | "titled"
            | "known"
                if words.get(i + 1).is_some_and(|next| {
                    !matches!(
                        next.trim_matches(|c: char| !c.is_alphanumeric())
                            .to_lowercase()
                            .as_str(),
                        "failed"
                            | "failure"
                            | "error"
                            | "froze"
                            | "is"
                            | "was"
                            | "are"
                            | "opened"
                            | "closed"
                            | "now"
                            | "again"
                    )
                }) =>
            {
                secret_words_left = usize::MAX / 2;
            }
            _ if {
                let norm: String = label
                    .chars()
                    .filter(|c| c.is_alphanumeric())
                    .collect::<String>()
                    .to_lowercase();
                matches!(
                    norm.as_str(),
                    "secretkey"
                        | "passphrase"
                        | "accesstoken"
                        | "authtoken"
                        | "bearertoken"
                        | "masterpassword"
                        | "apppassword"
                        | "userid"
                        | "chatid"
                        | "sessionid"
                        | "apiid"
                        | "accountname"
                        | "knownas"
                        | "passwords"
                        | "tokens"
                        | "usernames"
                        | "secrets"
                        | "credentials"
                        | "nickname"
                        | "alias"
                        | "aka"
                        | "owner"
                        | "handle"
                        | "codename"
                        | "surname"
                        | "lastname"
                        | "email"
                        | "caption"
                        | "private"
                        | "access"
                        | "recovery"
                        | "key"
                        | "privatekey"
                        | "sessiontoken"
                        | "refreshtoken"
                        | "masterkey"
                        | "recoverycode"
                        | "verificationcode"
                        | "credential"
                        | "auth"
                        | "appsecret"
                        | "clientid"
                        | "login"
                        | "profile"
                        | "hostname"
                        | "screenname"
                        | "session"
                        | "cookie"
                        | "jwt"
                        | "csrf"
                        | "password"
                        | "passcode"
                        | "onetimepassword"
                        | "securitycode"
                        | "logincode"
                        | "accesscode"
                        | "loginid"
                        | "profileid"
                        | "messageid"
                        | "groupid"
                        | "authcode"
                        | "emailaddress"
                        | "token"
                        | "username"
                        | "name"
                        | "folder"
                        | "channel"
                        | "account"
                        | "device"
                        | "bearer"
                        | "otp"
                        | "pin"
                        | "code"
                        | "cookies"
                        | "sessions"
                        | "2fa"
                        | "totp"
                ) || {
                    // Concatenated label: apihash, apitoken,
                    // otpcode, pincode, bottoken, ssidvalue
                    // (বহুবচন/digit-লেজসহ)।
                    let base = norm.trim_end_matches(|c: char| c.is_numeric());
                    let base = base.strip_suffix('s').unwrap_or(base);
                    let base = base.strip_suffix("es").unwrap_or(base);
                    [
                        "token", "secret", "key", "name", "hash", "password", "passcode", "code",
                        "cookie", "session", "value", "phrase", "address", "number", "filename",
                        "channel", "folder", "account", "device", "user", "title", "caption",
                        "handle", "path", "auth", "pass",
                    ]
                    .iter()
                    .any(|suffix| base.len() > suffix.len() + 1 && base.ends_with(suffix))
                } || {
                    // Compound label এর যেকোনো অংশ পরিচিত
                    // label শব্দ হলেই মান বাদ: bot_tokens,
                    // download_path, telegram_channel,
                    // seed_phrase, basic_auth, db_pass।
                    let mut parts: Vec<String> = Vec::new();
                    let mut current = String::new();
                    let chars: Vec<char> = word.chars().collect();
                    for (idx, c) in chars.iter().enumerate() {
                        let c = *c;
                        if !c.is_alphanumeric() {
                            if !current.is_empty() {
                                parts.push(std::mem::take(&mut current));
                            }
                        } else {
                            let prev = idx.checked_sub(1).map(|j| chars[j]);
                            let next = chars.get(idx + 1).copied();
                            // camelCase: bot|Token; acronym
                            // সীমানা: API|Hash, OTP|Code।
                            let boundary = c.is_uppercase()
                                && !current.is_empty()
                                && prev.is_some_and(|p| {
                                    p.is_lowercase()
                                        || p.is_numeric()
                                        || (p.is_uppercase()
                                            && next.is_some_and(|n| n.is_lowercase()))
                                });
                            if boundary {
                                parts.push(std::mem::take(&mut current));
                            }
                            current.push(c.to_ascii_lowercase());
                        }
                    }
                    if !current.is_empty() {
                        parts.push(current);
                    }
                    parts.iter().any(|part| {
                        let base = part.trim_end_matches(|c: char| c.is_numeric());
                        let candidates = [
                            base,
                            base.strip_suffix('s').unwrap_or(base),
                            base.strip_suffix("es").unwrap_or(base),
                        ];
                        let known = candidates.iter().any(|part| {
                            matches!(
                                *part,
                                "token"
                                    | "secret"
                                    | "key"
                                    | "name"
                                    | "hash"
                                    | "password"
                                    | "passcode"
                                    | "passphrase"
                                    | "code"
                                    | "cookie"
                                    | "session"
                                    | "id"
                                    | "auth"
                                    | "pass"
                                    | "pwd"
                                    | "passwd"
                                    | "phrase"
                                    | "mnemonic"
                                    | "credential"
                                    | "path"
                                    | "dir"
                                    | "directory"
                                    | "address"
                                    | "title"
                                    | "caption"
                                    | "handle"
                                    | "channel"
                                    | "group"
                                    | "account"
                                    | "device"
                                    | "user"
                                    | "username"
                                    | "folder"
                                    | "owner"
                                    | "nickname"
                                    | "alias"
                                    | "email"
                                    | "phone"
                                    | "bearer"
                                    | "otp"
                                    | "pin"
                                    | "login"
                                    | "profile"
                                    | "hostname"
                                    | "location"
                                    | "place"
                                    | "city"
                                    | "album"
                                    | "private"
                                    | "recovery"
                                    | "security"
                                    | "number"
                                    | "filename"
                                    | "card"
                                    | "url"
                                    | "link"
                                    | "host"
                                    | "serial"
                                    | "ssid"
                                    | "birth"
                                    | "access"
                                    | "string"
                                    | "words"
                            )
                        });
                        known
                            || (parts.len() > 1
                                && candidates.iter().any(|part| {
                                    matches!(*part, "file" | "value" | "label" | "tag")
                                }))
                    })
                } || label == "নাম"
            } =>
            {
                secret_words_left = usize::MAX / 2;
                let norm: String = label
                    .chars()
                    .filter(|c| c.is_alphanumeric())
                    .collect::<String>()
                    .to_lowercase();
                if label.contains(['-', '_'])
                    || [
                        "token", "secret", "key", "name", "hash", "password", "code", "cookie",
                        "session",
                    ]
                    .iter()
                    .any(|suffix| norm.len() > suffix.len() && norm.ends_with(suffix))
                {
                    redact_label = true;
                }
            }
            // যেকোনো label এর ফাঁকওয়ালা colon/equal মান বাদ:
            // "caption: photo", "owner: sami", "xyz: photo"।
            // Synonym তালিকা শেষ হবে না। নিরাপদ কাঠামো label
            // (error/warning/note/status) ছাড়া।
            _ if labelled
                && !label.is_empty()
                && label
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
                && label.chars().any(|c| c.is_alphabetic()) =>
            {
                secret_words_left = usize::MAX / 2;
            }
            _ => {}
        }
        {
            let wrapped = (word.chars().next().is_some_and(|c| !c.is_alphanumeric())
                && word
                    .trim_start_matches(|c: char| !c.is_alphanumeric())
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphabetic())
                && word != "[redacted]")
                || (!word.is_empty() && word.chars().all(|c| !c.is_alphanumeric()))
                || {
                    // শেষের punctuation ছেঁটে যাচাই:
                    // "code1234," বাক্যে স্বাভাবিক, ওই
                    // আকারে মান বেরিয়ে যেত।
                    let lower = word
                        .trim_end_matches(|c: char| !c.is_alphanumeric())
                        .to_lowercase();
                    let attached = |label: &str| -> Option<&str> {
                        lower.strip_prefix(label).filter(|suffix| {
                            !suffix.is_empty() && suffix.chars().all(|c| c.is_alphanumeric())
                        })
                    };
                    // পুরনো label গুলো যেকোনো লেগে থাকা
                    // মানেই বাদ।
                    [
                        "password",
                        "passphrase",
                        "username",
                        "token",
                        "secret",
                        "name",
                        "folder",
                        "channel",
                        "caption",
                        "owner",
                    ]
                    .iter()
                    .any(|label| attached(label).is_some())
                        // Separator ছাড়া লেগে থাকা মান:
                        // code1234, pin1234, pass1234,
                        // auth1234, session1234, user1234।
                        // Digit দিয়ে শুরু শর্ত, নইলে author,
                        // passenger, pineapple জাতীয় সাধারণ
                        // শব্দও বাদ যেত।
                        || [
                            "code", "pin", "pass", "auth", "session", "user", "mail", "otp",
                            "phone", "account", "login", "cookie", "bearer", "private", "profile",
                        ]
                        .iter()
                        .any(|label| {
                            attached(label).is_some_and(|suffix| {
                                suffix.chars().next().is_some_and(|c| c.is_numeric())
                            })
                        })
                        // emailsami আকার: suffix অন্তত ৩
                        // অক্ষর, নইলে "emails" ও বাদ যেত।
                        || attached("email").is_some_and(|suffix| suffix.chars().count() >= 3)
                };
            let labelled_attached = word.split_once(['-', '_']).is_some_and(|(prefix, suffix)| {
                matches!(
                    prefix
                        .trim_matches(|c: char| !c.is_alphanumeric())
                        .to_lowercase()
                        .as_str(),
                    "token"
                        | "username"
                        | "user"
                        | "name"
                        | "folder"
                        | "channel"
                        | "password"
                        | "secret"
                        | "api"
                        | "account"
                        | "file"
                        | "path"
                        | "device"
                        | "caption"
                        | "owner"
                        | "email"
                        | "phone"
                        | "bearer"
                        | "passphrase"
                        | "otp"
                        | "code"
                        | "auth"
                        | "apikey"
                        | "handle"
                        | "nickname"
                        | "pin"
                        | "login"
                        | "session"
                        | "private"
                        | "profile"
                        | "hostname"
                        | "access"
                        | "master"
                        | "client"
                        | "cookie"
                        | "jwt"
                        | "csrf"
                        | "recovery"
                        | "security"
                        | "pass"
                        | "key"
                        | "group"
                        | "message"
                        | "chat"
                        | "title"
                        | "place"
                        | "city"
                        | "location"
                        | "address"
                        | "album"
                        | "label"
                        | "tag"
                        | "id"
                ) && suffix.chars().any(|c| c.is_alphanumeric())
            });
            if wrapped || labelled_attached {
                secret_words_left = usize::MAX / 2;
                result.push("[redacted]".into());
                i += 1;
                continue;
            }
        }
        // লেগে থাকা অন্য separator: "name->photo",
        // "name|photo", "name(photo)" জাতীয় আকারে মানসহ
        // পুরো শব্দ বাদ। Prefix label-আকারের হলেই।
        {
            let attached = word.char_indices().any(|(at, c)| {
                !c.is_alphanumeric() && !matches!(c, '-' | '\'' | '\u{2019}' | '.' | '_' | '/') && {
                    let prefix = &word[..at];
                    let suffix = &word[at + c.len_utf8()..];
                    let prefix = prefix.trim_matches(|ch: char| !ch.is_alphanumeric());
                    !prefix.is_empty()
                        && prefix
                            .chars()
                            .all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.' | '\''))
                        && prefix.chars().any(|ch| ch.is_alphabetic())
                        && suffix.chars().any(|ch| ch.is_alphanumeric())
                }
            });
            if attached {
                secret_words_left = usize::MAX / 2;
                result.push("[redacted]".into());
                i += 1;
                continue;
            }
        }
        // key=value আর key:value আকারে লেগে থাকা মানও
        // বাদ ("password:hunter2", "username:sami")।
        if let Some((key, value)) = word.split_once(['=', ':']) {
            let key = key
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
                .to_lowercase();
            // যেকোনো key=value/key:value আকারের মান বাদ:
            // label তালিকা বাড়িয়ে synonym শেষ হবে না
            // ("filename:photo", "title:photo")। খালি মান
            // ("error:") এই পথে নয়, label নিয়মে যাবে।
            let any_key_value = !value.is_empty()
                && !key.is_empty()
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                && key.chars().any(|c| c.is_ascii_alphabetic());
            if any_key_value
                || matches!(
                    key.as_str(),
                    "passphrase"
                        | "password"
                        | "passwd"
                        | "pwd"
                        | "secret"
                        | "token"
                        | "api-key"
                        | "api_key"
                        | "apikey"
                        | "authorization"
                        | "code"
                        | "otp"
                        | "pin"
                        | "username"
                        | "user"
                        | "phone"
                        | "email"
                        | "mail"
                        | "name"
                        | "file"
                        | "folder"
                        | "path"
                        | "place"
                        | "city"
                        | "device"
                        | "channel"
                )
            {
                // "C:\a\one two ..." path এর লেজও বাদ:
                // key=value পথে আগেই বেরিয়ে গেলে path
                // tail নিয়মটা বসত না।
                if word.contains('\\') || word.contains('/') {
                    path_words_left = 512;
                }
                secret_words_left = usize::MAX / 2;
                result.push("[redacted]".into());
                i += 1;
                continue;
            }
        }
        let digits = word.chars().filter(|c| is_digit(*c)).count();
        let trimmed = word.trim_matches(|c: char| !c.is_alphanumeric());
        let has_extension = trimmed.rsplit_once('.').is_some_and(|(name, ext)| {
            !name.is_empty()
                && (1..=32).contains(&ext.len())
                && ext
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
                && !(name.contains('.') && name.chars().all(|c| c.is_ascii_digit() || c == '.'))
        }) || word
            .trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | ':' | '!'))
            .strip_prefix('.')
            .is_some_and(|ext| {
                (1..=32).contains(&ext.len())
                    && ext
                        .chars()
                        .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
                    && ext.chars().any(|c| c.is_ascii_alphabetic())
            });
        let token_like = trimmed.len() >= 16
            && trimmed.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '/' | '=' | '.')
            })
            && (trimmed.chars().any(|c| c.is_ascii_digit()) || trimmed.len() >= 20);
        if word.contains('/')
            || word.contains('\\')
            || word.contains('@')
            || digits >= 5
            || has_extension
            || token_like
        {
            // "my secret plans file.txt" জাতীয় বহু-শব্দের
            // নামে শুধু আগের একটা শব্দ বাদ দিলে বাকি নাম
            // বেরিয়ে যেত। Extension ওয়ালা শব্দের আগে
            // পরপর সাধারণ শব্দগুলো নামের অংশ ধরে বাদ:
            // বাক্যের পরিচিত ক্রিয়া/অব্যয়/নির্দেশকে থামা
            // হয়, অজানা শব্দ বেশি বাদ যাওয়া নাম বেরিয়ে
            // যাওয়ার চেয়ে নিরাপদ। সর্বোচ্চ ষোলো শব্দ পেছনে।
            if has_extension {
                const STOP: &[&str] = &[
                    "the",
                    "a",
                    "an",
                    "this",
                    "that",
                    "for",
                    "to",
                    "from",
                    "at",
                    "in",
                    "on",
                    "of",
                    "with",
                    "and",
                    "or",
                    "but",
                    "is",
                    "was",
                    "are",
                    "were",
                    "be",
                    "been",
                    "open",
                    "opened",
                    "opening",
                    "upload",
                    "uploaded",
                    "uploading",
                    "download",
                    "downloaded",
                    "downloading",
                    "copy",
                    "copied",
                    "move",
                    "moved",
                    "delete",
                    "deleted",
                    "rename",
                    "renamed",
                    "read",
                    "write",
                    "save",
                    "saved",
                    "load",
                    "loaded",
                    "sync",
                    "restore",
                    "restored",
                    "purge",
                    "trash",
                    "failed",
                    "failure",
                    "error",
                    "visit",
                    "see",
                    "named",
                    "called",
                    "when",
                    "while",
                    "after",
                    "before",
                    "during",
                    "into",
                    "onto",
                    "over",
                    "under",
                    "again",
                    "now",
                    "then",
                    "here",
                    "there",
                    "it",
                    "its",
                ];
                // STOP শব্দে অন্ধভাবে থামলে নামের ভিতরের STOP
                // শব্দের আগের অংশ বেরিয়ে যেত ("secret upload
                // plans.txt" এ secret)। STOP এর আগের দিকে
                // STOP পেরিয়ে সাধারণ শব্দ থাকলে ওই STOP ও
                // নামের অংশ ধরে এগোনো হয়; না থাকলে সেটা
                // বাক্যের ক্রিয়া/অব্যয় ("failed to upload
                // secret plans.txt"), সেখানেই থামা।
                let plain_of = |word: &str| {
                    word.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | ':' | '!'))
                        .to_string()
                };
                let plain_word = |plain: &str| {
                    !plain.is_empty()
                        && plain.chars().all(|c| {
                            c.is_alphanumeric() || matches!(c, '-' | '_' | '\'' | '\u{2019}')
                        })
                };
                let mut idx = result.len();
                let mut back = 0;
                while idx > 0 && back < 64 {
                    if result[idx - 1] == "[redacted]" {
                        // Label নিয়মে আগেই বাদ যাওয়া নামের
                        // অংশ পেরিয়ে তার আগের নাম-শব্দও বাদ:
                        // "my secret plans file.txt" এ my।
                        idx -= 1;
                        continue;
                    }
                    let plain = plain_of(&result[idx - 1]);
                    if !plain_word(&plain) {
                        break;
                    }
                    if STOP.contains(&plain.to_lowercase().as_str()) {
                        let mut probe = idx - 1;
                        let mut probe_back = back;
                        let mut name_before = false;
                        while probe > 0 && probe_back < 64 {
                            if result[probe - 1] == "[redacted]" {
                                break;
                            }
                            let earlier = plain_of(&result[probe - 1]);
                            if !plain_word(&earlier) {
                                break;
                            }
                            if !STOP.contains(&earlier.to_lowercase().as_str()) {
                                name_before = true;
                                break;
                            }
                            probe -= 1;
                            probe_back += 1;
                        }
                        if !name_before {
                            break;
                        }
                    }
                    result[idx - 1] = "[redacted]".into();
                    idx -= 1;
                    back += 1;
                }
            }
            // "and/or" জাতীয় সাধারণ শব্দ path নয়: তার
            // পরের লেখা অকারণে বাদ যেত। Backslash, শুরুর
            // slash, বা extension ওয়ালা slash শব্দই path।
            if word.contains('\\') || (word.contains('/') && !word.eq_ignore_ascii_case("and/or")) {
                path_words_left = 512;
            }
            if has_extension {
                secret_words_left = usize::MAX / 2;
            }
            result.push("[redacted]".into());
        } else if redact_label || proper_name_word(word, i.checked_sub(1).map(|j| words[j])) {
            if redact_label {
                // "my secret plans file.txt": secret এর আগের
                // শব্দও নামের অংশ হতে পারে।
                if let Some(prev) = result.last_mut() {
                    let plain = prev
                        .trim_matches(|c: char| !c.is_alphanumeric())
                        .to_lowercase();
                    if !matches!(
                        plain.as_str(),
                        "upload"
                            | "download"
                            | "open"
                            | "failed"
                            | "error"
                            | "the"
                            | "a"
                            | "an"
                            | "to"
                            | "for"
                            | "at"
                            | "in"
                            | "on"
                            | "[redacted]"
                    ) && prev.chars().all(|c| c.is_alphanumeric() || c == '-')
                    {
                        *prev = "[redacted]".into();
                    }
                }
            }
            result.push("[redacted]".into());
        } else {
            result.push(word.to_string());
        }
        i += 1;
    }
    result.join(" ")
}

/// Extension ছাড়া ছোট নাম/জায়গা ("upload Dhaka failed")
/// heuristic এ বেরিয়ে যেত। বাক্যের মাঝে বড় হাতের
/// proper-name আকারের শব্দ বাদ, পরিচিত app/OS শব্দ ছাড়া।
fn proper_name_word(word: &str, _previous: Option<&str>) -> bool {
    let plain = word.trim_matches(|c: char| !c.is_alphanumeric());
    // Dhaka, DHAKA, McDonald, CoxBazar, Dhaka-City: বড়
    // হাতের অক্ষর থাকলেই নাম হতে পারে। পরিচিত শব্দ আর
    // ছোট acronym (OS, UI, ID) ছাড়া বাদ।
    let letters: Vec<char> = plain.chars().filter(|c| c.is_alphabetic()).collect();
    let proper = letters.len() >= 2
        && letters.iter().any(|c| c.is_uppercase())
        && !(letters.len() <= 2 && letters.iter().all(|c| c.is_uppercase()));
    let known = matches!(
        plain.to_lowercase().as_str(),
        "tele"
            | "stash"
            | "telegram"
            | "windows"
            | "linux"
            | "macos"
            | "mac"
            | "drive"
            | "error"
            | "failed"
            | "failure"
            | "version"
            | "report"
            | "problem"
            | "upload"
            | "download"
            | "open"
            | "sync"
            | "lock"
            | "unlock"
            | "login"
            | "setup"
            | "app"
            | "what"
            | "file"
            | "folder"
            | "telestash"
            | "os"
            | "ui"
            | "id"
            | "pc"
            | "ram"
            | "cpu"
            | "url"
            | "api"
            | "ip"
    );
    // বাক্যের শুরুতেও proper name বাদ ("Dhaka folder
    // froze"): sentence-start ছাড়ে নামটাই বেরিয়ে যেত।
    proper && !known
}

pub fn log_path(dir: &Path) -> PathBuf {
    dir.join(LOG_FILE)
}

/// Log/report file symlink না ধরে খোলা: বদলে বসানো
/// symlink ধরে বাইরের file পড়া/লেখা হবে না, FIFO/device
/// এ আটকে থাকাও নয়। Unix এ অধিকার 0600 এ নামানো হয়,
/// আগের permissive file ও ঠিক হয়। Windows এ reparse
/// point বাতিল; DACL state folder এর উত্তরাধিকার।
fn open_private_diag(path: &Path, write: bool) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    if write {
        options.write(true).create(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "diagnostic file symlink/junction নয়",
            ));
        }
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "diagnostic file regular নয়",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::AsRawFd;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        let fd = file.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(file)
}

/// File এর শেষ `keep` byte ই কেবল পড়া: পুরো file RAM এ
/// নয়, যত বড়ই হোক allocation সীমার মধ্যে।
fn read_tail(file: &mut std::fs::File, keep: usize) -> std::io::Result<Vec<u8>> {
    let len = file.metadata()?.len();
    let start = len.saturating_sub(keep as u64);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::with_capacity((len - start) as usize);
    Read::by_ref(file)
        .take(keep as u64)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn write_private_diag(path: &Path, text: &str) -> std::io::Result<()> {
    let mut file = open_private_diag(path, true)?;
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(text.as_bytes())
}

/// এক লাইন event যোগ। File বড় হলে শেষ অংশ রেখে ছোট করা হয়।
/// Log লিখতে ব্যর্থ হলে app থামে না।
pub fn log_event(dir: &Path, unix: i64, event: &str, detail: &str) {
    // Seek-End লেখা append এর মতো atomic নয়: একই
    // process এর thread গুলো একসাথে লিখলে line splice
    // হতো। Diagnostic event বিরল, mutex ই যথেষ্ট।
    static LOG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = log_path(dir);
    // একই nofollow handle এ trim আর append: path আবার
    // খুললে মাঝে symlink বসানোর ফাঁক থাকত, আর পুরো
    // বড় log RAM এ পড়াও নয়, শেষ অংশই কেবল।
    if let Ok(mut file) = open_private_diag(&path, true) {
        if file.metadata().is_ok_and(|meta| meta.len() > MAX_LOG_BYTES) {
            if let Ok(bytes) = read_tail(&mut file, KEEP_TAIL_BYTES) {
                let tail = match bytes.iter().position(|b| *b == b'\n') {
                    Some(pos) => &bytes[pos + 1..],
                    // Newline নেই: মাঝখান থেকে কাটলে বহু-byte
                    // অক্ষর ভেঙে invalid UTF-8 পড়ে থাকত, পরে
                    // পুরো log ই পড়া যেত না। অক্ষরের শুরু
                    // পর্যন্ত এগিয়ে কাটা হয়।
                    None => {
                        let mut start = 0;
                        while start < bytes.len() && bytes[start] & 0xC0 == 0x80 {
                            start += 1;
                        }
                        &bytes[start..]
                    }
                };
                let tail = tail.to_vec();
                if file.set_len(0).is_ok() && file.seek(SeekFrom::Start(0)).is_ok() {
                    let _ = file.write_all(&tail);
                }
            }
        }
        // Append handle নয়: Windows এ append handle এ
        // set_len চলে না, trim ব্যর্থ হয়ে log বাড়তেই
        // থাকত। Read+write handle এ শেষে seek করে লেখা।
        let line = format!("{unix} {} {}\n", sanitize(event), sanitize(detail));
        if file.seek(SeekFrom::End(0)).is_ok() {
            let _ = file.write_all(line.as_bytes());
        }
    }
}

/// পাঠানোর মতো report: version, OS, আর log এর শেষ অংশ।
/// Log না থাকলে সেটাই লেখা থাকে, ভুয়া কিছু নয়।
pub fn build_report(dir: &Path, version: &str, os: &str) -> String {
    // ভাঙা UTF-8 থাকলেও পুরো report খালি নয়: lossy পড়া,
    // ভাঙা অংশ replacement চিহ্ন হয়ে sanitize পেরোয়।
    // Symlink ধরা নয়, পুরো file RAM এও নয়: nofollow
    // handle থেকে শেষ অংশই কেবল bounded পড়া।
    let log = open_private_diag(&log_path(dir), false)
        .and_then(|mut file| read_tail(&mut file, KEEP_TAIL_BYTES))
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let mut tail_start = 0;
    while tail_start < log.len() && !log.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    let tail = &log[tail_start..];
    let cleaned = tail
        .lines()
        .map(|line| match line.split_once(' ') {
            // লাইনের শুরুতে unix timestamp থাকলে সেটা থাকে,
            // বাকিটা sanitize হয়। Newline ও থাকে।
            Some((stamp, rest)) if stamp.chars().all(|c| c.is_ascii_digit()) => {
                format!("{stamp} {}", sanitize(rest))
            }
            _ => sanitize(line),
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "Tele Stash problem report\nVersion: {version}\nOS: {os}\n\
         File names, passwords and codes are removed from this report.\n\n{cleaned}"
    )
}

/// User এর বর্ণনাসহ report। বর্ণনা user নিজে লিখেছে, তবু
/// sanitize হয় যাতে ভুলে নাম/secret গেলেও বাইরে না যায়।
pub fn build_report_with_description(
    dir: &Path,
    version: &str,
    os: &str,
    description: &str,
) -> String {
    format!(
        "What happened:\n{}\n\n{}",
        sanitize(description),
        build_report(dir, version, os)
    )
}

fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// GitHub issue page, title/body আগে থেকে ভরা। URL বেশি লম্বা
/// হলে body ছোট করা হয়, পুরো report clipboard/file এ থাকে।
pub fn github_issue_url(_description: &str, report: &str) -> String {
    // Title এ user এর free-text নয়: sanitize heuristic
    // ছোট নাম ধরতে না পারলে সেটা public issue র title এ
    // উঠে যেত। বর্ণনা file/clipboard report এই থাকে,
    // user নিজে দেখে বসাবে।
    let title = "Problem report";
    // সবচেয়ে নতুন অংশ শেষে থাকে, তাই শেষ দিক থেকে নেওয়া।
    // Encoded URL 8000 অক্ষরের মধ্যে রাখা হয়।
    let mut body: String = report
        .chars()
        .rev()
        .take(3000)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    while percent_encode(&body).len() > 7000 && !body.is_empty() {
        body = body.chars().skip(body.chars().count() / 4 + 1).collect();
    }
    format!(
        "https://github.com/heyysam1/telestash/issues/new?title={}&body={}",
        percent_encode(title),
        percent_encode(&body)
    )
}

/// বর্ণনাসহ report save + copy, ফেরত issue URL ও copied কিনা।
pub fn save_report_with_description(
    dir: &Path,
    version: &str,
    os: &str,
    description: &str,
) -> std::io::Result<(PathBuf, bool, String)> {
    let report = build_report_with_description(dir, version, os, description);
    let path = dir.join(REPORT_FILE);
    write_private_diag(&path, &report)?;
    let copied = copy_to_clipboard(&report);
    // Issue URL এ বর্ণনাহীন report: free-text public page এ
    // আগে থেকে ভরা থাকবে না, পুরোটা file/clipboard এ আছে।
    let public_report = build_report(dir, version, os);
    Ok((path, copied, github_issue_url(description, &public_report)))
}

/// Report file এ লিখে clipboard এ দেওয়ার চেষ্টা।
/// Clipboard না হলে file টাই ভরসা, ফেরত আসে কোনটা হলো।
pub fn save_report(dir: &Path, version: &str, os: &str) -> std::io::Result<(PathBuf, bool)> {
    let report = build_report(dir, version, os);
    let path = dir.join(REPORT_FILE);
    write_private_diag(&path, &report)?;
    Ok((path, copy_to_clipboard(&report)))
}

/// Clipboard helper শুধু নির্দিষ্ট system জায়গা থেকে:
/// bare নাম দিলে PATH বা app এর folder এ বসানো ভুয়া
/// clip.exe/wl-copy চলতে পারত।
fn clipboard_candidates() -> Vec<(PathBuf, &'static [&'static str])> {
    #[cfg(windows)]
    {
        let windir = std::env::var_os("WINDIR")
            .or_else(|| std::env::var_os("SystemRoot"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        vec![(windir.join("System32").join("clip.exe"), &[])]
    }
    #[cfg(target_os = "macos")]
    {
        vec![(PathBuf::from("/usr/bin/pbcopy"), &[])]
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut out = Vec::new();
        for (name, args) in [
            ("wl-copy", &[][..]),
            ("xclip", &["-selection", "clipboard"][..]),
            ("xsel", &["--clipboard", "--input"][..]),
        ] {
            for dir in ["/usr/bin", "/bin", "/usr/local/bin"] {
                let path = PathBuf::from(dir).join(name);
                if path.is_file() {
                    out.push((path, args));
                    break;
                }
            }
        }
        out
    }
}

fn copy_to_clipboard(text: &str) -> bool {
    for (program, args) in clipboard_candidates() {
        let mut command = std::process::Command::new(&program);
        command
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        if let Ok(mut child) = command.spawn() {
            let wrote = match child.stdin.take() {
                Some(mut stdin) => stdin.write_all(text.as_bytes()).is_ok(),
                None => false,
            };
            let exited = child.wait().map(|s| s.success()).unwrap_or(false);
            if wrote && exited {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("td-diag-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn clipboard_helpers_are_absolute_paths() {
        // Bare নাম নয়: PATH/app folder এর ভুয়া helper
        // চলার পথ বন্ধ।
        for (program, _) in clipboard_candidates() {
            assert!(program.is_absolute(), "{program:?}");
        }
    }

    #[test]
    fn sanitize_removes_names_paths_and_secrets() {
        let cleaned = sanitize(
            "open 'my secret file.txt' at C:\\Users\\sami\\file.txt \
             phone +8801000000000 token abcdefghijklmnopqrstuvwxyz012345 \
             mail sami@example.com failed",
        );
        assert!(!cleaned.contains("secret"));
        assert!(!cleaned.contains("sami"));
        assert!(!cleaned.contains("8801000000000"));
        assert!(!cleaned.contains("abcdefghijklmnopqrstuvwxyz"));
        assert!(cleaned.contains("failed"), "{cleaned}");
    }

    #[test]
    fn log_and_report_have_no_secrets() {
        let dir = temp_dir("report");
        log_event(
            &dir,
            1_700_000_000,
            "action-error",
            "upload 'photo.jpg' failed",
        );
        let report = build_report(&dir, "0.1.0", "test-os");
        assert!(report.contains("action-error"));
        assert!(!report.contains("photo.jpg"));
        let (path, _copied) = save_report(&dir, "0.1.0", "test-os").unwrap();
        assert!(std::fs::read_to_string(path).unwrap().contains("0.1.0"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue_url_is_prefilled_and_clean() {
        let dir = temp_dir("issue");
        log_event(&dir, 1, "action-error", "upload 'photo.jpg' failed");
        let (_path, _copied, url) =
            save_report_with_description(&dir, "0.1.0", "test-os", "Drive disappeared & app froze")
                .unwrap();
        assert!(url.starts_with("https://github.com/heyysam1/telestash/issues/new?title="));
        // Free-text বর্ণনা public issue তে আগে থেকে ভরা নয়।
        assert!(!url.contains("disappeared"));
        assert!(!url.contains("photo.jpg"));
        assert!(url.len() < 16_000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_watcher_cases() {
        assert!(!sanitize("upload photo.jpg failed").contains("photo"));
        assert!(!sanitize("phone +880 1712 345678").contains("1712"));
        assert!(!sanitize("code 123 456").contains("123"));
        assert!(!sanitize("token abcdef1234567890xyz").contains("abcdef"));
        assert!(sanitize("don't know why it froze").contains("don't"));
        assert!(sanitize("can't open, won't close").contains("won't"));
        assert!(!sanitize("open my secret file.txt now").contains("secret"));
        assert!(!sanitize("upload photo.jpg, failed").contains("photo"));
        assert!(!sanitize("code 1 2 3 4 5 6").contains("1 2"));
        assert!(!sanitize("error:'secret file' now").contains("secret"));
        assert!(!sanitize("token abcdefghijklmnopqrstuvwx").contains("abcdefghij"));
        assert!(!sanitize("token abcdefghijklmnopqrstuvwx, failed").contains("abcdefghij"));
        assert!(!sanitize("error,'secret file' now").contains("secret"));
        assert!(!sanitize("code 1, 2, 3, 4, 5, 6").contains("1,"));
        assert!(!sanitize("upload secret.markdown failed").contains("secret"));
        // Quote bypass: punctuation এর পরের quote, ভিতরে
        // contraction/possessive, escaped quote, curly quote।
        assert!(!sanitize("error;'secret file' now").contains("secret"));
        assert!(!sanitize("error.'secret file' now").contains("secret"));
        assert!(!sanitize("error|'secret file' now").contains("secret"));
        assert!(!sanitize("name'secret file' now").contains("secret"));
        assert!(!sanitize("'don't secret file' now").contains("secret"));
        assert!(!sanitize("'users' secret file' now").contains("secret"));
        assert!(!sanitize(r#""a \" secret file" now"#).contains("secret"));
        assert!(!sanitize(r"error=\'secret file\' now").contains("secret"));
        assert!(!sanitize("error \u{201c}secret file\u{201d} now").contains("secret"));
        assert!(!sanitize("error \u{2018}secret file\u{2019} now").contains("secret"));
        assert!(sanitize("it's fine, we're ok").contains("it's"));
        // বাংলা digit এ phone/code ও বাদ।
        assert!(!sanitize("phone ০১৭১২৩৪৫৬৭৮ failed").contains("০১৭১২"));
        assert!(!sanitize("code ১২৩ ৪৫৬").contains("১২৩"));
        assert!(!sanitize("phone +৮৮০ ১৭১২ ৩৪৫৬৭৮").contains("১৭১২"));
        // বহু-শব্দের নাম: extension এর আগের সব নাম-শব্দ বাদ,
        // বাক্যের বাকি অংশ থাকে।
        let cleaned = sanitize("upload my secret plans file.txt failed");
        assert!(!cleaned.contains("secret"), "{cleaned}");
        assert!(!cleaned.contains("plans"), "{cleaned}");
        assert!(!cleaned.contains("my"), "{cleaned}");
        assert!(cleaned.contains("upload"), "{cleaned}");
        assert!(cleaned.contains("failed"), "{cleaned}");
        let cleaned = sanitize("open the secret plans.docx now");
        assert!(!cleaned.contains("secret"), "{cleaned}");
        assert!(cleaned.contains("open"), "{cleaned}");
        assert!(cleaned.contains("now"), "{cleaned}");
        assert!(!sanitize("upload secret plans 2024 file.txt").contains("secret"));
        assert!(!sanitize("upload secret plans .txt failed").contains("plans"));
        // নামের ভিতরে STOP শব্দ থাকলে তার আগের অংশও বাদ,
        // বাক্যের ক্রিয়া/অব্যয়ের দল থাকলে সেটা থাকে।
        let cleaned = sanitize("upload secret upload plans.txt failed");
        assert!(!cleaned.contains("secret"), "{cleaned}");
        assert!(!cleaned.contains("plans"), "{cleaned}");
        assert!(cleaned.contains("upload"), "{cleaned}");
        assert!(cleaned.contains("failed"), "{cleaned}");
        assert!(!sanitize("open secret the plans.docx now").contains("secret"));
        assert!(!sanitize("delete my secret trash plans.txt").contains("secret"));
        assert!(!sanitize("error secret error plans.txt").contains("secret"));
        assert!(!sanitize("upload Secret Upload Plans.txt").contains("Secret"));
        assert!(!sanitize("upload my_secret plans.txt failed").contains("secret"));
        let cleaned = sanitize("failed to upload secret plans.txt");
        assert!(!cleaned.contains("secret"), "{cleaned}");
        assert!(cleaned.contains("failed"), "{cleaned}");
        assert!(cleaned.contains("upload"), "{cleaned}");
        // Telegram login code 5 digit: একটানা, ফাঁক দিয়ে,
        // hyphen দিয়ে, বাংলা digit এ, সবই বাদ। 4 digit
        // error code/year থাকে।
        assert!(!sanitize("code 12345 failed").contains("12345"));
        assert!(!sanitize("code 12 345 failed").contains("345"));
        assert!(!sanitize("code 1 2 3 4 5 failed").contains("1 2"));
        assert!(!sanitize("code 123-45 failed").contains("123"));
        assert!(!sanitize("code ১২৩৪৫ failed").contains("১২৩৪৫"));
        assert!(sanitize("error 4040 failed").contains("4040"));
        // Label এর পরের মান, key=value, ফাঁকওয়ালা path।
        assert!(!sanitize("password: hunter2 failed").contains("hunter2"));
        assert!(!sanitize("passphrase river lantern mango").contains("river"));
        assert!(!sanitize("username sami failed").contains("sami"));
        assert!(!sanitize("token=abc123 failed").contains("abc123"));
        let cleaned = sanitize(r"open C:\Users\Sami\My Documents\secret failed");
        assert!(!cleaned.contains("Documents"), "{cleaned}");
        assert!(!cleaned.contains("secret"), "{cleaned}");
        assert!(cleaned.contains("failed"), "{cleaned}");
        // Label এর সব আকার: ফাঁক, সমান চিহ্ন, লেগে থাকা
        // colon, api_key। একটাও মান বেরোবে না।
        for text in [
            "password hunter2 failed",
            "password = hunter2 failed",
            "password:hunter2 failed",
            "token:abc123 failed",
            "username:sami failed",
            "api_key = abc123 failed",
            "api_key abc123 failed",
        ] {
            let cleaned = sanitize(text);
            assert!(!cleaned.contains("hunter2"), "{text} -> {cleaned}");
            assert!(!cleaned.contains("abc123"), "{text} -> {cleaned}");
            assert!(!cleaned.contains("sami"), "{text} -> {cleaned}");
        }
        // Path এর লেজে stop-word folder নাম হলেও বাকিটা
        // বেরোবে না, লম্বা ফাঁকওয়ালা path ও নয়।
        let cleaned = sanitize(r"open C:\Users\Sami\error folder\secret failed");
        assert!(!cleaned.contains("folder"), "{cleaned}");
        assert!(!cleaned.contains("secret"), "{cleaned}");
        assert!(!sanitize("password is hunter2 failed").contains("hunter2"));
        assert!(!sanitize("secret hunter2 failed").contains("hunter2"));
        assert!(!sanitize("code hunter2 failed").contains("hunter2"));
        assert!(sanitize("this and/or that failed").contains("that"));
        let cleaned =
            sanitize(r"open C:\a\one two three four five six seven eight nine ten secret");
        assert!(!cleaned.contains("ten"), "{cleaned}");
        assert!(!cleaned.contains("secret"), "{cleaned}");
    }

    #[test]
    fn add_admin_error_carries_no_username() {
        // add_admin error এ username বসে না (telegram.rs), তাই
        // log/report এ যাওয়া রূপেও কোনো নাম থাকে না।
        let cleaned = sanitize("submit-error add-admin-post: ওই username পাওয়া যায়নি");
        assert!(cleaned.contains("add-admin-post"), "{cleaned}");
        // Colon এর পরের অংশ মান ধরে বাদ, নাম বেরোয় না।
        assert!(!cleaned.contains("username"), "{cleaned}");
    }

    #[test]
    fn report_keeps_lines_and_timestamps() {
        let dir = temp_dir("lines");
        log_event(&dir, 1_700_000_000, "app-start", "0.1.0");
        log_event(&dir, 1_700_000_100, "action-error", "upload failed");
        let report = build_report(&dir, "0.1.0", "test-os");
        assert!(report.contains("1700000000 app-start"));
        assert!(report.contains("\n1700000100 action-error"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_short_names_and_broken_utf8() {
        // Extension ছাড়া ছোট নাম/জায়গা আর label এর মান।
        assert!(!sanitize("upload Dhaka failed").contains("Dhaka"));
        assert!(!sanitize("folder: Dhaka failed").contains("Dhaka"));
        assert!(!sanitize("name: photo failed").contains("photo"));
        assert!(sanitize("file failed").contains("failed"));
        assert!(sanitize("Windows drive failed").contains("Windows"));
        for text in [
            "name:Dhaka failed",
            "name=photo failed",
            "folder=Dhaka failed",
            "city:dhaka failed",
            "channel=secretchan failed",
            "path:secretplace failed",
            "file:photo failed",
            "mail:sami failed",
            "name = photo failed",
            "place = dhaka failed",
            "name: my photo failed",
            "folder: my photos failed",
            "Dhaka folder froze",
            "error. Dhaka folder froze",
            "name =photo failed",
            "name :photo failed",
            "name : photo failed",
            "name == photo failed",
            "name -> photo failed",
            "name - photo failed",
            "name is photo failed",
            "folder is dhaka failed",
            "name photo failed",
            "folder dhaka failed",
            "filename: photo failed",
            "filename=photo failed",
            "file_name: photo failed",
            "channel_name: secretchan failed",
            "title: photo failed",
            "location: dhaka failed",
            "names: photo failed",
            "-name: photo failed",
            "*name: photo failed",
            "name\u{ff1a}photo failed",
            "DHAKA folder froze",
            "upload SECRETCHAN failed",
            "McDonald folder froze",
            "CoxBazar folder froze",
            "name->photo failed",
            "token->abc123 failed",
            "name|photo failed",
            "name;photo failed",
            "name#photo failed",
            "name~photo failed",
            "name+photo failed",
            "name(photo) failed",
            "name[photo] failed",
            "caption: photo failed",
            "owner: sami failed",
            "handle: secretchan failed",
            "xyz: photo failed",
            "file-name: photo failed",
            "display-name: sami failed",
            "file photo failed",
            "folders dhaka failed",
            "dir dhaka failed",
            "path dhaka failed",
            "device dhaka failed",
            "user_name sami failed",
            "name was photo failed",
            "file named photo failed",
            "called dhaka failed",
            "open \u{00ab}photo file\u{00bb} now",
            "open \u{300c}photo file\u{300d} now",
            "_name_: photo failed",
            "name>photo failed",
            "caption>photo failed",
            "caption-> photo failed",
            "caption ->photo failed",
            "caption | photo failed",
            "name are photo failed",
            "username was sami failed",
            "password equals hunter2 failed",
            "file-name photo failed",
            "display_name sami failed",
            "displayName sami failed",
            "filenames photo failed",
            "user name sami failed",
            "name's photo failed",
            "titled photo failed",
            "known as dhaka failed",
            "secret key hunter2 failed",
            "api key abc123 failed",
            "passcode hunter2 failed",
            "pin code 1234 failed",
            "upload secret.c failed",
            "upload secret.safetensors failed",
            "open folder/subfolder my documents failed",
            "name:my photo failed",
            "caption|my photo failed",
            "token-abc123 failed",
            "name_photo failed",
            "secret-key hunter2 failed",
            "access-token abc123 failed",
            "user_id abc123 failed",
            "secret.key hunter2 failed",
            "api-key|abc123 failed",
            "password is: hunter2 failed",
            "authorization bearer abc123 failed",
            "email address sami failed",
            "token failed abc123 failed",
            "caption ? photo failed",
            "caption be photo failed",
            "caption '' photo failed",
            "upload secret.my_ext failed",
            "upload secret.123 failed",
            "passwords hunter2 failed",
            "nickname sami failed",
            "private key hunter2 failed",
            "(photo) failed",
            "#secretchan failed",
            "password for hunter2 failed",
            "name: my failed photo failed",
            "private-key hunter2 failed",
            "bearer-abc123 failed",
            "user.name: photo failed",
            "<photo> failed",
            "[ photo ] failed",
            "credential hunter2 failed",
            "login sami failed",
            "session abc123 failed",
            "pass-word hunter2 failed",
            "login-sami failed",
            "session_abc123 failed",
            "\u{2022} photo failed",
            "~photo~ failed",
            "to\u{043a}en abc123 failed",
            "p\u{00e4}ssword hunter2 failed",
            "--photo failed",
            "**photo** failed",
            "bot_token hunter2 failed",
            "apiHash hunter2 failed",
            "server_name dhaka failed",
            "cookies hunter2 failed",
            "bot_tokens hunter2 failed",
            "bot_token_2 hunter2 failed",
            "seed_phrase river lantern failed",
            "download_path dhaka failed",
            "telegram_channel dhaka failed",
            "current_user sami failed",
            "basic_auth hunter2 failed",
            "mnemonic river lantern failed",
            "db_pass hunter2 failed",
            "wallet_address hunter2 failed",
            "serial_number hunter2 failed",
            "botToken hunter2 failed",
            "apiHash hunter2 failed",
            "accounts hunter2 failed",
            "account2 hunter2 failed",
            "original_filename photo failed",
            "credit_card hunter2 failed",
            "APIHash hunter2 failed",
            "APIToken hunter2 failed",
            "OTPCode hunter2 failed",
            "myAPIHash hunter2 failed",
            "apihash hunter2 failed",
            "APIHASH hunter2 failed",
            "pincode hunter2 failed",
            "2fa hunter2 failed",
            "totp hunter2 failed",
        ] {
            let cleaned = sanitize(text);
            for leaked in [
                "Dhaka",
                "dhaka",
                "photo",
                "photos",
                "secretchan",
                "hunter2",
                "river",
                "lantern",
                "secretplace",
                "sami",
            ] {
                assert!(!cleaned.contains(leaked), "{text} -> {cleaned}");
            }
        }
        // ভাঙা UTF-8 log এ পুরো report খালি হয় না।
        let dir = temp_dir("utf8");
        let mut bytes = "আ".repeat(100).into_bytes();
        bytes.push(0x80);
        bytes.extend_from_slice(b"\n1700000000 app-start ok\n");
        std::fs::write(log_path(&dir), &bytes).unwrap();
        let report = build_report(&dir, "0.1.0", "test-os");
        assert!(report.contains("app-start"), "{report}");
        // Issue URL এ free-text বর্ণনা আগে থেকে ভরা নয়।
        let (_path, _copied, url) =
            save_report_with_description(&dir, "0.1.0", "test-os", "Dhaka folder froze").unwrap();
        assert!(!url.contains("Dhaka"), "{url}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_attached_labels_and_private_bounded_log() {
        for text in [
            "code1234 failed",
            "pin1234 failed",
            "pass1234 failed",
            "auth1234 failed",
            "session1234 failed",
            "user1234 failed",
            "emailsami failed",
            "code1234, failed",
            "pin1234. failed",
            "session1234: failed",
            "emailsami, failed",
        ] {
            let cleaned = sanitize(text);
            assert!(!cleaned.contains("1234"), "{text} -> {cleaned}");
            assert!(!cleaned.contains("sami"), "{text} -> {cleaned}");
        }
        // সাধারণ শব্দ attached label ভেবে বাদ নয়।
        for text in [
            "author wrote this",
            "passenger seat broken",
            "pineapple icon missing",
        ] {
            assert_eq!(sanitize(text), text, "{text}");
        }
        let dir = temp_dir("private-log");
        // বড় log: report এ শেষ অংশই, শুরুর চিহ্ন নয়।
        let mut big = String::from("startmarker ");
        big.push_str(&"x ".repeat(200_000));
        big.push_str("\n1700000000 app-start ok\n");
        std::fs::write(log_path(&dir), &big).unwrap();
        let report = build_report(&dir, "0.1.0", "test-os");
        assert!(report.contains("app-start"), "{report}");
        assert!(!report.contains("startmarker"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(log_path(&dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
            // Symlink বসালে লক্ষ্যের content report এ আসে না,
            // log_event লক্ষ্য file ও বদলায় না।
            let target = dir.join("target.txt");
            std::fs::write(&target, "1700000000 secretmarker ok\n").unwrap();
            std::fs::remove_file(log_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, log_path(&dir)).unwrap();
            let report = build_report(&dir, "0.1.0", "test-os");
            assert!(!report.contains("secretmarker"), "{report}");
            log_event(&dir, 1, "event", "detail");
            assert_eq!(
                std::fs::read_to_string(&target).unwrap(),
                "1700000000 secretmarker ok\n"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_is_capped() {
        let dir = temp_dir("cap");
        let big = "x ".repeat(200_000);
        std::fs::write(log_path(&dir), &big).unwrap();
        log_event(&dir, 1, "event", "detail");
        let size = std::fs::metadata(log_path(&dir)).unwrap().len();
        assert!(size <= MAX_LOG_BYTES, "log size {size}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
