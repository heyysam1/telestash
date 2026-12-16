//! Bug report এর জন্য plain text diagnostic log।
//!
//! এখানে শুধু event এর নাম আর পরিষ্কার করা error লেখা যায়:
//! file এর নাম, path, phone, passphrase, code, token কখনো নয়।
//! Detail লেখার আগে sanitize হয়, report বানানোর সময় আবার হয়।

use std::io::Write;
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
    let is_digit = |c: char| {
        c.is_ascii_digit()
            || ('\u{09e6}'..='\u{09ef}').contains(&c)
            || ('\u{0966}'..='\u{096f}').contains(&c)
            || ('\u{0660}'..='\u{0669}').contains(&c)
            || ('\u{06f0}'..='\u{06f9}').contains(&c)
    };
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
            .trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | ':' | '=' | '!'))
            .to_lowercase();
        if secret_words_left > 0 {
            // "password = hunter2" এ মাঝের চিহ্ন মান নয়:
            // সেটা গুনলে আসল মান বেরিয়ে যেত।
            if matches!(word, "=" | ":") {
                result.push(word.to_string());
                i += 1;
                continue;
            }
            // Label এর পর extension ওয়ালা শব্দ এলে সেটা
            // নামও হতে পারে ("password file.txt"): label
            // শব্দটাও বাদ, নইলে নামের অংশ বেরিয়ে যেত।
            if word.contains('.') {
                if let Some(prev) = result.iter_mut().rev().find(|w| *w != "[redacted]") {
                    *prev = "[redacted]".into();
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
        let labelled = word.ends_with(':') || word.ends_with('=');
        match label.as_str() {
            "passphrase" | "bearer" => {
                secret_words_left = usize::MAX / 2;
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
                secret_words_left = 1;
            }
            "username" | "user" | "phone" | "email" | "mail" => {
                secret_words_left = 1;
            }
            _ => {}
        }
        // key=value আর key:value আকারে লেগে থাকা মানও
        // বাদ ("password:hunter2", "username:sami")।
        if let Some((key, _)) = word.split_once(['=', ':']) {
            let key = key
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
                .to_lowercase();
            if matches!(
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
            ) {
                result.push("[redacted]".into());
                i += 1;
                continue;
            }
        }
        let digits = word.chars().filter(|c| is_digit(*c)).count();
        let trimmed = word.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        let has_extension = trimmed.rsplit_once('.').is_some_and(|(name, ext)| {
            !name.is_empty()
                && (2..=10).contains(&ext.len())
                && ext.chars().all(|c| c.is_ascii_alphanumeric())
                && name.chars().any(|c| c.is_ascii_alphabetic())
        }) || word
            .trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | ':' | '!'))
            .strip_prefix('.')
            .is_some_and(|ext| {
                (2..=10).contains(&ext.len())
                    && ext.chars().all(|c| c.is_ascii_alphanumeric())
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
                while idx > 0 && back < 16 {
                    if result[idx - 1] == "[redacted]" {
                        break;
                    }
                    let plain = plain_of(&result[idx - 1]);
                    if !plain_word(&plain) {
                        break;
                    }
                    if STOP.contains(&plain.to_lowercase().as_str()) {
                        let mut probe = idx - 1;
                        let mut probe_back = back;
                        let mut name_before = false;
                        while probe > 0 && probe_back < 16 {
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
            if word.contains('/') || word.contains('\\') {
                path_words_left = 32;
            }
            result.push("[redacted]".into());
        } else {
            result.push(word.to_string());
        }
        i += 1;
    }
    result.join(" ")
}

pub fn log_path(dir: &Path) -> PathBuf {
    dir.join(LOG_FILE)
}

/// এক লাইন event যোগ। File বড় হলে শেষ অংশ রেখে ছোট করা হয়।
/// Log লিখতে ব্যর্থ হলে app থামে না।
pub fn log_event(dir: &Path, unix: i64, event: &str, detail: &str) {
    let path = log_path(dir);
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > MAX_LOG_BYTES {
            if let Ok(bytes) = std::fs::read(&path) {
                let start = bytes.len().saturating_sub(KEEP_TAIL_BYTES);
                let tail = &bytes[start..];
                let tail = match tail.iter().position(|b| *b == b'\n') {
                    Some(pos) => &tail[pos + 1..],
                    None => tail,
                };
                let _ = std::fs::write(&path, tail);
            }
        }
    }
    let line = format!("{unix} {} {}\n", sanitize(event), sanitize(detail));
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = file.write_all(line.as_bytes());
    }
}

/// পাঠানোর মতো report: version, OS, আর log এর শেষ অংশ।
/// Log না থাকলে সেটাই লেখা থাকে, ভুয়া কিছু নয়।
pub fn build_report(dir: &Path, version: &str, os: &str) -> String {
    let log = std::fs::read_to_string(log_path(dir)).unwrap_or_default();
    let mut tail_start = log.len().saturating_sub(KEEP_TAIL_BYTES);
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
pub fn github_issue_url(description: &str, report: &str) -> String {
    let title: String = sanitize(description).chars().take(80).collect();
    let title = if title.trim().is_empty() {
        "Problem report".to_string()
    } else {
        title
    };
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
        percent_encode(&title),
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
    std::fs::write(&path, &report)?;
    let copied = copy_to_clipboard(&report);
    Ok((path, copied, github_issue_url(description, &report)))
}

/// Report file এ লিখে clipboard এ দেওয়ার চেষ্টা।
/// Clipboard না হলে file টাই ভরসা, ফেরত আসে কোনটা হলো।
pub fn save_report(dir: &Path, version: &str, os: &str) -> std::io::Result<(PathBuf, bool)> {
    let report = build_report(dir, version, os);
    let path = dir.join(REPORT_FILE);
    std::fs::write(&path, &report)?;
    Ok((path, copy_to_clipboard(&report)))
}

fn copy_to_clipboard(text: &str) -> bool {
    #[cfg(windows)]
    let candidates: &[(&str, &[&str])] = &[("clip.exe", &[])];
    #[cfg(target_os = "macos")]
    let candidates: &[(&str, &[&str])] = &[("pbcopy", &[])];
    #[cfg(all(unix, not(target_os = "macos")))]
    let candidates: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
    ];
    for (program, args) in candidates {
        let mut command = std::process::Command::new(program);
        command
            .args(*args)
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
        assert!(cleaned.contains("failed"));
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
        assert!(url.contains("Drive%20disappeared%20%26"));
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
        assert!(cleaned.contains("username"), "{cleaned}");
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
