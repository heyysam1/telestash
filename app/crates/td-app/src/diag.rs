use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const LOG_FILE: &str = "diagnostic.log";
pub const REPORT_FILE: &str = "problem-report.txt";
const MAX_LOG_BYTES: u64 = 256 * 1024;
const KEEP_TAIL_BYTES: usize = 128 * 1024;

pub fn sanitize(detail: &str) -> String {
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
                    j += 2;
                    continue;
                }
                if chars[j] == close {
                    if single && contraction(j) {
                        j += 1;
                        continue;
                    }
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
    let is_digit = |c: char| c.is_numeric();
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
    let mut secret_words_left = 0usize;
    let mut path_words_left = 0usize;
    let mut name_words_left = 0usize;
    let mut name_leading = false;
    let mut i = 0;
    while i < words.len() {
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
            && (secret_words_left < usize::MAX / 2
                || (secret_words_left == usize::MAX / 2
                    && matches!(label.as_str(), "empty" | "missing" | "broken" | "stuck")))
            && matches!(
                label.as_str(),
                "empty"
                    | "missing"
                    | "broken"
                    | "stuck"
                    | "failed"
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
            secret_words_left = 0;
        }
        if secret_words_left > 0 {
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
            if word.contains('.') {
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
        // Lowercase names carry no capital to spot: "upload dhaka
        // plans failed", "open my documents failed". After an action
        // verb, following non-ordinary words are treated as a name
        // until an ordinary/status word ends it.
        const NAME_STOP: &[&str] = &[
            "failed",
            "failure",
            "error",
            "froze",
            "frozen",
            "now",
            "then",
            "again",
            "opened",
            "closed",
            "completed",
            "complete",
            "success",
            "successful",
            "successfully",
            "done",
            "ok",
            "ready",
            "missing",
            "empty",
            "broken",
            "stuck",
            "slow",
            "twice",
            "once",
            "first",
            "last",
            "file",
            "files",
            "folder",
            "folders",
            "channel",
            "account",
            "user",
            "device",
            "name",
            "title",
            "caption",
            "windows",
            "linux",
            "macos",
            "telegram",
            "tele",
            "stash",
            "telestash",
            "drive",
            "app",
            "version",
            "report",
            "problem",
            "issue",
            "warning",
            "upload",
            "download",
            "open",
            "sync",
            "lock",
            "unlock",
            "login",
            "setup",
            "what",
            "os",
            "ui",
            "id",
            "pc",
            "ram",
            "cpu",
            "url",
            "api",
            "ip",
            "settings",
            "page",
            "screen",
            "window",
            "tab",
            "button",
            "menu",
            "dialog",
            "home",
            "trash",
            "of",
            "to",
            "for",
            "from",
            "at",
            "in",
            "on",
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
            "into",
            "onto",
            "over",
            "under",
            "after",
            "before",
            "during",
            "when",
            "while",
            "here",
            "there",
            "new",
            "old",
            "big",
            "small",
            "large",
            "free",
            "private",
            "public",
            "shared",
            "local",
            "remote",
            "online",
            "offline",
            "the",
            "a",
            "an",
            "this",
            "that",
            "it",
            "its",
            "can't",
            "won't",
            "don't",
            "isn't",
            "doesn't",
            "didn't",
            "couldn't",
            "shouldn't",
            "close",
            "closes",
            "closing",
            "shut",
            "stop",
            "stops",
            "start",
            "starts",
            "work",
            "works",
            "working",
            "speed",
            "size",
            "count",
            "total",
            "full",
            "fast",
        ];
        if name_words_left > 0 {
            if matches!(label.as_str(), "the" | "a" | "an" | "this" | "that") {
                result.push(word.to_string());
                i += 1;
                continue;
            }
            if NAME_STOP.contains(&label.as_str()) {
                // A non-terminal ordinary word inside a name
                // ("dhaka empty plans", "his empty dhaka")
                // must not end name mode while more name
                // follows before a terminal status word.
                let terminal = matches!(
                    label.as_str(),
                    "failed"
                        | "failure"
                        | "error"
                        | "froze"
                        | "frozen"
                        | "now"
                        | "then"
                        | "again"
                        | "opened"
                        | "closed"
                        | "completed"
                        | "complete"
                        | "success"
                        | "successful"
                        | "successfully"
                        | "done"
                        | "ok"
                        | "ready"
                        | "twice"
                        | "once"
                );
                if !terminal {
                    let mut scan = i + 1;
                    while let Some(w) = words.get(scan).map(|w| {
                        w.trim_matches(|c: char| !c.is_alphanumeric())
                            .to_lowercase()
                    }) {
                        if matches!(
                            w.as_str(),
                            "failed"
                                | "failure"
                                | "error"
                                | "froze"
                                | "frozen"
                                | "now"
                                | "then"
                                | "again"
                                | "opened"
                                | "closed"
                                | "completed"
                                | "complete"
                                | "success"
                                | "successful"
                                | "successfully"
                                | "done"
                                | "ok"
                                | "ready"
                                | "twice"
                                | "once"
                        ) {
                            break;
                        }
                        if NAME_STOP.contains(&w.as_str())
                            || matches!(
                                w.as_str(),
                                "my" | "your" | "our" | "their" | "his" | "her" | "its"
                            )
                        {
                            scan += 1;
                        } else {
                            break;
                        }
                    }
                    let more_name = words
                        .get(scan)
                        .map(|w| {
                            w.trim_matches(|c: char| !c.is_alphanumeric())
                                .to_lowercase()
                        })
                        .is_some_and(|n| !n.is_empty() && !NAME_STOP.contains(&n.as_str()));
                    if more_name {
                        result.push(word.to_string());
                        i += 1;
                        continue;
                    }
                }
                if name_leading
                    && !matches!(
                        label.as_str(),
                        "failed"
                            | "failure"
                            | "error"
                            | "froze"
                            | "frozen"
                            | "now"
                            | "then"
                            | "again"
                            | "opened"
                            | "closed"
                            | "completed"
                            | "complete"
                            | "success"
                            | "successful"
                            | "successfully"
                            | "done"
                            | "ok"
                            | "ready"
                            | "twice"
                            | "once"
                    )
                {
                    // Ordinary words before the name ("upload
                    // the empty dhaka") stay readable; the
                    // name behind them is still redacted.
                    result.push(word.to_string());
                    i += 1;
                    continue;
                }
                name_words_left = 0;
                name_leading = false;
            } else {
                result.push("[redacted]".into());
                name_words_left -= 1;
                if !matches!(label.as_str(), "my" | "your" | "our" | "their") {
                    name_leading = false;
                }
                i += 1;
                continue;
            }
        }
        if matches!(
            label.as_str(),
            "upload"
                | "download"
                | "open"
                | "delete"
                | "rename"
                | "move"
                | "copy"
                | "restore"
                | "save"
                | "load"
                | "sync"
                | "trash"
                | "purge"
        ) {
            let plain_label = |w: &str| {
                w.trim_matches(|c: char| !c.is_alphanumeric())
                    .to_lowercase()
            };
            // Scan a run of ordinary words after the verb
            // ("upload the empty slow dhaka"): they stay
            // readable, but must not shield a name behind
            // them. A terminal status word ends the scan.
            let mut scan = i + 1;
            while let Some(w) = words.get(scan).map(|w| plain_label(w)) {
                if matches!(
                    w.as_str(),
                    "failed"
                        | "failure"
                        | "error"
                        | "froze"
                        | "frozen"
                        | "now"
                        | "then"
                        | "again"
                        | "opened"
                        | "closed"
                        | "completed"
                        | "complete"
                        | "success"
                        | "successful"
                        | "successfully"
                        | "done"
                        | "ok"
                        | "ready"
                        | "twice"
                        | "once"
                ) {
                    break;
                }
                if NAME_STOP.contains(&w.as_str())
                    || matches!(w.as_str(), "my" | "your" | "our" | "their")
                {
                    scan += 1;
                } else {
                    break;
                }
            }
            let name_follows = words
                .get(scan)
                .map(|w| plain_label(w))
                .is_some_and(|n| !n.is_empty() && !NAME_STOP.contains(&n.as_str()));
            if name_follows {
                name_words_left = 512;
                name_leading = true;
            }
        }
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
            "password" | "passwd" | "pwd" | "token" | "api-key" | "api_key" | "apikey"
            | "authorization" => {
                secret_words_left = usize::MAX / 2;
            }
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
            "name" | "names" | "file" | "files" | "filename" | "file_name" | "folder"
            | "folders" | "foldername" | "folder_name" | "path" | "filepath" | "place" | "city"
            | "device" | "channel" | "channel_name" | "user_name" | "title" | "location"
            | "dir" | "directory" | "chat" | "group" | "account" | "address" | "album"
                if labelled =>
            {
                secret_words_left = usize::MAX / 2;
            }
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
                        | "seed"
                        | "wifi"
                        | "cvv"
                        | "cvc"
                        | "iban"
                        | "ssn"
                        | "passport"
                        | "verification"
                        | "license"
                        | "licence"
                ) || {
                    // Concatenated label: apihash, apitoken,
                    // otpcode, pincode, bottoken, ssidvalue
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
                    // download_path, telegram_channel,
                    // seed_phrase, basic_auth, db_pass.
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
            // "caption: photo", "owner: sami", "xyz: photo".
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
                    let lower = word
                        .trim_end_matches(|c: char| !c.is_alphanumeric())
                        .to_lowercase();
                    let attached = |label: &str| -> Option<&str> {
                        lower.strip_prefix(label).filter(|suffix| {
                            !suffix.is_empty() && suffix.chars().all(|c| c.is_alphanumeric())
                        })
                    };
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
                        // code1234, pin1234, pass1234,
                        // auth1234, session1234, user1234.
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
        if let Some((key, value)) = word.split_once(['=', ':']) {
            let key = key
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
                .to_lowercase();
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
                if word.contains('\\') || word.contains('/') {
                    path_words_left = 512;
                }
                secret_words_left = usize::MAX / 2;
                result.push("[redacted]".into());
                i += 1;
                continue;
            }
        }
        let contextual_name = {
            // "dhaka folder froze", "photo file missing",
            // "logged in as sami": a lowercase name next to a
            // noun label / sign-in context, with no capital.
            let plain_label = |w: &str| {
                w.trim_matches(|c: char| !c.is_alphanumeric())
                    .to_lowercase()
            };
            let ordinary = label.is_empty()
                || matches!(
                    label.as_str(),
                    "the"
                        | "a"
                        | "an"
                        | "this"
                        | "that"
                        | "it"
                        | "its"
                        | "my"
                        | "your"
                        | "our"
                        | "their"
                        | "error"
                        | "failed"
                        | "failure"
                        | "file"
                        | "files"
                        | "folder"
                        | "folders"
                        | "channel"
                        | "account"
                        | "user"
                        | "device"
                        | "name"
                        | "title"
                        | "caption"
                        | "windows"
                        | "linux"
                        | "macos"
                        | "telegram"
                        | "tele"
                        | "stash"
                        | "telestash"
                        | "drive"
                        | "app"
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
                        | "what"
                        | "os"
                        | "ui"
                        | "id"
                        | "pc"
                        | "ram"
                        | "cpu"
                        | "url"
                        | "api"
                        | "ip"
                        | "new"
                        | "old"
                        | "private"
                        | "public"
                        | "shared"
                        | "local"
                        | "remote"
                        | "settings"
                        | "home"
                );
            !ordinary
                && (words.get(i + 1).is_some_and(|next| {
                    matches!(
                        plain_label(next).as_str(),
                        "folder"
                            | "file"
                            | "channel"
                            | "account"
                            | "user"
                            | "device"
                            | "title"
                            | "caption"
                            | "name"
                            | "group"
                            | "chat"
                            | "album"
                            | "place"
                            | "city"
                            | "location"
                            | "path"
                            | "directory"
                            | "dir"
                    )
                }) || (i >= 1
                    && plain_label(words[i - 1]) == "as"
                    && (1..=3).any(|back| {
                        i >= back
                            && matches!(
                                plain_label(words[i - back]).as_str(),
                                "logged" | "signed" | "logging" | "signing"
                            )
                    })))
        };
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
        let token_like = trimmed.len() >= 12
            && trimmed.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '/' | '=' | '.')
            })
            && trimmed.chars().any(|c| c.is_ascii_alphabetic())
            && (trimmed.len() >= 20
                || (trimmed.len() >= 16 && trimmed.chars().any(|c| c.is_ascii_digit()))
                || trimmed.chars().filter(|c| c.is_ascii_digit()).count() >= 2
                || (trimmed.len() >= 12
                    && trimmed.chars().all(|c| c.is_ascii_hexdigit())
                    && trimmed.chars().any(|c| c.is_ascii_digit())));
        if word.contains('/')
            || word.contains('\\')
            || word.contains('@')
            || digits >= 5
            || has_extension
            || token_like
        {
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
            if word.contains('\\') || (word.contains('/') && !word.eq_ignore_ascii_case("and/or")) {
                path_words_left = 512;
            }
            if has_extension {
                secret_words_left = usize::MAX / 2;
            }
            result.push("[redacted]".into());
        } else if redact_label
            || proper_name_word(word, i.checked_sub(1).map(|j| words[j]))
            || contextual_name
        {
            if redact_label {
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

fn proper_name_word(word: &str, _previous: Option<&str>) -> bool {
    let plain = word.trim_matches(|c: char| !c.is_alphanumeric());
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
    proper && !known
}

pub fn log_path(dir: &Path) -> PathBuf {
    dir.join(LOG_FILE)
}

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
                "The diagnostic file is a symlink/junction",
            ));
        }
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "The diagnostic file is not a regular file",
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

pub fn log_event(dir: &Path, unix: i64, event: &str, detail: &str) {
    static LOG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = log_path(dir);
    if let Ok(mut file) = open_private_diag(&path, true) {
        if file.metadata().is_ok_and(|meta| meta.len() > MAX_LOG_BYTES) {
            if let Ok(bytes) = read_tail(&mut file, KEEP_TAIL_BYTES) {
                let tail = match bytes.iter().position(|b| *b == b'\n') {
                    Some(pos) => &bytes[pos + 1..],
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
        let line = format!("{unix} {} {}\n", sanitize(event), sanitize(detail));
        if file.seek(SeekFrom::End(0)).is_ok() {
            let _ = file.write_all(line.as_bytes());
        }
    }
}

pub fn build_report(dir: &Path, version: &str, os: &str) -> String {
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

pub fn github_issue_url(_description: &str, report: &str) -> String {
    let title = "Problem report";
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
    let public_report = build_report(dir, version, os);
    Ok((path, copied, github_issue_url(description, &public_report)))
}

pub fn save_report(dir: &Path, version: &str, os: &str) -> std::io::Result<(PathBuf, bool)> {
    let report = build_report(dir, version, os);
    let path = dir.join(REPORT_FILE);
    write_private_diag(&path, &report)?;
    Ok((path, copy_to_clipboard(&report)))
}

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
        // contraction/possessive, escaped quote, curly quote.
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
        assert!(!sanitize("phone ০১৭১২৩৪৫৬৭৮ failed").contains("০১৭১২"));
        assert!(!sanitize("code ১২৩ ৪৫৬").contains("১২৩"));
        assert!(!sanitize("phone +৮৮০ ১৭১২ ৩৪৫৬৭৮").contains("১৭১২"));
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
        assert!(!sanitize("code 12345 failed").contains("12345"));
        assert!(!sanitize("code 12 345 failed").contains("345"));
        assert!(!sanitize("code 1 2 3 4 5 failed").contains("1 2"));
        assert!(!sanitize("code 123-45 failed").contains("123"));
        assert!(!sanitize("code ১২৩৪৫ failed").contains("১২৩৪৫"));
        assert!(sanitize("error 4040 failed").contains("4040"));
        assert!(!sanitize("password: hunter2 failed").contains("hunter2"));
        assert!(!sanitize("passphrase river lantern mango").contains("river"));
        assert!(!sanitize("username sami failed").contains("sami"));
        assert!(!sanitize("token=abc123 failed").contains("abc123"));
        let cleaned = sanitize(r"open C:\Users\Sami\My Documents\secret failed");
        assert!(!cleaned.contains("Documents"), "{cleaned}");
        assert!(!cleaned.contains("secret"), "{cleaned}");
        assert!(cleaned.contains("failed"), "{cleaned}");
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
        let cleaned = sanitize("submit-error add-admin-post: that username was not found");
        assert!(cleaned.contains("add-admin-post"), "{cleaned}");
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
        let dir = temp_dir("utf8");
        let mut bytes = "আ".repeat(100).into_bytes();
        bytes.push(0x80);
        bytes.extend_from_slice(b"\n1700000000 app-start ok\n");
        std::fs::write(log_path(&dir), &bytes).unwrap();
        let report = build_report(&dir, "0.1.0", "test-os");
        assert!(report.contains("app-start"), "{report}");
        let (_path, _copied, url) =
            save_report_with_description(&dir, "0.1.0", "test-os", "Dhaka folder froze").unwrap();
        assert!(!url.contains("Dhaka"), "{url}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_lowercase_names_and_secret_values() {
        for (text, leaked) in [
            ("upload dhaka failed", "dhaka"),
            ("upload photo plans failed", "plans"),
            ("open my documents failed", "documents"),
            ("dhaka folder froze", "dhaka"),
            ("photo file missing", "photo"),
            ("logged in as sami failed", "sami"),
            ("signed in as sami failed", "sami"),
            ("seed river lantern failed", "river"),
            ("wifi hunter2 failed", "hunter2"),
            ("cvv 123 failed", "123"),
            ("passport hunter2 failed", "hunter2"),
            ("verification hunter2 failed", "hunter2"),
            ("abcdef123456 failed", "abcdef123456"),
            ("hunter2xyz12 failed", "hunter2xyz12"),
            ("upload empty dhaka failed", "dhaka"),
            ("upload speed dhaka failed", "dhaka"),
            ("open missing dhaka failed", "dhaka"),
            ("upload empty slow dhaka failed", "dhaka"),
            ("upload the empty dhaka failed", "dhaka"),
            ("upload my empty dhaka failed", "dhaka"),
            ("upload empty the dhaka failed", "dhaka"),
            ("upload his empty dhaka failed", "dhaka"),
            ("upload her slow dhaka failed", "dhaka"),
            ("upload these empty dhaka failed", "dhaka"),
            ("upload another slow dhaka failed", "dhaka"),
            ("upload very empty dhaka failed", "dhaka"),
            ("upload dhaka empty plans failed", "plans"),
            ("upload dhaka old photos failed", "photos"),
            ("PASSWORD hunter2 failed", "hunter2"),
            ("PaSsWoRd hunter2 failed", "hunter2"),
        ] {
            let cleaned = sanitize(text);
            assert!(!cleaned.contains(leaked), "{text} -> {cleaned}");
        }
        // Ordinary words stay readable.
        for text in [
            "upload failed",
            "sync problem now",
            "download completed successfully",
            "open settings page now",
            "the folder is empty",
            "windows drive failed",
            "author wrote this",
            "error 4040 failed",
        ] {
            assert_eq!(sanitize(text), text, "{text}");
        }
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
        for text in [
            "author wrote this",
            "passenger seat broken",
            "pineapple icon missing",
        ] {
            assert_eq!(sanitize(text), text, "{text}");
        }
        let dir = temp_dir("private-log");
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
