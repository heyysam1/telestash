use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use crate::{constrained_write_len, fold_component, Node, NodeKind, VfsError, ROOT_INO};

pub const PIPE_NAME_PREFIX: &str = r"\\.\pipe\telegram-drive-app-";

pub fn pipe_name_for_sid(sid: &str) -> Option<String> {
    let valid = sid.strip_prefix("S-").is_some_and(|rest| {
        let parts: Vec<&str> = rest.split('-').collect();
        let number = |part: &str, max: u64| {
            // Canonical SIDs (ConvertSidToStringSidW output)
            // never carry leading zeros. Accepting them let
            // a pipe name or stored pin spell the same SID
            // a second way that exact string compares
            // against the canonical form then never match:
            // the drive silently never connects, or an
            // impostor pipe squats the variant name.
            !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
                && part.parse::<u64>().is_ok_and(|value| value <= max)
        };
        (3..=17).contains(&parts.len())
            && parts[0] == "1"
            && number(parts[1], (1 << 48) - 1)
            && parts[2..].iter().all(|part| number(part, u32::MAX as u64))
    });
    valid.then(|| format!("{PIPE_NAME_PREFIX}{sid}"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerPin {
    Unpinned,
    Pinned(String),
    Invalid,
}

impl OwnerPin {
    pub fn from_stored(raw: Option<&str>, present: bool) -> Self {
        match raw {
            Some(sid) if pipe_name_for_sid(sid).is_some() => OwnerPin::Pinned(sid.to_string()),
            Some(_) => OwnerPin::Invalid,
            None if present => OwnerPin::Invalid,
            None => OwnerPin::Unpinned,
        }
    }

    pub fn pinned_sid(&self) -> Option<&str> {
        match self {
            OwnerPin::Pinned(sid) => Some(sid),
            _ => None,
        }
    }

    pub fn may_connect_as(&self, claimed_sid: &str) -> bool {
        match self {
            OwnerPin::Unpinned => true,
            OwnerPin::Pinned(sid) => sid == claimed_sid,
            OwnerPin::Invalid => false,
        }
    }
}

pub fn owner_pipe_candidates<'a>(names: &'a [String], owner: Option<&str>) -> Vec<&'a String> {
    match owner {
        None => names.iter().collect(),
        Some(sid) => match pipe_name_for_sid(sid) {
            Some(owner_pipe) => names.iter().filter(|name| **name == owner_pipe).collect(),
            None => Vec::new(),
        },
    }
}

pub const PIPE_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

pub fn pipe_wait_timeout_ms(remaining: std::time::Duration) -> Option<u32> {
    if remaining.is_zero() {
        return None;
    }
    Some(remaining.as_millis().clamp(1, u32::MAX as u128) as u32)
}
pub const PIPE_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
pub const PIPE_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

/// Milliseconds left until an epoch-millis deadline, for
/// the pipe transport: one deadline covers a whole frame,
/// so a peer dripping a byte at a time cannot stretch a
/// 180s timeout forever chunk by chunk. None once the
/// deadline has passed.
pub fn deadline_remaining_ms(deadline_ms: u64, now_ms: u64) -> Option<u32> {
    let remaining = deadline_ms.checked_sub(now_ms)?;
    if remaining == 0 {
        return None;
    }
    Some(remaining.min(u32::MAX as u64 - 1) as u32)
}

/// Case-insensitive (ASCII) equality of two UTF-16 paths
/// without a lossy conversion: `to_string_lossy` maps
/// every unpaired surrogate to U+FFFD, so two different
/// exe paths could compare equal after conversion.
pub fn wide_path_eq_ignore_ascii_case(a: &[u16], b: &[u16]) -> bool {
    let fold = |unit: u16| {
        if (0x41..=0x5a).contains(&unit) {
            unit + 0x20
        } else {
            unit
        }
    };
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| fold(*x) == fold(*y))
}

pub fn pipe_sid_from_name(name: &str) -> Option<&str> {
    let sid = name.strip_prefix(PIPE_NAME_PREFIX)?;
    pipe_name_for_sid(sid).map(|_| sid)
}
/// Version 7 carries each node's inode on the wire;
/// before that the service saw ino 0 for every file, so
/// WinFsp index numbers all collided.
pub const PROTOCOL_VERSION: u16 = 7;
pub const MAX_FRAME: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppState {
    Ready,
    Locked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Hello {
        version: u16,
    },
    Lookup {
        path: String,
    },
    ReadDir {
        path: String,
        /// Cursor: return only entries whose name sorts after
        /// this (exact name byte order). None starts the listing.
        after: Option<String>,
    },
    Read {
        path: String,
        offset: u64,
        size: u32,
    },
    Write {
        path: String,
        offset: u64,
        data: Vec<u8>,
        constrained: bool,
        append: bool,
    },
    Create {
        path: String,
        directory: bool,
    },
    Remove {
        path: String,
        directory: bool,
    },
    Rename {
        from: String,
        to: String,
        replace: bool,
    },
    Truncate {
        path: String,
        size: u64,
    },
    Flush {
        path: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    Hello {
        version: u16,
        state: AppState,
        /// Stored bytes, piggybacked on Hello so volume-size
        /// queries need no extra round trip. Always 0 while
        /// locked: the amount stored is itself private.
        used_bytes: u64,
    },
    Node(Node),
    Entries {
        entries: Vec<Node>,
        /// Last returned name when more entries remain; pass it
        /// back as `after` for the next page. None ends the listing.
        next: Option<String>,
    },
    Data(Vec<u8>),
    Written(u32),
    Ok,
    Error(VfsError),
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn put_opt_str(out: &mut Vec<u8>, s: &Option<String>) {
    match s {
        None => out.push(0),
        Some(s) => {
            out.push(1);
            put_str(out, s);
        }
    }
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(bad_frame)?;
        let slice = self.buf.get(self.pos..end).ok_or_else(bad_frame)?;
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn i64(&mut self) -> io::Result<i64> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn bytes(&mut self) -> io::Result<Vec<u8>> {
        let len = self.u32()? as usize;
        if len > MAX_FRAME {
            return Err(bad_frame());
        }
        Ok(self.take(len)?.to_vec())
    }
    fn string(&mut self) -> io::Result<String> {
        String::from_utf8(self.bytes()?).map_err(|_| bad_frame())
    }
    fn opt_string(&mut self) -> io::Result<Option<String>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.string()?)),
            _ => Err(bad_frame()),
        }
    }
    fn bool(&mut self) -> io::Result<bool> {
        Ok(self.u8()? != 0)
    }
}

fn bad_frame() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "bad IPC frame")
}

fn error_code(err: VfsError) -> u8 {
    match err {
        VfsError::NotFound => 1,
        VfsError::NotDirectory => 2,
        VfsError::IsDirectory => 3,
        VfsError::AlreadyExists => 4,
        VfsError::InvalidName => 5,
        VfsError::DirectoryNotEmpty => 6,
        VfsError::ReadOnly => 7,
        VfsError::Io => 8,
        VfsError::PermissionDenied => 9,
    }
}

fn error_from_code(code: u8) -> VfsError {
    match code {
        1 => VfsError::NotFound,
        2 => VfsError::NotDirectory,
        3 => VfsError::IsDirectory,
        4 => VfsError::AlreadyExists,
        5 => VfsError::InvalidName,
        6 => VfsError::DirectoryNotEmpty,
        7 => VfsError::ReadOnly,
        9 => VfsError::PermissionDenied,
        _ => VfsError::Io,
    }
}

pub fn encode_request(req: &Request) -> Vec<u8> {
    let mut out = Vec::new();
    match req {
        Request::Hello { version } => {
            out.push(1);
            out.extend_from_slice(&version.to_le_bytes());
        }
        Request::Lookup { path } => {
            out.push(2);
            put_str(&mut out, path);
        }
        Request::ReadDir { path, after } => {
            out.push(3);
            put_str(&mut out, path);
            put_opt_str(&mut out, after);
        }
        Request::Read { path, offset, size } => {
            out.push(4);
            put_str(&mut out, path);
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
        }
        Request::Write {
            path,
            offset,
            data,
            constrained,
            append,
        } => {
            out.push(5);
            put_str(&mut out, path);
            out.extend_from_slice(&offset.to_le_bytes());
            out.push(*constrained as u8);
            out.push(*append as u8);
            put_bytes(&mut out, data);
        }
        Request::Create { path, directory } => {
            out.push(6);
            put_str(&mut out, path);
            out.push(*directory as u8);
        }
        Request::Remove { path, directory } => {
            out.push(7);
            put_str(&mut out, path);
            out.push(*directory as u8);
        }
        Request::Rename { from, to, replace } => {
            out.push(8);
            put_str(&mut out, from);
            put_str(&mut out, to);
            out.push(*replace as u8);
        }
        Request::Truncate { path, size } => {
            out.push(9);
            put_str(&mut out, path);
            out.extend_from_slice(&size.to_le_bytes());
        }
        Request::Flush { path } => {
            out.push(10);
            put_str(&mut out, path);
        }
    }
    out
}

pub fn decode_request(payload: &[u8]) -> io::Result<Request> {
    let mut r = Reader {
        buf: payload,
        pos: 0,
    };
    let req = match r.u8()? {
        1 => Request::Hello { version: r.u16()? },
        2 => Request::Lookup { path: r.string()? },
        3 => Request::ReadDir {
            path: r.string()?,
            after: r.opt_string()?,
        },
        4 => Request::Read {
            path: r.string()?,
            offset: r.u64()?,
            size: r.u32()?,
        },
        5 => Request::Write {
            path: r.string()?,
            offset: r.u64()?,
            constrained: r.bool()?,
            append: r.bool()?,
            data: r.bytes()?,
        },
        6 => Request::Create {
            path: r.string()?,
            directory: r.bool()?,
        },
        7 => Request::Remove {
            path: r.string()?,
            directory: r.bool()?,
        },
        8 => Request::Rename {
            from: r.string()?,
            to: r.string()?,
            replace: r.bool()?,
        },
        9 => Request::Truncate {
            path: r.string()?,
            size: r.u64()?,
        },
        10 => Request::Flush { path: r.string()? },
        _ => return Err(bad_frame()),
    };
    if r.pos != payload.len() {
        return Err(bad_frame());
    }
    Ok(req)
}

fn put_node(out: &mut Vec<u8>, node: &Node) {
    out.push(match node.kind {
        NodeKind::Directory => 1,
        NodeKind::RegularFile => 2,
    });
    out.extend_from_slice(&node.size.to_le_bytes());
    out.extend_from_slice(&node.modified_unix.to_le_bytes());
    out.extend_from_slice(&node.ino.to_le_bytes());
    put_str(out, &node.name);
}

fn get_node(r: &mut Reader) -> io::Result<Node> {
    let kind = match r.u8()? {
        1 => NodeKind::Directory,
        2 => NodeKind::RegularFile,
        _ => return Err(bad_frame()),
    };
    let size = r.u64()?;
    let modified_unix = r.i64()?;
    let ino = r.u64()?;
    let name = r.string()?;
    Ok(Node {
        ino,
        kind,
        size,
        name,
        modified_unix,
    })
}

pub fn encode_response(resp: &Response) -> Vec<u8> {
    let mut out = Vec::new();
    match resp {
        Response::Error(err) => {
            out.push(0);
            out.push(error_code(*err));
        }
        Response::Hello {
            version,
            state,
            used_bytes,
        } => {
            out.push(1);
            out.extend_from_slice(&version.to_le_bytes());
            out.push(match state {
                AppState::Ready => 1,
                AppState::Locked => 2,
            });
            out.extend_from_slice(&used_bytes.to_le_bytes());
        }
        Response::Node(node) => {
            out.push(2);
            put_node(&mut out, node);
        }
        Response::Entries { entries, next } => {
            out.push(3);
            out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            for entry in entries {
                put_node(&mut out, entry);
            }
            put_opt_str(&mut out, next);
        }
        Response::Data(data) => {
            out.push(4);
            put_bytes(&mut out, data);
        }
        Response::Written(n) => {
            out.push(5);
            out.extend_from_slice(&n.to_le_bytes());
        }
        Response::Ok => out.push(6),
    }
    out
}

pub fn decode_response(payload: &[u8]) -> io::Result<Response> {
    let mut r = Reader {
        buf: payload,
        pos: 0,
    };
    let resp = match r.u8()? {
        0 => Response::Error(error_from_code(r.u8()?)),
        1 => Response::Hello {
            version: r.u16()?,
            state: match r.u8()? {
                1 => AppState::Ready,
                _ => AppState::Locked,
            },
            used_bytes: r.u64()?,
        },
        2 => Response::Node(get_node(&mut r)?),
        3 => {
            let count = r.u32()? as usize;
            if count > (payload.len() - r.pos) / 29 + 1 {
                return Err(bad_frame());
            }
            let mut entries = Vec::with_capacity(count.min(4096));
            for _ in 0..count {
                entries.push(get_node(&mut r)?);
            }
            let next = r.opt_string()?;
            Response::Entries { entries, next }
        }
        4 => Response::Data(r.bytes()?),
        5 => Response::Written(r.u32()?),
        6 => Response::Ok,
        _ => return Err(bad_frame()),
    };
    if r.pos != payload.len() {
        return Err(bad_frame());
    }
    Ok(resp)
}

/// Encoded-size budget for one ReadDir page, well under
/// MAX_FRAME so a huge folder cannot fail the whole listing.
pub const READDIR_PAGE_BYTES: usize = 1024 * 1024;
const READDIR_PAGE_MAX_ENTRIES: usize = 8192;

/// One page of a directory listing, server side. Entries are
/// sorted by exact name byte order (names are unique per
/// folder) and only those sorting after `after` are returned,
/// bounded by encoded size and count. At least one entry is
/// returned whenever any remain, even if its name alone
/// exceeds the page budget. The returned cursor is the last
/// name when more entries remain, else None.
pub fn entries_page(entries: Vec<Node>, after: Option<&str>) -> (Vec<Node>, Option<String>) {
    entries_page_from_sorted(&sort_entries(entries), after)
}

/// Sort a listing into paging order once. A client paging a
/// huge folder asks page after page; re-sorting and
/// re-folding every name for each page made the whole
/// listing quadratic in the folder size, so the server
/// caches this sorted form per connection and slices pages
/// out of it with `entries_page_from_sorted`.
pub fn sort_entries(mut entries: Vec<Node>) -> Vec<Node> {
    entries.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    // Names are unique per folder under case folding, but a
    // corrupt or merged index can hand back duplicates. The
    // name cursor cannot page past a duplicate (the next page
    // starts strictly after the cursor name, skipping the
    // second copy, and the client rejects equal neighbours),
    // so serve each folded name once, first copy wins.
    let mut seen = std::collections::HashSet::new();
    entries.retain(|entry| seen.insert(fold_component(&entry.name)));
    entries
}

/// One page out of a `sort_entries` listing.
pub fn entries_page_from_sorted(
    entries: &[Node],
    after: Option<&str>,
) -> (Vec<Node>, Option<String>) {
    let start = match after {
        None => 0,
        Some(after) => entries.partition_point(|e| e.name.as_bytes() <= after.as_bytes()),
    };
    let mut page = Vec::new();
    // Frame header plus the trailing cursor field.
    let mut est = 1 + 4 + 1 + 4;
    for entry in &entries[start..] {
        // Node encoding: kind + size + mtime + ino + name
        // length + name, plus room for this name repeated
        // as the cursor.
        let cost = 29 + entry.name.len() * 2;
        if !page.is_empty()
            && (page.len() >= READDIR_PAGE_MAX_ENTRIES || est + cost > READDIR_PAGE_BYTES)
        {
            let next = page.last().map(|e: &Node| e.name.clone());
            return (page, next);
        }
        est += cost;
        page.push(entry.clone());
    }
    (page, None)
}

pub fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPC frame too large",
        ));
    }
    w.write_all(&(payload.len() as u32).to_le_bytes())?;
    w.write_all(payload)?;
    w.flush()
}

pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        return Err(bad_frame());
    }
    // Grow only as bytes actually arrive: the length prefix
    // is unauthenticated, so allocating the declared frame
    // size up front lets any pipe client pin MAX_FRAME of
    // zeroed memory per connection by sending four bytes.
    let mut payload = Vec::new();
    payload
        .try_reserve_exact(len.min(64 * 1024))
        .map_err(|_| bad_frame())?;
    let mut remaining = len;
    let mut chunk = [0u8; 8192];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        r.read_exact(&mut chunk[..want])?;
        payload.extend_from_slice(&chunk[..want]);
        remaining -= want;
    }
    Ok(payload)
}

/// All methods take `&self`: implementations synchronize
/// internally, so a long write never holds a lock that
/// blocks lookups or the Hello state refresh behind it.
pub trait DriveBackend {
    fn lookup(&self, path: &str) -> Result<Node, VfsError>;
    fn readdir(&self, path: &str) -> Result<Vec<Node>, VfsError>;
    fn read(&self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError>;
    fn write(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError>;
    fn write_constrained(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        let size = self.lookup(path)?.size;
        let len = constrained_write_len(offset, data.len(), size, true);
        if len == 0 {
            return Ok(0);
        }
        self.write(path, offset, &data[..len])
    }
    fn write_append(&self, path: &str, data: &[u8]) -> Result<u32, VfsError> {
        let size = self.lookup(path)?.size;
        self.write(path, size, data)
    }
    fn create(&self, path: &str, directory: bool) -> Result<Node, VfsError>;
    fn remove(&self, path: &str, directory: bool) -> Result<(), VfsError>;
    fn rename(&self, from: &str, to: &str, replace: bool) -> Result<(), VfsError>;
    fn truncate(&self, path: &str, size: u64) -> Result<(), VfsError>;
    fn flush(&self, _path: &str) -> Result<(), VfsError> {
        Ok(())
    }
    fn state(&self) -> AppState {
        AppState::Ready
    }
    /// Bytes stored in the channel, for volume used/free.
    /// 0 while locked or unknown.
    fn used_bytes(&self) -> u64 {
        0
    }
    fn prune(&self) {}
}

impl<B: DriveBackend> DriveBackend for std::sync::Arc<std::sync::Mutex<B>> {
    fn lookup(&self, path: &str) -> Result<Node, VfsError> {
        self.lock().unwrap_or_else(|e| e.into_inner()).lookup(path)
    }
    fn readdir(&self, path: &str) -> Result<Vec<Node>, VfsError> {
        self.lock().unwrap_or_else(|e| e.into_inner()).readdir(path)
    }
    fn read(&self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        self.lock()
            .unwrap_or_else(|e| e.into_inner())
            .read(path, offset, size)
    }
    fn write(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.lock()
            .unwrap_or_else(|e| e.into_inner())
            .write(path, offset, data)
    }
    fn write_constrained(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.lock()
            .unwrap_or_else(|e| e.into_inner())
            .write_constrained(path, offset, data)
    }
    fn write_append(&self, path: &str, data: &[u8]) -> Result<u32, VfsError> {
        self.lock()
            .unwrap_or_else(|e| e.into_inner())
            .write_append(path, data)
    }
    fn create(&self, path: &str, directory: bool) -> Result<Node, VfsError> {
        self.lock()
            .unwrap_or_else(|e| e.into_inner())
            .create(path, directory)
    }
    fn remove(&self, path: &str, directory: bool) -> Result<(), VfsError> {
        self.lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(path, directory)
    }
    fn rename(&self, from: &str, to: &str, replace: bool) -> Result<(), VfsError> {
        self.lock()
            .unwrap_or_else(|e| e.into_inner())
            .rename(from, to, replace)
    }
    fn truncate(&self, path: &str, size: u64) -> Result<(), VfsError> {
        self.lock()
            .unwrap_or_else(|e| e.into_inner())
            .truncate(path, size)
    }
    fn flush(&self, path: &str) -> Result<(), VfsError> {
        self.lock().unwrap_or_else(|e| e.into_inner()).flush(path)
    }
    fn state(&self) -> AppState {
        self.lock().unwrap_or_else(|e| e.into_inner()).state()
    }
    fn used_bytes(&self) -> u64 {
        self.lock().unwrap_or_else(|e| e.into_inner()).used_bytes()
    }
    fn prune(&self) {
        self.lock().unwrap_or_else(|e| e.into_inner()).prune()
    }
}

impl<B: DriveBackend> DriveBackend for std::sync::Arc<std::sync::RwLock<B>> {
    fn lookup(&self, path: &str) -> Result<Node, VfsError> {
        std::sync::RwLock::read(self)
            .unwrap_or_else(|e| e.into_inner())
            .lookup(path)
    }
    fn readdir(&self, path: &str) -> Result<Vec<Node>, VfsError> {
        std::sync::RwLock::read(self)
            .unwrap_or_else(|e| e.into_inner())
            .readdir(path)
    }
    fn read(&self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        std::sync::RwLock::read(self)
            .unwrap_or_else(|e| e.into_inner())
            .read(path, offset, size)
    }
    fn write(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        std::sync::RwLock::read(self)
            .unwrap_or_else(|e| e.into_inner())
            .write(path, offset, data)
    }
    fn write_constrained(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        std::sync::RwLock::read(self)
            .unwrap_or_else(|e| e.into_inner())
            .write_constrained(path, offset, data)
    }
    fn write_append(&self, path: &str, data: &[u8]) -> Result<u32, VfsError> {
        std::sync::RwLock::read(self)
            .unwrap_or_else(|e| e.into_inner())
            .write_append(path, data)
    }
    fn create(&self, path: &str, directory: bool) -> Result<Node, VfsError> {
        std::sync::RwLock::read(self)
            .unwrap_or_else(|e| e.into_inner())
            .create(path, directory)
    }
    fn remove(&self, path: &str, directory: bool) -> Result<(), VfsError> {
        std::sync::RwLock::read(self)
            .unwrap_or_else(|e| e.into_inner())
            .remove(path, directory)
    }
    fn rename(&self, from: &str, to: &str, replace: bool) -> Result<(), VfsError> {
        std::sync::RwLock::read(self)
            .unwrap_or_else(|e| e.into_inner())
            .rename(from, to, replace)
    }
    fn truncate(&self, path: &str, size: u64) -> Result<(), VfsError> {
        std::sync::RwLock::read(self)
            .unwrap_or_else(|e| e.into_inner())
            .truncate(path, size)
    }
    fn flush(&self, path: &str) -> Result<(), VfsError> {
        std::sync::RwLock::read(self)
            .unwrap_or_else(|e| e.into_inner())
            .flush(path)
    }
    fn state(&self) -> AppState {
        std::sync::RwLock::read(self)
            .unwrap_or_else(|e| e.into_inner())
            .state()
    }
    fn used_bytes(&self) -> u64 {
        std::sync::RwLock::read(self)
            .unwrap_or_else(|e| e.into_inner())
            .used_bytes()
    }
    fn prune(&self) {
        if let Ok(backend) = std::sync::RwLock::try_write(self) {
            backend.prune();
        }
    }
}

pub struct IpcClient<T: Read + Write> {
    stream: Mutex<T>,
    state: Mutex<AppState>,
    used_bytes: std::sync::atomic::AtomicU64,
    disconnected: AtomicBool,
    set_timeout: Option<std::sync::Arc<dyn Fn(std::time::Duration) + Send + Sync>>,
}

impl<T: Read + Write> IpcClient<T> {
    pub fn connect(stream: T) -> io::Result<Self> {
        Self::connect_with_timeout(stream, None)
    }

    pub fn connect_with_timeout(
        mut stream: T,
        set_timeout: Option<std::sync::Arc<dyn Fn(std::time::Duration) + Send + Sync>>,
    ) -> io::Result<Self> {
        if let Some(set) = &set_timeout {
            set(PIPE_HANDSHAKE_TIMEOUT);
        }
        let handshake = (|| {
            write_frame(
                &mut stream,
                &encode_request(&Request::Hello {
                    version: PROTOCOL_VERSION,
                }),
            )?;
            let payload = read_frame(&mut stream)?;
            match decode_response(&payload)? {
                Response::Hello {
                    version,
                    state,
                    used_bytes,
                } if version == PROTOCOL_VERSION => Ok((state, used_bytes)),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IPC version mismatch",
                )),
            }
        })();
        if let Some(set) = &set_timeout {
            set(PIPE_IO_TIMEOUT);
        }
        let (state, used_bytes) = handshake?;
        Ok(Self {
            stream: Mutex::new(stream),
            state: Mutex::new(state),
            used_bytes: std::sync::atomic::AtomicU64::new(if state == AppState::Locked {
                0
            } else {
                used_bytes
            }),
            disconnected: AtomicBool::new(false),
            set_timeout,
        })
    }

    fn apply_timeout(&self, timeout: std::time::Duration) {
        if let Some(set) = &self.set_timeout {
            set(timeout);
        }
    }

    pub fn disconnected(&self) -> bool {
        self.disconnected.load(Ordering::Relaxed)
    }

    pub fn state(&self) -> AppState {
        *self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn used_bytes(&self) -> u64 {
        if self.state() == AppState::Locked {
            0
        } else {
            self.used_bytes.load(Ordering::Relaxed)
        }
    }

    pub fn refresh_state(&self) -> AppState {
        let mut stream = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        self.refresh_state_locked(&mut stream)
    }

    pub fn try_refresh_state(&self) -> Option<AppState> {
        let mut stream = match self.stream.try_lock() {
            Ok(stream) => stream,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        Some(self.refresh_state_locked(&mut stream))
    }

    fn refresh_state_locked(&self, stream: &mut T) -> AppState {
        let reply = self.call_locked(
            stream,
            &Request::Hello {
                version: PROTOCOL_VERSION,
            },
            PIPE_HANDSHAKE_TIMEOUT,
        );
        match reply {
            Ok(Response::Hello {
                version,
                state,
                used_bytes,
            }) if version == PROTOCOL_VERSION => {
                *self.state.lock().unwrap_or_else(|e| e.into_inner()) = state;
                self.used_bytes.store(
                    if state == AppState::Locked {
                        0
                    } else {
                        used_bytes
                    },
                    Ordering::Relaxed,
                );
            }
            _ => {
                self.disconnected.store(true, Ordering::Relaxed);
            }
        }
        self.state()
    }

    fn call(&self, req: &Request) -> Result<Response, VfsError> {
        let mut stream = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        self.call_locked(&mut stream, req, PIPE_IO_TIMEOUT)
    }

    fn call_locked(
        &self,
        stream: &mut T,
        req: &Request,
        timeout: std::time::Duration,
    ) -> Result<Response, VfsError> {
        // One deadline per request frame, reset here and
        // nowhere else: a multi-chunk write gets a fresh
        // budget per chunk frame, while a peer dripping
        // bytes inside one frame cannot stretch it.
        self.apply_timeout(timeout);
        if write_frame(stream, &encode_request(req)).is_err() {
            self.disconnected.store(true, Ordering::Relaxed);
            return Err(VfsError::Io);
        }
        let payload = match read_frame(stream) {
            Ok(payload) => payload,
            Err(_) => {
                self.disconnected.store(true, Ordering::Relaxed);
                return Err(VfsError::Io);
            }
        };
        match decode_response(&payload) {
            Ok(Response::Error(err)) => Err(err),
            Ok(other) => Ok(other),
            Err(_) => {
                self.disconnected.store(true, Ordering::Relaxed);
                Err(VfsError::Io)
            }
        }
    }
}

impl<T: Read + Write> IpcClient<T> {
    fn write_inner(
        &self,
        path: &str,
        offset: u64,
        data: &[u8],
        constrained: bool,
        append: bool,
    ) -> Result<u32, VfsError> {
        let mut stream = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        let mut written = 0u32;
        for chunk in data.chunks(MAX_FRAME / 2) {
            let chunk_offset = offset.checked_add(written as u64).ok_or(VfsError::Io)?;
            match self.call_locked(
                &mut stream,
                &Request::Write {
                    path: path.into(),
                    offset: chunk_offset,
                    data: chunk.to_vec(),
                    constrained,
                    append,
                },
                PIPE_IO_TIMEOUT,
            )? {
                Response::Written(n) if (n as usize) <= chunk.len() => {
                    written = written.checked_add(n).ok_or(VfsError::Io)?;
                    if (n as usize) < chunk.len() {
                        break;
                    }
                }
                _ => {
                    self.disconnected.store(true, Ordering::Relaxed);
                    return Err(VfsError::Io);
                }
            }
        }
        Ok(written)
    }

    fn create_inner(&self, path: &str, directory: bool) -> Result<Node, VfsError> {
        match self.call(&Request::Create {
            path: path.into(),
            directory,
        })? {
            Response::Node(node) => Ok(node),
            _ => Err(VfsError::Io),
        }
    }

    fn remove_inner(&self, path: &str, directory: bool) -> Result<(), VfsError> {
        match self.call(&Request::Remove {
            path: path.into(),
            directory,
        })? {
            Response::Ok => Ok(()),
            _ => Err(VfsError::Io),
        }
    }

    fn rename_inner(&self, from: &str, to: &str, replace: bool) -> Result<(), VfsError> {
        match self.call(&Request::Rename {
            from: from.into(),
            to: to.into(),
            replace,
        })? {
            Response::Ok => Ok(()),
            _ => Err(VfsError::Io),
        }
    }

    fn truncate_inner(&self, path: &str, size: u64) -> Result<(), VfsError> {
        match self.call(&Request::Truncate {
            path: path.into(),
            size,
        })? {
            Response::Ok => Ok(()),
            _ => Err(VfsError::Io),
        }
    }

    fn flush_inner(&self, path: &str) -> Result<(), VfsError> {
        match self.call(&Request::Flush { path: path.into() })? {
            Response::Ok => Ok(()),
            _ => Err(VfsError::Io),
        }
    }
}

impl<T: Read + Write> DriveBackend for IpcClient<T> {
    fn lookup(&self, path: &str) -> Result<Node, VfsError> {
        match self.call(&Request::Lookup { path: path.into() })? {
            Response::Node(node) => Ok(node),
            _ => Err(VfsError::Io),
        }
    }
    fn readdir(&self, path: &str) -> Result<Vec<Node>, VfsError> {
        const MAX_TOTAL_ENTRIES: usize = 2_000_000;
        let mut all: Vec<Node> = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let (entries, next) = match self.call(&Request::ReadDir {
                path: path.into(),
                after: after.clone(),
            })? {
                Response::Entries { entries, next } => (entries, next),
                _ => return Err(VfsError::Io),
            };
            // A page must advance strictly past the cursor, in
            // order, and its cursor must be its last name;
            // anything else would loop or silently skip entries.
            let mut prev = after.as_deref();
            let mut valid = all.len() + entries.len() <= MAX_TOTAL_ENTRIES;
            for entry in &entries {
                if prev.is_some_and(|p| entry.name.as_bytes() <= p.as_bytes()) {
                    valid = false;
                    break;
                }
                prev = Some(&entry.name);
            }
            if next.is_some() && next.as_deref() != entries.last().map(|e| e.name.as_str()) {
                valid = false;
            }
            if !valid {
                self.disconnected.store(true, Ordering::Relaxed);
                return Err(VfsError::Io);
            }
            all.extend(entries);
            match next {
                None => return Ok(all),
                Some(next) => after = Some(next),
            }
        }
    }
    fn read(&self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        let size = size.min((MAX_FRAME / 2) as u32);
        match self.call(&Request::Read {
            path: path.into(),
            offset,
            size,
        })? {
            Response::Data(data) if data.len() <= size as usize => Ok(data),
            _ => {
                self.disconnected.store(true, Ordering::Relaxed);
                Err(VfsError::Io)
            }
        }
    }
    fn write(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, offset, data, false, false)
    }
    fn write_constrained(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, offset, data, true, false)
    }
    fn write_append(&self, path: &str, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, 0, data, false, true)
    }
    fn create(&self, path: &str, directory: bool) -> Result<Node, VfsError> {
        self.create_inner(path, directory)
    }
    fn remove(&self, path: &str, directory: bool) -> Result<(), VfsError> {
        self.remove_inner(path, directory)
    }
    fn rename(&self, from: &str, to: &str, replace: bool) -> Result<(), VfsError> {
        self.rename_inner(from, to, replace)
    }
    fn truncate(&self, path: &str, size: u64) -> Result<(), VfsError> {
        self.truncate_inner(path, size)
    }
    fn flush(&self, path: &str) -> Result<(), VfsError> {
        self.flush_inner(path)
    }
    fn state(&self) -> AppState {
        IpcClient::state(self)
    }
    fn used_bytes(&self) -> u64 {
        IpcClient::used_bytes(self)
    }
}

impl<T: Read + Write> DriveBackend for std::sync::Arc<IpcClient<T>> {
    fn lookup(&self, path: &str) -> Result<Node, VfsError> {
        (**self).lookup(path)
    }
    fn readdir(&self, path: &str) -> Result<Vec<Node>, VfsError> {
        (**self).readdir(path)
    }
    fn read(&self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        (**self).read(path, offset, size)
    }
    fn write(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, offset, data, false, false)
    }
    fn write_constrained(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, offset, data, true, false)
    }
    fn write_append(&self, path: &str, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, 0, data, false, true)
    }
    fn create(&self, path: &str, directory: bool) -> Result<Node, VfsError> {
        self.create_inner(path, directory)
    }
    fn remove(&self, path: &str, directory: bool) -> Result<(), VfsError> {
        self.remove_inner(path, directory)
    }
    fn rename(&self, from: &str, to: &str, replace: bool) -> Result<(), VfsError> {
        self.rename_inner(from, to, replace)
    }
    fn truncate(&self, path: &str, size: u64) -> Result<(), VfsError> {
        self.truncate_inner(path, size)
    }
    fn flush(&self, path: &str) -> Result<(), VfsError> {
        self.flush_inner(path)
    }
    fn state(&self) -> AppState {
        (**self).state()
    }
    fn used_bytes(&self) -> u64 {
        (**self).used_bytes()
    }
}

pub struct AppOffBackend {
    pub locked: bool,
}

impl DriveBackend for AppOffBackend {
    fn lookup(&self, path: &str) -> Result<Node, VfsError> {
        if normalize_path(path) == "/" {
            return Ok(Node {
                ino: ROOT_INO,
                kind: NodeKind::Directory,
                size: 0,
                name: String::new(),
                modified_unix: 0,
            });
        }
        Err(VfsError::NotFound)
    }
    fn readdir(&self, path: &str) -> Result<Vec<Node>, VfsError> {
        if normalize_path(path) == "/" {
            Ok(Vec::new())
        } else {
            Err(VfsError::NotFound)
        }
    }
    fn read(&self, _path: &str, _offset: u64, _size: u32) -> Result<Vec<u8>, VfsError> {
        Err(VfsError::NotFound)
    }
    fn write(&self, _path: &str, _offset: u64, _data: &[u8]) -> Result<u32, VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn write_constrained(&self, _path: &str, _offset: u64, _data: &[u8]) -> Result<u32, VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn write_append(&self, _path: &str, _data: &[u8]) -> Result<u32, VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn create(&self, _path: &str, _directory: bool) -> Result<Node, VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn remove(&self, _path: &str, _directory: bool) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn rename(&self, _from: &str, _to: &str, _replace: bool) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn truncate(&self, _path: &str, _size: u64) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn flush(&self, path: &str) -> Result<(), VfsError> {
        if normalize_path(path) == "/" {
            Ok(())
        } else {
            Err(VfsError::ReadOnly)
        }
    }
    fn state(&self) -> AppState {
        AppState::Locked
    }
    fn used_bytes(&self) -> u64 {
        0
    }
}

pub fn normalize_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_response_roundtrip() {
        let reqs = vec![
            Request::Hello { version: 1 },
            Request::Lookup {
                path: "/Docs/a.txt".into(),
            },
            Request::ReadDir {
                path: "/Docs".into(),
                after: None,
            },
            Request::ReadDir {
                path: "/Docs".into(),
                after: Some("a.txt".into()),
            },
            Request::Read {
                path: "/a".into(),
                offset: 5,
                size: 9,
            },
            Request::Write {
                path: "/a".into(),
                offset: 0,
                data: vec![1, 2, 3],
                constrained: true,
                append: true,
            },
            Request::Create {
                path: "/D".into(),
                directory: true,
            },
            Request::Remove {
                path: "/D".into(),
                directory: false,
            },
            Request::Rename {
                from: "/a".into(),
                to: "/b".into(),
                replace: true,
            },
            Request::Truncate {
                path: "/a".into(),
                size: 42,
            },
        ];
        for req in reqs {
            assert_eq!(decode_request(&encode_request(&req)).unwrap(), req);
        }
        let resps = vec![
            Response::Hello {
                version: 1,
                state: AppState::Locked,
                used_bytes: 0,
            },
            Response::Hello {
                version: PROTOCOL_VERSION,
                state: AppState::Ready,
                used_bytes: 123_456_789,
            },
            Response::Node(Node {
                ino: 4242,
                kind: NodeKind::RegularFile,
                size: 7,
                name: "a.txt".into(),
                modified_unix: 1_700_000_000,
            }),
            Response::Entries {
                entries: vec![],
                next: None,
            },
            Response::Entries {
                entries: vec![Node {
                    ino: 777,
                    kind: NodeKind::Directory,
                    size: 0,
                    name: "sub".into(),
                    modified_unix: 0,
                }],
                next: Some("sub".into()),
            },
            Response::Data(vec![9, 9]),
            Response::Written(3),
            Response::Ok,
            Response::Error(VfsError::DirectoryNotEmpty),
        ];
        for resp in resps {
            assert_eq!(decode_response(&encode_response(&resp)).unwrap(), resp);
        }
    }

    #[test]
    fn normalize_windows_paths() {
        assert_eq!(normalize_path("\\"), "/");
        assert_eq!(normalize_path("\\Docs\\a.txt"), "/Docs/a.txt");
        assert_eq!(normalize_path("/Docs//./a.txt"), "/Docs/a.txt");
        assert_eq!(normalize_path("/Docs/../a.txt"), "/Docs/../a.txt");
        assert_eq!(normalize_path("/../a.txt"), "/../a.txt");
    }

    #[test]
    fn known_owner_filters_other_users_pipes() {
        let mine = pipe_name_for_sid("S-1-5-21-1001").unwrap();
        let other = pipe_name_for_sid("S-1-5-21-1002").unwrap();
        let names = vec![other.clone(), mine.clone()];
        assert_eq!(
            owner_pipe_candidates(&names, Some("S-1-5-21-1001")),
            vec![&mine]
        );
        assert!(
            owner_pipe_candidates(std::slice::from_ref(&other), Some("S-1-5-21-1001")).is_empty()
        );
        assert_eq!(owner_pipe_candidates(&names, None).len(), 2);
        assert!(owner_pipe_candidates(&names, Some("not-a-sid")).is_empty());
        assert!(pipe_name_for_sid("not-a-sid").is_none());
    }

    #[test]
    fn owner_pin_invalid_never_falls_back_to_first_claim() {
        let unpinned = OwnerPin::from_stored(None, false);
        assert_eq!(unpinned, OwnerPin::Unpinned);
        assert!(unpinned.may_connect_as("S-1-5-21-1001"));
        let pinned = OwnerPin::from_stored(Some("S-1-5-21-1001"), true);
        assert_eq!(pinned.pinned_sid(), Some("S-1-5-21-1001"));
        assert!(pinned.may_connect_as("S-1-5-21-1001"));
        assert!(!pinned.may_connect_as("S-1-5-21-1002"));
        for invalid in [
            OwnerPin::from_stored(Some("not-a-sid"), true),
            OwnerPin::from_stored(Some("S-1-5-21-99999999999"), true),
            OwnerPin::from_stored(None, true),
        ] {
            assert_eq!(invalid, OwnerPin::Invalid);
            assert_eq!(invalid.pinned_sid(), None);
            assert!(!invalid.may_connect_as("S-1-5-21-1001"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn handshake_and_hello_use_short_timeout_file_calls_use_io_timeout() {
        use std::os::unix::net::UnixStream;
        let (client_stream, mut server_stream) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let _ = read_frame(&mut server_stream).unwrap();
                write_frame(
                    &mut server_stream,
                    &encode_response(&Response::Hello {
                        version: PROTOCOL_VERSION,
                        state: AppState::Ready,
                        used_bytes: 0,
                    }),
                )
                .unwrap();
            }
            let _ = read_frame(&mut server_stream).unwrap();
            write_frame(
                &mut server_stream,
                &encode_response(&Response::Node(Node {
                    ino: 0,
                    kind: NodeKind::Directory,
                    size: 0,
                    name: String::new(),
                    modified_unix: 0,
                })),
            )
            .unwrap();
        });
        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let recorder = seen.clone();
        let client = IpcClient::connect_with_timeout(
            client_stream,
            Some(std::sync::Arc::new(move |timeout| {
                recorder.lock().unwrap().push(timeout);
            })),
        )
        .unwrap();
        client.refresh_state();
        client.lookup("/").unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                PIPE_HANDSHAKE_TIMEOUT,
                PIPE_IO_TIMEOUT,
                PIPE_HANDSHAKE_TIMEOUT,
                PIPE_IO_TIMEOUT,
            ]
        );
        assert!(PIPE_CONNECT_TIMEOUT < PIPE_HANDSHAKE_TIMEOUT);
        assert!(PIPE_HANDSHAKE_TIMEOUT < PIPE_IO_TIMEOUT);
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn pipe_wait_timeout_never_zero_for_sub_ms_remaining() {
        use std::time::Duration;
        assert_eq!(pipe_wait_timeout_ms(Duration::ZERO), None);
        assert_eq!(pipe_wait_timeout_ms(Duration::from_nanos(1)), Some(1));
        assert_eq!(pipe_wait_timeout_ms(Duration::from_micros(999)), Some(1));
        assert_eq!(pipe_wait_timeout_ms(Duration::from_millis(2)), Some(2));
        assert_eq!(pipe_wait_timeout_ms(PIPE_CONNECT_TIMEOUT), Some(2000));
    }

    #[test]
    fn deadline_and_wide_path_helpers() {
        assert_eq!(deadline_remaining_ms(1_000, 250), Some(750));
        assert_eq!(deadline_remaining_ms(1_000, 1_000), None);
        assert_eq!(deadline_remaining_ms(1_000, 2_000), None);
        let a: Vec<u16> = "C:\\App\\TeleStash.exe".encode_utf16().collect();
        let b: Vec<u16> = "c:\\app\\telestash.EXE".encode_utf16().collect();
        assert!(wide_path_eq_ignore_ascii_case(&a, &b));
        // Distinct unpaired surrogates must not collide
        // the way to_string_lossy would make them.
        assert!(!wide_path_eq_ignore_ascii_case(&[0xD800], &[0xD801]));
        assert!(!wide_path_eq_ignore_ascii_case(&a, &b[..b.len() - 1]));
    }

    #[test]
    fn pipe_name_carries_owner_sid() {
        let name = pipe_name_for_sid("S-1-5-21-111-222-333-1001").unwrap();
        assert_eq!(pipe_sid_from_name(&name), Some("S-1-5-21-111-222-333-1001"));
        assert!(pipe_name_for_sid("S-1-5-21\\..\\evil").is_none());
        assert!(pipe_name_for_sid("telegram-drive-app").is_none());
        // Leading-zero spellings of a real SID are not
        // canonical and must not validate.
        for variant in [
            "S-01-5-21-1001",
            "S-1-05-21-1001",
            "S-1-5-021-1001",
            "S-1-5-21-01001",
            "S-1-5-21-00",
        ] {
            assert!(pipe_name_for_sid(variant).is_none(), "{variant}");
        }
        assert!(pipe_name_for_sid("S-1-5-21-0").is_some());
        assert!(pipe_sid_from_name(r"\\.\pipe\telegram-drive-app").is_none());
    }

    #[test]
    fn app_off_is_empty_and_read_only() {
        for locked in [false, true] {
            let off = AppOffBackend { locked };
            let root = off.lookup("/").unwrap();
            assert_eq!(root.ino, ROOT_INO);
            assert_eq!(root.kind, NodeKind::Directory);
            assert!(off.readdir("/").unwrap().is_empty());
            assert_eq!(off.lookup("/note.txt"), Err(VfsError::NotFound));
            assert_eq!(off.readdir("/note.txt"), Err(VfsError::NotFound));
            assert_eq!(off.read("/note.txt", 0, 4096), Err(VfsError::NotFound));
            assert_eq!(off.write("/note.txt", 0, b"x"), Err(VfsError::ReadOnly));
            assert_eq!(
                off.write_constrained("/note.txt", 0, b"x"),
                Err(VfsError::ReadOnly)
            );
            assert_eq!(off.write_append("/note.txt", b"x"), Err(VfsError::ReadOnly));
            assert_eq!(off.create("/x.txt", false), Err(VfsError::ReadOnly));
            assert_eq!(off.create("/folder", true), Err(VfsError::ReadOnly));
            assert_eq!(off.remove("/note.txt", false), Err(VfsError::ReadOnly));
            assert_eq!(
                off.rename("/note.txt", "/other.txt", false),
                Err(VfsError::ReadOnly)
            );
            assert_eq!(off.truncate("/note.txt", 0), Err(VfsError::ReadOnly));
            assert_eq!(off.flush("/"), Ok(()));
            assert_eq!(off.flush("/note.txt"), Err(VfsError::ReadOnly));
            assert_eq!(off.state(), AppState::Locked);
            assert_eq!(off.used_bytes(), 0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn hello_piggybacks_used_bytes_and_locked_forces_zero() {
        use std::os::unix::net::UnixStream;
        let (client_stream, mut server_stream) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            for (state, used_bytes) in [(AppState::Ready, 12_345), (AppState::Locked, 999)] {
                let _ = read_frame(&mut server_stream).unwrap();
                write_frame(
                    &mut server_stream,
                    &encode_response(&Response::Hello {
                        version: PROTOCOL_VERSION,
                        state,
                        used_bytes,
                    }),
                )
                .unwrap();
            }
        });
        let client = IpcClient::connect(client_stream).unwrap();
        assert_eq!(client.used_bytes(), 12_345);
        assert_eq!(DriveBackend::used_bytes(&client), 12_345);
        client.refresh_state();
        assert_eq!(client.state(), AppState::Locked);
        assert_eq!(client.used_bytes(), 0, "locked must not leak stored size");
        drop(client);
        server.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn client_rejects_written_more_than_sent() {
        use std::os::unix::net::UnixStream;
        let (client_stream, mut server_stream) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let _ = read_frame(&mut server_stream).unwrap();
            write_frame(
                &mut server_stream,
                &encode_response(&Response::Hello {
                    version: PROTOCOL_VERSION,
                    state: AppState::Ready,
                    used_bytes: 0,
                }),
            )
            .unwrap();
            let _ = read_frame(&mut server_stream).unwrap();
            write_frame(
                &mut server_stream,
                &encode_response(&Response::Written(999)),
            )
            .unwrap();
        });
        let client = IpcClient::connect(client_stream).unwrap();
        assert_eq!(client.write("/a.txt", 0, b"hi"), Err(VfsError::Io));
        assert!(client.disconnected());
        server.join().unwrap();
    }

    #[cfg(unix)]
    #[derive(Default)]
    struct FakeInner {
        files: std::collections::HashMap<String, Vec<u8>>,
        dirs: Vec<String>,
    }

    #[cfg(unix)]
    #[derive(Default)]
    struct FakeBackend {
        inner: Mutex<FakeInner>,
    }

    #[cfg(unix)]
    impl FakeBackend {
        fn node(inner: &FakeInner, path: &str) -> Result<Node, VfsError> {
            let name = path.rsplit('/').next().unwrap_or("").to_string();
            if path == "/" || inner.dirs.iter().any(|d| d == path) {
                return Ok(Node {
                    ino: 0,
                    kind: NodeKind::Directory,
                    size: 0,
                    name,
                    modified_unix: 0,
                });
            }
            let data = inner.files.get(path).ok_or(VfsError::NotFound)?;
            Ok(Node {
                ino: 0,
                kind: NodeKind::RegularFile,
                size: data.len() as u64,
                name,
                modified_unix: 0,
            })
        }
    }

    #[cfg(unix)]
    impl DriveBackend for FakeBackend {
        fn lookup(&self, path: &str) -> Result<Node, VfsError> {
            Self::node(&self.inner.lock().unwrap(), path)
        }
        fn readdir(&self, path: &str) -> Result<Vec<Node>, VfsError> {
            let inner = self.inner.lock().unwrap();
            let prefix = if path == "/" {
                "/".to_string()
            } else {
                format!("{path}/")
            };
            let mut out = Vec::new();
            for dir in &inner.dirs {
                if dir.starts_with(&prefix) && !dir[prefix.len()..].contains('/') {
                    out.push(Self::node(&inner, dir)?);
                }
            }
            let files: Vec<String> = inner.files.keys().cloned().collect();
            for file in files {
                if file.starts_with(&prefix) && !file[prefix.len()..].contains('/') {
                    out.push(Self::node(&inner, &file)?);
                }
            }
            Ok(out)
        }
        fn read(&self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
            let inner = self.inner.lock().unwrap();
            let data = inner.files.get(path).ok_or(VfsError::NotFound)?;
            let start = (offset as usize).min(data.len());
            let end = data.len().min(start + size as usize);
            Ok(data[start..end].to_vec())
        }
        fn write(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
            let mut inner = self.inner.lock().unwrap();
            let buf = inner.files.entry(path.to_string()).or_default();
            let end = offset as usize + data.len();
            if buf.len() < end {
                buf.resize(end, 0);
            }
            buf[offset as usize..end].copy_from_slice(data);
            Ok(data.len() as u32)
        }
        fn create(&self, path: &str, directory: bool) -> Result<Node, VfsError> {
            let mut inner = self.inner.lock().unwrap();
            if directory {
                inner.dirs.push(path.to_string());
            } else {
                inner.files.entry(path.to_string()).or_default();
            }
            Self::node(&inner, path)
        }
        fn remove(&self, path: &str, directory: bool) -> Result<(), VfsError> {
            let mut inner = self.inner.lock().unwrap();
            if directory {
                inner.dirs.retain(|d| d != path);
                Ok(())
            } else {
                inner
                    .files
                    .remove(path)
                    .map(|_| ())
                    .ok_or(VfsError::NotFound)
            }
        }
        fn rename(&self, from: &str, to: &str, _replace: bool) -> Result<(), VfsError> {
            let mut inner = self.inner.lock().unwrap();
            let data = inner.files.remove(from).ok_or(VfsError::NotFound)?;
            inner.files.insert(to.to_string(), data);
            Ok(())
        }
        fn truncate(&self, path: &str, size: u64) -> Result<(), VfsError> {
            let mut inner = self.inner.lock().unwrap();
            let buf = inner.files.entry(path.to_string()).or_default();
            buf.resize(size as usize, 0);
            Ok(())
        }
    }

    #[cfg(unix)]
    #[test]
    fn client_and_server_over_socket() {
        use std::os::unix::net::UnixStream;
        let (client_stream, mut server_stream) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let backend = FakeBackend::default();
            loop {
                let payload = match read_frame(&mut server_stream) {
                    Ok(payload) => payload,
                    Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return,
                    Err(err) => panic!("{err}"),
                };
                let req = decode_request(&payload).unwrap();
                let resp = match &req {
                    Request::Hello { .. } => Response::Hello {
                        version: PROTOCOL_VERSION,
                        state: AppState::Ready,
                        used_bytes: backend.used_bytes(),
                    },
                    Request::Lookup { path } => match backend.lookup(path) {
                        Ok(node) => Response::Node(node),
                        Err(e) => Response::Error(e),
                    },
                    Request::ReadDir { path, after } => match backend.readdir(path) {
                        Ok(entries) => {
                            let (entries, next) = entries_page(entries, after.as_deref());
                            Response::Entries { entries, next }
                        }
                        Err(e) => Response::Error(e),
                    },
                    Request::Read { path, offset, size } => {
                        match backend.read(path, *offset, *size) {
                            Ok(data) => Response::Data(data),
                            Err(e) => Response::Error(e),
                        }
                    }
                    Request::Write {
                        path,
                        offset,
                        data,
                        constrained,
                        append,
                    } => {
                        match if *append {
                            backend.write_append(path, data)
                        } else if *constrained {
                            backend.write_constrained(path, *offset, data)
                        } else {
                            backend.write(path, *offset, data)
                        } {
                            Ok(n) => Response::Written(n),
                            Err(e) => Response::Error(e),
                        }
                    }
                    Request::Create { path, directory } => match backend.create(path, *directory) {
                        Ok(node) => Response::Node(node),
                        Err(e) => Response::Error(e),
                    },
                    Request::Remove { path, directory } => match backend.remove(path, *directory) {
                        Ok(()) => Response::Ok,
                        Err(e) => Response::Error(e),
                    },
                    Request::Rename { from, to, replace } => {
                        match backend.rename(from, to, *replace) {
                            Ok(()) => Response::Ok,
                            Err(e) => Response::Error(e),
                        }
                    }
                    Request::Truncate { path, size } => match backend.truncate(path, *size) {
                        Ok(()) => Response::Ok,
                        Err(e) => Response::Error(e),
                    },
                    Request::Flush { path } => match backend.flush(path) {
                        Ok(()) => Response::Ok,
                        Err(e) => Response::Error(e),
                    },
                };
                write_frame(&mut server_stream, &encode_response(&resp)).unwrap();
            }
        });
        let client = std::sync::Arc::new(IpcClient::connect(client_stream).unwrap());
        assert_eq!(client.state(), AppState::Ready);

        client.create("/Docs", true).unwrap();
        client.create("/Docs/note.txt", false).unwrap();
        client.write("/Docs/note.txt", 0, b"hello").unwrap();
        assert_eq!(
            client
                .write_constrained("/Docs/note.txt", 3, b"0123456789")
                .unwrap(),
            2
        );
        assert_eq!(client.read("/Docs/note.txt", 0, 100).unwrap(), b"hel01");
        assert_eq!(
            client.write_constrained("/Docs/note.txt", 5, b"x").unwrap(),
            0
        );
        assert_eq!(client.lookup("/Docs/note.txt").unwrap().size, 5);
        client.write("/Docs/note.txt", 0, b"hello").unwrap();
        assert_eq!(client.read("/Docs/note.txt", 0, 100).unwrap(), b"hello");
        let entries = client.readdir("/Docs").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].size, 5);
        client
            .rename("/Docs/note.txt", "/Docs/b.txt", false)
            .unwrap();
        assert_eq!(client.lookup("/Docs/note.txt"), Err(VfsError::NotFound));
        client.remove("/Docs/b.txt", false).unwrap();
        assert!(client.readdir("/Docs").unwrap().is_empty());

        drop(client);
        server.join().unwrap();
    }

    fn named(name: String) -> Node {
        Node {
            ino: 0,
            kind: NodeKind::RegularFile,
            size: 0,
            name,
            modified_unix: 0,
        }
    }

    #[test]
    fn entries_page_sorts_filters_and_bounds() {
        let entries = vec![named("c".into()), named("a".into()), named("b".into())];
        let (page, next) = entries_page(entries.clone(), None);
        assert_eq!(
            page.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            vec!["a", "b", "c"]
        );
        assert_eq!(next, None);
        let (page, next) = entries_page(entries, Some("a"));
        assert_eq!(
            page.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            vec!["b", "c"]
        );
        assert_eq!(next, None);
        // A single name over the page budget still returns one entry.
        let huge = "x".repeat(READDIR_PAGE_BYTES);
        let (page, next) = entries_page(vec![named(huge.clone()), named("y".into())], None);
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].name, huge);
        assert_eq!(next, Some(huge));
        // Empty remainder ends the listing.
        let (page, next) = entries_page(vec![named("a".into())], Some("a"));
        assert!(page.is_empty());
        assert_eq!(next, None);
        // Duplicate folded names are served once: the name
        // cursor could never page to the second copy.
        let dup = vec![
            named("a.txt".into()),
            named("B.txt".into()),
            named("A.TXT".into()),
            named("b.txt".into()),
        ];
        let (page, next) = entries_page(dup, None);
        assert_eq!(
            page.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            vec!["A.TXT", "B.txt"]
        );
        assert_eq!(next, None);
    }

    #[test]
    fn read_frame_rejects_oversize_and_truncated() {
        let oversize = ((MAX_FRAME + 1) as u32).to_le_bytes();
        let err = read_frame(&mut &oversize[..]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // Declared length with no payload behind it must fail
        // on the missing bytes, not preallocate the frame.
        let mut truncated = (MAX_FRAME as u32).to_le_bytes().to_vec();
        truncated.extend_from_slice(b"hi");
        let err = read_frame(&mut &truncated[..]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        let mut frame = Vec::new();
        write_frame(&mut frame, b"hello").unwrap();
        assert_eq!(read_frame(&mut &frame[..]).unwrap(), b"hello");
    }

    #[cfg(unix)]
    #[test]
    fn client_readdir_paginates_many_long_names() {
        use std::os::unix::net::UnixStream;
        let backend = FakeBackend::default();
        let mut expected: Vec<String> = Vec::new();
        for i in 0..20_000 {
            let name = format!("f{i:05}-{}", "x".repeat(200));
            backend
                .inner
                .lock()
                .unwrap()
                .files
                .insert(format!("/{name}"), Vec::new());
            expected.push(name);
        }
        expected.sort();
        let page_sizes = std::sync::Arc::new(Mutex::new(Vec::new()));
        let recorded = page_sizes.clone();
        let (client_stream, mut server_stream) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || loop {
            let payload = match read_frame(&mut server_stream) {
                Ok(payload) => payload,
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return,
                Err(err) => panic!("{err}"),
            };
            let resp = match decode_request(&payload).unwrap() {
                Request::Hello { .. } => Response::Hello {
                    version: PROTOCOL_VERSION,
                    state: AppState::Ready,
                    used_bytes: 0,
                },
                Request::ReadDir { path, after } => match backend.readdir(&path) {
                    Ok(entries) => {
                        let (entries, next) = entries_page(entries, after.as_deref());
                        Response::Entries { entries, next }
                    }
                    Err(e) => Response::Error(e),
                },
                _ => Response::Error(VfsError::Io),
            };
            let encoded = encode_response(&resp);
            if matches!(resp, Response::Entries { .. }) {
                recorded.lock().unwrap().push(encoded.len());
            }
            write_frame(&mut server_stream, &encoded).unwrap();
        });
        let client = IpcClient::connect(client_stream).unwrap();
        let entries = client.readdir("/").unwrap();
        let names: Vec<String> = entries.into_iter().map(|e| e.name).collect();
        assert_eq!(names, expected, "every entry exactly once, in order");
        let sizes = page_sizes.lock().unwrap();
        assert!(sizes.len() > 1, "listing must span pages: {sizes:?}");
        assert!(
            sizes.iter().all(|&n| n <= READDIR_PAGE_BYTES),
            "page over budget: {sizes:?}"
        );
        drop(sizes);
        drop(client);
        server.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn client_readdir_rejects_non_advancing_cursor() {
        use std::os::unix::net::UnixStream;
        let (client_stream, mut server_stream) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || loop {
            let payload = match read_frame(&mut server_stream) {
                Ok(payload) => payload,
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return,
                Err(err) => panic!("{err}"),
            };
            let resp = match decode_request(&payload).unwrap() {
                Request::Hello { .. } => Response::Hello {
                    version: PROTOCOL_VERSION,
                    state: AppState::Ready,
                    used_bytes: 0,
                },
                // Same page forever: cursor never advances.
                _ => Response::Entries {
                    entries: vec![named("a".into())],
                    next: Some("a".into()),
                },
            };
            if write_frame(&mut server_stream, &encode_response(&resp)).is_err() {
                return;
            }
        });
        let client = IpcClient::connect(client_stream).unwrap();
        assert_eq!(client.readdir("/"), Err(VfsError::Io));
        assert!(client.disconnected());
        drop(client);
        server.join().unwrap();
    }
}
