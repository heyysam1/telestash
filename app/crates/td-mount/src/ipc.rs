//! Service আর মূল app এর মধ্যে IPC।
//!
//! Windows এ ছোট service T: drive ধরে রাখে, আসল file থাকে মূল
//! app এর কাছে (index, Telegram, encryption সব ওখানে)। Service
//! প্রতিটা file ডাক এই protocol এ মূল app কে পাঠায়, উত্তর নিয়ে
//! Explorer কে দেয়। মূল app না চললে pipe এ কেউ থাকে না, service
//! তখন [`AppOffBackend`] দেখায়: ভিতরে একটাই লেখা file, app বন্ধ
//! আছে বলে। File আছে বলে ভান করা হয় না।
//!
//! বহন: Windows named pipe `\\.\pipe\telegram-drive-app-<owner SID>`,
//! মূল app server, service client। Protocol নিজে বহন-নিরপেক্ষ,
//! frame = u32 LE দৈর্ঘ্য + payload, তাই Linux এ Unix socket
//! দিয়েও একই code test হয়। বাইরের library লাগে না, service
//! হালকা থাকে।
//!
//! নিরাপত্তা: pipe এর নামে owner SID থাকে, মূল app pipe বানানোর
//! সময় DACL এ শুধু SYSTEM আর owner কে ঢুকতে দেয়, remote
//! client বাতিল। Service জোড়ার আগে server process এর exe
//! আর আসল SID নামের SID এর সাথে মিলিয়ে দেখে, handshake এ
//! protocol version ও মেলানো হয়। অন্য user ভুয়া app সেজে
//! file এর উত্তর দিতে বা পড়তে পারবে না।

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use crate::{constrained_write_len, Node, NodeKind, VfsError, ROOT_INO};

/// Named pipe এর নামের শুরু। পুরো নামে app owner user এর SID
/// থাকে: একই PC তে অন্য user এর app একই pipe দখল করে drive
/// নিজের দিকে টানতে পারবে না, আর service pipe নামের SID এর
/// সাথে server process এর আসল SID মিলিয়ে দেখে।
pub const PIPE_NAME_PREFIX: &str = r"\\.\pipe\telegram-drive-app-";

/// Owner SID দিয়ে pipe এর পুরো নাম। SID এর আকার ঠিক না হলে
/// None: registry/তালিকা থেকে আসা লেখা সরাসরি pipe নামে
/// বসানো যাবে না।
pub fn pipe_name_for_sid(sid: &str) -> Option<String> {
    // কড়া আকার: S-1-<authority>(-<sub>)+, অংশগুলো সংখ্যা
    // আর সীমার ভিতরে। শুধু digit/hyphen দেখলে "S-1--2" বা
    // সীমাহীন বড় অংশও pipe নামে ঢুকে যেত।
    let valid = sid.strip_prefix("S-").is_some_and(|rest| {
        let parts: Vec<&str> = rest.split('-').collect();
        let number = |part: &str, max: u64| {
            !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_digit())
                && part.parse::<u64>().is_ok_and(|value| value <= max)
        };
        (3..=17).contains(&parts.len())
            && parts[0] == "1"
            && number(parts[1], (1 << 48) - 1)
            && parts[2..].iter().all(|part| number(part, u32::MAX as u64))
    });
    valid.then(|| format!("{PIPE_NAME_PREFIX}{sid}"))
}

/// স্থায়ী owner pin এর অবস্থা। তিনটে আলাদা: pin নেই
/// (installer pin ব্যর্থ হলে প্রথম যাচাই হওয়া app এর
/// first-claim fallback), বৈধ pin আছে (শুধু ওই owner),
/// আর pin আছে কিন্তু নষ্ট (fail-closed: কোনো app ই
/// জুড়বে না, first-claim এ ফিরে যাওয়া নয়)। নষ্ট pin
/// কে "নেই" ধরলে registry তে আবর্জনা বসিয়েই (বা pin
/// আংশিক নষ্ট হলেই) অন্য user প্রথমে app চালিয়ে drive
/// দখল করতে পারত। নষ্ট pin সারানো admin/installer এর
/// কাজ: installer upgrade এ installing user কে আবার pin
/// করে, নইলে admin মান মুছে service restart দেবে।
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerPin {
    Unpinned,
    Pinned(String),
    Invalid,
}

impl OwnerPin {
    /// Registry থেকে পড়া কাঁচা মান আর মানটা আদৌ আছে কিনা
    /// থেকে অবস্থা। মান আছে কিন্তু পড়া যায়নি (ভুল ধরন,
    /// ফাঁকা, অতিরিক্ত লম্বা) বা আকার মেলেনি: Invalid,
    /// Unpinned নয়।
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

    /// এই SID এর যাচাই হওয়া app জুড়তে পারবে কিনা।
    /// Unpinned হলে first-claim প্রার্থী (স্থায়ীভাবে লেখা
    /// সফল হলেই গ্রহণ, caller এর দায়িত্ব), Invalid হলে
    /// কেউই নয়।
    pub fn may_connect_as(&self, claimed_sid: &str) -> bool {
        match self {
            OwnerPin::Unpinned => true,
            OwnerPin::Pinned(sid) => sid == claimed_sid,
            OwnerPin::Invalid => false,
        }
    }
}

/// কোন pipe গুলোতে service জুড়তে পারবে (M2): owner জানা
/// থাকলে শুধু owner এর pipe, অন্য user এর app চললেও
/// drive হাত বদলাবে না, owner এর app বন্ধ থাকলে app-off
/// notice ই থাকবে। Owner অজানা থাকলে সব প্রার্থী, প্রথম
/// যাচাই হওয়া app ই owner হবে আর সেটা স্থায়ীভাবে
/// লিখে রাখা হবে। Owner মান নষ্ট হলে কোনো প্রার্থীই
/// নয়: নষ্ট মানকে অজানা ধরে সব pipe এ জোড়া fail-open
/// হতো, caller ভুল করলেও এখানে আটকায়।
pub fn owner_pipe_candidates<'a>(names: &'a [String], owner: Option<&str>) -> Vec<&'a String> {
    match owner {
        None => names.iter().collect(),
        Some(sid) => match pipe_name_for_sid(sid) {
            Some(owner_pipe) => names.iter().filter(|name| **name == owner_pipe).collect(),
            None => Vec::new(),
        },
    }
}

/// Pipe জোড়ার (CreateFile/WaitNamedPipe) সর্বোচ্চ অপেক্ষা।
/// সব instance ব্যস্ত থাকলে অনির্দিষ্টকাল ঝুলে থাকা নয়।
pub const PIPE_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// WaitNamedPipeW এর timeout (ms): বাকি সময় শূন্য হলে
/// None (আর অপেক্ষা নয়)। বাকি সময় 1ms এর কম হলেও
/// অন্তত 1: 0 দিলে সেটা NMPWAIT_USE_DEFAULT_WAIT,
/// অর্থাৎ server এর default অপেক্ষা, যা আমাদের
/// deadline ছাড়িয়ে যেতে পারে।
pub fn pipe_wait_timeout_ms(remaining: std::time::Duration) -> Option<u32> {
    if remaining.is_zero() {
        return None;
    }
    Some(remaining.as_millis().clamp(1, u32::MAX as u128) as u32)
}
/// Handshake/Hello উত্তরের সর্বোচ্চ অপেক্ষা। Hello ছোট
/// ডাক, app আটকে থাকলে drive এর সব ডাক তার পেছনে
/// অনির্দিষ্টকাল আটকে থাকবে না।
pub const PIPE_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// সাধারণ file ডাকের একেকটা read/write এর সর্বোচ্চ
/// অপেক্ষা (কোনো অগ্রগতি না হলে)। বড় download/upload
/// টুকরো ধীর network এও এগোয় বলে সীমা উদার, কিন্তু
/// আটকে থাকা app WinFsp thread চিরকাল ধরে রাখবে না।
pub const PIPE_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

/// Pipe এর পুরো পথ থেকে owner SID অংশটা, আকার ঠিক থাকলে।
pub fn pipe_sid_from_name(name: &str) -> Option<&str> {
    let sid = name.strip_prefix(PIPE_NAME_PREFIX)?;
    pipe_name_for_sid(sid).map(|_| sid)
}
// v2: Write request এ constrained (paging) flag।
// v3: Node এ modified_unix। পুরনো service/app জুটি
// handshake এই আটকাবে, ভুল বোঝাবুঝি নয়।
// v4: Write request এ append flag (atomic append)।
pub const PROTOCOL_VERSION: u16 = 4;
/// এক frame এর সর্বোচ্চ মাপ। Read/write টুকরো এর চেয়ে ছোট রাখতে
/// হবে, বড় file অনেক ডাকে আসবে।
pub const MAX_FRAME: usize = 16 * 1024 * 1024;

/// মূল app কোন অবস্থায় আছে, handshake এ জানায়।
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppState {
    /// Unlock করা, file দেওয়া যাবে।
    Ready,
    /// App চলছে কিন্তু lock করা, file দেওয়া যাবে না।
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
        /// WinFsp constrained (paging) write: EOF এর বাইরে
        /// file বাড়ানো যাবে না, বাড়তি অংশ কেটে যাবে।
        constrained: bool,
        /// Append write: offset উপেক্ষা করে backend নিজের
        /// lock এর ভিতরে তখনকার EOF ধরে লেখে। Service আগে
        /// lookup করে offset বসালে দুটো সমান্তরাল append
        /// একই offset এ লিখে একে অন্যকে মুছে দিত।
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
    /// লেখা শেষ, এখন upload এর জন্য তৈরি করো। Explorer file
    /// বন্ধ করলে service এটা পাঠায়, নইলে কখন upload হবে তা
    /// মূল app জানত না।
    Flush {
        path: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    Hello { version: u16, state: AppState },
    Node(Node),
    Entries(Vec<Node>),
    Data(Vec<u8>),
    Written(u32),
    Ok,
    Error(VfsError),
}

// ---- frame লেখা-পড়া ----

fn put_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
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
        Request::ReadDir { path } => {
            out.push(3);
            put_str(&mut out, path);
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
        3 => Request::ReadDir { path: r.string()? },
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
    let name = r.string()?;
    // Ino pipe এর ওপারে অর্থহীন, Windows path দিয়েই চেনে।
    Ok(Node {
        ino: 0,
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
        Response::Hello { version, state } => {
            out.push(1);
            out.extend_from_slice(&version.to_le_bytes());
            out.push(match state {
                AppState::Ready => 1,
                AppState::Locked => 2,
            });
        }
        Response::Node(node) => {
            out.push(2);
            put_node(&mut out, node);
        }
        Response::Entries(entries) => {
            out.push(3);
            out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            for entry in entries {
                put_node(&mut out, entry);
            }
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
        },
        2 => Response::Node(get_node(&mut r)?),
        3 => {
            let count = r.u32()? as usize;
            // প্রতিটা entry অন্তত 21 byte, তার বেশি count মানেই
            // ভুয়া frame, আগেই বড় allocation নয়।
            if count > (payload.len() - r.pos) / 21 + 1 {
                return Err(bad_frame());
            }
            let mut entries = Vec::with_capacity(count.min(4096));
            for _ in 0..count {
                entries.push(get_node(&mut r)?);
            }
            Response::Entries(entries)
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

/// এক frame লেখা। Payload MAX_FRAME এর বড় হলে error, চুপচাপ
/// কেটে পাঠানো নয়।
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

/// এক frame পড়া। ওপাশ বন্ধ হয়ে গেলে UnexpectedEof, service
/// তখন বুঝবে মূল app বন্ধ।
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        return Err(bad_frame());
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    Ok(payload)
}

// ---- path দিয়ে drive এর মুখ ----

/// Windows adapter আর IPC দুটোই path দিয়ে কথা বলে। আসল file
/// মূল app এ থাকলে [`IpcClient`], না থাকলে [`AppOffBackend`]।
pub trait DriveBackend {
    // পড়ার ডাকগুলো &self: বড় file download এর সময়
    // backend এর exclusive lock ধরে থাকলে lookup/readdir/
    // অন্য read সব আটকে যেত। Shared (RwLock) backend এ
    // পড়া সমান্তরাল, লেখা একটার পর একটা (single writer)।
    fn lookup(&self, path: &str) -> Result<Node, VfsError>;
    fn readdir(&self, path: &str) -> Result<Vec<Node>, VfsError>;
    fn read(&self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError>;
    fn write(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError>;
    /// Constrained (paging) write: EOF পেরিয়ে file বাড়বে না।
    /// Default এ lookup এর মাপ ধরে কেটে সাধারণ write; আসল
    /// backend (MountBackend/IPC) নিজের lock এর ভিতরে একই
    /// ধাপে মাপ ধরে কাটে, মাঝে truncate ঢুকতে পারে না।
    fn write_constrained(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        let size = self.lookup(path)?.size;
        let len = constrained_write_len(offset, data.len(), size, true);
        if len == 0 {
            return Ok(0);
        }
        self.write(path, offset, &data[..len])
    }
    /// Append write: EOF ধরে লেখা একই ধাপে। Default এ
    /// lookup+write (একক backend এ ঠিক, সমান্তরাল লেখক
    /// থাকলে নয়); আসল backend (MountBackend/IPC) নিজের
    /// lock এর ভিতরে তখনকার মাপ ধরে লেখে।
    fn write_append(&mut self, path: &str, data: &[u8]) -> Result<u32, VfsError> {
        let size = self.lookup(path)?.size;
        self.write(path, size, data)
    }
    fn create(&mut self, path: &str, directory: bool) -> Result<Node, VfsError>;
    fn remove(&mut self, path: &str, directory: bool) -> Result<(), VfsError>;
    fn rename(&mut self, from: &str, to: &str, replace: bool) -> Result<(), VfsError>;
    fn truncate(&mut self, path: &str, size: u64) -> Result<(), VfsError>;
    /// লেখা শেষের সংকেত। Default এ কিছু নয়, আসল backend
    /// এখানে upload queue তে দেবে। &self: বড় file এর
    /// hash/encrypt চলার সময় shared lock এ থাকলে
    /// lookup/readdir/read আটকায় না; একই path এর
    /// সমান্তরাল flush backend নিজে সারি দেয়।
    fn flush(&self, _path: &str) -> Result<(), VfsError> {
        Ok(())
    }
    /// App unlock করা আছে কিনা। Folder mount (Mac/Linux) lock
    /// অবস্থায় আসল file এর বদলে notice file দেখায়, Windows
    /// service এর app-off রূপের মতোই।
    fn state(&self) -> AppState {
        AppState::Ready
    }
    /// জমে থাকা হিসাব মেলানো (finalize হওয়া staged
    /// সরানো জাতীয়)। পড়ার ডাকের আগে সুযোগ পেলে
    /// (exclusive lock ফাঁকা থাকলে) ডাকা হয়; download
    /// চললে বাদ, পরের লেখার ডাকে হবেই।
    fn prune(&mut self) {}
}

/// Shared backend: মূল app একই backend ধরে রাখে (lock এ staged
/// plaintext মোছার জন্য), mount thread ও সেটাই ডাকে। Lock শুধু
/// একটা ডাকের সময়।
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
    fn write(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.lock()
            .unwrap_or_else(|e| e.into_inner())
            .write(path, offset, data)
    }
    fn write_constrained(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.lock()
            .unwrap_or_else(|e| e.into_inner())
            .write_constrained(path, offset, data)
    }
    fn write_append(&mut self, path: &str, data: &[u8]) -> Result<u32, VfsError> {
        self.lock()
            .unwrap_or_else(|e| e.into_inner())
            .write_append(path, data)
    }
    fn create(&mut self, path: &str, directory: bool) -> Result<Node, VfsError> {
        self.lock()
            .unwrap_or_else(|e| e.into_inner())
            .create(path, directory)
    }
    fn remove(&mut self, path: &str, directory: bool) -> Result<(), VfsError> {
        self.lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(path, directory)
    }
    fn rename(&mut self, from: &str, to: &str, replace: bool) -> Result<(), VfsError> {
        self.lock()
            .unwrap_or_else(|e| e.into_inner())
            .rename(from, to, replace)
    }
    fn truncate(&mut self, path: &str, size: u64) -> Result<(), VfsError> {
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
    fn prune(&mut self) {
        self.lock().unwrap_or_else(|e| e.into_inner()).prune()
    }
}

/// Shared backend, পড়া সমান্তরাল: download চলার সময়
/// lookup/readdir/অন্য read আটকায় না, লেখা exclusive।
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
    fn write(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        std::sync::RwLock::write(self)
            .unwrap_or_else(|e| e.into_inner())
            .write(path, offset, data)
    }
    fn write_constrained(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        std::sync::RwLock::write(self)
            .unwrap_or_else(|e| e.into_inner())
            .write_constrained(path, offset, data)
    }
    fn write_append(&mut self, path: &str, data: &[u8]) -> Result<u32, VfsError> {
        std::sync::RwLock::write(self)
            .unwrap_or_else(|e| e.into_inner())
            .write_append(path, data)
    }
    fn create(&mut self, path: &str, directory: bool) -> Result<Node, VfsError> {
        std::sync::RwLock::write(self)
            .unwrap_or_else(|e| e.into_inner())
            .create(path, directory)
    }
    fn remove(&mut self, path: &str, directory: bool) -> Result<(), VfsError> {
        std::sync::RwLock::write(self)
            .unwrap_or_else(|e| e.into_inner())
            .remove(path, directory)
    }
    fn rename(&mut self, from: &str, to: &str, replace: bool) -> Result<(), VfsError> {
        std::sync::RwLock::write(self)
            .unwrap_or_else(|e| e.into_inner())
            .rename(from, to, replace)
    }
    fn truncate(&mut self, path: &str, size: u64) -> Result<(), VfsError> {
        std::sync::RwLock::write(self)
            .unwrap_or_else(|e| e.into_inner())
            .truncate(path, size)
    }
    fn flush(&self, path: &str) -> Result<(), VfsError> {
        // Shared lock: hash/encrypt চললেও পড়া এগোয়।
        // লেখা exclusive lock এর জন্য অপেক্ষা করবে,
        // staged file মাঝপথে বদলাবে না।
        std::sync::RwLock::read(self)
            .unwrap_or_else(|e| e.into_inner())
            .flush(path)
    }
    fn state(&self) -> AppState {
        std::sync::RwLock::read(self)
            .unwrap_or_else(|e| e.into_inner())
            .state()
    }
    fn prune(&mut self) {
        // Exclusive lock ফাঁকা থাকলেই: download চললে
        // prune এর জন্য পড়া আটকানো নয়।
        if let Ok(mut backend) = std::sync::RwLock::try_write(self) {
            backend.prune();
        }
    }
}

/// মূল app এর দিকে client। একবারে একটা ডাক, উত্তর না এলে
/// পরেরটা নয়, single writer নিয়মের সাথে মেলে।
pub struct IpcClient<T: Read + Write> {
    // Stream একটাই request/response জোড়া বহন করে, তাই
    // ডাকগুলো এই lock এ একটার পর একটা; তবু &self পড়া
    // যায় বলে shared backend এর read lock আটকে থাকে না।
    stream: Mutex<T>,
    state: Mutex<AppState>,
    /// শেষ ব্যর্থতা pipe ভেঙে যাওয়া কিনা, backend এর Io
    /// error নয়। Service এটা দেখে app-off তে যাবে কিনা ঠিক
    /// করে, নইলে একটা file এর error এ সব file হারিয়ে যেত।
    disconnected: AtomicBool,
    /// Stream এর read/write timeout বসানোর পথ (Windows
    /// named pipe এ overlapped I/O এর deadline)। Handshake/
    /// Hello তে ছোট সীমা, file ডাকে উদার সীমা: একই সীমা
    /// দুই জায়গায় চলত না, Hello আটকে থাকলে সব ডাক
    /// আটকাত, আবার ধীর download ছোট সীমায় ভাঙত।
    /// Timeout পেরোলে stream এর frame অবস্থা অনিশ্চিত,
    /// তাই ওই ব্যর্থতাও disconnected হিসেবেই যায় আর
    /// connection ফেলে দেওয়া হয়, পুনর্ব্যবহার নয়।
    set_timeout: Option<std::sync::Arc<dyn Fn(std::time::Duration) + Send + Sync>>,
}

impl<T: Read + Write> IpcClient<T> {
    /// Handshake করে client বানানো। Version না মিললে error,
    /// পুরনো app এর সাথে ভুল বোঝাবুঝি নয়।
    pub fn connect(stream: T) -> io::Result<Self> {
        Self::connect_with_timeout(stream, None)
    }

    /// Timeout বসানোর পথসহ handshake: Hello উত্তরের জন্য
    /// [`PIPE_HANDSHAKE_TIMEOUT`], তারপর file ডাকের জন্য
    /// [`PIPE_IO_TIMEOUT`] বসে।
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
                Response::Hello { version, state } if version == PROTOCOL_VERSION => Ok(state),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IPC version mismatch",
                )),
            }
        })();
        if let Some(set) = &set_timeout {
            set(PIPE_IO_TIMEOUT);
        }
        Ok(Self {
            stream: Mutex::new(stream),
            state: Mutex::new(handshake?),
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

    /// Handshake এর state পুরনো হয়ে যায়: app Ready অবস্থায়
    /// জুড়ে পরে lock হলে service এর কাছে সেটা জানার পথ
    /// ছিল না, drive এ lock notice এর বদলে error দেখাত।
    /// Hello আবার পাঠিয়ে বর্তমান state নেওয়া।
    pub fn refresh_state(&self) -> AppState {
        let mut stream = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        self.refresh_state_locked(&mut stream)
    }

    /// Stream ব্যস্ত থাকলে (বড় download চলছে) অপেক্ষা না
    /// করে None: state যাচাইয়ের জন্য download এর পেছনে
    /// সব mount ডাক আটকে যাবে না। Service তখন অন্য pipe
    /// connection দিয়ে যাচাই করতে পারে।
    pub fn try_refresh_state(&self) -> Option<AppState> {
        let mut stream = match self.stream.try_lock() {
            Ok(stream) => stream,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        Some(self.refresh_state_locked(&mut stream))
    }

    fn refresh_state_locked(&self, stream: &mut T) -> AppState {
        // Hello ছোট ডাক: file ডাকের উদার সীমায় আটকে থাকা
        // app state যাচাইয়ের thread ও ধরে রাখত।
        self.apply_timeout(PIPE_HANDSHAKE_TIMEOUT);
        let reply = self.call_locked(
            stream,
            &Request::Hello {
                version: PROTOCOL_VERSION,
            },
        );
        self.apply_timeout(PIPE_IO_TIMEOUT);
        match reply {
            Ok(Response::Hello { version, state }) if version == PROTOCOL_VERSION => {
                *self.state.lock().unwrap_or_else(|e| e.into_inner()) = state;
            }
            _ => {
                self.disconnected.store(true, Ordering::Relaxed);
            }
        }
        self.state()
    }

    fn call(&self, req: &Request) -> Result<Response, VfsError> {
        let mut stream = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        self.apply_timeout(PIPE_IO_TIMEOUT);
        self.call_locked(&mut stream, req)
    }

    fn call_locked(&self, stream: &mut T, req: &Request) -> Result<Response, VfsError> {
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
        // বড় লেখা frame মাপে টুকরো করে, এক ডাকে পুরোটা
        // নয়। Stream lock পুরো লেখা জুড়ে: একই connection
        // ভাগ হলে মাঝখানে অন্য ডাক ঢুকে আংশিক লেখা দেখবে না।
        let mut stream = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        self.apply_timeout(PIPE_IO_TIMEOUT);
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
            )? {
                // পাঠানোর বেশি লিখেছে বললে সেটা ভুয়া উত্তর,
                // মোট লেখা buffer ছাড়িয়ে যাবে না।
                Response::Written(n) if (n as usize) <= chunk.len() => {
                    written += n;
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
        match self.call(&Request::ReadDir { path: path.into() })? {
            Response::Entries(entries) => Ok(entries),
            _ => Err(VfsError::Io),
        }
    }
    fn read(&self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        // এক frame এ ধরবে এমন মাপেই চাওয়া, ছোট পড়া বৈধ।
        let size = size.min((MAX_FRAME / 2) as u32);
        match self.call(&Request::Read {
            path: path.into(),
            offset,
            size,
        })? {
            // চাওয়ার বেশি data protocol ভাঙা, buffer এ বসাতে
            // গিয়ে কেটে ফেলা বা উপচে পড়া নয়।
            Response::Data(data) if data.len() <= size as usize => Ok(data),
            _ => {
                self.disconnected.store(true, Ordering::Relaxed);
                Err(VfsError::Io)
            }
        }
    }
    fn write(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, offset, data, false, false)
    }
    fn write_constrained(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, offset, data, true, false)
    }
    fn write_append(&mut self, path: &str, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, 0, data, false, true)
    }
    fn create(&mut self, path: &str, directory: bool) -> Result<Node, VfsError> {
        self.create_inner(path, directory)
    }
    fn remove(&mut self, path: &str, directory: bool) -> Result<(), VfsError> {
        self.remove_inner(path, directory)
    }
    fn rename(&mut self, from: &str, to: &str, replace: bool) -> Result<(), VfsError> {
        self.rename_inner(from, to, replace)
    }
    fn truncate(&mut self, path: &str, size: u64) -> Result<(), VfsError> {
        self.truncate_inner(path, size)
    }
    fn flush(&self, path: &str) -> Result<(), VfsError> {
        self.flush_inner(path)
    }
    fn state(&self) -> AppState {
        IpcClient::state(self)
    }
}

/// Shared client: Windows service একাধিক pipe connection
/// রাখে, প্রতিটা connection একটা ডাক বহন করে। একটা
/// connection এ বড় download চললেও অন্য connection দিয়ে
/// lookup/readdir/read এগোয়; app এর backend lock ই
/// single-writer নিয়ম ধরে রাখে।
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
    fn write(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, offset, data, false, false)
    }
    fn write_constrained(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, offset, data, true, false)
    }
    fn write_append(&mut self, path: &str, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(path, 0, data, false, true)
    }
    fn create(&mut self, path: &str, directory: bool) -> Result<Node, VfsError> {
        self.create_inner(path, directory)
    }
    fn remove(&mut self, path: &str, directory: bool) -> Result<(), VfsError> {
        self.remove_inner(path, directory)
    }
    fn rename(&mut self, from: &str, to: &str, replace: bool) -> Result<(), VfsError> {
        self.rename_inner(from, to, replace)
    }
    fn truncate(&mut self, path: &str, size: u64) -> Result<(), VfsError> {
        self.truncate_inner(path, size)
    }
    fn flush(&self, path: &str) -> Result<(), VfsError> {
        self.flush_inner(path)
    }
    fn state(&self) -> AppState {
        (**self).state()
    }
}

/// মূল app না চললে বা lock থাকলে drive এর ভিতরটা। একটাই
/// পড়ার file, তাতে কী করতে হবে লেখা। লেখা যায় না।
pub struct AppOffBackend {
    pub locked: bool,
}

impl AppOffBackend {
    pub fn file_name(&self) -> &'static str {
        if self.locked {
            "Tele Stash lock করা আছে.txt"
        } else {
            "Tele Stash app বন্ধ আছে.txt"
        }
    }

    pub fn content(&self) -> Vec<u8> {
        let text = if self.locked {
            "Tele Stash lock করা আছে।\n\n\
             File দেখতে Tele Stash app খুলে unlock করুন।\n\
             আপনার file Telegram channel এই নিরাপদ আছে, কিছু হারায়নি।\n\n\
             Tele Stash is locked.\n\
             Open the Tele Stash app and unlock it to see your files.\n"
        } else {
            "Tele Stash app বন্ধ আছে।\n\n\
             File দেখতে Tele Stash app চালু করুন।\n\
             আপনার file Telegram channel এই নিরাপদ আছে, কিছু হারায়নি।\n\n\
             The Tele Stash app is not running.\n\
             Start the Tele Stash app to see your files.\n"
        };
        text.as_bytes().to_vec()
    }

    fn readme_node(&self) -> Node {
        Node {
            ino: 0,
            kind: NodeKind::RegularFile,
            size: self.content().len() as u64,
            name: self.file_name().to_string(),
            modified_unix: 0,
        }
    }
}

impl DriveBackend for AppOffBackend {
    fn lookup(&self, path: &str) -> Result<Node, VfsError> {
        let path = normalize_path(path);
        if path == "/" {
            return Ok(Node {
                ino: ROOT_INO,
                kind: NodeKind::Directory,
                size: 0,
                name: String::new(),
                modified_unix: 0,
            });
        }
        if path == format!("/{}", self.file_name()) {
            return Ok(self.readme_node());
        }
        Err(VfsError::NotFound)
    }
    fn readdir(&self, path: &str) -> Result<Vec<Node>, VfsError> {
        if normalize_path(path) == "/" {
            Ok(vec![self.readme_node()])
        } else {
            Err(VfsError::NotFound)
        }
    }
    fn read(&self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        if normalize_path(path) != format!("/{}", self.file_name()) {
            return Err(VfsError::NotFound);
        }
        let content = self.content();
        let start = (offset as usize).min(content.len());
        let end = content.len().min(start + size as usize);
        Ok(content[start..end].to_vec())
    }
    fn write(&mut self, _path: &str, _offset: u64, _data: &[u8]) -> Result<u32, VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn create(&mut self, _path: &str, _directory: bool) -> Result<Node, VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn remove(&mut self, _path: &str, _directory: bool) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn rename(&mut self, _from: &str, _to: &str, _replace: bool) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn truncate(&mut self, _path: &str, _size: u64) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn flush(&self, path: &str) -> Result<(), VfsError> {
        // Notice file/root বন্ধ করা সফল, আসল file এর flush
        // ব্যর্থই হবে: সফল বললে handle বন্ধের pending-flush
        // জমত না, app ফিরলেও সম্পাদনা queue তে যেত না।
        let path = normalize_path(path);
        if path == "/" || path == format!("/{}", self.file_name()) {
            Ok(())
        } else {
            Err(VfsError::ReadOnly)
        }
    }
    fn state(&self) -> AppState {
        AppState::Locked
    }
}

/// `\Docs\note.txt` বা `Docs/note.txt` সব এক রূপে: `/Docs/note.txt`,
/// root শুধু `/`।
pub fn normalize_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            // `..` ভাঁজ করে ওপরের folder এ যাওয়া হয় না:
            // backend এর components() এর মতোই আক্ষরিক নাম
            // হিসেবে থাকে, আর ওই নামের file/folder বানানোই
            // যায় না বলে lookup NotFound পাবে। দুই স্তরে দুই
            // রকম মানে থাকলে এক স্তরে দেখা path অন্য স্তরে
            // অন্য file হয়ে যেতে পারত।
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
            },
            Response::Node(Node {
                ino: 0,
                kind: NodeKind::RegularFile,
                size: 7,
                name: "a.txt".into(),
                modified_unix: 1_700_000_000,
            }),
            Response::Entries(vec![]),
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
        // `..` আক্ষরিক থাকে, ওপরের folder এ ভাঁজ হয় না।
        assert_eq!(normalize_path("/Docs/../a.txt"), "/Docs/../a.txt");
        assert_eq!(normalize_path("/../a.txt"), "/../a.txt");
    }

    #[test]
    fn known_owner_filters_other_users_pipes() {
        let mine = pipe_name_for_sid("S-1-5-21-1001").unwrap();
        let other = pipe_name_for_sid("S-1-5-21-1002").unwrap();
        let names = vec![other.clone(), mine.clone()];
        // Owner জানা: শুধু owner এরটা, অন্যেরটা আগে থাকলেও নয়।
        assert_eq!(
            owner_pipe_candidates(&names, Some("S-1-5-21-1001")),
            vec![&mine]
        );
        // Owner এর pipe না থাকলে খালি, অন্যেরটায় fallback নয়।
        assert!(
            owner_pipe_candidates(std::slice::from_ref(&other), Some("S-1-5-21-1001")).is_empty()
        );
        // Owner অজানা: সব প্রার্থী।
        assert_eq!(owner_pipe_candidates(&names, None).len(), 2);
        // নষ্ট owner মান: অজানা ধরে সব প্রার্থী নয়,
        // কোনোটাই নয় (fail-closed)।
        assert!(owner_pipe_candidates(&names, Some("not-a-sid")).is_empty());
        assert!(pipe_name_for_sid("not-a-sid").is_none());
    }

    #[test]
    fn owner_pin_invalid_never_falls_back_to_first_claim() {
        // Pin নেই: first-claim প্রার্থী চলবে।
        let unpinned = OwnerPin::from_stored(None, false);
        assert_eq!(unpinned, OwnerPin::Unpinned);
        assert!(unpinned.may_connect_as("S-1-5-21-1001"));
        // বৈধ pin: শুধু ওই owner।
        let pinned = OwnerPin::from_stored(Some("S-1-5-21-1001"), true);
        assert_eq!(pinned.pinned_sid(), Some("S-1-5-21-1001"));
        assert!(pinned.may_connect_as("S-1-5-21-1001"));
        assert!(!pinned.may_connect_as("S-1-5-21-1002"));
        // Pin আছে কিন্তু নষ্ট/পড়া যায়নি: কেউই নয়,
        // first-claim fallback নয়।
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
            // Handshake আর refresh, দুটো Hello।
            for _ in 0..2 {
                let _ = read_frame(&mut server_stream).unwrap();
                write_frame(
                    &mut server_stream,
                    &encode_response(&Response::Hello {
                        version: PROTOCOL_VERSION,
                        state: AppState::Ready,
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
                PIPE_IO_TIMEOUT,
            ]
        );
        // সীমাগুলো সীমিত আর ক্রম ঠিক: জোড়া < Hello < file ডাক।
        assert!(PIPE_CONNECT_TIMEOUT < PIPE_HANDSHAKE_TIMEOUT);
        assert!(PIPE_HANDSHAKE_TIMEOUT < PIPE_IO_TIMEOUT);
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn pipe_wait_timeout_never_zero_for_sub_ms_remaining() {
        use std::time::Duration;
        assert_eq!(pipe_wait_timeout_ms(Duration::ZERO), None);
        // 1ms এর কম বাকি থাকলেও 0 নয়: 0 মানে server
        // এর default অপেক্ষা, deadline ছাড়িয়ে যেত।
        assert_eq!(pipe_wait_timeout_ms(Duration::from_nanos(1)), Some(1));
        assert_eq!(pipe_wait_timeout_ms(Duration::from_micros(999)), Some(1));
        assert_eq!(pipe_wait_timeout_ms(Duration::from_millis(2)), Some(2));
        assert_eq!(pipe_wait_timeout_ms(PIPE_CONNECT_TIMEOUT), Some(2000));
    }

    #[test]
    fn pipe_name_carries_owner_sid() {
        let name = pipe_name_for_sid("S-1-5-21-111-222-333-1001").unwrap();
        assert_eq!(pipe_sid_from_name(&name), Some("S-1-5-21-111-222-333-1001"));
        assert!(pipe_name_for_sid("S-1-5-21\\..\\evil").is_none());
        assert!(pipe_name_for_sid("telegram-drive-app").is_none());
        assert!(pipe_sid_from_name(r"\\.\pipe\telegram-drive-app").is_none());
    }

    #[test]
    fn app_off_shows_only_the_notice() {
        let mut off = AppOffBackend { locked: false };
        let entries = off.readdir("/").unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].name.contains("বন্ধ"));
        let text = off.read(&format!("/{}", entries[0].name), 0, 4096).unwrap();
        assert!(String::from_utf8(text).unwrap().contains("app চালু করুন"));
        assert_eq!(off.create("/x.txt", false), Err(VfsError::ReadOnly));
        assert_eq!(off.lookup("/nope.txt"), Err(VfsError::NotFound));
        // App বন্ধ অবস্থায় আসল file এর flush সফল ভান নয়,
        // notice file বন্ধ করা ঠিক আছে।
        assert_eq!(off.flush("/note.txt"), Err(VfsError::ReadOnly));
        assert_eq!(off.flush(&format!("/{}", entries[0].name)), Ok(()));
        let locked = AppOffBackend { locked: true };
        assert_eq!(locked.flush("/note.txt"), Err(VfsError::ReadOnly));
    }

    #[cfg(unix)]
    #[test]
    fn client_rejects_written_more_than_sent() {
        use std::os::unix::net::UnixStream;
        let (client_stream, mut server_stream) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            // Hello উত্তর, তারপর Write এ পাঠানোর বেশি Written।
            let _ = read_frame(&mut server_stream).unwrap();
            write_frame(
                &mut server_stream,
                &encode_response(&Response::Hello {
                    version: PROTOCOL_VERSION,
                    state: AppState::Ready,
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
        let mut client = IpcClient::connect(client_stream).unwrap();
        assert_eq!(client.write("/a.txt", 0, b"hi"), Err(VfsError::Io));
        assert!(client.disconnected());
        server.join().unwrap();
    }

    /// Protocol test এর নকল backend: path ধরে memory তে file।
    #[cfg(unix)]
    #[derive(Default)]
    struct FakeBackend {
        files: std::collections::HashMap<String, Vec<u8>>,
        dirs: Vec<String>,
    }

    #[cfg(unix)]
    impl FakeBackend {
        fn node(&self, path: &str) -> Result<Node, VfsError> {
            let name = path.rsplit('/').next().unwrap_or("").to_string();
            if path == "/" || self.dirs.iter().any(|d| d == path) {
                return Ok(Node {
                    ino: 0,
                    kind: NodeKind::Directory,
                    size: 0,
                    name,
                    modified_unix: 0,
                });
            }
            let data = self.files.get(path).ok_or(VfsError::NotFound)?;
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
            self.node(path)
        }
        fn readdir(&self, path: &str) -> Result<Vec<Node>, VfsError> {
            let prefix = if path == "/" {
                "/".to_string()
            } else {
                format!("{path}/")
            };
            let mut out = Vec::new();
            for dir in &self.dirs {
                if dir.starts_with(&prefix) && !dir[prefix.len()..].contains('/') {
                    out.push(self.node(dir)?);
                }
            }
            let files: Vec<String> = self.files.keys().cloned().collect();
            for file in files {
                if file.starts_with(&prefix) && !file[prefix.len()..].contains('/') {
                    out.push(self.node(&file)?);
                }
            }
            Ok(out)
        }
        fn read(&self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
            let data = self.files.get(path).ok_or(VfsError::NotFound)?;
            let start = (offset as usize).min(data.len());
            let end = data.len().min(start + size as usize);
            Ok(data[start..end].to_vec())
        }
        fn write(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
            let buf = self.files.entry(path.to_string()).or_default();
            let end = offset as usize + data.len();
            if buf.len() < end {
                buf.resize(end, 0);
            }
            buf[offset as usize..end].copy_from_slice(data);
            Ok(data.len() as u32)
        }
        fn create(&mut self, path: &str, directory: bool) -> Result<Node, VfsError> {
            if directory {
                self.dirs.push(path.to_string());
            } else {
                self.files.entry(path.to_string()).or_default();
            }
            self.node(path)
        }
        fn remove(&mut self, path: &str, directory: bool) -> Result<(), VfsError> {
            if directory {
                self.dirs.retain(|d| d != path);
                Ok(())
            } else {
                self.files
                    .remove(path)
                    .map(|_| ())
                    .ok_or(VfsError::NotFound)
            }
        }
        fn rename(&mut self, from: &str, to: &str, _replace: bool) -> Result<(), VfsError> {
            let data = self.files.remove(from).ok_or(VfsError::NotFound)?;
            self.files.insert(to.to_string(), data);
            Ok(())
        }
        fn truncate(&mut self, path: &str, size: u64) -> Result<(), VfsError> {
            let buf = self.files.entry(path.to_string()).or_default();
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
            // আসল dispatch মূল app এর MountBackend এ, এখানে
            // শুধু protocol যাচাই: নকল backend, frame ধরে উত্তর।
            let mut backend = FakeBackend::default();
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
                    },
                    Request::Lookup { path } => match backend.lookup(path) {
                        Ok(node) => Response::Node(node),
                        Err(e) => Response::Error(e),
                    },
                    Request::ReadDir { path } => match backend.readdir(path) {
                        Ok(entries) => Response::Entries(entries),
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
        // Shared (Arc) client দিয়েই পুরো পথ: Windows
        // service এর pooled connection এই রূপেই ডাকে।
        let mut client = std::sync::Arc::new(IpcClient::connect(client_stream).unwrap());
        assert_eq!(client.state(), AppState::Ready);

        client.create("/Docs", true).unwrap();
        client.create("/Docs/note.txt", false).unwrap();
        client.write("/Docs/note.txt", 0, b"hello").unwrap();
        // Constrained (paging) write EOF পেরোলে কেটে যায়:
        // offset 3 এ 10 byte দিলে 2 byte, file বাড়ে না।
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
}
