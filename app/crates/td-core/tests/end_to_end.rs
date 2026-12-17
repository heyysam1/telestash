//! End-to-end পরীক্ষা: নকল channel (শুধু এই test এর ভিতরে) দিয়ে
//! পুরো যাত্রা। Setup, encrypt করে part পাঠানো, caption, journal,
//! snapshot, তারপর local সব মুছে শুধু channel এর জিনিস আর
//! passphrase থেকে drive ফেরা, file নামিয়ে মেলানো।
//!
//! এটা আসল Telegram এর প্রমাণ নয়। আসল account, channel তৈরি,
//! admin, FLOOD_WAIT, এসব আসল account দিয়েই যাচাই করতে হবে
//! এখানে প্রমাণ হয় core এর অংশগুলো
//! একসাথে জোড়া লেগে data আদান প্রদান করে কিনা।

use std::collections::HashMap;
use std::io::Cursor;

use td_core::crypto::{
    unwrap_file_key, unwrap_master_key, wrap_file_key, wrap_master_key, FileKey, KdfParams,
    MasterKey, WrappedKey,
};
use td_core::index::{
    choose_latest_valid_snapshot, make_caption, make_snapshot, open_journal_batch,
    rebuild_from_captions, seal_journal_batch, ConflictKind, DriveIndex, FileEntry, FolderEntry,
    JournalEnvelope, JournalRecord, ScannedCaption, ROOT_FOLDER_ID,
};
use td_core::parts::{reassemble_and_decrypt, split_and_encrypt};
use td_core::recovery::RecoveryCodeSet;
use td_core::telegram::{MessageRef, TelegramTransport};
use td_core::{Error, Result};

const CHANNEL_ID: i64 = 42;
const DRIVE_ID: [u8; 16] = [7u8; 16];
const DEVICE_ID: [u8; 16] = [1u8; 16];

fn weak_kdf() -> KdfParams {
    // শুধু test এর জন্য, আসল app এ default শক্ত parameter।
    KdfParams {
        memory_kib: 19 * 1024,
        iterations: 2,
        parallelism: 1,
    }
}

/// নকল channel: message এর তালিকা, প্রতিটার byte আর caption।
/// আসল Telegram এ যা থাকত ঠিক তাই, plaintext নাম বা file নয়।
#[derive(Default)]
struct FakeChannel {
    next_id: i64,
    messages: Vec<(i64, Vec<u8>, String)>,
}

impl FakeChannel {
    fn post_blob(&mut self, bytes: Vec<u8>) -> i64 {
        self.next_id += 1;
        let id = self.next_id;
        self.messages.push((id, bytes, String::new()));
        id
    }

    fn blobs_with_magic(&self, magic: &[u8]) -> Vec<Vec<u8>> {
        self.messages
            .iter()
            .filter(|(_, bytes, _)| bytes.starts_with(magic))
            .map(|(_, bytes, _)| bytes.clone())
            .collect()
    }

    fn delete_message(&mut self, id: i64) {
        self.messages.retain(|(mid, _, _)| *mid != id);
    }

    /// Channel এ যা যা আছে তার মধ্যে plaintext ফাঁস হয়েছে কিনা।
    fn contains_plaintext(&self, needle: &[u8]) -> bool {
        self.messages.iter().any(|(_, bytes, caption)| {
            bytes.windows(needle.len()).any(|w| w == needle)
                || caption
                    .as_bytes()
                    .windows(needle.len())
                    .any(|w| w == needle)
        })
    }
}

impl TelegramTransport for FakeChannel {
    fn upload_part(&mut self, part_bytes: &[u8], encrypted_caption: &str) -> Result<MessageRef> {
        self.next_id += 1;
        let id = self.next_id;
        self.messages
            .push((id, part_bytes.to_vec(), encrypted_caption.to_string()));
        Ok(MessageRef {
            channel_id: CHANNEL_ID,
            message_id: id,
            date_unix: 0,
        })
    }

    fn download_part(&mut self, message: MessageRef) -> Result<Vec<u8>> {
        self.messages
            .iter()
            .find(|(id, _, _)| *id == message.message_id)
            .map(|(_, bytes, _)| bytes.clone())
            .ok_or(Error::Malformed("message not in channel"))
    }

    fn scan_captions(&mut self, channel_id: i64) -> Result<Vec<(MessageRef, String)>> {
        assert_eq!(channel_id, CHANNEL_ID);
        Ok(self
            .messages
            .iter()
            .filter(|(_, _, caption)| !caption.is_empty())
            .map(|(id, _, caption)| {
                (
                    MessageRef {
                        channel_id,
                        message_id: *id,
                        date_unix: 0,
                    },
                    caption.clone(),
                )
            })
            .collect())
    }
}

/// Vault descriptor এর test-রূপ: মোড়ানো DMK channel এ রাখা।
/// আসল descriptor এর গঠন core এ এখনো বসেনি, এটা শুধু যাত্রাটা
/// পরীক্ষা করার জন্য। আসল descriptor এর পথ engine test এ যাচাই হয়।
fn encode_descriptor(wrapped: &WrappedKey) -> Vec<u8> {
    let mut out = b"TDVAULT1".to_vec();
    out.extend_from_slice(&wrapped.salt);
    out.extend_from_slice(&wrapped.nonce);
    out.extend_from_slice(&wrapped.kdf.memory_kib.to_be_bytes());
    out.extend_from_slice(&wrapped.kdf.iterations.to_be_bytes());
    out.extend_from_slice(&wrapped.kdf.parallelism.to_be_bytes());
    out.extend_from_slice(&wrapped.ciphertext);
    out
}

fn decode_descriptor(blob: &[u8]) -> WrappedKey {
    assert!(blob.starts_with(b"TDVAULT1"));
    let mut off = 8;
    let salt: [u8; 16] = blob[off..off + 16].try_into().unwrap();
    off += 16;
    let nonce: [u8; 24] = blob[off..off + 24].try_into().unwrap();
    off += 24;
    let u32_at = |o: usize| u32::from_be_bytes(blob[o..o + 4].try_into().unwrap());
    let kdf = KdfParams {
        memory_kib: u32_at(off),
        iterations: u32_at(off + 4),
        parallelism: u32_at(off + 8),
    };
    off += 12;
    WrappedKey {
        salt,
        nonce,
        ciphertext: blob[off..].to_vec(),
        kdf,
    }
}

/// একটা device এর local অবস্থা। PC মুছে ফেলা মানে এটা ফেলে দেওয়া।
struct Client {
    dmk: MasterKey,
    index: DriveIndex,
    sequence: u64,
}

impl Client {
    fn journal(&mut self, channel: &mut FakeChannel, record: JournalRecord) {
        self.sequence += 1;
        let env = JournalEnvelope {
            sequence: self.sequence,
            device_id: DEVICE_ID,
            timestamp_unix: 1_700_000_000 + self.sequence as i64,
            lamport: self.sequence,
            record,
        };
        self.index
            .apply_journal(&env)
            .expect("local journal apply must succeed");
        let blob = seal_journal_batch(&self.dmk, &DRIVE_ID, &[env]).unwrap();
        channel.post_blob(blob);
    }

    /// File encrypt করে part ধরে channel এ তোলা, caption সহ,
    /// তারপর journal এ FileAdded। ফেরত entry র পরিচয়।
    fn upload_file(
        &mut self,
        channel: &mut FakeChannel,
        folder: [u8; 16],
        name: &str,
        data: &[u8],
        file_id: [u8; 16],
    ) {
        let file_key = FileKey::generate();
        let mut collected: Vec<(td_core::parts::PartMeta, Vec<u8>)> = Vec::new();
        let manifest = split_and_encrypt(
            Cursor::new(data.to_vec()),
            file_id,
            &file_key,
            64 * 1024,
            16 * 1024,
            |meta, bytes| {
                collected.push((meta.clone(), bytes.to_vec()));
                Ok(())
            },
        )
        .expect("split and encrypt");

        let mut entry = FileEntry {
            id: file_id,
            folder,
            name: name.to_string(),
            manifest,
            wrapped_file_key: wrap_file_key(&self.dmk, &file_key).expect("wrap file key"),
            revision: 1,
            trashed: false,
            trashed_unix: None,
            part_addresses: Vec::new(),
            missing_parts: Vec::new(),
        };

        for (meta, bytes) in &collected {
            let caption = make_caption(
                &self.dmk,
                &td_core::index::PartCaption::from_entry(DRIVE_ID, &entry, meta),
            )
            .expect("caption");
            assert!(caption.len() <= 1024, "caption over Telegram limit");
            let message = channel.upload_part(bytes, &caption).expect("upload part");
            entry.part_addresses.push((meta.index, message.message_id));
        }

        self.journal(
            channel,
            JournalRecord::FileAdded {
                entry: Box::new(entry),
            },
        );
    }
}

fn download_file(channel: &mut FakeChannel, dmk: &MasterKey, entry: &FileEntry) -> Result<Vec<u8>> {
    let file_key = unwrap_file_key(dmk, &entry.wrapped_file_key.0, &entry.wrapped_file_key.1)?;
    let mut parts: HashMap<u32, Vec<u8>> = HashMap::new();
    for (index, message_id) in &entry.part_addresses {
        let bytes = channel.download_part(MessageRef {
            channel_id: CHANNEL_ID,
            message_id: *message_id,
            date_unix: 0,
        })?;
        parts.insert(*index, bytes);
    }
    let mut out = Vec::new();
    reassemble_and_decrypt(&entry.manifest, &file_key, &parts, &mut out)?;
    Ok(out)
}

fn sample_data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn full_journey_setup_upload_wipe_recover_download() {
    let mut channel = FakeChannel::default();
    let passphrase = b"river-lantern-mango-bridge-cloud-extra";

    // Setup: DMK, passphrase মোড়ক channel এ, recovery code তালিকা।
    let dmk = MasterKey::generate();
    let wrapped = wrap_master_key(passphrase, &dmk, weak_kdf()).unwrap();
    let descriptor = encode_descriptor(&wrapped);
    channel.post_blob(descriptor.clone());
    let (mut recovery_set, codes) = RecoveryCodeSet::generate(&dmk, weak_kdf()).unwrap();
    assert_eq!(codes.len(), 6);

    let mut client = Client {
        dmk: MasterKey(dmk.0),
        index: DriveIndex::new(),
        sequence: 0,
    };

    // Folder বানানো।
    let folder_id = [9u8; 16];
    client.journal(
        &mut channel,
        JournalRecord::FolderCreated {
            entry: FolderEntry {
                id: folder_id,
                parent: Some(ROOT_FOLDER_ID),
                name: "Clips".to_string(),
                revision: 1,
                trashed: false,
                trashed_unix: None,
            },
        },
    );

    // দুটো file upload, একটা বহু part এর।
    let big = sample_data(200_000);
    let big_id = [21u8; 16];
    client.upload_file(&mut channel, folder_id, "holiday-clip.mp4", &big, big_id);
    let small = b"tiny note contents".to_vec();
    let small_id = [22u8; 16];
    client.upload_file(&mut channel, ROOT_FOLDER_ID, "note.txt", &small, small_id);

    // Telegram plaintext দেখে না: নামও নয়, ভিতরের লেখাও নয়।
    assert!(!channel.contains_plaintext(b"holiday-clip"));
    assert!(!channel.contains_plaintext(b"tiny note contents"));
    assert!(!channel.contains_plaintext(b"Clips"));

    // Snapshot channel এ।
    let (meta, snapshot_blob) = make_snapshot(
        &client.index,
        DRIVE_ID,
        &client.dmk,
        1,
        [0u8; 32],
        1_700_000_100,
        &descriptor,
    )
    .unwrap();
    assert_eq!(meta.sequence, 1);
    channel.post_blob(snapshot_blob);

    // Snapshot এর পরের পরিবর্তন: rename, trash, restore, আবার trash।
    client.journal(
        &mut channel,
        JournalRecord::FileRenamed {
            id: big_id,
            name: "holiday-final.mp4".to_string(),
            base_revision: 1,
        },
    );
    client.journal(
        &mut channel,
        JournalRecord::FileTrashed {
            id: small_id,
            at_unix: 1_700_000_200,
            base_revision: 1,
        },
    );
    client.journal(
        &mut channel,
        JournalRecord::FileRestored {
            id: small_id,
            base_revision: 2,
        },
    );
    client.journal(
        &mut channel,
        JournalRecord::FileTrashed {
            id: small_id,
            at_unix: 1_700_000_300,
            base_revision: 3,
        },
    );

    // দ্বন্দ্ব: পুরনো revision ধরে আরেক device এর rename আটকাবে,
    // চুপচাপ overwrite হবে না।
    let stale = JournalEnvelope {
        sequence: client.sequence + 1,
        device_id: [2u8; 16],
        timestamp_unix: 1_700_000_400,
        lamport: client.sequence + 1,
        record: JournalRecord::FileRenamed {
            id: big_id,
            name: "other-device.mp4".to_string(),
            base_revision: 1,
        },
    };
    let conflict = client.index.apply_journal(&stale).unwrap_err();
    assert!(matches!(
        conflict.kind,
        ConflictKind::RevisionMismatch { .. }
    ));
    assert_eq!(client.index.files[&big_id].name, "holiday-final.mp4");

    // PC মুছে গেল। থাকে শুধু channel আর passphrase।
    drop(client);
    drop(dmk);

    // ভুল passphrase এ খোলে না, data র ক্ষতি হয় না।
    let descriptor_blob = channel.blobs_with_magic(b"TDVAULT1").pop().unwrap();
    let wrapped = decode_descriptor(&descriptor_blob);
    assert!(unwrap_master_key(b"wrong-passphrase", &wrapped).is_err());

    // ঠিক passphrase এ DMK ফেরে।
    let dmk = unwrap_master_key(passphrase, &wrapped).unwrap();

    // Snapshot থেকে তালিকা, তারপর journal replay।
    let snapshot_blobs = channel.blobs_with_magic(b"TDSNAP01");
    let snapshot = choose_latest_valid_snapshot(&snapshot_blobs, &dmk).expect("snapshot");
    let mut index = snapshot.index;
    let mut later_records = Vec::new();
    for blob in channel.blobs_with_magic(b"TDJRNL03") {
        for env in open_journal_batch(&dmk, &DRIVE_ID, &blob).unwrap() {
            if !index.journal_applied(&env.device_id, env.sequence) {
                later_records.push(env);
            }
        }
    }
    let report = index.replay_journal(later_records);
    assert_eq!(report.applied, 4);
    assert!(report.conflicts.is_empty());

    // অবস্থা মিলল: folder, rename, trash।
    assert_eq!(index.folders[&folder_id].name, "Clips");
    assert_eq!(index.files[&big_id].name, "holiday-final.mp4");
    assert!(!index.files[&big_id].trashed);
    assert!(index.files[&small_id].trashed);

    // File নামিয়ে hash সহ পুরো মিল, reassemble নিজেই যাচাই করে।
    let downloaded = download_file(&mut channel, &dmk, &index.files[&big_id]).unwrap();
    assert_eq!(downloaded, big);
    let downloaded_small = download_file(&mut channel, &dmk, &index.files[&small_id]).unwrap();
    assert_eq!(downloaded_small, small);

    // Recovery code দিয়েও একই DMK, আর code টা একবারই চলে।
    let recovered = recovery_set.redeem(&codes[0]).unwrap();
    assert_eq!(recovered.0, dmk.0);
    assert!(recovery_set.redeem(&codes[0]).is_err());
}

#[test]
fn caption_only_rebuild_when_snapshot_and_journal_are_gone() {
    let mut channel = FakeChannel::default();
    let dmk = MasterKey::generate();
    let mut client = Client {
        dmk: MasterKey(dmk.0),
        index: DriveIndex::new(),
        sequence: 0,
    };

    let folder_id = [9u8; 16];
    client.journal(
        &mut channel,
        JournalRecord::FolderCreated {
            entry: FolderEntry {
                id: folder_id,
                parent: Some(ROOT_FOLDER_ID),
                name: "Clips".to_string(),
                revision: 1,
                trashed: false,
                trashed_unix: None,
            },
        },
    );
    let data = sample_data(150_000);
    let file_id = [31u8; 16];
    client.upload_file(&mut channel, folder_id, "clip.mp4", &data, file_id);
    let (_, snapshot_blob) = make_snapshot(
        &client.index,
        DRIVE_ID,
        &client.dmk,
        1,
        [0u8; 32],
        1_700_000_100,
        &[],
    )
    .unwrap();
    channel.post_blob(snapshot_blob);
    drop(client);

    // Snapshot আর journal সব হারাল, থাকে শুধু part message গুলো।
    let part_messages: Vec<i64> = channel
        .messages
        .iter()
        .filter(|(_, _, caption)| !caption.is_empty())
        .map(|(id, _, _)| *id)
        .collect();
    channel
        .messages
        .retain(|(_, _, caption)| !caption.is_empty());
    assert_eq!(part_messages.len(), 3);

    let scanned: Vec<ScannedCaption> = channel
        .scan_captions(CHANNEL_ID)
        .unwrap()
        .into_iter()
        .map(|(message, text)| ScannedCaption {
            text,
            message_id: message.message_id,
        })
        .collect();
    let report = rebuild_from_captions(&dmk, &DRIVE_ID, &scanned, 1_700_000_000);
    assert!(report.incomplete_files.is_empty());
    let entry = &report.index.files[&file_id];
    assert_eq!(entry.name, "clip.mp4");
    // Folder এর আসল নাম caption এ নেই, অস্থায়ী নাম বসে, file হারায় না।
    assert!(report.index.folders[&folder_id]
        .name
        .starts_with("Recovered folder"));

    let downloaded = download_file(&mut channel, &dmk, entry).unwrap();
    assert_eq!(downloaded, data);

    // একটা part হারালে file অসম্পূর্ণ চিহ্নিত হয়, download আটকায়,
    // অর্ধেক file সম্পূর্ণ বলে দেখানো হয় না।
    channel.delete_message(part_messages[1]);
    let scanned: Vec<ScannedCaption> = channel
        .scan_captions(CHANNEL_ID)
        .unwrap()
        .into_iter()
        .map(|(message, text)| ScannedCaption {
            text,
            message_id: message.message_id,
        })
        .collect();
    let report = rebuild_from_captions(&dmk, &DRIVE_ID, &scanned, 1_700_000_000);
    assert_eq!(report.incomplete_files, vec![file_id]);
    let entry = &report.index.files[&file_id];
    assert_eq!(entry.missing_parts, vec![1]);
    assert!(download_file(&mut channel, &dmk, entry).is_err());
}
