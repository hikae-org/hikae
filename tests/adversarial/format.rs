//! Attacks on the data format as a whole: several devices, folders and epochs.

use chunker::{INLINE_MANIFEST_ROWS, content_id};
use crypto::{ChainError, ChunkIdKey, CryptoError, Zeroizing, chunk_id, seal_entry};
use wire::{
    ChunkRef, EntryBody, FolderId, Hash32, Manifest, Mtime, NodeId, Op, VersionId, decode_body,
    encode_body,
};

use crate::support::{Author, Epoch, FOLDER, NONCE, Reader, Refusal, body, rename};

const NODE: NodeId = NodeId([1; 16]);
const LAPTOP: u8 = 0xa1;
const PHONE: u8 = 0xb2;
const DESKTOP: u8 = 0xc3;

fn put(base: Vec<VersionId>, content_id: Hash32, manifest: Manifest) -> Op {
    Op::Put {
        node: NODE,
        base,
        content_id,
        manifest,
        mtime: Mtime { secs: 0, nanos: 0 },
        exec: false,
    }
}

fn empty_file(base: Vec<VersionId>) -> Op {
    put(base, Hash32([3; 32]), Manifest::Inline(vec![]))
}

// Attacks that fail.

/// SplitMix64.
fn next_random(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let y = (*state ^ (*state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let z = (y ^ (y >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Three devices write in two folders while the epoch changes twice. A reader
/// that keeps refused entries and tries them again ends with the same logs
/// whatever the order of delivery.
#[test]
fn any_order_of_delivery_gives_the_same_logs() {
    let epochs = [1, 2, 3].map(Epoch::new);
    let mut sent = vec![];
    for folder in [FOLDER, FolderId([0xf1; 16])] {
        for device in [LAPTOP, PHONE, DESKTOP] {
            let mut author = Author::in_folder(folder, device, 0);
            for i in 0..9 {
                let name = format!("{device} {i}");
                sent.push(author.write(&epochs[i / 3], &rename(&name)));
            }
        }
    }
    let mut in_order = Reader::new(&epochs);
    for bytes in &sent {
        in_order.receive(bytes).unwrap();
    }
    assert_eq!(in_order.entries.len(), sent.len());

    for seed in 0..8 {
        let mut random = seed;
        let mut waiting = sent.clone();
        for i in (1..waiting.len()).rev() {
            waiting.swap(i, (next_random(&mut random) % (i as u64 + 1)) as usize);
        }
        let mut reader = Reader::new(&epochs);
        while !waiting.is_empty() {
            let before = waiting.len();
            waiting.retain(|bytes| match reader.receive(bytes) {
                Ok(_) => false,
                Err(refusal) => {
                    assert_eq!(refusal, Refusal::NotNext(ChainError::Gap), "seed {seed}");
                    true
                }
            });
            assert!(waiting.len() < before, "seed {seed}: no entry fits");
        }
        assert!(reader.entries == in_order.entries, "seed {seed}");
    }
}

/// A removed device has the secret of epoch 1 and a copy of every log.
#[test]
fn removed_device_is_shut_out_of_logs_in_a_newer_epoch() {
    let [old, new] = [1, 2].map(Epoch::new);
    let mut phone = Author::new(PHONE, 0);
    let first = phone.write(&old, &rename("before"));
    let second = phone.write(&new, &rename("after"));

    let mut removed = Reader::new(&[old]);
    assert!(removed.receive(&first).is_ok());
    assert_eq!(removed.receive(&second), Err(Refusal::UnknownEpoch));

    let mut member = Reader::new(&[old, new]);
    member.receive(&first).unwrap();
    member.receive(&second).unwrap();
    let forged = phone.clone().write(&old, &rename("forged"));
    let refusal = Refusal::NotNext(ChainError::OlderEpoch);
    assert_eq!(member.receive(&forged), Err(refusal));

    // The new epoch in the header does not help without its secret.
    let forged = seal_entry(
        &old.key(&FOLDER),
        &phone.header(&new),
        &rename("forged"),
        NONCE,
    );
    let refusal = Refusal::NotOpened(CryptoError::Open);
    let forged = wire::encode_raw(&forged.unwrap());
    assert_eq!(member.receive(&forged), Err(refusal));

    assert!(member.receive(&phone.write(&new, &rename("next"))).is_ok());
}

// Attacks that succeed.

/// The phone is restored from a backup and writes entry 1 again. Now two readers
/// hold different entries under one name, and an entry of a third device that
/// depends on this name must not suit both of them.
#[test]
#[ignore = "deps name an entry by its number only, so readers with different entries both go on"]
fn dependency_names_exactly_one_entry() {
    let epoch = Epoch::new(1);
    let mut phone = Author::new(PHONE, 0);
    let mut restored = phone.clone();
    let name = phone.next();
    let versions = [
        phone.write(&epoch, &rename("before the backup was restored")),
        restored.write(&epoch, &rename("after the backup was restored")),
    ];
    let dependent = Author::new(DESKTOP, 0).write(
        &epoch,
        &EntryBody {
            deps: vec![name],
            ..rename("dependent")
        },
    );

    let ready = versions.map(|version| {
        let mut reader = Reader::new(&[epoch]);
        reader.receive(&version).unwrap();
        let deps = reader.receive(&dependent).unwrap().deps;
        deps.iter()
            .all(|dep| reader.entries.contains_key(&(FOLDER, *dep)))
    });
    assert_ne!(ready, [true, true], "nobody notices the fork");
}

#[test]
#[ignore = "nothing proves the author of an entry, so an old epoch secret is enough for a new log"]
fn removed_device_cannot_start_a_log_of_another_device() {
    let [old, new] = [1, 2].map(Epoch::new);
    let mut member = Reader::new(&[old, new]);
    let mut phone = Author::new(PHONE, 0);
    member
        .receive(&phone.write(&new, &rename("genuine")))
        .unwrap();

    let forged = Author::new(PHONE, 1).write(&old, &rename("forged"));
    let result = member.receive(&forged);
    assert!(result.is_err(), "accepted {result:?}");
}

/// A stolen device can do this until it is removed. The removal does not undo it,
/// because the entry is not in the log of the stolen device.
#[test]
#[ignore = "nothing proves the author of an entry, so any member can block the log of another device"]
fn member_cannot_write_in_the_log_of_another_device() {
    let epoch = Epoch::new(1);
    let mut member = Reader::new(&[epoch]);
    let mut phone = Author::new(PHONE, 0);
    member
        .receive(&phone.write(&epoch, &rename("genuine")))
        .unwrap();

    // The attacker needs only the entries that every member has.
    let mut stolen = phone.clone();
    let _ = member.receive(&stolen.write(&epoch, &rename("forged")));

    let result = member.receive(&phone.write(&epoch, &rename("genuine too")));
    assert!(result.is_ok(), "the real entry is refused: {result:?}");
}

/// Everyone else fails to open such an entry with [`CryptoError::Open`], which
/// looks like junk from a stranger. The author does not learn that its log has
/// stopped.
#[test]
#[ignore = "a key does not know its folder and epoch, and the epoch hash is not tied to the secret"]
fn entry_is_sealed_only_with_the_key_its_header_names() {
    let [old, new] = [1, 2].map(Epoch::new);
    let header = Author::new(PHONE, 0).header(&new);
    let other_folder = FolderId([0xf1; 16]);
    let accepted: Vec<&str> = [
        ("another epoch", old.key(&FOLDER)),
        ("another folder", new.key(&other_folder)),
    ]
    .into_iter()
    .filter(|(_, key)| seal_entry(key, &header, &rename("lost"), NONCE).is_ok())
    .map(|(name, _)| name)
    .collect();
    assert!(accepted.is_empty(), "sealed with the key of {accepted:?}");
}

/// A version that is named in a `base` is no longer active. If it does not exist
/// yet, the edit disappears the moment it is made, without a conflict.
#[test]
#[ignore = "base accepts the version itself and later versions of the same log"]
fn version_is_not_replaced_before_it_exists() {
    let epoch = Epoch::new(1);
    let phone = Author::new(PHONE, 0);
    let version = |ahead: u64, op| {
        let mut entry = phone.next();
        entry.seq += ahead;
        VersionId { entry, op }
    };
    let accepted: Vec<&str> = [
        ("itself", version(0, 1)),
        ("a later operation", version(0, 2)),
        ("a later entry", version(1, 0)),
    ]
    .into_iter()
    .filter(|(_, base)| {
        let ops = vec![
            empty_file(vec![]),
            empty_file(vec![*base]),
            empty_file(vec![]),
        ];
        let header = phone.header(&epoch);
        seal_entry(&epoch.key(&FOLDER), &header, &body(ops), NONCE).is_ok()
    })
    .map(|(name, _)| name)
    .collect();
    assert!(accepted.is_empty(), "an operation replaces {accepted:?}");
}

/// Active versions with equal content IDs are not a conflict, and only one of
/// them is shown. So an ID that belongs to other contents hides an edit.
#[test]
#[ignore = "nothing compares content_id with the manifest next to it"]
fn content_id_belongs_to_its_manifest() {
    let epoch = Epoch::new(1);
    let key = ChunkIdKey::from_bytes(Zeroizing::new([9; 32]));
    let file = |data: &[u8]| {
        Manifest::Inline(vec![ChunkRef {
            id: chunk_id(&key, data),
            len: data.len() as u32,
        }])
    };
    let claimed = content_id(&file(b"old text"), &key);
    let entry = body(vec![put(vec![], claimed, file(b"new text"))]);
    let bytes = Author::new(PHONE, 0).write(&epoch, &entry);

    let received = Reader::new(&[epoch]).receive(&bytes).unwrap();
    for op in &received.ops {
        if let Op::Put {
            content_id: claimed,
            manifest,
            ..
        } = op
        {
            assert_eq!(content_id(manifest, &key), *claimed);
        }
    }
}

/// A later entry needs a higher number, and there is none.
#[test]
#[ignore = "lamport has no upper limit, so one entry can use up all numbers of the folder"]
fn logical_time_does_not_run_out() {
    let last = EntryBody {
        lamport: u64::MAX,
        ..rename("last")
    };
    let epoch = Epoch::new(1);
    let header = Author::new(PHONE, 0).header(&epoch);
    let result = seal_entry(&epoch.key(&FOLDER), &header, &last, NONCE);
    assert!(result.is_err(), "no entry can follow this one");
}

/// The same file must not have two manifests, or devices see a conflict between
/// equal contents. The lengths alone show that these lists are not made by the
/// cutting rule.
#[test]
#[ignore = "the reader accepts lists of segments that the cutting rule never makes"]
fn impossible_segments_are_refused() {
    const ROW: u32 = 36;
    let most_rows = INLINE_MANIFEST_ROWS as u32;
    let segments = |lens: &[u32]| {
        let refs = lens.iter().map(|len| ChunkRef {
            id: Hash32([4; 32]),
            len: *len,
        });
        let op = put(vec![], Hash32([3; 32]), Manifest::Segmented(refs.collect()));
        decode_body(&encode_body(&body(vec![op])))
    };
    assert!(segments(&[most_rows * ROW, ROW]).is_ok());

    let accepted: Vec<&str> = [
        ("one segment", &[most_rows * ROW][..]),
        ("rows that fit inline", &[64 * ROW, 64 * ROW]),
        ("a part of a row", &[most_rows * ROW, ROW - 1]),
        ("a segment that is too long", &[(most_rows + 1) * ROW, ROW]),
        (
            "a short segment before the last",
            &[63 * ROW, most_rows * ROW],
        ),
    ]
    .into_iter()
    .filter(|(_, lens)| segments(lens).is_ok())
    .map(|(name, _)| name)
    .collect();
    assert!(accepted.is_empty(), "accepted {accepted:?}");
}
