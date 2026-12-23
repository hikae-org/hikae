//! Attacks on the data format as a whole: several devices, folders and epochs.

use chunker::{INLINE_MANIFEST_ROWS, content_id};
use crypto::{ChainError, ChunkIdKey, CryptoError, Zeroizing, chunk_id};
use wire::{
    ChunkRef, EntryBody, FolderId, Hash32, Manifest, Mtime, NodeId, Op, VersionId, WireError,
    decode_body, encode_body,
};

use crate::support::{
    Author, BlindNode, DESKTOP, Epoch, FOLDER, LAPTOP, PHONE, REMOVED, Reader, Refusal, body,
    rename,
};

const NODE: NodeId = NodeId([1; 16]);

fn put(base: Vec<VersionId>, manifest: Manifest) -> Op {
    Op::Put {
        node: NODE,
        base,
        manifest,
        mtime: Mtime { secs: 0, nanos: 0 },
        exec: false,
    }
}

fn empty_file(base: Vec<VersionId>) -> Op {
    put(base, Manifest::Inline(vec![]))
}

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
            let mut author = Author::in_folder(folder, device, 1);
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

/// A removed device has the secret of epoch 1 and a copy of every log. Here it even has
/// the keys of the phone, because it is the phone itself. For the new epoch, see
/// [`entry_without_the_secret_of_its_epoch_stops_only_its_log`].
///
/// The rule about epochs does not replace the end of the log, which the record about the
/// removal names: the phone can still start another branch from an older entry.
#[test]
fn removed_device_cannot_go_on_after_an_entry_in_a_newer_epoch() {
    let [old, new] = [1, 2].map(Epoch::new);
    let mut phone = Author::new(PHONE, 1);
    let first = phone.write(&old, &rename("before"));
    let mut other_branch = phone.clone();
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

    // Here the epoch is as old as that of the entry before it, so this entry breaks no
    // rule. The reader does not take it only because it follows one branch of a log.
    let forged = other_branch.write(&old, &rename("forged"));
    assert_eq!(
        member.receive(&forged),
        Err(Refusal::NotNext(ChainError::Fork))
    );
    let mut other_member = Reader::new(&[old, new]);
    other_member.receive(&first).unwrap();
    assert!(other_member.receive(&forged).is_ok());

    assert!(member.receive(&phone.write(&new, &rename("next"))).is_ok());
}

/// The phone was removed and did not get the secret of the new epoch. Here the record
/// about its removal is still on the way, so its entries count. It names the new epoch
/// anyway, which everyone can see in the headers of others, and signs that itself.
///
/// The entry stays in its log: a blind node cannot notice anything, and full devices must
/// have the same log as the blind node. They cannot open it, and nothing that comes after it
/// in its branch may be applied. Entries of other logs are accepted and opened as before.
/// Telling the user is not the task of this reader.
#[test]
fn entry_without_the_secret_of_its_epoch_stops_only_its_log() {
    let [old, new] = [1, 2].map(Epoch::new);
    let mut phone = Author::new(PHONE, 1);
    let mut laptop = Author::new(LAPTOP, 1);
    let mut member = Reader::new(&[old, new]);
    let mut blind = BlindNode::new();

    let not_opened = Refusal::NotOpened(CryptoError::Open);
    for (what, bytes, expected) in [
        ("good", phone.write(&old, &rename("before")), None),
        ("other log", laptop.write(&old, &rename("one")), None),
        (
            "bad",
            phone.write_claiming(&new, &old, &rename("forged")),
            Some(not_opened),
        ),
        // Even with the right secret, a later entry cannot make up for the bad one.
        (
            "after the bad one",
            phone.write(&new, &rename("after")),
            Some(Refusal::Behind),
        ),
        (
            "bad again",
            phone.write_claiming(&new, &old, &rename("forged")),
            Some(Refusal::Behind),
        ),
        ("other log", laptop.write(&new, &rename("two")), None),
        ("other log", laptop.write(&new, &rename("three")), None),
    ] {
        assert!(blind.accept(&bytes).is_ok(), "{what}");
        assert_eq!(member.receive(&bytes).err(), expected, "{what}");
        assert_eq!(member.node.logs, blind.logs, "{what}");
    }
    let applied: Vec<_> = member.entries.keys().map(|(_, entry)| *entry).collect();
    let mut expected = vec![phone.entry(1)];
    expected.extend([1, 2, 3].map(|seq| laptop.entry(seq)));
    expected.sort();
    assert_eq!(applied, expected);

    // Another branch may go around the bad entry. The reader and the blind node here both
    // stay with the branch that they have, so they still agree.
    let mut other = Author::new(PHONE, 1);
    other.write(&old, &rename("before"));
    let instead = other.write(&new, &rename("instead"));
    let refusal = Refusal::NotNext(ChainError::Old);
    assert_eq!(blind.accept(&instead).err(), Some(refusal));
    let refusal = Refusal::NotNext(ChainError::Old);
    assert_eq!(member.receive(&instead), Err(refusal));
}

/// The phone is restored from a backup and writes entry 1 again. Now two readers
/// hold different entries under one name, and an entry of a third device that
/// depends on one of them must not suit both readers. Nor may it replace a version that
/// its author has never seen.
#[test]
fn dependency_names_exactly_one_entry() {
    let epoch = Epoch::new(1);
    let mut phone = Author::new(PHONE, 1);
    let mut restored = phone.clone();
    let versions = [
        phone.write(&epoch, &rename("before the backup was restored")),
        restored.write(&epoch, &rename("after the backup was restored")),
    ];
    let (seen, other) = (phone.head(), restored.head());
    assert_eq!(seen.entry, other.entry, "a fork");
    let version = |hash| VersionId::OtherEntry { hash, op: 0 };
    assert_ne!(version(seen.hash), version(other.hash));

    let dependent = Author::new(DESKTOP, 1).write(
        &epoch,
        &EntryBody {
            deps: vec![seen],
            ..body(vec![empty_file(vec![version(seen.hash)])])
        },
    );

    // The first reader has the entry that the desktop has seen, the second has the other.
    let ready = versions.map(|version| {
        let mut reader = Reader::new(&[epoch]);
        reader.receive(&version).unwrap();
        let body = reader.receive(&dependent).unwrap();
        let replaced = body.ops.iter().all(|op| match op {
            Op::Put { base, .. } => base.iter().all(|version| match version {
                VersionId::OtherEntry { hash, .. } => reader.has_hash(*hash),
                VersionId::SameEntry { .. } => false,
            }),
            _ => false,
        });
        (body.deps.iter().all(|dep| reader.has(dep)), replaced)
    });
    assert_eq!(ready, [(true, true), (false, false)]);
}

#[test]
fn removed_device_cannot_start_a_log_of_another_device() {
    let [old, new] = [1, 2].map(Epoch::new);
    let mut member = Reader::new(&[old, new]);
    let mut phone = Author::new(PHONE, 1);
    member
        .receive(&phone.write(&new, &rename("genuine")))
        .unwrap();

    let new_log = Author::new(PHONE, 2);
    let forged = new_log
        .clone()
        .faked_by(REMOVED)
        .write(&old, &rename("forged"));
    let result = member.receive(&forged);
    assert_eq!(result, Err(Refusal::NotVerified(CryptoError::Signature)));

    // The signatures are the only thing wrong with it.
    let genuine = new_log.clone().write(&old, &rename("forged"));
    assert!(member.receive(&genuine).is_ok());
    // The removed device can still write under its own name, but it is no member.
    let own = Author::new(REMOVED, 1).write(&old, &rename("forged"));
    assert_eq!(member.receive(&own), Err(Refusal::UnknownAuthor));
}

/// A stolen device could do this until it is removed. The removal would not undo it,
/// because the entry is not in the log of the stolen device.
#[test]
fn member_cannot_write_in_the_log_of_another_device() {
    let epoch = Epoch::new(1);
    let mut member = Reader::new(&[epoch]);
    let mut phone = Author::new(PHONE, 1);
    member
        .receive(&phone.write(&epoch, &rename("genuine")))
        .unwrap();

    // The attacker has the epoch secret, its own keys and the entries of all members.
    let mut stolen = phone.clone().faked_by(LAPTOP);
    let _ = member.receive(&stolen.write(&epoch, &rename("forged")));

    let result = member.receive(&phone.write(&epoch, &rename("genuine too")));
    assert!(result.is_ok(), "the real entry is refused: {result:?}");
}

/// Everyone else would fail to open such an entry, and the author would not learn that
/// its log has stopped.
#[test]
fn entry_is_sealed_only_with_the_key_its_header_names() {
    let [old, new] = [1, 2].map(Epoch::new);
    let phone = Author::new(PHONE, 1);
    let other_folder = FolderId([0xf1; 16]);
    let accepted: Vec<&str> = [
        ("another epoch", old.key(&FOLDER)),
        ("another folder", new.key(&other_folder)),
    ]
    .into_iter()
    .filter(|(_, key)| phone.seal(key, &new, &rename("lost")).is_ok())
    .map(|(name, _)| name)
    .collect();
    assert!(accepted.is_empty(), "sealed with the key of {accepted:?}");
}

/// A version that is named in a `base` is no longer active. If it does not exist
/// yet, the edit disappears the moment it is made, without a conflict.
///
/// A version of a later entry cannot be named at all: that takes the hash of the entry,
/// and nobody knows it before the entry is written.
#[test]
fn version_is_not_replaced_before_it_exists() {
    let epoch = Epoch::new(1);
    let phone = Author::new(PHONE, 1);
    let accepted: Vec<&str> = [
        ("an earlier operation", 0),
        ("itself", 1),
        ("a later operation", 2),
    ]
    .into_iter()
    .filter(|(_, op)| {
        let ops = vec![
            empty_file(vec![]),
            empty_file(vec![VersionId::SameEntry { op: *op }]),
            empty_file(vec![]),
        ];
        let sealed = phone.seal(&epoch.key(&FOLDER), &epoch, &body(ops.clone()));
        let read = decode_body(&encode_body(&body(ops)));
        assert_eq!(sealed.is_ok(), read.is_ok(), "both ends agree");
        read.is_ok()
    })
    .map(|(name, _)| name)
    .collect();
    assert_eq!(accepted, ["an earlier operation"]);
}

/// Active versions with equal content IDs are not a conflict, and only one of
/// them is shown. So an ID that belongs to other contents would hide an edit. An entry
/// has no place for such a claim: readers compute the ID from the manifest.
#[test]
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
    let entry = body(vec![put(vec![], file(b"new text"))]);
    let bytes = Author::new(PHONE, 1).write(&epoch, &entry);

    let received = Reader::new(&[epoch]).receive(&bytes).unwrap();
    let [Op::Put { manifest, .. }] = &received.ops[..] else {
        panic!("read as {received:?}");
    };
    assert_eq!(
        content_id(manifest, &key),
        content_id(&file(b"new text"), &key)
    );
    assert_ne!(content_id(manifest, &key), claimed);

    // An earlier draft had the field 3 of Put for it. Both lengths take one byte.
    let mut bytes = encode_body(&entry);
    let field = [&[3 << 3 | 2, 32], &claimed.0[..]].concat();
    bytes[1] += field.len() as u8;
    bytes[3] += field.len() as u8;
    bytes.extend(field);
    assert_eq!(decode_body(&bytes), Err(WireError::UnknownField(3)));
}

/// An author who chooses the logical time of an entry could take the highest number, and
/// no entry could follow it. So readers compute this time. The field 1 of the body, which
/// had it in an earlier draft, is refused.
#[test]
fn logical_time_does_not_run_out() {
    let body = encode_body(&rename("last"));
    assert!(decode_body(&body).is_ok());
    for lamport in [
        &[1][..],
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1],
    ] {
        let bytes = [&[1 << 3], lamport, &body].concat();
        assert_eq!(decode_body(&bytes), Err(WireError::UnknownField(1)));
    }
}

/// The same file must not have two manifests, or devices see a conflict between
/// equal contents. The lengths alone show that these lists are not made by the
/// cutting rule.
#[test]
fn impossible_segments_are_refused() {
    const ROW: u32 = 36;
    let most_rows = INLINE_MANIFEST_ROWS as u32;
    let segments = |lens: &[u32]| {
        let refs = lens.iter().map(|len| ChunkRef {
            id: Hash32([4; 32]),
            len: *len,
        });
        let manifest = Manifest::Segmented {
            segments: refs.collect(),
            // One byte in every chunk, so the size is never the reason.
            size: u64::from(lens.iter().sum::<u32>() / ROW),
        };
        decode_body(&encode_body(&body(vec![put(vec![], manifest)])))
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
