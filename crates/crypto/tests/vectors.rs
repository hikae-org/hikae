//! The frozen format of entries. The vectors were computed without this repository, and
//! their file says how.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use common::Device;
use hikae_crypto::*;
use serde_json::Value;
use wire::*;

static FILE: LazyLock<Value> = LazyLock::new(|| {
    let text = include_str!("../../../testdata/vectors/entries-v1.json");
    serde_json::from_str(text).unwrap()
});

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

fn number(value: &Value) -> u64 {
    value.as_u64().expect("a number")
}

fn list(name: &str) -> &'static [Value] {
    FILE[name].as_array().expect("an array")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(value: &Value) -> Vec<u8> {
    from_hex(text(value))
}

fn from_hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(value: &Value) -> [u8; N] {
    unhex(value).try_into().expect("the right length")
}

fn device(name: &str) -> Device {
    let device = &FILE[name];
    let not_used = vec![0; 32];
    let seeds = [
        unhex(&device["ed25519_seed"]),
        unhex(&device["mldsa65_seed"]),
        not_used,
    ];
    let made = Device::from_seeds(seeds.concat());
    assert_eq!(hex(&made.public.ed25519), text(&device["id"]));
    assert_eq!(hex(&made.public.mldsa65), text(&device["mldsa65"]));
    made
}

/// The device named in every header.
static AUTHOR: LazyLock<Device> = LazyLock::new(|| device("device"));

fn folder() -> FolderId {
    FolderId(array(&FILE["folder"]))
}

/// The epoch of a vector.
fn epoch(vector: &Value) -> (u32, &'static Value) {
    let epoch = list("epochs")
        .iter()
        .find(|epoch| epoch["name"] == vector["epoch"])
        .unwrap();
    (number(&epoch["number"]).try_into().unwrap(), epoch)
}

fn header(vector: &Value) -> EntryHeader {
    let (number_of_epoch, epoch) = epoch(vector);
    EntryHeader {
        suite: 1,
        folder: folder(),
        entry: EntryRef {
            device: AUTHOR.public.id(),
            incarnation: u64::from_str_radix(text(&vector["incarnation"]), 16).unwrap(),
            seq: number(&vector["seq"]),
        },
        prev_hash: Hash32(array(&vector["prev_hash"])),
        epoch: EpochId {
            number: number_of_epoch,
            hash: Hash32(array(&epoch["hash"])),
        },
    }
}

fn key(vector: &Value) -> FolderKey {
    let (number, epoch) = epoch(vector);
    let secret = EpochSecret::from_bytes(Zeroizing::new(array(&epoch["secret"])));
    assert_eq!(epoch_id(number, &secret), header(vector).epoch);
    folder_key(number, &secret, &folder())
}

fn repeated(part: &Value) -> Vec<u8> {
    unhex(&part["hex"]).repeat(number(&part["times"]) as usize)
}

fn joined(parts: &Value) -> Vec<u8> {
    let parts = parts.as_array().unwrap();
    parts.iter().flat_map(repeated).collect()
}

fn body_bytes(vector: &Value) -> Vec<u8> {
    joined(&vector["body"])
}

/// The chain after the first of `entries`, and what it holds.
fn chain_of(vector: &Value) -> (ChainVerifier, Vec<VerifiedEntry>) {
    let mut chain = ChainVerifier::default();
    let first = &list("entries")[..number(&vector["after"]) as usize];
    let accepted = first.iter().map(|vector| {
        let entry = verify_entry(&AUTHOR.public, assembled(vector)).unwrap();
        chain.accept(&entry).unwrap();
        entry
    });
    let accepted = accepted.collect();
    (chain, accepted)
}

/// The entry as the file describes it, without the functions that seal entries.
fn assembled(vector: &Value) -> RawEntry {
    let header_bytes = unhex(&vector["header"]);
    // One of the rejected entries has a header that cannot be read.
    if let Ok(read) = decode_header(&header_bytes) {
        assert_eq!(read, header(vector));
    }
    let zeros = vec![0; number(&vector["zeros"]) as usize];
    let plain = [body_bytes(vector), unhex(&vector["marker"]), zeros].concat();
    let folder_key: [u8; 32] = array(&epoch(vector).1["folder_key"]);
    let nonce: [u8; 24] = array(&vector["nonce"]);
    let aad = match vector.get("associated_data") {
        Some(other) => unhex(other),
        None => header_bytes.clone(),
    };
    let payload = Payload {
        msg: &plain,
        aad: &aad,
    };
    let ciphertext = XChaCha20Poly1305::new(&folder_key.into())
        .encrypt(&nonce.into(), payload)
        .unwrap();
    let tag = &ciphertext[ciphertext.len() - 16..];
    assert_eq!(hex(tag), text(&vector["tag"]));
    let raw = RawEntry {
        header_bytes,
        nonce,
        ciphertext,
        ed25519: array(&vector["ed25519"]),
        mldsa65: array(&vector["mldsa65"]),
    };
    assert_eq!(hex(&entry_hash(&raw).0), text(&vector["hash"]));
    assert_eq!(encode_raw(&raw).len() as u64, number(&vector["size"]));
    raw
}

/// The words of the file for an error.
fn wire_error(error: WireError) -> String {
    match error {
        WireError::OverLimit { what, .. } => format!("over limit: {what}"),
        WireError::Malformed => "malformed".into(),
        WireError::UnknownOp => "unknown operation".into(),
        WireError::UnknownField(number) => format!("unknown field: {number}"),
        WireError::MissingField(name) => format!("missing: {name}"),
        WireError::DuplicateField(name) => format!("repeated field: {name}"),
        WireError::DuplicateItem(name) => format!("repeated item: {name}"),
        WireError::BadValue(name) => format!("bad value: {name}"),
        WireError::BadName => "bad name".into(),
        WireError::NotCanonical => "not canonical".into(),
        WireError::EntrySize => "entry size".into(),
        other => panic!("no words for {other:?}"),
    }
}

fn crypto_error(error: CryptoError) -> String {
    match error {
        CryptoError::Header(error) | CryptoError::Body(error) => wire_error(error),
        CryptoError::UnknownSuite(_) => "unknown suite".into(),
        CryptoError::Signature => "signature".into(),
        CryptoError::Open => "decryption".into(),
        CryptoError::Padding => "padding".into(),
        other => panic!("no words for {other:?}"),
    }
}

type Accepted = BTreeMap<Hash32, EntryHeader>;

fn by_hash<'a>(vectors: impl IntoIterator<Item = &'a Value>) -> Accepted {
    let hash = |vector: &Value| Hash32(array(&vector["hash"]));
    let vectors = vectors.into_iter();
    vectors
        .map(|vector| (hash(vector), header(vector)))
        .collect()
}

/// Checks the place of an entry as `proto/entry.proto` says, with the words of the file for
/// an error. A [`ChainVerifier`] cannot do all of this: it follows one branch of a log and
/// never compares an entry with those of other logs.
fn check_place(header: &EntryHeader, accepted: &Accepted) -> Result<(), &'static str> {
    let is_first = header.prev_hash == Hash32([0; 32]);
    if is_first != (header.entry.seq == 1) {
        return Err("first entry");
    }
    if is_first {
        return Ok(());
    }
    let before = accepted.get(&header.prev_hash).ok_or("gap")?;
    let log = |header: &EntryHeader| (header.folder, header.entry.log());
    if log(before) != log(header) {
        return Err("another log");
    }
    if header.entry.seq - 1 != before.entry.seq {
        return Err("number");
    }
    if header.epoch < before.epoch {
        return Err("older epoch");
    }
    Ok(())
}

/// What a [`ChainVerifier`] says about the entries of the file with this error.
fn chain_error(place_error: &str) -> ChainError {
    match place_error {
        // It knows no entry of the new log yet.
        "gap" | "another log" => ChainError::Gap,
        "first entry" | "number" => ChainError::BadPrevHash,
        "older epoch" => ChainError::OlderEpoch,
        other => panic!("unknown error {other}"),
    }
}

/// The body of the first vector: every operation, with every kind of node, manifest and
/// version.
fn every_operation() -> EntryBody {
    let node = NodeId([1; 16]);
    let folder = NodeId([2; 16]);
    let link = NodeId([3; 16]);
    let storage_node = DeviceId([0x5a; 32]);
    let pack_id = Hash32([0x9a; 32]);
    let head = |incarnation, seq, hash| LogHead {
        entry: EntryRef {
            device: DeviceId([0xd2; 32]),
            incarnation,
            seq,
        },
        hash: Hash32([hash; 32]),
    };
    let here = |op| VersionId::SameEntry { op };
    let other = |hash, op| VersionId::OtherEntry {
        hash: Hash32([hash; 32]),
        op,
    };
    let chunk = |id, len| ChunkRef {
        id: Hash32([id; 32]),
        len,
    };
    let create = |node, parent, name: &str| Op::Create {
        node,
        parent,
        name: name.into(),
    };
    let put = |node, base, manifest, secs, nanos, exec| Op::Put {
        node,
        base,
        manifest,
        mtime: Mtime { secs, nanos },
        exec,
    };
    let segments = [(0x13, 1024), (0x14, 64), (0x14, 64), (0x15, 1)];
    EntryBody {
        deps: vec![head(1, 4, 0xe1), head(u64::MAX, u64::MAX, 0xe2)],
        wall_time_ms: -1,
        ops: vec![
            create(folder, NodeId::ROOT, "фото"),
            create(link, folder, "link"),
            create(node, folder, "a.txt"),
            put(node, vec![], Manifest::Inline(vec![]), 0, 0, false),
            put(
                node,
                vec![other(0xb0, 0), other(0xb0, 999)],
                Manifest::Inline(vec![chunk(0x11, 1), chunk(0x12, 4_194_304)]),
                -1,
                999_999_999,
                true,
            ),
            put(
                node,
                vec![here(4), other(0xb0, 4)],
                Manifest::Segmented {
                    segments: segments.map(|(id, rows)| chunk(id, rows * 36)).to_vec(),
                    size: 1153 * 4_194_304,
                },
                1_700_000_000,
                0,
                false,
            ),
            Op::Move {
                node,
                parent: NodeId::ROOT,
                name: "b.txt".into(),
            },
            Op::Delete {
                node,
                base: vec![other(0xb1, 2)],
            },
            Op::PackAdded {
                storage_node,
                pack_id,
                chunks: vec![chunk(0x16, 20), chunk(0x17, 20)],
            },
            Op::PackRetired {
                storage_node,
                pack_id,
            },
            Op::Ack {
                group: Hash32([0x6a; 32]),
            },
            Op::Pin {
                node: folder,
                version: here(0),
            },
            Op::Pin {
                node,
                version: other(0xb0, 1),
            },
            Op::Unpin {
                node,
                pins: vec![here(12), other(0xb0, 0)],
            },
            put(
                link,
                vec![],
                Manifest::Inline(vec![chunk(0x18, 4095)]),
                0,
                0,
                false,
            ),
            Op::Settle {
                entry: head(1, 3, 0xe3),
            },
            Op::Restate {
                last: head(1, 4, 0xe1),
                count: 2,
                against: vec![head(1, 2, 0xe4), head(u64::MAX, u64::MAX, 0xe5)],
            },
        ],
    }
}

#[test]
fn vectors_v1_stable() {
    let vectors = list("entries");
    assert_eq!(vectors.len(), 10);

    // The last entry stands alone: no entry of the file is the one before it.
    let all = by_hash(vectors.iter().chain(list("other_branches")));
    let mut chain = ChainVerifier::default();
    let mut sizes = vec![];
    for (i, vector) in vectors.iter().enumerate() {
        let name = text(&vector["name"]);
        let body = decode_body(&body_bytes(vector)).unwrap();
        assert_eq!(encode_body(&body), body_bytes(vector), "{name}");
        if i == 0 {
            assert_eq!(body, every_operation());
        }
        let nonce = array(&vector["nonce"]);
        let key = key(vector);
        let sealed = seal_entry(&key, &AUTHOR.secret, &header(vector), &body, nonce).unwrap();

        // ML-DSA gives other bytes every time. Everything else is the same.
        let expected = assembled(vector);
        let RawEntry { mldsa65, .. } = expected;
        assert!(
            RawEntry {
                mldsa65,
                ..sealed.clone()
            } == expected,
            "{name}"
        );
        for raw in [sealed, expected] {
            let received = decode_raw(&encode_raw(&raw)).unwrap().0;
            let entry = verify_entry(&AUTHOR.public, received).unwrap();
            assert_eq!(open_entry(&key, &entry).as_ref(), Ok(&body), "{name}");
            let expected = if i + 1 < vectors.len() {
                Ok(entry.hash())
            } else {
                Err(ChainError::Gap)
            };
            assert_eq!(chain.accept(&entry), expected, "{name}");
            let place = check_place(entry.header(), &all);
            let expected = if i + 1 < vectors.len() {
                Ok(())
            } else {
                Err("gap")
            };
            assert_eq!(place, expected, "{name}");
        }
        sizes.push(number(&vector["size"]));
    }
    sizes.sort();
    sizes.dedup();
    assert_eq!(sizes, [4096, 16384, 65536, 262144]);
}

#[test]
fn rejected_entries_are_refused_at_their_step() {
    let mut wrong_places = BTreeSet::new();
    for vector in list("rejected_entries") {
        let name = text(&vector["name"]);
        let (mut chain, accepted) = chain_of(vector);
        let accepted = accepted.iter().map(|entry| (entry.hash(), *entry.header()));
        let accepted = accepted.collect();
        let bytes = encode_raw(&assembled(vector));
        let mut refused = || {
            let raw = match decode_raw(&bytes) {
                Ok((raw, _)) => raw,
                Err(error) => return (1, wire_error(error)),
            };
            let entry = match verify_entry(&AUTHOR.public, raw) {
                Ok(entry) => entry,
                Err(error) => return (3, crypto_error(error)),
            };
            let place = check_place(entry.header(), &accepted);
            let expected = place.map(|()| entry.hash()).map_err(chain_error);
            assert_eq!(chain.accept(&entry), expected, "{name}");
            if let Err(error) = place {
                wrong_places.insert(error);
                return (5, error.into());
            }
            let error = open_entry(&key(vector), &entry).expect_err(name);
            (7, crypto_error(error))
        };
        let expected = (number(&vector["step"]), text(&vector["error"]).to_owned());
        assert_eq!(refused(), expected, "{name}");
    }
    let all = ["another log", "first entry", "gap", "number", "older epoch"];
    assert_eq!(wrong_places, BTreeSet::from(all));
}

#[test]
fn unusual_entries_are_accepted() {
    let vectors = list("accepted_entries");
    assert!(!vectors.is_empty());
    for vector in vectors {
        let name = text(&vector["name"]);
        let (mut chain, _) = chain_of(vector);
        let bytes = encode_raw(&assembled(vector));
        let (raw, _) = decode_raw(&bytes).unwrap();
        let entry = verify_entry(&AUTHOR.public, raw).unwrap();
        assert_eq!(chain.accept(&entry), Ok(entry.hash()), "{name}");
        let accepted = by_hash(&list("entries")[..number(&vector["after"]) as usize]);
        assert_eq!(check_place(entry.header(), &accepted), Ok(()), "{name}");
        let body = open_entry(&key(vector), &entry);
        let expected = decode_body(&body_bytes(vector)).map_err(CryptoError::Body);
        assert_eq!(body, expected, "{name}");
        assert!(body.is_ok(), "{name}");
    }
}

/// The place of an entry depends only on the entry that its `prev_hash` names. A
/// [`ChainVerifier`] follows one branch, so each branch gets its own here.
#[test]
fn entries_of_other_branches_are_right() {
    let first_branch = list("entries");
    let vectors = list("other_branches");
    let hash = |vector: &Value| Hash32(array(&vector["hash"]));
    let all: BTreeMap<_, _> = first_branch
        .iter()
        .chain(vectors)
        .map(|vector| (hash(vector), vector))
        .collect();
    let accepted = by_hash(all.values().copied());
    let mut continued = 0;
    for vector in vectors {
        let name = text(&vector["name"]);
        assert_eq!(check_place(&header(vector), &accepted), Ok(()), "{name}");
        let mut branch = vec![vector];
        while let Some(before) = all.get(&header(branch.last().unwrap()).prev_hash) {
            branch.push(before);
        }
        let mut chain = ChainVerifier::default();
        for vector in branch.iter().rev() {
            let entry = verify_entry(&AUTHOR.public, assembled(vector)).unwrap();
            assert_eq!(chain.accept(&entry), Ok(entry.hash()), "{name}");
            let body = open_entry(&key(vector), &entry);
            let expected = decode_body(&body_bytes(vector)).map_err(CryptoError::Body);
            assert_eq!(body, expected, "{name}");
        }

        // The number belongs to another entry of the first branch.
        let taken = &first_branch[number(&vector["seq"]) as usize - 1];
        assert_eq!(number(&taken["seq"]), number(&vector["seq"]), "{name}");
        assert_ne!(hash(taken), hash(vector), "{name}");
        let before = branch.get(1);
        continued += usize::from(before.is_some_and(|before| vectors.contains(before)));
    }
    assert!(continued > 0, "no branch has a second entry");
    assert!(vectors.len() > continued);
}

#[test]
fn repeated_entries_change_nothing() {
    let vectors = list("repeated_entries");
    assert!(!vectors.is_empty());
    for vector in vectors {
        let name = text(&vector["name"]);
        let (mut chain, accepted) = chain_of(vector);
        let before = format!("{chain:?}");
        let place = number(&vector["entry"]) as usize;
        let mut raw = accepted[place].raw().clone();
        if let Some(mldsa65) = vector.get("mldsa65") {
            raw.mldsa65 = array(mldsa65);
            assert_ne!(&raw, accepted[place].raw(), "{name}");
        }
        let entry = verify_entry(&AUTHOR.public, raw).unwrap();
        assert_eq!(entry.hash(), accepted[place].hash(), "{name}");
        let expected = if place + 1 == accepted.len() {
            Ok(entry.hash())
        } else {
            // Only the last hash is kept, so the caller compares the hashes.
            Err(ChainError::Old)
        };
        assert_eq!(chain.accept(&entry), expected, "{name}");
        assert_eq!(format!("{chain:?}"), before, "{name}");
    }
}

/// The library decides about Ed25519, and another one could give other answers.
#[test]
fn edges_of_the_signature_rules() {
    let context = "hikae 2026-12-23 v1-draft entry signature";
    let vectors = &FILE["signatures"];
    let hash = unhex(&vectors["hash"]);
    let length = (context.len() as u32).to_be_bytes();
    let message = [&length, context.as_bytes(), &hash].concat();
    let cases = vectors["cases"].as_array().unwrap();
    let mut answers = BTreeSet::new();
    for case in cases {
        let name = text(&case["name"]);
        let mut public = AUTHOR.public.clone();
        public.ed25519 = array(&case["ed25519_key"]);
        if let Some(key) = case.get("mldsa65_key") {
            public.mldsa65 = joined(key).try_into().unwrap();
        }
        let signature = HybridSignature {
            ed25519: array(&case["ed25519"]),
            mldsa65: array(&vectors["mldsa65"]),
        };
        let expected = match case["error"].as_str() {
            None => Ok(()),
            Some("signature") => Err(CryptoError::Signature),
            Some("weak key") => Err(CryptoError::BadPublicKey),
            Some(other) => panic!("unknown error {other}"),
        };
        let result = verify(&public, context, &hash, &signature);
        assert_eq!(result, expected, "{name}");
        let is_weak = expected == Err(CryptoError::BadPublicKey);
        assert_eq!(public.check().is_err(), is_weak, "{name}");
        if !is_weak {
            let key = UnparsedPublicKey::new(&ED25519, &public.ed25519);
            let result = key.verify(&message, &signature.ed25519);
            assert_eq!(result.is_ok(), expected.is_ok(), "{name}");
        }
        answers.insert(case["error"].as_str());
    }
    assert_eq!(answers.len(), 3);
}

/// So the entry is refused because of its author, not because of a broken signature.
#[test]
fn signatures_of_the_other_device_are_valid() {
    let other = device("other_device");
    let vector = &list("rejected_entries")[0];
    assert_eq!(text(&vector["name"]), "signed by another device");
    let signature = HybridSignature {
        ed25519: array(&vector["ed25519"]),
        mldsa65: array(&vector["mldsa65"]),
    };
    let context = "hikae 2026-12-23 v1-draft entry signature";
    let hash = unhex(&vector["hash"]);
    assert_eq!(verify(&other.public, context, &hash, &signature), Ok(()));
}

#[test]
fn an_entry_has_one_encoding() {
    let first = assembled(&list("entries")[0]);
    let vectors = list("encodings");
    let mut right = 0;
    for vector in vectors {
        let parts = vector["parts"].as_array().unwrap();
        let bytes: Vec<u8> = parts
            .iter()
            .flat_map(|part| match part.as_str() {
                None => repeated(part),
                Some("header") => first.header_bytes.clone(),
                Some("nonce") => first.nonce.to_vec(),
                Some("ciphertext") => first.ciphertext.clone(),
                Some("ed25519") => first.ed25519.to_vec(),
                Some("mldsa65") => first.mldsa65.to_vec(),
                Some(hex) => from_hex(hex),
            })
            .collect();
        let result = decode_raw(&bytes).map(|(raw, _)| raw);
        let name = text(&vector["name"]);
        if vector["error"].is_null() {
            assert_eq!(result.as_ref(), Ok(&first), "{name}");
            right += 1;
        } else {
            let error = wire_error(result.expect_err(name));
            assert_eq!(error, text(&vector["error"]), "{name}");
        }
    }
    assert_eq!(right, 1);
    assert!(vectors.len() > 1);
}

/// An entry of the smallest size with this header and junk in all other fields.
fn entry_with(header_bytes: Vec<u8>) -> RawEntry {
    let mut raw = RawEntry {
        header_bytes,
        nonce: [0; 24],
        ciphertext: vec![0; 200],
        ed25519: [0; 64],
        mldsa65: [0; 3309],
    };
    // Lengths from 128 to 16383 take two bytes.
    let missing = 4096 - encode_raw(&raw).len();
    raw.ciphertext.resize(200 + missing, 0);
    assert_eq!(encode_raw(&raw).len(), 4096);
    raw
}

#[test]
fn other_encodings_mean_the_same() {
    let headers = list("accepted_headers");
    assert!(!headers.is_empty());
    for vector in headers {
        let name = text(&vector["name"]);
        let (bytes, usual) = (unhex(&vector["hex"]), unhex(&vector["usual"]));
        assert_ne!(bytes, usual, "{name}");
        let header = decode_header(&bytes).expect(name);
        assert_eq!(encode_header(&header), usual, "{name}");
        assert_eq!(decode_header(&usual), Ok(header), "{name}");
    }
    let bodies = list("accepted_bodies");
    assert!(!bodies.is_empty());
    for vector in bodies {
        let name = text(&vector["name"]);
        let usual = joined(&vector["usual"]);
        let body = decode_body(&body_bytes(vector)).expect(name);
        assert_eq!(encode_body(&body), usual, "{name}");
        assert_eq!(decode_body(&usual), Ok(body), "{name}");
    }
}

#[test]
fn rejected_headers_are_refused() {
    let vectors = list("rejected_headers");
    assert!(!vectors.is_empty());
    for vector in vectors {
        let name = text(&vector["name"]);
        let raw = entry_with(unhex(&vector["hex"]));
        let error = verify_entry(&AUTHOR.public, raw).expect_err(name);
        assert_eq!(crypto_error(error), text(&vector["error"]), "{name}");
    }
}

#[test]
fn rejected_bodies_are_refused() {
    let vectors = list("rejected_bodies");
    assert!(!vectors.is_empty());
    for vector in vectors {
        let name = text(&vector["name"]);
        let error = decode_body(&body_bytes(vector)).expect_err(name);
        assert_eq!(wire_error(error), text(&vector["error"]), "{name}");
    }
}
