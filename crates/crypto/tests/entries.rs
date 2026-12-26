//! Sealed entries and the chain of a log, through the public interface.

mod common;

use std::sync::LazyLock;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use common::Device;
use hikae_crypto::*;
use wire::*;

const KIB: usize = 1024;
const FOLDER: FolderId = FolderId([0xf0; 16]);
const NONCE: [u8; 24] = *b"twenty-four nonce bytes!";
const NO_HASH: Hash32 = Hash32([0; 32]);
/// Differs from [`NO_HASH`] in one bit.
const SOME_HASH: Hash32 = {
    let mut hash = [0; 32];
    hash[31] = 1;
    Hash32(hash)
};

/// The writer of most entries here, and another device of the group.
static PHONE: LazyLock<Device> = LazyLock::new(|| Device::from_seeds(vec![0xd0; 96]));
static LAPTOP: LazyLock<Device> = LazyLock::new(|| Device::from_seeds(vec![0xd1; 96]));

const SECRET: [u8; 32] = [7; 32];

fn secret() -> EpochSecret {
    EpochSecret::from_bytes(Zeroizing::new(SECRET))
}

/// The key that this header asks for.
fn key_of(header: &EntryHeader) -> FolderKey {
    folder_key(header.epoch.number, &secret(), &header.folder)
}

/// The key for [`header`].
fn key() -> FolderKey {
    folder_key(1, &secret(), &FOLDER)
}

/// A header whose numbers take as few bytes as possible.
fn header(seq: u64, prev_hash: Hash32) -> EntryHeader {
    EntryHeader {
        suite: SUITE_V1,
        folder: FOLDER,
        entry: EntryRef {
            device: PHONE.public.id(),
            incarnation: 1,
            seq,
        },
        prev_hash,
        epoch: epoch_id(1, &secret()),
    }
}

/// A header whose numbers take as many bytes as possible.
fn largest_header() -> EntryHeader {
    let mut header = header(u64::MAX, Hash32([0xa0; 32]));
    header.entry.incarnation = u64::MAX;
    header.epoch = epoch_id(u32::MAX, &secret());
    header
}

fn body(ops: Vec<Op>) -> EntryBody {
    EntryBody {
        deps: vec![],
        wall_time_ms: 0,
        ops,
    }
}

fn rename(name: String) -> Op {
    Op::Move {
        node: NodeId([1; 16]),
        parent: NodeId([2; 16]),
        name,
    }
}

fn small_body() -> EntryBody {
    body(vec![rename("name".into())])
}

/// A body that takes exactly `len` bytes.
fn body_of(len: usize) -> EntryBody {
    let op = |name| rename("a".repeat(name));
    let op_len = |name| encode_body(&body(vec![op(name)])).len();
    let (count, last) = (0..=len / op_len(220))
        .rev()
        .find_map(|count| {
            let rest = len - count * op_len(220);
            let last = (1..=MAX_NAME_BYTES).find(|name| op_len(*name) == rest)?;
            Some((count, last))
        })
        .expect("the length can be reached");
    let mut ops = vec![op(220); count];
    ops.push(op(last));
    let body = body(ops);
    assert_eq!(encode_body(&body).len(), len);
    body
}

fn seal_with(key: &FolderKey, header: &EntryHeader, body: &EntryBody) -> RawEntry {
    seal_entry(key, &PHONE.secret, header, body, NONCE).unwrap()
}

fn seal_small(header: &EntryHeader) -> RawEntry {
    seal_with(&key_of(header), header, &small_body())
}

/// What a reader does with an entry of the phone.
fn verified(raw: &RawEntry) -> VerifiedEntry {
    verify_entry(&PHONE.public, raw.clone()).unwrap()
}

fn verify_error(raw: &RawEntry) -> Option<CryptoError> {
    verify_entry(&PHONE.public, raw.clone()).err()
}

/// Opens an entry of the phone with the key its header asks for.
fn open_genuine(raw: &RawEntry) -> Result<EntryBody, CryptoError> {
    let entry = verified(raw);
    open_entry(&key_of(entry.header()), &entry)
}

/// Replaces the signatures of an entry with those that `device` makes for it. The
/// context is written out, because it is a part of the format.
fn signed_by(device: &Device, raw: &RawEntry) -> RawEntry {
    let context = "hikae 2026-12-23 v1-draft entry signature";
    let HybridSignature { ed25519, mldsa65 } = device.secret.sign(context, &entry_hash(raw).0);
    RawEntry {
        ed25519,
        mldsa65,
        ..raw.clone()
    }
}

/// An entry of the phone with any header and any ciphertext, which [`seal_entry`] would
/// not make.
fn signed(header_bytes: &[u8], ciphertext: Vec<u8>) -> RawEntry {
    let unsigned = RawEntry {
        header_bytes: header_bytes.to_vec(),
        nonce: NONCE,
        ciphertext,
        ed25519: [0; 64],
        mldsa65: [0; 3309],
    };
    signed_by(&PHONE, &unsigned)
}

/// The cipher is used directly, with the key of [`header`] derived by hand.
fn cipher() -> XChaCha20Poly1305 {
    cipher_of(&SECRET)
}

fn cipher_of(epoch_secret: &[u8; 32]) -> XChaCha20Poly1305 {
    let context = "hikae 2026-12-23 v1-draft folder key";
    let key = blake3::derive_key(context, &[&epoch_secret[..], &FOLDER.0].concat());
    XChaCha20Poly1305::new(&key.into())
}

/// Seals a plaintext as it is.
fn seal_plain(header_bytes: &[u8], msg: &[u8]) -> RawEntry {
    let aad = header_bytes;
    let sealed = cipher().encrypt(&NONCE.into(), Payload { msg, aad });
    signed(header_bytes, sealed.unwrap())
}

/// Appends zeros to a plaintext until its entry takes `size` bytes.
fn seal_filled(header: &EntryHeader, plain: &[u8], size: usize) -> RawEntry {
    let header_bytes = encode_header(header);
    let mut plain = plain.to_vec();
    plain.resize(size - overhead(header_bytes.len(), size), 0);
    let raw = seal_plain(&header_bytes, &plain);
    assert_eq!(encode_raw(&raw).len(), size);
    raw
}

/// What an entry of a standard size holds besides its plaintext. The header has
/// 128 bytes or more.
fn overhead(header_len: usize, size: usize) -> usize {
    let ciphertext_len_field = if size > 16 * KIB { 3 } else { 2 };
    let tag = 16;
    let signatures = (1 + 1 + 64) + (1 + 2 + 3309);
    (1 + 2 + header_len) + (1 + 1 + 24) + (1 + ciphertext_len_field) + tag + signatures
}

/// A signed entry without a real ciphertext. Its author does not need a folder key.
fn junk_of(device: &Device, header: &EntryHeader, fill: u8) -> RawEntry {
    let header_bytes = encode_header(header);
    let len = 4 * KIB - overhead(header_bytes.len(), 4 * KIB) + 16;
    let raw = signed_by(device, &signed(&header_bytes, vec![fill; len]));
    assert_eq!(encode_raw(&raw).len(), 4 * KIB);
    raw
}

fn junk(header: &EntryHeader, fill: u8) -> VerifiedEntry {
    verified(&junk_of(&PHONE, header, fill))
}

/// A correct log. Its key is gone when this returns.
fn log(first: EntryHeader, len: u64) -> Vec<VerifiedEntry> {
    let mut header = first;
    let key = key_of(&header);
    (1..=len)
        .map(|seq| {
            header.entry.seq = seq;
            let mut body = small_body();
            body.wall_time_ms = seq as i64;
            let mut nonce = NONCE;
            nonce[..8].copy_from_slice(&seq.to_le_bytes());
            let raw = seal_entry(&key, &PHONE.secret, &header, &body, nonce).unwrap();
            let entry = verified(&raw);
            header.prev_hash = entry.hash();
            entry
        })
        .collect()
}

fn flip(bytes: &mut [u8], bit: usize) {
    bytes[bit / 8] ^= 1 << (bit % 8);
}

// Sealing and opening.

#[test]
fn sealed_entry_opens() {
    for header in [header(1, NO_HASH), largest_header()] {
        for body in [body(vec![]), small_body(), body_of(100_000)] {
            let raw = seal_with(&key_of(&header), &header, &body);
            assert_eq!(raw.nonce, NONCE);
            assert_eq!(raw.header_bytes, encode_header(&header));
            let received = decode_raw(&encode_raw(&raw)).unwrap();
            assert_eq!(received, (raw.clone(), header));

            let entry = verified(&received.0);
            assert_eq!(entry.header(), &header);
            assert_eq!(entry.hash(), entry_hash(&raw));
            assert_eq!(entry.raw(), &raw);
            assert_eq!(open_entry(&key_of(&header), &entry), Ok(body));
            assert_eq!(entry.into_raw(), raw);
        }
    }
}

/// The key and the signed message are computed here by the description of the format.
#[test]
fn sealing_follows_the_description() {
    let header = header(1, NO_HASH);
    let raw = seal_small(&header);
    let plain = [encode_body(&small_body()), vec![0x80]].concat();
    let expected = seal_filled(&header, &plain, 4 * KIB);
    assert_eq!(encode_unsigned(&raw), encode_unsigned(&expected));
    assert_eq!(raw.ed25519, expected.ed25519);

    // ML-DSA gives other bytes each time.
    let context = b"hikae 2026-12-23 v1-draft entry signature";
    let hash = blake3::derive_key(
        "hikae 2026-12-23 v1-draft entry hash",
        &encode_unsigned(&raw),
    );
    let message = [&(context.len() as u32).to_be_bytes(), &context[..], &hash].concat();
    let key = &PHONE.public.mldsa65;
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_65, key)
        .verify(&message, &raw.mldsa65)
        .unwrap();
}

#[test]
fn every_standard_size_is_filled_to_the_last_byte() {
    for header in [header(1, NO_HASH), header(2, SOME_HASH), largest_header()] {
        let header_len = encode_header(&header).len();
        let size_of = |len| {
            let raw = seal_with(&key_of(&header), &header, &body_of(len));
            assert_eq!(open_genuine(&raw), Ok(body_of(len)));
            encode_raw(&raw).len()
        };
        for sizes in ENTRY_SIZES.windows(2) {
            let marker = 1;
            let longest = sizes[0] - overhead(header_len, sizes[0]) - marker;
            assert_eq!(size_of(longest - 1), sizes[0]);
            assert_eq!(size_of(longest), sizes[0]);
            assert_eq!(size_of(longest + 1), sizes[1]);
        }
        assert_eq!(size_of(MAX_BODY_BYTES), 256 * KIB);
    }
}

#[test]
fn entries_that_others_reject_are_not_sealed() {
    let refuses = |header: &EntryHeader, body: &EntryBody, error| {
        let result = seal_entry(&key(), &PHONE.secret, header, body, NONCE);
        assert_eq!(result, Err(error));
    };
    let good = header(1, NO_HASH);

    for suite in [2, 0x0100, u16::MAX] {
        let bad = EntryHeader { suite, ..good };
        refuses(&bad, &small_body(), CryptoError::UnknownSuite(suite));
    }
    let bad = EntryHeader { suite: 0, ..good };
    let error = WireError::MissingField("suite");
    refuses(&bad, &small_body(), CryptoError::Header(error));
    let error = WireError::MissingField("seq");
    refuses(
        &header(0, NO_HASH),
        &small_body(),
        CryptoError::Header(error),
    );
    let mut bad = good;
    bad.entry.incarnation = 0;
    let error = WireError::MissingField("incarnation");
    refuses(&bad, &small_body(), CryptoError::Header(error));

    let bad = header(1, SOME_HASH);
    refuses(&bad, &small_body(), CryptoError::PrevHash);
    let bad = header(2, NO_HASH);
    refuses(&bad, &small_body(), CryptoError::PrevHash);

    let dep = LogHead {
        entry: EntryRef {
            device: LAPTOP.public.id(),
            ..good.entry
        },
        hash: SOME_HASH,
    };
    // The same hash under another number is still the same entry.
    let mut later = dep;
    later.entry.seq = 9;
    let repeated = EntryBody {
        deps: vec![dep, later],
        ..small_body()
    };
    let too_many = body(vec![rename("a".into()); MAX_OPS_PER_ENTRY + 1]);
    let own_version = body(vec![Op::Pin {
        node: NodeId([1; 16]),
        version: VersionId::SameEntry { op: 0 },
    }]);
    let create = |node: u8, parent: u8| {
        body(vec![Op::Create {
            node: NodeId([node; 16]),
            parent: NodeId([parent; 16]),
            name: "a".into(),
        }])
    };
    let put = |node: u8, len| {
        body(vec![Op::Put {
            node: NodeId([node; 16]),
            base: vec![],
            manifest: Manifest::Inline(vec![ChunkRef { id: SOME_HASH, len }]),
            mtime: Mtime { secs: 0, nanos: 0 },
            exec: false,
        }])
    };
    for (bad, error) in [
        (create(4, 2), WireError::BadValue("node")),
        (create(1, 4), WireError::BadValue("parent")),
        (create(1, 3), WireError::BadValue("parent")),
        (put(2, 1), WireError::BadValue("node")),
        (put(3, 4096), WireError::BadValue("manifest")),
        (repeated, WireError::DuplicateItem("deps")),
        (body(vec![rename("..".into())]), WireError::BadName),
        (own_version, WireError::BadValue("version")),
        (
            too_many,
            WireError::OverLimit {
                what: "ops",
                max: MAX_OPS_PER_ENTRY,
            },
        ),
        (
            body_of(MAX_BODY_BYTES + 1),
            WireError::OverLimit {
                what: "body",
                max: MAX_BODY_BYTES,
            },
        ),
    ] {
        refuses(&good, &bad, CryptoError::Body(error));
    }
}

/// Neither the author nor a reader can take a key for another one. Without this, the
/// entry would look like garbage to everyone except its author.
#[test]
fn key_fits_only_its_folder_and_epoch() {
    let good = header(1, NO_HASH);
    let entry = verified(&seal_small(&good));
    assert_eq!(open_entry(&key(), &entry), Ok(small_body()));

    let other_secret = EpochSecret::from_bytes(Zeroizing::new([8; 32]));
    let other_folder = FolderId([0xf1; 16]);
    for (name, wrong) in [
        ("folder", folder_key(1, &secret(), &other_folder)),
        // The bytes of this key are right, but it stands for another epoch.
        ("number", folder_key(2, &secret(), &FOLDER)),
        ("secret", folder_key(1, &other_secret, &FOLDER)),
    ] {
        let sealed = seal_entry(&wrong, &PHONE.secret, &good, &small_body(), NONCE);
        assert_eq!(sealed, Err(CryptoError::WrongKey), "{name}");
        let opened = open_entry(&wrong, &entry);
        assert_eq!(opened, Err(CryptoError::WrongKey), "{name}");
    }

    let mut others = [good; 3];
    others[0].folder = other_folder;
    others[1].epoch.number = 2;
    others[2].epoch.hash.0[31] ^= 1;
    for (i, other) in others.iter().enumerate() {
        let sealed = seal_entry(&key(), &PHONE.secret, other, &small_body(), NONCE);
        assert_eq!(sealed, Err(CryptoError::WrongKey), "field {i}");
        let opened = open_entry(&key(), &junk(other, 1));
        assert_eq!(opened, Err(CryptoError::WrongKey), "field {i}");
    }
}

// Signatures.

/// The attacker has the epoch secret, so everything except the signatures is right.
#[test]
fn device_cannot_write_for_another() {
    let good = header(1, NO_HASH);
    let sealed = seal_entry(&key(), &LAPTOP.secret, &good, &small_body(), NONCE);
    assert_eq!(sealed, Err(CryptoError::WrongAuthor));

    let genuine = seal_small(&good);
    assert_eq!(verify_error(&genuine), None);
    let forged = signed_by(&LAPTOP, &genuine);
    assert_eq!(verify_error(&forged), Some(CryptoError::Signature));
    // The keys of the attacker fit the signatures, but not the header.
    let result = verify_entry(&LAPTOP.public, forged);
    assert_eq!(result, Err(CryptoError::WrongAuthor));
    let result = verify_entry(&LAPTOP.public, genuine.clone());
    assert_eq!(result, Err(CryptoError::WrongAuthor));

    // Someone who breaks one of the algorithms has only half of the signature.
    let laptop = signed_by(&LAPTOP, &genuine);
    let mut half = genuine.clone();
    half.ed25519 = laptop.ed25519;
    assert_eq!(verify_error(&half), Some(CryptoError::Signature));
    let mut half = genuine.clone();
    half.mldsa65 = laptop.mldsa65;
    assert_eq!(verify_error(&half), Some(CryptoError::Signature));

    // The ID is only the Ed25519 key. The ML-DSA key has to be the right one too.
    let mixed = DevicePublic {
        mldsa65: LAPTOP.public.mldsa65,
        ..PHONE.public.clone()
    };
    let result = verify_entry(&mixed, genuine);
    assert_eq!(result, Err(CryptoError::Signature));
}

/// The list of the group is wrong then, not the entry.
#[test]
fn weak_key_in_the_group_is_reported() {
    let genuine = seal_small(&header(1, NO_HASH));
    let mut weak = PHONE.public.clone();
    weak.mldsa65[32..].fill(0);
    assert_eq!(weak.check(), Err(CryptoError::BadPublicKey));
    let result = verify_entry(&weak, genuine);
    assert_eq!(result, Err(CryptoError::BadPublicKey));
}

#[test]
fn signatures_do_not_move_between_entries() {
    let log = log(header(1, NO_HASH), 3);
    for (i, one) in log.iter().enumerate() {
        for (j, two) in log.iter().enumerate() {
            let (one, two) = (one.raw(), two.raw());
            let expected = (i != j).then_some(CryptoError::Signature);
            for (ed25519, mldsa65) in [
                (two.ed25519, two.mldsa65),
                (two.ed25519, one.mldsa65),
                (one.ed25519, two.mldsa65),
            ] {
                let swapped = RawEntry {
                    ed25519,
                    mldsa65,
                    ..one.clone()
                };
                assert_eq!(verify_error(&swapped), expected, "{i} {j}");
            }
        }
    }
}

#[test]
fn damage_of_either_half_fails() {
    let good = seal_small(&header(1, NO_HASH));
    let fails = |bad: &RawEntry, what: &str, i: usize| {
        assert_eq!(
            verify_error(bad),
            Some(CryptoError::Signature),
            "{what} {i}"
        );
    };
    for bit in 0..8 * 64 {
        let mut bad = good.clone();
        flip(&mut bad.ed25519, bit);
        fails(&bad, "Ed25519 bit", bit);
    }
    // Every byte is checked in the tests of `verify`.
    for bit in (0..8 * 3309).step_by(101).chain([8 * 3309 - 1]) {
        let mut bad = good.clone();
        flip(&mut bad.mldsa65, bit);
        fails(&bad, "ML-DSA bit", bit);
    }
    let mut bad = good.clone();
    bad.ed25519 = [0; 64];
    fails(&bad, "no Ed25519", 0);
    let mut bad = good;
    bad.mldsa65 = [0; 3309];
    fails(&bad, "no ML-DSA", 0);
}

/// ML-DSA signatures are different each time. If they were hashed, sealing the same
/// entry again would look like a fork.
#[test]
fn signature_is_not_part_of_the_hash() {
    let first = seal_small(&header(1, NO_HASH));
    let second = seal_small(&header(1, NO_HASH));
    assert_ne!(first.mldsa65, second.mldsa65);
    assert_eq!(entry_hash(&first), entry_hash(&second));
    let mut unsigned = first.clone();
    unsigned.ed25519 = [0; 64];
    unsigned.mldsa65 = [0; 3309];
    assert_eq!(entry_hash(&unsigned), entry_hash(&first));

    let mut chain = ChainVerifier::default();
    let hash = entry_hash(&first);
    assert_eq!(chain.accept(&verified(&first)), Ok(hash));
    assert_eq!(chain.accept(&verified(&second)), Ok(hash));

    // Everything else is part of it.
    let mut others = [first.clone(), first.clone(), first];
    others[0].header_bytes[1] ^= 1;
    others[1].nonce[23] ^= 1;
    *others[2].ciphertext.last_mut().unwrap() ^= 1;
    for other in others {
        assert_ne!(entry_hash(&other), hash);
    }
}

/// The entry has every fault at once, and they are repaired one by one. Until the author
/// is proven, nothing is said about the contents. After that, the caller can look at the
/// header before anything can go wrong with the body.
#[test]
fn author_is_checked_before_the_contents() {
    let mut other = header(2, NO_HASH);
    other.suite = 2;
    let unknown_op = [4 << 3 | 2, 2, 12 << 3 | 2, 0, 0x80];
    let mut bad = seal_filled(&other, &unknown_op, 4 * KIB);
    bad.ciphertext[0] ^= 1;
    bad = signed_by(&LAPTOP, &bad);

    let good_header = encode_header(&header(2, NO_HASH));
    let mut truncated = RawEntry {
        header_bytes: good_header[..good_header.len() - 1].to_vec(),
        ..bad.clone()
    };
    let result = verify_entry(&LAPTOP.public, truncated.clone());
    assert_eq!(result, Err(CryptoError::EntrySize));
    truncated.ciphertext.push(0);
    let result = verify_entry(&LAPTOP.public, truncated);
    assert_eq!(result, Err(CryptoError::Header(WireError::Malformed)));
    let result = verify_entry(&LAPTOP.public, bad.clone());
    assert_eq!(result, Err(CryptoError::UnknownSuite(2)));
    bad.header_bytes = good_header;
    let result = verify_entry(&LAPTOP.public, bad.clone());
    assert_eq!(result, Err(CryptoError::WrongAuthor));
    assert_eq!(verify_error(&bad), Some(CryptoError::Signature));

    // From here on, the faults are those of the phone.
    let entry = verified(&signed_by(&PHONE, &bad));
    assert_eq!(entry.header().entry.seq, 2);
    let other_key = folder_key(2, &secret(), &FOLDER);
    let result = open_entry(&other_key, &entry);
    assert_eq!(result, Err(CryptoError::WrongKey));
    assert_eq!(open_entry(&key(), &entry), Err(CryptoError::Open));
    let entry = verified(&seal_filled(entry.header(), &unknown_op, 4 * KIB));
    let error = CryptoError::Body(WireError::UnknownOp);
    assert_eq!(open_entry(&key(), &entry), Err(error));
}

// Encryption.

/// The author of these entries is genuine, so only the encryption is left to notice
/// that a ciphertext came from another entry.
#[test]
fn header_swap_fails() {
    let log = log(header(1, NO_HASH), 3);
    for (i, one) in log.iter().enumerate() {
        for (j, two) in log.iter().enumerate() {
            let swapped = RawEntry {
                header_bytes: two.raw().header_bytes.clone(),
                ..one.raw().clone()
            };
            let expected = (i != j).then_some(CryptoError::Signature);
            assert_eq!(verify_error(&swapped), expected, "{i} {j}");
            let result = open_genuine(&signed_by(&PHONE, &swapped));
            let expected = (i != j).then_some(CryptoError::Open);
            assert_eq!(result.err(), expected, "{i} {j}");
        }
    }

    let good = header(2, SOME_HASH);
    let raw = seal_small(&good);
    let mut others = [good; 4];
    others[0].entry.incarnation = 2;
    others[1].entry.seq = 3;
    others[2].prev_hash.0[0] ^= 1;
    others[3].epoch = epoch_id(2, &secret());
    for (i, other) in others.iter().enumerate() {
        let swapped = RawEntry {
            header_bytes: encode_header(other),
            ..raw.clone()
        };
        assert_eq!(verify_error(&swapped), Some(CryptoError::Signature));
        let result = open_genuine(&signed_by(&PHONE, &swapped));
        assert_eq!(result, Err(CryptoError::Open), "field {i}");
    }
}

#[test]
fn any_flipped_bit_fails() {
    let good = seal_small(&header(1, NO_HASH));
    assert_eq!(open_genuine(&good), Ok(small_body()));
    for bit in 0..8 * good.header_bytes.len() {
        let mut bad = good.clone();
        flip(&mut bad.header_bytes, bit);
        assert!(verify_error(&bad).is_some(), "header bit {bit}");
    }
    // Without the signatures, the cipher still notices the same damage.
    let fails = |bad: &RawEntry, what: &str| {
        assert_eq!(verify_error(bad), Some(CryptoError::Signature), "{what}");
        let result = open_genuine(&signed_by(&PHONE, bad));
        assert_eq!(result, Err(CryptoError::Open), "{what}");
    };
    for bit in 0..8 * 24 {
        let mut bad = good.clone();
        flip(&mut bad.nonce, bit);
        fails(&bad, &format!("nonce bit {bit}"));
    }
    // A sample: every byte of the ciphertext is checked in the tests of `open`.
    for bit in (0..8 * good.ciphertext.len()).step_by(61) {
        let mut bad = good.clone();
        flip(&mut bad.ciphertext, bit);
        fails(&bad, &format!("ciphertext bit {bit}"));
    }
}

/// The phone was removed and does not know the secret of the new epoch. It can still name
/// this epoch in a header, and a blind node cannot tell.
#[test]
fn epoch_in_the_header_needs_its_secret() {
    let header = header(1, NO_HASH);
    let header_bytes = encode_header(&header);
    let room = 4 * KIB - overhead(header_bytes.len(), 4 * KIB);
    let mut plain = [encode_body(&small_body()), vec![0x80]].concat();
    plain.resize(room, 0);
    let seal = |epoch_secret| {
        let payload = Payload {
            msg: &plain,
            aad: &header_bytes,
        };
        let sealed = cipher_of(epoch_secret).encrypt(&NONCE.into(), payload);
        signed(&header_bytes, sealed.unwrap())
    };
    assert_eq!(open_genuine(&seal(&SECRET)), Ok(small_body()));
    let forged = seal(&[8; 32]);
    let mut chain = ChainVerifier::default();
    assert!(chain.accept(&verified(&forged)).is_ok());
    assert_eq!(open_genuine(&forged), Err(CryptoError::Open));
}

/// The header with its first field moved to the end. It means the same.
fn reordered(header: &EntryHeader) -> Vec<u8> {
    let bytes = encode_header(header);
    let reordered = [&bytes[2..], &bytes[..2]].concat();
    assert_ne!(reordered, bytes);
    assert_eq!(decode_header(&reordered), Ok(*header));
    reordered
}

#[test]
fn header_is_authenticated_as_received() {
    let header = header(1, NO_HASH);
    let good = seal_small(&header);
    let swapped = RawEntry {
        header_bytes: reordered(&header),
        ..good.clone()
    };
    assert_eq!(verify_error(&swapped), Some(CryptoError::Signature));
    let result = open_genuine(&signed_by(&PHONE, &swapped));
    assert_eq!(result, Err(CryptoError::Open));

    let payload = Payload {
        msg: &good.ciphertext,
        aad: &good.header_bytes,
    };
    let plain = cipher().decrypt(&NONCE.into(), payload).unwrap();
    let unusual = seal_plain(&reordered(&header), &plain);
    assert_eq!(open_genuine(&unusual), Ok(small_body()));

    let mut chain = ChainVerifier::default();
    assert_eq!(chain.accept(&verified(&unusual)), Ok(entry_hash(&unusual)));
    assert_eq!(chain.accept(&verified(&good)), Err(ChainError::Fork));
}

#[test]
fn wrong_padding_fails() {
    let header = header(1, NO_HASH);
    let bytes = encode_body(&small_body());
    let open = |tail: &[u8]| {
        let plain = [&bytes, tail].concat();
        open_genuine(&seal_filled(&header, &plain, 4 * KIB))
    };
    assert_eq!(open(&[0x80]), Ok(small_body()));

    let end = 4 * KIB - overhead(encode_header(&header).len(), 4 * KIB) - bytes.len();
    for marker in (0..=u8::MAX).filter(|byte| *byte != 0x80) {
        assert_eq!(open(&[marker]), Err(CryptoError::Padding), "{marker:#x}");
    }
    for place in [1, 2, 300, end - 1] {
        for byte in [1, 0x7f, 0x81, 0xff] {
            let mut tail = vec![0; place + 1];
            tail[0] = 0x80;
            tail[place] = byte;
            let result = open(&tail);
            assert_eq!(result, Err(CryptoError::Padding), "{byte:#x} at {place}");
        }
        // The last marker counts, so the first one becomes a part of the body. There it
        // is a field key without an end, or one that is longer than needed.
        let mut tail = vec![0; place + 1];
        tail[0] = 0x80;
        tail[place] = 0x80;
        let error = match place {
            1 => WireError::Malformed,
            _ => WireError::NotCanonical,
        };
        let result = open(&tail);
        assert_eq!(
            result,
            Err(CryptoError::Body(error)),
            "second marker at {place}"
        );
    }

    let nothing = seal_filled(&header, &[], 4 * KIB);
    assert_eq!(open_genuine(&nothing), Err(CryptoError::Padding));
}

/// [`decode_raw`] refuses any other length, but a [`RawEntry`] can also be put together
/// by hand.
#[test]
fn only_standard_sizes_are_verified() {
    let header = header(1, NO_HASH);
    let marked = [encode_body(&small_body()), vec![0x80]].concat();
    for size in ENTRY_SIZES {
        // A larger size than needed hides more and is allowed.
        let raw = seal_filled(&header, &marked, size);
        assert_eq!(open_genuine(&raw), Ok(small_body()), "{size}");
        assert!(ChainVerifier::default().accept(&verified(&raw)).is_ok());
    }
    let good = seal_filled(&header, &marked, 4 * KIB);
    let len = good.ciphertext.len() - 16;
    let fails = |raw: &RawEntry| {
        let len = raw.ciphertext.len();
        assert_eq!(verify_error(raw), Some(CryptoError::EntrySize), "{len}");
        let read = decode_raw(&encode_raw(raw));
        assert_eq!(read, Err(WireError::EntrySize), "{len}");
    };
    // The size without the signatures is a standard one here.
    let signatures = overhead(0, 4 * KIB) - (1 + 2) - (1 + 1 + 24) - (1 + 2) - 16;
    for len in [
        marked.len(),
        len - 1,
        len + 1,
        len + signatures,
        2 * len,
        300_000,
    ] {
        let mut plain = marked.clone();
        plain.resize(len, 0);
        fails(&seal_plain(&good.header_bytes, &plain));
    }
    for ciphertext in [vec![], vec![0; 16]] {
        fails(&signed(&good.header_bytes, ciphertext));
    }
    // An empty field is not written, so it does not take the two bytes for its number and
    // its length.
    let len = 4 * KIB - overhead(0, 4 * KIB) + 16;
    fails(&signed(&[], vec![0; len + 1]));
    let without_header = signed(&[], vec![0; len + 3]);
    assert_eq!(encode_raw(&without_header).len(), 4 * KIB);
    let error = CryptoError::Header(WireError::MissingField("suite"));
    assert_eq!(verify_error(&without_header), Some(error));
}

/// The author is genuine here, so the errors come from the body itself.
#[test]
fn bad_body_of_a_genuine_entry_fails() {
    let header = header(1, NO_HASH);
    let unknown_op = [4 << 3 | 2, 3, 12 << 3 | 2, 1, 0];
    let unknown_field = [5 << 3, 1];
    let too_long = encode_body(&body_of(MAX_BODY_BYTES + 1));
    let over_limit = WireError::OverLimit {
        what: "body",
        max: MAX_BODY_BYTES,
    };
    for (bytes, size, error) in [
        (&unknown_op[..], 4 * KIB, WireError::UnknownOp),
        (&unknown_field, 4 * KIB, WireError::UnknownField(5)),
        (&too_long, 256 * KIB, over_limit),
    ] {
        let raw = seal_filled(&header, &[bytes, &[0x80]].concat(), size);
        assert_eq!(open_genuine(&raw), Err(CryptoError::Body(error)));
    }
}

/// After a fork, an author that has seen both branches names the last entry of each.
#[test]
fn every_branch_of_a_log_in_deps() {
    let mut forked = header(1, NO_HASH);
    forked.entry.device = LAPTOP.public.id();
    let [one, two] = [1, 2].map(|fill| LogHead {
        entry: forked.entry,
        hash: entry_hash(&junk_of(&LAPTOP, &forked, fill)),
    });
    let body_with = |deps| EntryBody {
        deps,
        ..small_body()
    };
    let header = header(1, NO_HASH);
    let both = body_with(vec![one, two]);
    assert_eq!(open_genuine(&seal_with(&key(), &header, &both)), Ok(both));

    let mut one_later = one;
    one_later.entry.seq = 2;
    let error = Err(CryptoError::Body(WireError::DuplicateItem("deps")));
    for deps in [vec![one, two, one], vec![one, two, one_later]] {
        let bad = body_with(deps);
        let sealed = seal_entry(&key(), &PHONE.secret, &header, &bad, NONCE);
        assert_eq!(sealed.map(drop), error);
        let marked = [encode_body(&bad), vec![0x80]].concat();
        let opened = open_genuine(&seal_filled(&header, &marked, 4 * KIB));
        assert_eq!(opened.map(drop), error);
    }
}

/// An entry must not wait for its own log.
#[test]
fn own_log_in_deps_fails() {
    let mut header = header(5, SOME_HASH);
    header.entry.incarnation = 3;
    let head = |entry, hash| LogHead {
        entry,
        hash: Hash32([hash; 32]),
    };
    let own = header.entry;
    let mut other_device = own;
    other_device.device.0[31] ^= 1;
    let others = [2, 4].map(|incarnation| {
        let entry = EntryRef { incarnation, ..own };
        head(entry, incarnation as u8)
    });
    let others = [&others[..], &[head(other_device, 6)]].concat();
    let body_with = |deps| EntryBody {
        deps,
        ..small_body()
    };

    let good = body_with(others[..2].to_vec());
    assert_eq!(open_genuine(&seal_with(&key(), &header, &good)), Ok(good));
    let good = body_with(others[2..].to_vec());
    assert_eq!(open_genuine(&seal_with(&key(), &header, &good)), Ok(good));

    let error = CryptoError::Body(WireError::BadValue("deps"));
    for seq in [1, 4, 5, 6, u64::MAX] {
        for place in 0..=others.len() {
            let mut deps = others.clone();
            deps.insert(place, head(EntryRef { seq, ..own }, 8));
            let bad = body_with(deps);
            let result = seal_entry(&key(), &PHONE.secret, &header, &bad, NONCE);
            assert_eq!(result, Err(error), "sealing, {seq} at {place}");
            let marked = [encode_body(&bad), vec![0x80]].concat();
            let raw = seal_filled(&header, &marked, 4 * KIB);
            let result = open_genuine(&raw);
            assert_eq!(result, Err(error), "opening, {seq} at {place}");
        }
    }
}

#[test]
fn bad_header_is_reported() {
    let good = header(1, NO_HASH);
    let marked = [encode_body(&small_body()), vec![0x80]].concat();
    for suite in [2, 0x0100, u16::MAX] {
        let header = EntryHeader { suite, ..good };
        let raw = seal_filled(&header, &marked, 4 * KIB);
        assert_eq!(verify_error(&raw), Some(CryptoError::UnknownSuite(suite)));
    }
    let mut header = largest_header();
    header.entry.seq = 0;
    let raw = seal_filled(&header, &marked, 4 * KIB);
    let error = CryptoError::Header(WireError::MissingField("seq"));
    assert_eq!(verify_error(&raw), Some(error));
}

// The chain of a log.

/// A blind node checks the signatures and the chain, and has no folder key.
#[test]
fn chain_without_keys() {
    let log = log(header(1, NO_HASH), 100);
    let mut chain = ChainVerifier::default();
    for entry in &log {
        let sent = encode_raw(entry.raw());
        let (raw, _) = decode_raw(&sent).unwrap();
        let entry = verify_entry(&PHONE.public, raw).unwrap();
        assert_eq!(chain.accept(&entry), Ok(entry.hash()));
    }
    let last = log[99].header();
    assert_eq!(last.entry.seq, 100);
    assert_eq!(last.prev_hash, log[98].hash());
}

/// Without the key, nobody sees that the author has signed garbage.
#[test]
fn chain_does_not_prove_the_contents() {
    let garbage = junk(&header(1, NO_HASH), 0x55);
    assert!(ChainVerifier::default().accept(&garbage).is_ok());
    assert_eq!(open_entry(&key(), &garbage), Err(CryptoError::Open));
}

#[test]
fn fork_and_gap_detected() {
    let log = log(header(1, NO_HASH), 5);
    let mut chain = ChainVerifier::default();
    assert_eq!(chain.accept(&log[1]), Err(ChainError::Gap));
    for i in 0..3 {
        assert_eq!(chain.accept(&log[i]), Ok(log[i].hash()));

        // Each error below leaves the chain as it was, or the next turn fails.
        let mut same_number = *log[i].header();
        assert_eq!(chain.accept(&junk(&same_number, 1)), Err(ChainError::Fork));
        same_number.prev_hash.0[0] ^= 1;
        assert_eq!(chain.accept(&junk(&same_number, 1)), Err(ChainError::Fork));
        let mut other_nonce = log[i].raw().clone();
        other_nonce.nonce[23] ^= 1;
        let other_nonce = verified(&signed_by(&PHONE, &other_nonce));
        assert_eq!(chain.accept(&other_nonce), Err(ChainError::Fork));

        assert_eq!(chain.accept(&log[i + 2]), Err(ChainError::Gap));
        let mut far = *log[i + 1].header();
        far.entry.seq = u64::MAX;
        assert_eq!(chain.accept(&junk(&far, 1)), Err(ChainError::Gap));

        let mut next = *log[i + 1].header();
        next.prev_hash.0[31] ^= 1;
        assert_eq!(chain.accept(&junk(&next, 1)), Err(ChainError::BadPrevHash));
    }
}

/// The verifier goes on with the branch that it has accepted. The other branch is right
/// too, but the answers do not show it.
#[test]
fn another_branch_is_not_followed() {
    let first = junk(&header(1, NO_HASH), 1);
    let branch = |fill| {
        let mut prev_hash = first.hash();
        [2, 3, 4].map(|seq| {
            let entry = junk(&header(seq, prev_hash), fill);
            prev_hash = entry.hash();
            entry
        })
    };
    let (one, two) = (branch(2), branch(3));
    let other_first = junk(&header(1, NO_HASH), 4);

    let mut chain = ChainVerifier::default();
    assert!(chain.accept(&first).is_ok());
    assert_eq!(chain.accept(&other_first), Err(ChainError::Fork));
    assert!(chain.accept(&one[0]).is_ok());
    assert_eq!(chain.accept(&other_first), Err(ChainError::Old));
    assert_eq!(chain.accept(&two[0]), Err(ChainError::Fork));
    assert_eq!(chain.accept(&two[1]), Err(ChainError::BadPrevHash));
    assert_eq!(chain.accept(&two[2]), Err(ChainError::Gap));
    assert!(chain.accept(&one[1]).is_ok());
    assert_eq!(chain.accept(&two[0]), Err(ChainError::Old));

    // A verifier that starts with the other branch accepts all of it.
    let mut chain = ChainVerifier::default();
    for entry in [&first, &two[0], &two[1], &two[2]] {
        assert_eq!(chain.accept(entry), Ok(entry.hash()));
    }
    assert_eq!(chain.accept(&one[2]), Err(ChainError::Fork));
}

#[test]
fn first_entry_starts_the_log() {
    let mut chain = ChainVerifier::default();
    for (seq, prev_hash, error) in [
        (1, SOME_HASH, ChainError::BadPrevHash),
        (2, NO_HASH, ChainError::Gap),
        (2, SOME_HASH, ChainError::Gap),
        (u64::MAX, NO_HASH, ChainError::Gap),
    ] {
        let entry = junk(&header(seq, prev_hash), 1);
        assert_eq!(chain.accept(&entry), Err(error), "{seq}");
    }
    assert!(chain.accept(&junk(&header(1, NO_HASH), 1)).is_ok());
}

#[test]
fn repeated_delivery_is_not_a_fork() {
    let log = log(header(1, NO_HASH), 4);
    let mut chain = ChainVerifier::default();
    for (i, entry) in log.iter().enumerate() {
        for _ in 0..3 {
            assert_eq!(chain.accept(entry), Ok(entry.hash()));
            for old in &log[..i] {
                assert_eq!(chain.accept(old), Err(ChainError::Old));
            }
        }
    }
    // The hash of an older entry is gone, so a fork there looks the same.
    let forked = junk(&header(1, NO_HASH), 1);
    assert_eq!(chain.accept(&forked), Err(ChainError::Old));
}

#[test]
fn logs_are_independent() {
    let first = header(1, NO_HASH);
    let mut firsts = [first; 4];
    firsts[1].folder.0[15] ^= 1;
    firsts[2].entry.incarnation = 2;
    // The lower half is that of the first log.
    firsts[3].entry.incarnation = 1 << 32 | 1;
    let mut logs = firsts.map(|first| log(first, 3)).to_vec();
    let mut other_device = first;
    other_device.entry.device = LAPTOP.public.id();
    let mut of_laptop = vec![];
    for seq in 1..=3 {
        other_device.entry.seq = seq;
        let raw = junk_of(&LAPTOP, &other_device, 1);
        let entry = verify_entry(&LAPTOP.public, raw).unwrap();
        other_device.prev_hash = entry.hash();
        of_laptop.push(entry);
    }
    logs.push(of_laptop);

    let mut chain = ChainVerifier::default();
    for seq in 0..3 {
        for log in &logs {
            assert_eq!(chain.accept(&log[seq]), Ok(log[seq].hash()));
        }
    }

    // Another epoch continues the same log.
    let mut next = header(4, logs[0][2].hash());
    next.epoch = epoch_id(2, &secret());
    assert!(chain.accept(&verified(&seal_small(&next))).is_ok());
}

fn epoch(number: u32, hash: [u8; 32]) -> EpochId {
    EpochId {
        number,
        hash: Hash32(hash),
    }
}

/// [`junk`] in the given epoch.
fn junk_in(epoch: EpochId, header: EntryHeader) -> VerifiedEntry {
    junk(&EntryHeader { epoch, ..header }, 1)
}

#[test]
fn epoch_does_not_go_back() {
    let mut middle = [0x80; 32];
    middle[31] = 5;
    let mut below = middle;
    below[31] = 4;
    let mut above = middle;
    above[31] = 6;
    let current = epoch(5, middle);
    let lower = [
        epoch(5, below),
        epoch(5, [0; 32]),
        epoch(4, middle),
        epoch(4, [0xff; 32]),
        epoch(1, [0xff; 32]),
    ];
    let allowed = [
        current,
        epoch(5, above),
        epoch(6, [0; 32]),
        epoch(6, middle),
        epoch(u32::MAX, [0; 32]),
    ];

    for next in allowed {
        let mut chain = ChainVerifier::default();
        let first = junk_in(epoch(1, middle), header(1, NO_HASH));
        let second = junk_in(current, header(2, first.hash()));
        assert!(chain.accept(&first).is_ok());
        assert_eq!(chain.accept(&second), Ok(second.hash()));

        // None of these errors changes the log, or a later line fails.
        let third = header(3, second.hash());
        for _ in 0..2 {
            for old in lower {
                let result = chain.accept(&junk_in(old, third));
                assert_eq!(result, Err(ChainError::OlderEpoch), "{old:?}");
            }
        }
        let newest = epoch(u32::MAX, [0xff; 32]);
        for (seq, prev_hash, error) in [
            (1, NO_HASH, ChainError::Old),
            (2, first.hash(), ChainError::Fork),
            (3, SOME_HASH, ChainError::BadPrevHash),
            (4, SOME_HASH, ChainError::Gap),
        ] {
            let result = chain.accept(&junk_in(newest, header(seq, prev_hash)));
            assert_eq!(result, Err(error), "{seq}");
        }
        assert_eq!(chain.accept(&second), Ok(second.hash()));

        let third = junk_in(next, third);
        assert_eq!(chain.accept(&third), Ok(third.hash()), "{next:?}");
    }
}

#[test]
fn every_log_starts_in_any_epoch() {
    let newest = epoch(u32::MAX, [0xff; 32]);
    let oldest = epoch(1, [0; 32]);
    let mut chain = ChainVerifier::default();
    let first = junk_in(newest, header(1, NO_HASH));
    assert!(chain.accept(&first).is_ok());

    let mut others = [header(1, NO_HASH); 2];
    others[0].entry.incarnation = 2;
    others[1].folder.0[15] ^= 1;
    for (i, other) in others.into_iter().enumerate() {
        assert!(chain.accept(&junk_in(oldest, other)).is_ok(), "log {i}");
    }

    let second = header(2, first.hash());
    let result = chain.accept(&junk_in(oldest, second));
    assert_eq!(result, Err(ChainError::OlderEpoch));
    assert!(chain.accept(&junk_in(newest, second)).is_ok());
}

/// The entry breaks every rule at first. Then its faults are repaired one by one.
#[test]
fn broken_rules_are_reported_in_order() {
    let mut chain = ChainVerifier::default();
    let mut prev_hash = NO_HASH;
    for seq in 1..=3 {
        let entry = junk_in(epoch(5, [0; 32]), header(seq, prev_hash));
        prev_hash = chain.accept(&entry).unwrap();
    }

    let mut bad = header(9, SOME_HASH);
    bad.epoch = epoch(4, [0; 32]);
    assert_eq!(chain.accept(&junk(&bad, 1)), Err(ChainError::Gap));
    bad.entry.seq = 2;
    assert_eq!(chain.accept(&junk(&bad, 1)), Err(ChainError::Old));
    bad.entry.seq = 3;
    assert_eq!(chain.accept(&junk(&bad, 1)), Err(ChainError::Fork));
    bad.entry.seq = 4;
    assert_eq!(chain.accept(&junk(&bad, 1)), Err(ChainError::BadPrevHash));
    bad.prev_hash = prev_hash;
    assert_eq!(chain.accept(&junk(&bad, 1)), Err(ChainError::OlderEpoch));
    bad.epoch.number = 5;
    assert!(chain.accept(&junk(&bad, 1)).is_ok());
}
