//! Writes the seed inputs of the fuzz targets to `corpus/`, made from
//! `testdata/vectors/`, and checks that each of them reaches the code it is for.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crypto::{ChainError, CryptoError, EpochSecret, folder_key, seal_entry, verify_entry};
use hikae_fuzz::{Refusal, check_chain, check_decode_body, check_decode_raw, device};
use serde_json::Value;
use wire::{
    EntryBody, EntryHeader, EntryRef, EpochId, FolderId, Hash32, MAX_BODY_BYTES, MAX_ENTRY_BYTES,
    MAX_NAME_BYTES, NodeId, Op, RawEntry, WireError, decode_body, encode_body, encode_raw,
};
use zeroize::Zeroizing;

/// Larger vectors are left out: they slow the fuzzer down and add no new paths.
const LARGEST_SEED: usize = 16 * 1024;

struct Vector {
    seq: u64,
    raw: RawEntry,
    body: Vec<u8>,
}

fn unhex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(value: &Value) -> [u8; N] {
    unhex(value).try_into().unwrap()
}

fn file() -> Value {
    let file = include_str!("../../testdata/vectors/entries-v1.json");
    serde_json::from_str(file).unwrap()
}

fn list<'a>(file: &'a Value, name: &str) -> &'a [Value] {
    file[name].as_array().unwrap()
}

/// A body is given as pieces, each repeated a number of times.
fn body_of(vector: &Value) -> Vec<u8> {
    joined(&vector["body"])
}

fn joined(parts: &Value) -> Vec<u8> {
    let parts = parts.as_array().unwrap();
    parts
        .iter()
        .flat_map(|part| unhex(&part["hex"]).repeat(part["times"].as_u64().unwrap() as usize))
        .collect()
}

fn vectors() -> Vec<Vector> {
    let file = file();
    let folder = FolderId(array(&file["folder"]));
    let author = device([
        array(&file["device"]["ed25519_seed"]),
        array(&file["device"]["mldsa65_seed"]),
    ]);
    let public = author.public();
    let entries = file["entries"].as_array().unwrap();
    entries
        .iter()
        .map(|vector| {
            let epoch = file["epochs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|epoch| epoch["name"] == vector["epoch"])
                .unwrap();
            let number = epoch["number"].as_u64().unwrap().try_into().unwrap();
            let incarnation = vector["incarnation"].as_str().unwrap();
            let header = EntryHeader {
                suite: 1,
                folder,
                entry: EntryRef {
                    device: author.id(),
                    incarnation: u64::from_str_radix(incarnation, 16).unwrap(),
                    seq: vector["seq"].as_u64().unwrap(),
                },
                prev_hash: Hash32(array(&vector["prev_hash"])),
                epoch: EpochId {
                    number,
                    hash: Hash32(array(&epoch["hash"])),
                },
            };
            let secret = EpochSecret::from_bytes(Zeroizing::new(array(&epoch["secret"])));
            let body = body_of(vector);
            let mut raw = seal_entry(
                &folder_key(number, &secret, &folder),
                &author,
                &header,
                &decode_body(&body).unwrap(),
                array(&vector["nonce"]),
            )
            .unwrap();
            // ML-DSA signatures differ every time. With the one of the vector, the seed is
            // exactly the entry of the vector.
            raw.mldsa65 = array(&vector["mldsa65"]);
            let verified = verify_entry(&public, raw).unwrap();
            assert_eq!(verified.hash().0, array(&vector["hash"]));
            assert_eq!(verified.raw().ed25519, array(&vector["ed25519"]));
            Vector {
                seq: header.entry.seq,
                raw: verified.into_raw(),
                body,
            }
        })
        .collect()
}

fn write(target: &str, name: &str, bytes: &[u8]) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(target);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(name), bytes).unwrap();
}

#[test]
fn decode_raw_seeds() {
    let mut entries = 0;
    for vector in vectors() {
        let bytes = encode_raw(&vector.raw);
        if bytes.len() <= LARGEST_SEED {
            assert!(check_decode_raw(&bytes), "entry {}", vector.seq);
            write("decode_raw", &format!("seed-entry-{}", vector.seq), &bytes);
            entries += 1;
        }
        // The same entry with a ciphertext cut short. The target makes it longer again,
        // and short inputs are cheap to mutate.
        let short = encode_raw(&RawEntry {
            ciphertext: vector.raw.ciphertext[..16].to_vec(),
            ..vector.raw.clone()
        });
        assert!(check_decode_raw(&short), "entry {}", vector.seq);
        write("decode_raw", &format!("seed-short-{}", vector.seq), &short);
        // A header alone is not an entry, but the target reads headers too.
        let header = &vector.raw.header_bytes;
        assert!(!check_decode_raw(header));
        write("decode_raw", &format!("seed-header-{}", vector.seq), header);
    }
    assert_eq!(entries, 5);

    // Every way to break a header, each of them one edit away from a good one.
    let file = file();
    for (i, vector) in list(&file, "rejected_headers").iter().enumerate() {
        let header = unhex(&vector["hex"]);
        assert!(!check_decode_raw(&header), "{}", vector["name"]);
        write("decode_raw", &format!("seed-bad-header-{i}"), &header);
    }
    // The same header with its fields in another order, inside an entry.
    let raw = &vectors()[0].raw;
    for (i, vector) in list(&file, "accepted_headers").iter().enumerate() {
        let entry = encode_raw(&RawEntry {
            header_bytes: unhex(&vector["hex"]),
            ciphertext: vec![0; 16],
            ..raw.clone()
        });
        assert!(check_decode_raw(&entry), "{}", vector["name"]);
        write("decode_raw", &format!("seed-reordered-{i}"), &entry);
    }
}

#[test]
fn decode_body_seeds() {
    let mut bodies = 0;
    for vector in vectors() {
        if vector.body.len() <= LARGEST_SEED {
            assert!(check_decode_body(&vector.body), "body {}", vector.seq);
            write(
                "decode_body",
                &format!("seed-body-{}", vector.seq),
                &vector.body,
            );
            bodies += 1;
        }
    }
    assert_eq!(bodies, 6);

    // The first vector has every operation. Each of them alone is a short input
    // that is cheap to mutate.
    let every = decode_body(&vectors()[0].body).unwrap();
    let body = |ops| {
        encode_body(&EntryBody {
            ops,
            ..every.clone()
        })
    };
    let moved = &every.ops[6];
    assert!(matches!(moved, Op::Move { .. }));
    let mut need_more = 0;
    for (i, op) in every.ops.iter().enumerate() {
        let mut bytes = body(vec![op.clone()]);
        // An operation can name an earlier one of its own entry, so there has to be one.
        if decode_body(&bytes).is_err() {
            assert!(!check_decode_body(&bytes), "operation {i}");
            bytes = body([vec![moved.clone(); i], vec![op.clone()]].concat());
            need_more += 1;
        }
        assert!(check_decode_body(&bytes), "operation {i}");
        write("decode_body", &format!("seed-op-{i}"), &bytes);
    }
    // A Put, a Pin and an Unpin.
    assert_eq!(need_more, 3);

    let file = file();
    let mut accepted = 0;
    for (i, vector) in list(&file, "accepted_bodies").iter().enumerate() {
        let body = body_of(vector);
        if body.len() <= LARGEST_SEED {
            assert!(check_decode_body(&body), "{}", vector["name"]);
            write("decode_body", &format!("seed-good-body-{i}"), &body);
            accepted += 1;
        }
    }
    assert!(accepted > 10, "{accepted}");
    let mut rejected = 0;
    for (i, vector) in list(&file, "rejected_bodies").iter().enumerate() {
        let body = body_of(vector);
        if body.len() <= LARGEST_SEED {
            assert!(!check_decode_body(&body), "{}", vector["name"]);
            write("decode_body", &format!("seed-bad-body-{i}"), &body);
            rejected += 1;
        }
    }
    assert!(rejected > 60, "{rejected}");
}

/// Numbers that turn into suite 1 when their upper bits are lost.
#[test]
fn seeds_with_numbers_too_large() {
    let header = &vectors()[0].raw.header_bytes;
    // The suite comes first.
    assert_eq!(header[..2], [0x08, 0x01]);
    let over_16_bits = [0x81, 0x80, 0x04];
    let over_64_bits = [0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
    for (bits, number) in [(16, &over_16_bits[..]), (64, &over_64_bits)] {
        let header = [&[0x08], number, &header[2..]].concat();
        assert!(wire::decode_header(&header).is_err(), "over {bits} bits");
        assert!(!check_decode_raw(&header), "over {bits} bits");
        write("decode_raw", &format!("seed-over-{bits}-bits"), &header);
    }
}

/// Inputs as long as the format allows, and one byte longer. The mutations add
/// only a few bytes at a time, so the fuzzer does not get this far on its own.
#[test]
fn seeds_at_the_limits() {
    let raw = &vectors()[0].raw;
    let entry = |size: usize| {
        let with = |len| {
            encode_raw(&RawEntry {
                ciphertext: vec![0; len],
                ..raw.clone()
            })
        };
        let around = with(size - 1024).len() - (size - 1024);
        with(size - around)
    };
    let named = |len| Op::Move {
        node: NodeId([1; 16]),
        parent: NodeId([2; 16]),
        name: "n".repeat(len),
    };
    let body = |ops| {
        encode_body(&EntryBody {
            deps: vec![],
            wall_time_ms: 0,
            ops,
        })
    };
    let long_body = |size: usize| {
        let mut ops = vec![named(MAX_NAME_BYTES); size / (MAX_NAME_BYTES + 64)];
        // Names shorter than the limit fill the rest, two bytes or more at a time.
        while size - body(ops.clone()).len() > MAX_NAME_BYTES + 64 {
            ops.push(named(MAX_NAME_BYTES / 2));
        }
        let rest = size - body(ops.clone()).len();
        let around = body([ops.clone(), vec![named(200)]].concat()).len() - (size - rest) - 200;
        ops.push(named(rest - around));
        body(ops)
    };

    for (over, size) in [(false, MAX_ENTRY_BYTES), (true, MAX_ENTRY_BYTES + 1)] {
        let bytes = entry(size);
        assert_eq!(bytes.len(), size);
        assert_eq!(wire::decode_raw(&bytes).is_err(), over);
        // The target cuts the ciphertext of the longer one.
        assert!(check_decode_raw(&bytes));
        write("decode_raw", &format!("seed-size-{size}"), &bytes);
    }
    for (over, size) in [(false, MAX_BODY_BYTES), (true, MAX_BODY_BYTES + 1)] {
        let bytes = long_body(size);
        assert_eq!(bytes.len(), size);
        assert_eq!(check_decode_body(&bytes), !over);
        write("decode_body", &format!("seed-size-{size}"), &bytes);
    }
    for (over, len) in [(false, MAX_NAME_BYTES), (true, MAX_NAME_BYTES + 1)] {
        let bytes = body(vec![named(len)]);
        assert_eq!(check_decode_body(&bytes), !over);
        write("decode_body", &format!("seed-name-{len}"), &bytes);
    }
}

// The steps of the chain_accept input, as described at `check_chain`.

/// A header built by the target and signed by its author. `log` 0 is the first log.
fn built(log: u8, seq: u8, prev: u8, epoch: u8, size: u8, fill: u8) -> Vec<u8> {
    vec![0, log, seq, prev, epoch, size, fill, 0, 0]
}

/// The same step with another byte at one of these places.
fn with(mut step: Vec<u8>, place: usize, byte: u8) -> Vec<u8> {
    step[place] = byte;
    step
}

const SUITE: usize = 7;
const SIGNER: usize = 8;

const NEXT: u8 = 0;
const SAME: u8 = 3;
const BEFORE: u8 = 4;
const SKIP: u8 = 5;
const ZERO_SEQ: u8 = 8;
const LINKED: u8 = 0;
const NO_PREV: u8 = 2;
const SMALL: u8 = 0;
const WRONG_SIZE: u8 = 5;
const SUITE_2: u8 = 242;
const ANOTHER_DEVICE: u8 = 241;

/// The flags of a header taken from the input.
const LINK: u8 = 1;
const KEEP_DEVICE: u8 = 2;

fn given(flags: u8, header: &[u8], fill: u8) -> Vec<u8> {
    let len = u16::try_from(header.len()).unwrap().to_le_bytes();
    [&[2, flags, SMALL, fill, len[0], len[1]], header].concat()
}

/// An earlier entry of the input once more. The author signs it if `sign` is 1.
fn again(index: u8, part: u8, bit: u8, sign: u8) -> Vec<u8> {
    vec![3, index, part, bit, sign]
}

const UNCHANGED: u8 = 0;
const CIPHERTEXT: u8 = 1;
const HEADER: u8 = 3;
const ED25519: u8 = 4;
const MLDSA65: u8 = 5;

#[test]
fn chain_seed_from_vectors() {
    // The same outcomes as in the vectors: nine entries in a row, then a gap.
    let steps: Vec<u8> = vectors()
        .iter()
        .flat_map(|vector| given(LINK, &vector.raw.header_bytes, vector.seq as u8))
        .collect();
    let outcomes = check_chain(&steps);
    assert_eq!(outcomes.len(), 10);
    assert!(outcomes[..9].iter().all(Result::is_ok), "{outcomes:?}");
    assert_eq!(outcomes[9], Err(Refusal::Chain(ChainError::Gap)));
    write("chain_accept", "seed-vectors", &steps);
}

/// The fields of a header can be in any order. The hash covers the header as it was
/// received, not as this program would write it.
#[test]
fn chain_seeds_with_other_encodings() {
    let file = file();
    for (i, vector) in list(&file, "accepted_headers").iter().enumerate() {
        let steps = given(LINK, &unhex(&vector["hex"]), 1);
        let outcomes = check_chain(&steps);
        assert!(matches!(outcomes[..], [Ok(_)]), "{outcomes:?}");
        write("chain_accept", &format!("seed-reordered-{i}"), &steps);
    }
}

/// A field without bytes is not written at all, so this entry is two bytes shorter than
/// it looks.
#[test]
fn chain_seed_without_a_header() {
    let steps = given(0, &[], 1);
    let outcomes = check_chain(&steps);
    let error = Refusal::Author(CryptoError::EntrySize);
    assert_eq!(outcomes, [Err(error)]);
    write("chain_accept", "seed-no-header", &steps);
}

/// After a fork, the verifier follows the branch that came first.
#[test]
fn chain_seed_with_two_branches() {
    // Selects the hash of an earlier entry of the input as the previous one.
    let after = |index: u8| index << 2 | 3;
    let steps = [
        built(0, NEXT, LINKED, 0, SMALL, 1),
        built(0, NEXT, LINKED, 0, SMALL, 2),
        // Another second entry, and the one after it.
        built(0, SAME, after(0), 0, SMALL, 3),
        built(0, NEXT, after(2), 0, SMALL, 4),
        // The first branch goes on.
        built(0, NEXT, LINKED, 0, SMALL, 5),
        again(2, UNCHANGED, 0, 0),
        again(3, UNCHANGED, 0, 0),
    ]
    .concat();
    let outcomes = check_chain(&steps);
    let errors: Vec<_> = outcomes.iter().map(|outcome| outcome.err()).collect();
    let chain = |error| Some(Refusal::Chain(error));
    assert_eq!(
        errors,
        [
            None,
            None,
            chain(ChainError::Fork),
            chain(ChainError::BadPrevHash),
            None,
            chain(ChainError::Old),
            chain(ChainError::Fork),
        ]
    );
    write("chain_accept", "seed-two-branches", &steps);
}

/// Each kind of answer is reached, so the fuzzer does not have to find a valid
/// hash by chance.
#[test]
fn chain_seed_with_every_answer() {
    let newer = 1;
    let older = 0;
    // The suite comes first. Here it takes two bytes instead of one.
    let header = &vectors()[0].raw.header_bytes;
    assert_eq!(header[..2], [0x08, 0x01]);
    let long_number = [&[0x08, 0x81, 0x00], &header[2..]].concat();
    let steps = [
        built(0, NEXT, LINKED, newer, SMALL, 1),
        built(0, NEXT, LINKED, newer, SMALL, 2),
        // The last entry again, unchanged.
        again(1, UNCHANGED, 0, 0),
        // Changed on the way.
        again(1, CIPHERTEXT, 9, 0),
        again(1, HEADER, 9, 0),
        again(1, ED25519, 9, 0),
        again(1, MLDSA65, 9, 0),
        // The author has signed two entries with one number.
        again(1, CIPHERTEXT, 9, 1),
        built(0, SAME, LINKED, newer, SMALL, 3),
        built(0, BEFORE, LINKED, newer, SMALL, 4),
        built(0, SKIP, LINKED, newer, SMALL, 5),
        built(0, NEXT, NO_PREV, newer, SMALL, 6),
        built(0, NEXT, LINKED, older, SMALL, 7),
        built(0, NEXT, LINKED, newer, WRONG_SIZE, 8),
        built(0, ZERO_SEQ, LINKED, newer, SMALL, 9),
        with(built(0, NEXT, LINKED, newer, SMALL, 10), SUITE, SUITE_2),
        with(
            built(0, NEXT, LINKED, newer, SMALL, 11),
            SIGNER,
            ANOTHER_DEVICE,
        ),
        // The device of the vectors is not known here.
        given(KEEP_DEVICE, header, 12),
        given(LINK, &long_number, 12),
        // Another log starts on its own.
        built(1, NEXT, LINKED, older, SMALL, 13),
    ]
    .concat();
    let outcomes = check_chain(&steps);
    let errors: Vec<Option<Refusal>> = outcomes.iter().map(|outcome| outcome.err()).collect();
    let chain = |error| Some(Refusal::Chain(error));
    let author = |error| Some(Refusal::Author(error));
    assert_eq!(
        errors,
        [
            None,
            None,
            None,
            author(CryptoError::Signature),
            author(CryptoError::Signature),
            author(CryptoError::Signature),
            author(CryptoError::Signature),
            chain(ChainError::Fork),
            chain(ChainError::Fork),
            chain(ChainError::Old),
            chain(ChainError::Gap),
            chain(ChainError::BadPrevHash),
            chain(ChainError::OlderEpoch),
            author(CryptoError::EntrySize),
            author(CryptoError::Header(WireError::MissingField("seq"))),
            author(CryptoError::UnknownSuite(2)),
            author(CryptoError::Signature),
            author(CryptoError::WrongAuthor),
            author(CryptoError::Header(WireError::NotCanonical)),
            None,
        ]
    );
    let accepted: BTreeSet<_> = outcomes.iter().filter_map(|outcome| outcome.ok()).collect();
    assert_eq!(accepted.len(), 3);
    write("chain_accept", "seed-every-answer", &steps);
}
