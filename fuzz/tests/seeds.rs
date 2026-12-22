//! Writes the seed inputs of the fuzz targets to `corpus/`, made from
//! `testdata/vectors/`, and checks that each of them reaches the code it is for.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crypto::{ChainError, CryptoError, EpochSecret, folder_key, seal_entry};
use hikae_fuzz::{check_chain, check_decode_body, check_decode_raw};
use serde_json::Value;
use wire::{
    DeviceId, EntryBody, EntryHeader, EntryRef, EpochId, FolderId, Hash32, MAX_BODY_BYTES,
    MAX_ENTRY_BYTES, MAX_NAME_BYTES, NodeId, Op, RawEntry, decode_body, encode_body, encode_raw,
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

fn vectors() -> Vec<Vector> {
    let file = include_str!("../../testdata/vectors/entries-v1.json");
    let file: Value = serde_json::from_str(file).unwrap();
    let folder = FolderId(array(&file["folder"]));
    let entries = file["entries"].as_array().unwrap();
    entries
        .iter()
        .map(|vector| {
            let epoch = file["epochs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|epoch| epoch["number"] == vector["epoch"])
                .unwrap();
            let header = EntryHeader {
                suite: 1,
                folder,
                entry: EntryRef {
                    device: DeviceId(array(&file["device"])),
                    incarnation: vector["incarnation"].as_u64().unwrap().try_into().unwrap(),
                    seq: vector["seq"].as_u64().unwrap(),
                },
                prev_hash: Hash32(array(&vector["prev_hash"])),
                epoch: EpochId {
                    number: vector["epoch"].as_u64().unwrap().try_into().unwrap(),
                    hash: Hash32(array(&epoch["hash"])),
                },
            };
            let secret = EpochSecret::from_bytes(Zeroizing::new(array(&epoch["secret"])));
            let body: Vec<u8> = vector["body"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|part| {
                    unhex(&part["hex"]).repeat(part["times"].as_u64().unwrap() as usize)
                })
                .collect();
            let raw = seal_entry(
                &folder_key(&secret, &folder),
                &header,
                &decode_body(&body).unwrap(),
                array(&vector["nonce"]),
            )
            .unwrap();
            // The seed is exactly the entry of the vector.
            assert_eq!(
                crypto::entry_hash(&encode_raw(&raw)).0,
                array(&vector["hash"])
            );
            Vector {
                seq: header.entry.seq,
                raw,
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
        // The same entry with a ciphertext cut short. Reading does not check its
        // length, and short inputs are cheap to mutate.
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
    for (i, op) in every.ops.iter().enumerate() {
        let body = encode_body(&EntryBody {
            ops: vec![op.clone()],
            ..every.clone()
        });
        assert!(check_decode_body(&body), "operation {i}");
        write("decode_body", &format!("seed-op-{i}"), &body);
    }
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
            lamport: 1,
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
        assert_eq!(check_decode_raw(&bytes), !over);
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

/// A header built by the target. `log` 0 is the first log.
fn built(log: u8, seq: u8, prev: u8, epoch: u8, size: u8, fill: u8, suite: u8) -> [u8; 8] {
    [0, log, seq, prev, epoch, size, fill, suite]
}

const NEXT: u8 = 0;
const SAME: u8 = 3;
const BEFORE: u8 = 4;
const SKIP: u8 = 5;
const ZERO_SEQ: u8 = 8;
const LINKED: u8 = 0;
const NO_PREV: u8 = 2;
const SMALL: u8 = 0;
const WRONG_SIZE: u8 = 5;

/// A header taken from the input, with `prev_hash` pointing at the last entry
/// of its log.
fn linked_header(header: &[u8], fill: u8) -> Vec<u8> {
    let len = u16::try_from(header.len()).unwrap().to_le_bytes();
    [&[2, 1, SMALL, fill, len[0], len[1]], header].concat()
}

/// An earlier entry of the input once more.
fn again(index: u8, change: u8) -> [u8; 3] {
    [3, index, change]
}

#[test]
fn chain_seed_from_vectors() {
    // The same outcomes as in the vectors: nine entries in a row, then a gap.
    let steps: Vec<u8> = vectors()
        .iter()
        .flat_map(|vector| linked_header(&vector.raw.header_bytes, vector.seq as u8))
        .collect();
    let outcomes = check_chain(&steps);
    assert_eq!(outcomes.len(), 10);
    assert!(outcomes[..9].iter().all(Result::is_ok), "{outcomes:?}");
    assert_eq!(outcomes[9], Err(ChainError::Gap));
    write("chain_accept", "seed-vectors", &steps);
}

/// A number may take more bytes than it needs. The hash covers the header as it
/// was received, not as this program would write it.
#[test]
fn chain_seed_with_a_longer_number() {
    let header = &vectors()[0].raw.header_bytes;
    // The suite comes first.
    assert_eq!(header[..2], [0x08, 0x01]);
    let header = [&[0x08, 0x81, 0x00], &header[2..]].concat();
    let len = u16::try_from(header.len()).unwrap().to_le_bytes();
    // An even flag keeps the header as it is.
    let steps = [&[2, 0, SMALL, 1, len[0], len[1]], &header[..]].concat();
    let outcomes = check_chain(&steps);
    assert_eq!(outcomes.len(), 1);
    assert!(outcomes[0].is_ok(), "{outcomes:?}");
    write("chain_accept", "seed-longer-number", &steps);
}

/// Each kind of answer is reached, so the fuzzer does not have to find a valid
/// hash by chance.
#[test]
fn chain_seed_with_every_answer() {
    let newer = 1;
    let older = 0;
    let steps = [
        built(0, NEXT, LINKED, newer, SMALL, 1, 0).to_vec(),
        built(0, NEXT, LINKED, newer, SMALL, 2, 0).to_vec(),
        // The last entry again, unchanged and then changed.
        again(1, 0).to_vec(),
        again(1, 1).to_vec(),
        built(0, SAME, LINKED, newer, SMALL, 3, 0).to_vec(),
        built(0, BEFORE, LINKED, newer, SMALL, 4, 0).to_vec(),
        built(0, SKIP, LINKED, newer, SMALL, 5, 0).to_vec(),
        built(0, NEXT, NO_PREV, newer, SMALL, 6, 0).to_vec(),
        built(0, NEXT, LINKED, older, SMALL, 7, 0).to_vec(),
        built(0, NEXT, LINKED, newer, WRONG_SIZE, 8, 0).to_vec(),
        built(0, ZERO_SEQ, LINKED, newer, SMALL, 9, 0).to_vec(),
        built(0, NEXT, LINKED, newer, SMALL, 10, 242).to_vec(),
        // Another log starts on its own.
        built(1, NEXT, LINKED, older, SMALL, 11, 0).to_vec(),
    ]
    .concat();
    let outcomes = check_chain(&steps);
    let errors: Vec<Option<ChainError>> = outcomes.iter().map(|outcome| outcome.err()).collect();
    assert_eq!(
        errors,
        [
            None,
            None,
            None,
            Some(ChainError::Fork),
            Some(ChainError::Fork),
            Some(ChainError::Old),
            Some(ChainError::Gap),
            Some(ChainError::BadPrevHash),
            Some(ChainError::OlderEpoch),
            Some(ChainError::Entry(CryptoError::EntrySize)),
            Some(ChainError::Entry(CryptoError::Header(
                wire::WireError::MissingField("seq")
            ))),
            Some(ChainError::Entry(CryptoError::UnknownSuite(2))),
            None,
        ]
    );
    let accepted: BTreeSet<_> = outcomes.iter().filter_map(|outcome| outcome.ok()).collect();
    assert_eq!(accepted.len(), 3);
    write("chain_accept", "seed-every-answer", &steps);
}
