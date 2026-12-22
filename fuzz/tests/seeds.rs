//! Writes the seed inputs of the fuzz targets to `corpus/`, made from
//! `testdata/vectors/`, and checks that each of them reaches the code it is for.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crypto::{ChainError, CryptoError, EpochSecret, folder_key, seal_entry};
use hikae_fuzz::{MEMORY_LIMIT, check_chain, check_decode_body, check_decode_raw, within_limit};
use serde_json::Value;
use wire::{
    DeviceId, EntryBody, EntryHeader, EntryRef, EpochId, FolderId, Hash32, RawEntry, decode_body,
    encode_body, encode_raw,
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

#[test]
#[should_panic(expected = "allocated")]
fn allocations_over_the_limit_are_caught() {
    within_limit(|| Vec::<u8>::with_capacity(MEMORY_LIMIT + 1));
}
