//! What the protobuf mutator has to reach, and plain byte mutations seldom do:
//! changes inside nested messages, whose lengths all have to stay right.
//!
//! Like the fuzzer, each test keeps a mutated input when it is still read, and
//! mutates it further.

use hikae_fuzz::mutate;
use wire::{
    DeviceId, EntryBody, EntryHeader, EntryRef, EpochId, FolderId, Hash32, NodeId, Op, RawEntry,
    VersionId, WireError, decode_body, decode_raw, encode_body, encode_header, encode_raw,
};

const MAX: usize = 64 * 1024;

/// A byte mutation that changes nothing, so only the edits of fields are seen.
fn keep(_: &mut [u8], size: usize, _: usize) -> usize {
    size
}

fn mutated(input: &[u8], seed: u32) -> Vec<u8> {
    let mut buffer = input.to_vec();
    buffer.resize(MAX, 0);
    let len = mutate(&mut buffer, input.len(), MAX, seed, keep);
    buffer.truncate(len);
    buffer
}

/// Mutates `input` until `found` accepts a variant. A variant that is `read`
/// takes the place of the input now and then.
fn reaches(input: &[u8], read: impl Fn(&[u8]) -> bool, found: impl Fn(&[u8]) -> bool) -> bool {
    let mut kept = vec![input.to_vec()];
    for seed in 0..200_000_u32 {
        let next = mutated(&kept[seed as usize % kept.len()], seed);
        if found(&next) {
            return true;
        }
        if read(&next) && next.len() < 1024 && kept.len() < 256 && !kept.contains(&next) {
            kept.push(next);
        }
    }
    false
}

fn version(seq: u64) -> VersionId {
    VersionId {
        entry: EntryRef {
            device: DeviceId([3; 32]),
            incarnation: 1,
            seq,
        },
        op: 2,
    }
}

fn entry() -> Vec<u8> {
    let header = EntryHeader {
        suite: 1,
        folder: FolderId([1; 16]),
        entry: version(1).entry,
        prev_hash: Hash32([0; 32]),
        epoch: EpochId {
            number: 0,
            hash: Hash32([4; 32]),
        },
    };
    encode_raw(&RawEntry {
        header_bytes: encode_header(&header),
        nonce: [5; 24],
        ciphertext: vec![6; 16],
    })
}

#[test]
fn a_list_inside_two_messages_grows() {
    let body = encode_body(&EntryBody {
        lamport: 7,
        deps: vec![],
        wall_time_ms: 0,
        ops: vec![Op::Delete {
            node: NodeId([8; 16]),
            base: vec![version(1), version(2)],
        }],
    });
    assert!(reaches(
        &body,
        |bytes| decode_body(bytes).is_ok(),
        |bytes| {
            decode_body(bytes).is_ok_and(|body| {
                body.ops
                    .iter()
                    .any(|op| matches!(op, Op::Delete { base, .. } if base.len() >= 3))
            })
        },
    ));
}

#[test]
fn a_number_grows_inside_the_header() {
    assert!(reaches(
        &entry(),
        |bytes| decode_raw(bytes).is_ok(),
        |bytes| decode_raw(bytes).is_ok_and(|(_, header)| header.suite >= 16384),
    ));
}

#[test]
fn an_entry_gets_a_second_spelling() {
    assert!(reaches(
        &entry(),
        |bytes| decode_raw(bytes).is_ok(),
        |bytes| decode_raw(bytes) == Err(WireError::NotCanonical),
    ));
}
