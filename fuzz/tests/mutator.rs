//! What the protobuf mutator has to reach, and plain byte mutations seldom do:
//! changes inside nested messages, whose lengths all have to stay right.
//!
//! Like the fuzzer, each test keeps a mutated input when it is still read, and
//! mutates it further.

use hikae_fuzz::{fitted, mutate};
use wire::{
    ChunkRef, DeviceId, EntryBody, EntryHeader, EntryRef, EpochId, FolderId, Hash32, LogHead,
    Manifest, Mtime, NodeId, Op, RawEntry, VersionId, WireError, decode_body, decode_raw,
    encode_body, encode_header, encode_raw,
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
        if read(&next) && next.len() < 8 * 1024 && kept.len() < 256 && !kept.contains(&next) {
            kept.push(next);
        }
    }
    false
}

fn version(op: u16) -> VersionId {
    VersionId::OtherEntry {
        hash: Hash32([3; 32]),
        op,
    }
}

const FIRST: EntryRef = EntryRef {
    device: DeviceId([3; 32]),
    incarnation: 7,
    seq: 1,
};

fn body(deps: Vec<LogHead>, op: Op) -> Vec<u8> {
    encode_body(&EntryBody {
        deps,
        wall_time_ms: 0,
        ops: vec![op],
    })
}

/// Whether an entry is read once its ciphertext makes up for the changes of its length.
fn is_read(bytes: &[u8]) -> bool {
    decode_raw(&fitted(bytes)).is_ok()
}

fn entry() -> Vec<u8> {
    let header = EntryHeader {
        suite: 1,
        folder: FolderId([1; 16]),
        entry: FIRST,
        prev_hash: Hash32([0; 32]),
        epoch: EpochId {
            number: 1,
            hash: Hash32([4; 32]),
        },
    };
    encode_raw(&RawEntry {
        header_bytes: encode_header(&header),
        nonce: [5; 24],
        ciphertext: vec![6; 16],
        ed25519: [7; 64],
        mldsa65: [8; 3309],
    })
}

#[test]
fn a_list_inside_two_messages_grows() {
    let body = body(
        vec![],
        Op::Delete {
            node: NodeId([1; 16]),
            base: vec![version(1), version(2)],
        },
    );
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
    assert!(reaches(&entry(), is_read, |bytes| decode_raw(&fitted(
        bytes
    ))
    .is_ok_and(|(_, header)| header.suite >= 16384),));
}

/// The incarnation is the only number of the format that always takes eight bytes.
#[test]
fn a_number_of_fixed_length_changes() {
    assert!(reaches(&entry(), is_read, |bytes| {
        decode_raw(&fitted(bytes)).is_ok_and(|(_, header)| header.entry.incarnation > u64::MAX / 2)
    },));
    let head = LogHead {
        entry: FIRST,
        hash: Hash32([4; 32]),
    };
    let ack = Op::Ack {
        group: Hash32([5; 32]),
    };
    let mut body = body(vec![head], ack);
    // The last number of an item changes in its copy, so the incarnation goes behind `seq`.
    let incarnation = [&[0x11][..], &7_u64.to_le_bytes()].concat();
    let seq = [0x18, 1];
    let usual = [&incarnation[..], &seq].concat();
    let place = body.windows(usual.len()).position(|part| part == usual);
    let place = place.expect("the entry in deps");
    body[place..][..usual.len()].copy_from_slice(&[&seq[..], &incarnation].concat());
    assert!(decode_body(&body).is_ok());
    // One step has to do it. With several, the copy could get another hash first, and then its
    // incarnation could change like any other field.
    assert!((0..200_000).any(|seed| {
        let deps = decode_body(&mutated(&body, seed)).map_or(vec![], |body| body.deps);
        deps.len() == 2 && deps[0].entry.incarnation != deps[1].entry.incarnation
    }));
}

/// The hash tells the entries in `deps` apart, so a copy with another number is refused.
#[test]
fn a_log_gets_a_second_branch() {
    let head = LogHead {
        entry: FIRST,
        hash: Hash32([4; 32]),
    };
    let ack = Op::Ack {
        group: Hash32([5; 32]),
    };
    assert!(reaches(
        &body(vec![head], ack),
        |bytes| decode_body(bytes).is_ok(),
        |bytes| {
            let deps = decode_body(bytes).map_or(vec![], |body| body.deps);
            let of_one_log = |dep: &&LogHead| dep.entry.log() == FIRST.log();
            deps.iter().filter(of_one_log).count() >= 2
        },
    ));
}

/// The length of a segment is a multiple of a row, and the size of the file has to fit
/// the number of rows.
#[test]
fn a_segment_changes_its_length() {
    let segment = |id, rows: u32| ChunkRef {
        id: Hash32([id; 32]),
        len: rows * 36,
    };
    let put = Op::Put {
        node: NodeId([1; 16]),
        base: vec![],
        manifest: Manifest::Segmented {
            segments: vec![segment(1, 1024), segment(2, 100), segment(3, 5)],
            size: 1 << 20,
        },
        mtime: Mtime { secs: 0, nanos: 0 },
        exec: false,
    };
    let segments = |bytes: &[u8]| {
        let op = decode_body(bytes).ok()?.ops.into_iter().next()?;
        match op {
            Op::Put {
                manifest: Manifest::Segmented { segments, .. },
                ..
            } => Some(segments),
            _ => None,
        }
    };
    assert!(reaches(
        &body(vec![], put),
        |bytes| decode_body(bytes).is_ok(),
        |bytes| {
            let lens = segments(bytes).unwrap_or_default();
            lens.iter().any(|segment| segment.len == 64 * 36)
        },
    ));
}

/// The fields of a body can be in any order, so only a long number gives this error.
#[test]
fn a_number_takes_more_bytes_than_needed() {
    let delete = Op::Delete {
        node: NodeId([1; 16]),
        base: vec![version(1)],
    };
    assert!(reaches(
        &body(vec![], delete),
        |bytes| decode_body(bytes).is_ok(),
        |bytes| decode_body(bytes) == Err(WireError::NotCanonical),
    ));
}

#[test]
fn an_entry_gets_a_second_spelling() {
    assert!(reaches(&entry(), is_read, |bytes| decode_raw(&fitted(
        bytes
    )) == Err(
        WireError::NotCanonical
    ),));
}
