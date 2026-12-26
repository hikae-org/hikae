//! The accepted inputs that take the most memory, within the limit. The fuzzer
//! seldom builds inputs this long and regular on its own.
//!
//! `cargo test --test memory -- --nocapture` prints what they take.

use hikae_fuzz::{check_decode_body, check_decode_raw};
use wire::{
    ChunkRef, DeviceId, EntryBody, EntryHeader, EntryRef, EpochId, FolderId, Hash32, LogHead,
    MAX_BODY_BYTES, MAX_ENTRY_BYTES, MAX_OPS_PER_ENTRY, NodeId, Op, RawEntry, VersionId,
    encode_body, encode_header, encode_raw,
};

/// Different bytes for every number.
fn id(i: u32) -> [u8; 32] {
    let mut id = [7; 32];
    id[..4].copy_from_slice(&i.to_be_bytes());
    id
}

fn first(i: u32) -> EntryRef {
    EntryRef {
        device: DeviceId(id(i)),
        incarnation: 1,
        seq: 1,
    }
}

fn head(i: u32) -> LogHead {
    LogHead {
        entry: first(i),
        hash: Hash32(id(i)),
    }
}

fn version(i: u32) -> VersionId {
    VersionId::OtherEntry {
        hash: Hash32(id(i)),
        op: 0,
    }
}

/// The body with the most items that `make` can build and the format accepts.
fn longest(make: impl Fn(u32) -> EntryBody) -> Vec<u8> {
    let (mut low, mut high) = (0, MAX_BODY_BYTES as u32);
    while low < high {
        let middle = (low + high).div_ceil(2);
        if encode_body(&make(middle)).len() <= MAX_BODY_BYTES {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    encode_body(&make(low))
}

fn body(deps: Vec<LogHead>, ops: Vec<Op>) -> EntryBody {
    EntryBody {
        deps,
        wall_time_ms: 0,
        ops,
    }
}

#[test]
fn longest_lists_stay_within_the_limit() {
    let deps = |n| body((0..n).map(head).collect(), vec![]);
    let packed = |n| {
        let chunk = |i| ChunkRef {
            id: Hash32(id(i)),
            len: 1,
        };
        body(
            vec![],
            vec![Op::PackAdded {
                storage_node: DeviceId([2; 32]),
                pack_id: Hash32([3; 32]),
                chunks: (0..n).map(chunk).collect(),
            }],
        )
    };
    let node = NodeId([1; 16]);
    let deleted = |n| {
        let base = (0..n).map(version).collect();
        body(vec![], vec![Op::Delete { node, base }])
    };
    let unpinned = |n: u32| {
        let pins = (0..n.max(1)).map(version).collect();
        body(vec![], vec![Op::Unpin { node, pins }])
    };
    let retired = body(
        vec![],
        vec![
            Op::PackRetired {
                storage_node: DeviceId([2; 32]),
                pack_id: Hash32([3; 32]),
            };
            MAX_OPS_PER_ENTRY
        ],
    );

    let settle = Op::Settle { entry: head(1) };
    let settled = body(vec![], vec![settle; MAX_OPS_PER_ENTRY]);
    let restate = |count, rows| Op::Restate {
        last: head(1),
        count,
        against: (0..rows).map(head).collect(),
    };
    let restated = body(vec![], vec![restate(10, 1); MAX_OPS_PER_ENTRY]);
    let against = body(vec![], vec![restate(10_000, 1000)]);

    for (name, bytes) in [
        ("deps", longest(deps)),
        ("chunks", longest(packed)),
        ("base", longest(deleted)),
        ("pins", longest(unpinned)),
        ("operations", encode_body(&retired)),
        ("settled", encode_body(&settled)),
        ("restated", encode_body(&restated)),
        ("against", encode_body(&against)),
    ] {
        eprintln!("{name}: {} bytes", bytes.len());
        assert!(check_decode_body(&bytes), "{name}");
    }
}

#[test]
fn longest_entry_stays_within_the_limit() {
    let header = encode_header(&EntryHeader {
        suite: 1,
        folder: FolderId([1; 16]),
        entry: first(1),
        prev_hash: Hash32([0; 32]),
        epoch: EpochId {
            number: 1,
            hash: Hash32([2; 32]),
        },
    });
    let entry = |len| {
        encode_raw(&RawEntry {
            header_bytes: header.clone(),
            nonce: [3; 24],
            ciphertext: vec![4; len],
            ed25519: [5; 64],
            mldsa65: [6; 3309],
        })
    };
    let spare = entry(100_000).len() - 100_000;
    let bytes = entry(MAX_ENTRY_BYTES - spare);
    assert_eq!(bytes.len(), MAX_ENTRY_BYTES);
    assert!(check_decode_raw(&bytes));
}
