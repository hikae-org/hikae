//! The accepted inputs that take the most memory, within the limit. The fuzzer
//! seldom builds inputs this long and regular on its own.
//!
//! `cargo test --test memory -- --nocapture` prints what they take.

use hikae_fuzz::{check_decode_body, check_decode_raw};
use wire::{
    ChunkRef, DeviceId, EntryBody, EntryHeader, EntryRef, EpochId, FolderId, Hash32,
    MAX_BODY_BYTES, MAX_ENTRY_BYTES, MAX_OPS_PER_ENTRY, NodeId, Op, RawEntry, VersionId,
    encode_body, encode_header, encode_raw,
};

fn log(i: u32) -> EntryRef {
    let mut device = [0; 32];
    device[..4].copy_from_slice(&i.to_be_bytes());
    EntryRef {
        device: DeviceId(device),
        incarnation: 0,
        seq: 1,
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

fn body(deps: Vec<EntryRef>, ops: Vec<Op>) -> EntryBody {
    EntryBody {
        lamport: 0,
        deps,
        wall_time_ms: 0,
        ops,
    }
}

#[test]
fn longest_lists_stay_within_the_limit() {
    let deps = |n| body((0..n).map(log).collect(), vec![]);
    let acked = |n| {
        let heads = (0..n).map(log).collect();
        body(vec![], vec![Op::Ack { heads }])
    };
    let packed = |n| {
        let chunk = ChunkRef {
            id: Hash32([1; 32]),
            len: 1,
        };
        body(
            vec![],
            vec![Op::PackAdded {
                storage_node: DeviceId([2; 32]),
                pack_id: Hash32([3; 32]),
                chunks: vec![chunk; n as usize],
            }],
        )
    };
    let deleted = |n| {
        let base = (0..n)
            .map(|i| VersionId {
                entry: log(i),
                op: 0,
            })
            .collect();
        let node = NodeId([4; 16]);
        body(vec![], vec![Op::Delete { node, base }])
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

    for (name, bytes) in [
        ("deps", longest(deps)),
        ("heads", longest(acked)),
        ("chunks", longest(packed)),
        ("base", longest(deleted)),
        ("operations", encode_body(&retired)),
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
        entry: log(1),
        prev_hash: Hash32([0; 32]),
        epoch: EpochId {
            number: 0,
            hash: Hash32([2; 32]),
        },
    });
    let entry = |len| {
        encode_raw(&RawEntry {
            header_bytes: header.clone(),
            nonce: [3; 24],
            ciphertext: vec![4; len],
        })
    };
    let spare = entry(100_000).len() - 100_000;
    let bytes = entry(MAX_ENTRY_BYTES - spare);
    assert_eq!(bytes.len(), MAX_ENTRY_BYTES);
    assert!(check_decode_raw(&bytes));
}
