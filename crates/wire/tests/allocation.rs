//! Memory use on hostile input. This file holds a single test, because the
//! counters are shared by the whole process.

use std::alloc::System;

use hikae_wire::limits::{
    MAX_AGAINST_PER_ENTRY, MAX_INLINE_MANIFEST_ROWS, MIN_SEGMENT_ROWS, SEGMENT_ROW_BYTES,
};
use hikae_wire::*;
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// Returns the result and the bytes it took to compute it.
fn measure<T>(run: impl Fn() -> T) -> (T, usize) {
    // The test harness may allocate in another thread, so the smallest value counts.
    (0..5)
        .map(|_| {
            let region = Region::new(ALLOCATOR);
            let result = run();
            (result, region.change().bytes_allocated)
        })
        .min_by_key(|(_, bytes)| *bytes)
        .unwrap()
}

fn body(ops: Vec<Op>) -> Vec<u8> {
    encode_body(&EntryBody {
        deps: vec![],
        wall_time_ms: 0,
        ops,
    })
}

fn put(manifest: Manifest) -> Op {
    Op::Put {
        node: NodeId([1; 16]),
        base: vec![],
        manifest,
        mtime: Mtime { secs: 0, nanos: 0 },
        exec: false,
    }
}

fn rows(count: usize) -> Vec<ChunkRef> {
    let row = ChunkRef {
        id: Hash32([3; 32]),
        len: 1,
    };
    vec![row; count]
}

fn create(name_len: usize) -> Op {
    Op::Create {
        node: NodeId([1; 16]),
        parent: NodeId([2; 16]),
        name: "n".repeat(name_len),
    }
}

/// An entry with a valid header and a total size of exactly `size` bytes.
fn entry_of_size(size: usize) -> Vec<u8> {
    let header = EntryHeader {
        suite: 1,
        folder: FolderId([1; 16]),
        entry: EntryRef {
            device: DeviceId([2; 32]),
            incarnation: 1,
            seq: 1,
        },
        prev_hash: Hash32([0; 32]),
        epoch: EpochId {
            number: 1,
            hash: Hash32([4; 32]),
        },
    };
    let mut raw = RawEntry {
        header_bytes: encode_header(&header),
        nonce: [5; 24],
        ciphertext: vec![6; size - 4000],
        ed25519: [7; 64],
        mldsa65: [8; 3309],
    };
    let missing = size - encode_raw(&raw).len();
    raw.ciphertext.resize(size - 4000 + missing, 6);
    let bytes = encode_raw(&raw);
    assert_eq!(bytes.len(), size);
    bytes
}

/// The longest header the format allows.
fn longest_header() -> Vec<u8> {
    encode_header(&EntryHeader {
        suite: u16::MAX,
        folder: FolderId([0xff; 16]),
        entry: EntryRef {
            device: DeviceId([0xff; 32]),
            incarnation: u64::MAX,
            seq: u64::MAX,
        },
        prev_hash: Hash32([0xff; 32]),
        epoch: EpochId {
            number: u32::MAX,
            hash: Hash32([0xff; 32]),
        },
    })
}

/// A valid body of exactly `size` bytes.
fn body_of_size(size: usize) -> Vec<u8> {
    let name_len = 450;
    let empty = body(vec![]).len();
    let one_op = body(vec![create(name_len)]).len() - empty;
    let mut ops = vec![create(name_len); (size - empty) / one_op];
    let missing = size - body(ops.clone()).len();
    *ops.last_mut().unwrap() = create(name_len + missing);
    let bytes = body(ops);
    assert_eq!(bytes.len(), size);
    bytes
}

fn assert_rejected_for_free(bytes: &[u8], expected: WireError) {
    let (result, allocated) = measure(|| decode_body(bytes));
    assert_eq!(result, Err(expected));
    assert_eq!(allocated, 0, "allocated before returning {expected:?}");
}

#[test]
fn limits_checked_before_allocation() {
    let over = |what, max| WireError::OverLimit { what, max };

    let largest = entry_of_size(MAX_ENTRY_BYTES);
    assert!(decode_raw(&largest).is_ok());
    let too_large = entry_of_size(MAX_ENTRY_BYTES + 1);
    let (result, allocated) = measure(|| decode_raw(&too_large));
    assert_eq!(result, Err(WireError::EntrySize));
    assert_eq!(allocated, 0);

    let body_limit = over("body", MAX_BODY_BYTES);
    assert_rejected_for_free(&body_of_size(MAX_BODY_BYTES + 1), body_limit);
    let largest_body = body_of_size(MAX_BODY_BYTES);
    assert!(decode_body(&largest_body).is_ok());
    let padding_marker = [0x80];
    let tag = [0; 16];
    // What is left for the zeros of the padding.
    let zeros = [0; 514];
    let sealed = RawEntry {
        header_bytes: longest_header(),
        nonce: [0xff; 24],
        ciphertext: [&largest_body[..], &padding_marker, &zeros, &tag].concat(),
        ed25519: [0xff; 64],
        mldsa65: [0xff; 3309],
    };
    let sealed = encode_raw(&sealed);
    assert_eq!(sealed.len(), MAX_ENTRY_BYTES);
    assert!(decode_raw(&sealed).is_ok());

    let delete = Op::Delete {
        node: NodeId([1; 16]),
        base: vec![],
    };
    assert!(decode_body(&body(vec![delete.clone(); MAX_OPS_PER_ENTRY])).is_ok());
    let too_many_ops = over("ops", MAX_OPS_PER_ENTRY);
    assert_rejected_for_free(&body(vec![delete; MAX_OPS_PER_ENTRY + 1]), too_many_ops);
    // The smallest encoding of an operation is two bytes, so one body could hold 129024 of them.
    assert_rejected_for_free(&[0x22, 0].repeat(MAX_BODY_BYTES / 2), too_many_ops);

    let longest = put(Manifest::Inline(rows(MAX_INLINE_MANIFEST_ROWS)));
    assert!(decode_body(&body(vec![longest])).is_ok());
    let too_long = put(Manifest::Inline(rows(MAX_INLINE_MANIFEST_ROWS + 1)));
    assert_rejected_for_free(
        &body(vec![too_long]),
        over("manifest rows", MAX_INLINE_MANIFEST_ROWS),
    );
    // The limit is for rows inside the operation. There can be more segments.
    let segment = ChunkRef {
        id: Hash32([3; 32]),
        len: (MIN_SEGMENT_ROWS * SEGMENT_ROW_BYTES) as u32,
    };
    let segments = vec![segment; MAX_INLINE_MANIFEST_ROWS + 1];
    let segmented = put(Manifest::Segmented {
        size: (segments.len() * MIN_SEGMENT_ROWS) as u64,
        segments,
    });
    assert!(decode_body(&body(vec![segmented])).is_ok());

    assert!(decode_body(&body(vec![create(MAX_NAME_BYTES)])).is_ok());
    assert_rejected_for_free(
        &body(vec![create(MAX_NAME_BYTES + 1)]),
        over("name", MAX_NAME_BYTES),
    );

    // Declared lengths of `deps` and `ops` that the input does not contain.
    for field in [0x12, 0x22] {
        for length in [&[0x7f][..], &[0xff, 0xff, 0xff, 0xff, 0x0f]] {
            assert_rejected_for_free(&[&[field], length].concat(), WireError::Malformed);
        }
    }

    // Lists without a count limit are held down by the size of the body.
    let dep = |index: u32| {
        let mut hash = [2; 32];
        hash[..4].copy_from_slice(&index.to_le_bytes());
        LogHead {
            entry: EntryRef {
                device: DeviceId([1; 32]),
                incarnation: 1,
                seq: 1,
            },
            hash: Hash32(hash),
        }
    };
    let restate = |rows| Op::Restate {
        last: dep(1),
        count: 1,
        against: vec![dep(2); rows],
    };
    assert!(decode_body(&body(vec![restate(MAX_AGAINST_PER_ENTRY)])).is_ok());
    let too_many_rows = over("against", MAX_AGAINST_PER_ENTRY);
    assert_rejected_for_free(
        &body(vec![restate(MAX_AGAINST_PER_ENTRY + 1)]),
        too_many_rows,
    );

    let mut full = EntryBody {
        deps: vec![dep(0)],
        wall_time_ms: 0,
        ops: vec![],
    };
    let count = MAX_BODY_BYTES / encode_body(&full).len();
    full.deps = (0..count as u32).map(dep).collect();
    let bytes = encode_body(&full);
    let (result, allocated) = measure(|| decode_body(&bytes));
    assert_eq!(result, Ok(full.clone()));
    assert!(allocated < 2 * bytes.len(), "allocated {allocated}");

    *full.deps.last_mut().unwrap() = dep(0);
    let bytes = encode_body(&full);
    let (result, allocated) = measure(|| decode_body(&bytes));
    assert_eq!(result, Err(WireError::DuplicateItem("deps")));
    assert!(allocated < 2 * bytes.len(), "allocated {allocated}");

    assert_rejected_for_free(
        &[0x12, 0].repeat(MAX_BODY_BYTES / 2),
        WireError::MissingField("entry"),
    );
}
