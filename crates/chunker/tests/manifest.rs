//! Manifests, their segments and content IDs.

mod common;

use std::collections::BTreeSet;

use common::{Random, key};
use hikae_chunker::*;
use wire::{EntryBody, Hash32, MAX_BODY_BYTES, Mtime, NodeId, Op, decode_body, encode_body};

const ROW_BYTES: usize = 36;

/// A row whose ID starts with `first`.
fn row(first: u8, len: u32) -> ChunkRef {
    let mut id = [0x5a; 32];
    id[0] = first;
    ChunkRef {
        id: Hash32(id),
        len,
    }
}

fn random_rows(seed: u64, count: usize) -> Vec<ChunkRef> {
    let mut random = Random(seed);
    (0..count).map(|_| random.row()).collect()
}

/// Reads the rows back by the description of the format.
fn parse(segment: &[u8]) -> Vec<ChunkRef> {
    let (rows, rest) = segment.as_chunks::<ROW_BYTES>();
    assert!(rest.is_empty());
    rows.iter()
        .map(|row| ChunkRef {
            id: Hash32(row[..32].try_into().unwrap()),
            len: u32::from_le_bytes(row[32..].try_into().unwrap()),
        })
        .collect()
}

/// An entry with a file, to see whether readers accept the manifest.
fn put(manifest: Manifest) -> EntryBody {
    EntryBody {
        deps: vec![],
        wall_time_ms: i64::MAX,
        ops: vec![Op::Put {
            node: NodeId([1; 16]),
            base: vec![],
            manifest,
            mtime: Mtime {
                secs: i64::MAX,
                nanos: 999_999_999,
            },
            exec: true,
        }],
    }
}

/// Builds a segmented manifest, checks it and returns the rows per segment.
fn segment_rows(rows: &[ChunkRef]) -> Vec<usize> {
    let (manifest, segments) = build_manifest(rows.to_vec(), &key(1));
    let encoded = encode_body(&put(manifest.clone()));
    assert_eq!(decode_body(&encoded), Ok(put(manifest.clone())));
    let Manifest::Segmented {
        segments: refs,
        size,
    } = manifest
    else {
        panic!("{} rows are not segmented", rows.len());
    };
    let bytes: u64 = rows.iter().map(|row| u64::from(row.len)).sum();
    assert_eq!(size, bytes);
    assert_eq!(refs.len(), segments.len());
    for (segment, bytes) in refs.iter().zip(&segments) {
        assert_eq!(segment.id, crypto::chunk_id(&key(1), bytes));
        assert_eq!(segment.len as usize, bytes.len());
    }
    assert_eq!(parse(&segments.concat()), rows);
    segments.iter().map(|s| s.len() / ROW_BYTES).collect()
}

#[test]
fn manifest_splits_after_1024() {
    // IDs that start with zero must not matter to a short manifest.
    for first in [0, 1] {
        for count in [0, 1, 1023, 1024] {
            let rows = vec![row(first, 7); count];
            assert_eq!(
                build_manifest(rows.clone(), &key(1)),
                (Manifest::Inline(rows), vec![])
            );
        }
    }
    assert_eq!(segment_rows(&vec![row(1, 7); 1025]), [1024, 1]);
}

/// The segments of `count` rows whose IDs start with zero only at `zeros`.
fn with_zeros(count: usize, zeros: &[usize]) -> Vec<usize> {
    let mut rows = vec![row(1, 7); count];
    for &position in zeros {
        rows[position] = row(0, 7);
    }
    segment_rows(&rows)
}

#[test]
fn segments_end_after_a_zero_byte_or_1024_rows() {
    assert_eq!(with_zeros(2048, &[]), [1024, 1024]);
    assert_eq!(with_zeros(2049, &[]), [1024, 1024, 1]);
    // The row with the zero byte is the last one of its segment.
    assert_eq!(with_zeros(1025, &[99, 199]), [100, 100, 825]);
    // The 1024 rows are counted from the previous boundary.
    assert_eq!(with_zeros(2000, &[99]), [100, 1024, 876]);
    // Around the limit of 1024 rows. No segment is ever empty.
    assert_eq!(with_zeros(2048, &[1022]), [1023, 1024, 1]);
    assert_eq!(with_zeros(2048, &[1023, 2047]), [1024, 1024]);
    assert_eq!(with_zeros(2048, &[1024]), [1024, 1024]);
    assert_eq!(with_zeros(1025, &[1024]), [1024, 1]);

    // Only the first byte counts, and it has to be zero as a whole.
    let mut other = row(0x80, 7);
    other.id.0[1..].fill(0);
    assert_eq!(segment_rows(&vec![other; 1025]), [1024, 1]);
}

#[test]
fn segments_have_at_least_64_rows() {
    // The zero byte is in row 63, 64 or 65, counted from one.
    assert_eq!(with_zeros(1100, &[62]), [1024, 76]);
    assert_eq!(with_zeros(1100, &[63]), [64, 1024, 12]);
    assert_eq!(with_zeros(1100, &[64]), [65, 1024, 11]);
    // A row that comes too early is passed over, not remembered.
    assert_eq!(with_zeros(1100, &[0, 62, 70]), [71, 1024, 5]);
    // The 64 rows are counted from the previous boundary as well.
    assert_eq!(with_zeros(1200, &[63, 126]), [64, 1024, 112]);
    assert_eq!(with_zeros(1200, &[63, 127]), [64, 64, 1024, 48]);
    // Only the last segment can be shorter.
    assert_eq!(with_zeros(1025, &[1023, 1024]), [1024, 1]);

    let mut expected = vec![64; 17];
    expected.push(12);
    assert_eq!(segment_rows(&vec![row(0, 7); 1100]), expected);
}

/// Without the lower limit on rows, every row here would be a segment.
#[test]
fn manifest_of_a_repeated_chunk_fits_in_an_entry() {
    let rows = vec![row(0, MAX_CHUNK as u32); (1 << 40) / MAX_CHUNK];
    let bytes: u64 = rows.iter().map(|row| u64::from(row.len)).sum();
    assert_eq!(bytes, 1 << 40);
    let (manifest, segments) = build_manifest(rows, &key(1));
    assert_eq!(segments.len(), 4096);
    let body = put(manifest);
    let encoded = encode_body(&body);
    assert!(encoded.len() <= MAX_BODY_BYTES, "{}", encoded.len());
    assert_eq!(decode_body(&encoded), Ok(body));
}

#[test]
fn edit_changes_few_segments() {
    let before = random_rows(21, 20_000);
    let ids = |rows: Vec<ChunkRef>| {
        let (manifest, _) = build_manifest(rows, &key(1));
        let Manifest::Segmented { segments, .. } = manifest else {
            panic!("not segmented");
        };
        BTreeSet::from_iter(segments.iter().map(|segment| segment.id.0))
    };
    let old = ids(before.clone());
    for position in [0, 7_000, 19_999] {
        let mut changed = before.clone();
        changed[position].id.0[31] ^= 1;
        let mut inserted = before.clone();
        inserted.insert(position, row(9, 9));
        let mut removed = before.clone();
        removed.remove(position);
        for after in [changed, inserted, removed] {
            let count = ids(after).difference(&old).count();
            assert!((1..=2).contains(&count), "{count} at {position}");
        }
    }

    // Equal rows have no landmarks, yet all full segments stay equal.
    let mut repeated = vec![row(0, 7); 20_000];
    let old = ids(repeated.clone());
    repeated.insert(0, row(9, 9));
    assert!(ids(repeated).difference(&old).count() <= 2);
}

/// The hashed bytes are written out by hand.
#[test]
fn content_id_hashes_the_root() {
    let id = |manifest| content_id(&manifest, &key(1));
    let hash = |root: &[u8]| crypto::content_id(&key(1), root);
    let rows = vec![row(0xab, 0x0001_0203), row(0, 4 * 1024 * 1024)];
    let encoded = [
        &[0xab][..],
        &[0x5a; 31],
        &[0x03, 0x02, 0x01, 0x00],
        &[0x00],
        &[0x5a; 31],
        &[0x00, 0x00, 0x40, 0x00],
    ]
    .concat();

    assert_eq!(id(Manifest::Inline(vec![])), hash(&[0]));
    let segmented = |segments, size| Manifest::Segmented { segments, size };
    let size = 0x0102_0304_0506_0708;
    let size_bytes = [8, 7, 6, 5, 4, 3, 2, 1];
    assert_eq!(
        id(segmented(vec![], size)),
        hash(&[&[1], &size_bytes[..]].concat())
    );
    assert_eq!(
        id(Manifest::Inline(rows.clone())),
        hash(&[&[0], &encoded[..]].concat())
    );
    assert_eq!(
        id(segmented(rows, size)),
        hash(&[&[1], &size_bytes[..], &encoded[..]].concat())
    );
}

#[test]
fn every_part_of_a_manifest_changes_the_content_id() {
    let rows = random_rows(22, 3);
    let mut ids = BTreeSet::new();
    let mut add = |manifest: Manifest| {
        assert!(ids.insert(content_id(&manifest, &key(1)).0), "{manifest:?}");
        assert!(ids.insert(content_id(&manifest, &key(2)).0), "{manifest:?}");
    };
    add(Manifest::Inline(rows.clone()));
    // Otherwise a wrong size would go unnoticed: contents with equal IDs are the same.
    for bit in 0..64 {
        add(Manifest::Segmented {
            segments: rows.clone(),
            size: 1 << bit,
        });
    }
    add(Manifest::Inline(rows[..2].to_vec()));
    add(Manifest::Inline(vec![rows[1], rows[0], rows[2]]));
    for index in 0..3 {
        let mut other = rows.clone();
        other[index].id.0[31] ^= 1;
        add(Manifest::Inline(other));
        for bit in 0..32 {
            let mut other = rows.clone();
            other[index].len ^= 1 << bit;
            add(Manifest::Inline(other));
        }
    }
}
