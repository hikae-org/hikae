//! Manifests and content IDs.
//!
//! The encodings below are part of the data format. They do not use protobuf,
//! which does not promise that equal messages have equal bytes.
//!
//! # Rows
//!
//! A row stands for one chunk and takes 36 bytes: the 32 bytes of its ID, then
//! its length as a little-endian `u32`.
//!
//! # Segments
//!
//! The number of rows alone decides the form of a manifest: up to 1024 rows are
//! stored inline, more are split into segments. A segment ends after the first
//! row that is at least the 64th of the segment and has an ID that starts with a
//! zero byte, or else after its 1024th row. The last segment ends with the rows
//! and can be shorter. So an edit usually changes only the segments around it.
//!
//! Without the lower limit, a chunk with such an ID that repeats through a file,
//! as in a large disk image full of zeros, would give a segment for every row, and
//! the list of segments would not fit in a log entry.
//!
//! The bytes of a segment are its rows one after another. A segment is stored
//! and sent like any other chunk: its ID is the chunk ID of these bytes, and its
//! length is counted in bytes. The manifest also tells the size of the file, which is
//! the sum of the lengths in all rows.
//!
//! `wire` refuses a list of segments with lengths that this rule never gives.
//!
//! # Root
//!
//! The content ID is computed from the root:
//!
//! - for an inline manifest, a zero byte and the rows of the file;
//! - for a segmented one, a byte 1, the size of the file as a little-endian `u64` and
//!   the rows of its segments.
//!
//! Rows have a fixed size, so no two manifests have the same root. The root of an empty
//! file is a single zero byte.
//!
//! The segments already fix the size, but nobody can compare the two before they are
//! loaded. Until then, a manifest with a wrong size has to have another content ID, or it
//! would pass for the right one.

use crypto::ChunkIdKey;
use wire::Hash32;
use wire::limits::{MAX_SEGMENT_ROWS, MIN_SEGMENT_ROWS, SEGMENT_ROW_BYTES};
use wire::ops::{ChunkRef, Manifest};

use crate::INLINE_MANIFEST_ROWS;

const INLINE: u8 = 0;
const SEGMENTED: u8 = 1;

/// Returns the manifest and the contents of its segments, in the same order.
/// Equal segments are repeated. An inline manifest has none.
pub fn build_manifest(chunks: Vec<ChunkRef>, key: &ChunkIdKey) -> (Manifest, Vec<Vec<u8>>) {
    if chunks.len() <= INLINE_MANIFEST_ROWS {
        return (Manifest::Inline(chunks), Vec::new());
    }
    let size = chunks.iter().map(|chunk| u64::from(chunk.len)).sum();
    let mut segments = Vec::new();
    let mut rest = &chunks[..];
    while !rest.is_empty() {
        let (segment, after) = rest.split_at(first_segment_rows(rest));
        segments.push(encode(segment));
        rest = after;
    }
    let refs = segments
        .iter()
        .map(|bytes| ChunkRef {
            id: crypto::chunk_id(key, bytes),
            len: bytes.len() as u32, // at most MAX_SEGMENT_ROWS * SEGMENT_ROW_BYTES
        })
        .collect();
    let manifest = Manifest::Segmented {
        segments: refs,
        size,
    };
    (manifest, segments)
}

fn first_segment_rows(rows: &[ChunkRef]) -> usize {
    let longest = rows.len().min(MAX_SEGMENT_ROWS);
    (MIN_SEGMENT_ROWS..longest)
        .find(|&count| rows[count - 1].id.0[0] == 0)
        .unwrap_or(longest)
}

/// Hashes the manifest as it is. For a manifest from another device this does
/// not prove that [`build_manifest`] would give the same one: the segments have
/// to be loaded to know that.
pub fn content_id(m: &Manifest, key: &ChunkIdKey) -> Hash32 {
    let root = match m {
        Manifest::Inline(chunks) => [&[INLINE], &encode(chunks)[..]].concat(),
        Manifest::Segmented { segments, size } => {
            [&[SEGMENTED], &size.to_le_bytes()[..], &encode(segments)].concat()
        }
    };
    crypto::content_id(key, &root)
}

fn encode(rows: &[ChunkRef]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(rows.len() * SEGMENT_ROW_BYTES);
    for row in rows {
        bytes.extend_from_slice(&row.id.0);
        bytes.extend_from_slice(&row.len.to_le_bytes());
    }
    bytes
}
