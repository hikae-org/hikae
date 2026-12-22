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
//! stored inline, more are split into segments. A segment ends after a row whose
//! ID starts with a zero byte, or after its 1024th row, so an edit changes only
//! the segments around it.
//!
//! The bytes of a segment are its rows one after another. A segment is stored
//! and sent like any other chunk: its ID is the chunk ID of these bytes, and its
//! length is counted in bytes.
//!
//! # Root
//!
//! The content ID is computed from the root: one byte for the form, 0 for inline
//! and 1 for segmented, followed by the rows of the file or by the rows of its
//! segments. Rows have a fixed size, so no two manifests have the same root. The
//! root of an empty file is a single zero byte.

use crypto::ChunkIdKey;
use wire::Hash32;
use wire::ops::{ChunkRef, Manifest};

use crate::INLINE_MANIFEST_ROWS;

const ROW_BYTES: usize = 36;
const SEGMENT_ROWS: usize = 1024;
const INLINE: u8 = 0;
const SEGMENTED: u8 = 1;

/// Returns the manifest and the contents of its segments, in the same order.
/// Equal segments are repeated. An inline manifest has none.
pub fn build_manifest(chunks: Vec<ChunkRef>, key: &ChunkIdKey) -> (Manifest, Vec<Vec<u8>>) {
    if chunks.len() <= INLINE_MANIFEST_ROWS {
        return (Manifest::Inline(chunks), Vec::new());
    }
    let segments: Vec<Vec<u8>> = chunks
        .split_inclusive(|row| row.id.0[0] == 0)
        .flat_map(|run| run.chunks(SEGMENT_ROWS))
        .map(encode)
        .collect();
    let refs = segments
        .iter()
        .map(|bytes| ChunkRef {
            id: crypto::chunk_id(key, bytes),
            len: bytes.len() as u32, // at most SEGMENT_ROWS * ROW_BYTES
        })
        .collect();
    (Manifest::Segmented(refs), segments)
}

/// Hashes the manifest as it is. For a manifest from another device this does
/// not prove that [`build_manifest`] would give the same one: the segments have
/// to be loaded to know that.
pub fn content_id(m: &Manifest, key: &ChunkIdKey) -> Hash32 {
    let (form, rows) = match m {
        Manifest::Inline(chunks) => (INLINE, chunks),
        Manifest::Segmented(segments) => (SEGMENTED, segments),
    };
    crypto::content_id(key, &[&[form], &encode(rows)[..]].concat())
}

fn encode(rows: &[ChunkRef]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(rows.len() * ROW_BYTES);
    for row in rows {
        bytes.extend_from_slice(&row.id.0);
        bytes.extend_from_slice(&row.len.to_le_bytes());
    }
    bytes
}
