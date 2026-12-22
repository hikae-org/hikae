//! Content-defined chunking and manifests.
//!
//! Every device must cut the same bytes in the same places, or unchanged files
//! would look changed. So the sizes, the cutting rule and the encodings in the
//! `manifest` module are part of the data format, together with the tables of
//! the pinned `fastcdc` version. `testdata/vectors/chunks-v1.json` freezes all
//! of them.
//!
//! # Cutting rule
//!
//! A chunk starts where the previous one ended. If at most [`MIN_CHUNK`] bytes
//! are left, they are the last chunk. Otherwise the window is the next
//! [`MAX_CHUNK`] bytes or whatever is left, and `h` starts at zero. For each
//! byte `b` of the window from offset [`MIN_CHUNK`] on, `h = (h << 1) + gear[b]`
//! modulo 2^64. The chunk ends *before* the first byte where `h & mask` is zero.
//! The mask is the strict one at offsets below [`AVG_CHUNK`] and the loose one
//! after. Without such a byte the chunk is the whole window.
//!
//! The last byte of a window with an odd length is never tested. This comes from
//! `fastcdc`, which takes bytes in pairs.
//!
//! The table and the masks are those of FastCDC 2020 with normalization level 1
//! and no seed. A secret seed would not hide the contents: such seeds can be
//! recovered from chunk lengths.

mod manifest;

use std::io::{self, Read};

use crypto::ChunkIdKey;
use fastcdc::v2020::{self, Normalization};
pub use wire::ops::{ChunkRef, Manifest};

pub use manifest::{build_manifest, content_id};

/// Only the last chunk of a file can be shorter.
pub const MIN_CHUNK: usize = 256 * 1024;
/// Where the cutting rule becomes looser. Real averages are somewhat larger.
pub const AVG_CHUNK: usize = 1024 * 1024;
pub const MAX_CHUNK: usize = 4 * 1024 * 1024;
/// A manifest with more rows is split into segments.
pub const INLINE_MANIFEST_ROWS: usize = 1024;

const _: () = assert!(MAX_CHUNK == wire::limits::MAX_CHUNK_BYTES as usize);
const _: () = assert!(INLINE_MANIFEST_ROWS == wire::limits::MAX_INLINE_MANIFEST_ROWS);

/// Cuts the stream and passes every chunk to `sink` in order. An empty stream
/// has no chunks.
///
/// Holds one buffer whatever the length of the stream. Only the returned list
/// grows, by 36 bytes for each chunk. The first error from `r` or `sink` ends
/// the work and is returned, except that a read that fails with
/// [`io::ErrorKind::Interrupted`] is repeated.
pub fn chunk_stream(
    mut r: impl Read,
    key: &ChunkIdKey,
    mut sink: impl FnMut(&ChunkRef, &[u8]) -> io::Result<()>,
) -> io::Result<Vec<ChunkRef>> {
    let mut chunks = Vec::new();
    // `StreamCDC` is not used: it gives up on interrupted reads and allocates
    // every chunk anew.
    let mut buffer = Vec::new();
    let mut at_end = false;
    loop {
        // The rule needs a full window: a short read must not move a cut.
        if !at_end {
            let missing = MAX_CHUNK - buffer.len();
            r.by_ref().take(missing as u64).read_to_end(&mut buffer)?;
            at_end = buffer.len() < MAX_CHUNK;
        }
        if buffer.is_empty() {
            return Ok(chunks);
        }
        let data = &buffer[..first_chunk_len(&buffer)];
        let chunk = ChunkRef {
            id: crypto::chunk_id(key, data),
            len: data.len() as u32, // at most MAX_CHUNK
        };
        sink(&chunk, data)?;
        chunks.push(chunk);
        buffer.drain(..chunk.len as usize);
    }
}

fn first_chunk_len(window: &[u8]) -> usize {
    let (strict, loose) = v2020::select_masks(AVG_CHUNK, Normalization::Level1);
    let (_, len) = v2020::cut(
        window,
        MIN_CHUNK,
        AVG_CHUNK,
        MAX_CHUNK,
        strict,
        loose,
        strict << 1,
        loose << 1,
    );
    len
}
