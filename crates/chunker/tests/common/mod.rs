//! Helpers shared by the tests.
#![allow(dead_code)] // Every test file uses only some of them.

use std::io::Read;

use crypto::{ChunkIdKey, Zeroizing};
use hikae_chunker::{ChunkRef, chunk_stream};
use wire::Hash32;

pub fn key(byte: u8) -> ChunkIdKey {
    ChunkIdKey::from_bytes(Zeroizing::new([byte; 32]))
}

/// SplitMix64, written out as little-endian integers.
pub struct Random(pub u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let y = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (y ^ (y >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(len + 8);
        while bytes.len() < len {
            bytes.extend_from_slice(&self.next().to_le_bytes());
        }
        bytes.truncate(len);
        bytes
    }

    pub fn row(&mut self) -> ChunkRef {
        ChunkRef {
            id: Hash32(self.bytes(32).try_into().unwrap()),
            len: 1 + (self.next() % (4 * 1024 * 1024)) as u32,
        }
    }
}

pub fn random(seed: u64, len: usize) -> Vec<u8> {
    Random(seed).bytes(len)
}

/// Chunks `data`, ignoring the contents given to the sink.
pub fn chunks(data: impl Read) -> Vec<ChunkRef> {
    chunk_stream(data, &key(1), |_, _| Ok(())).unwrap()
}

pub fn lens(chunks: &[ChunkRef]) -> Vec<usize> {
    chunks.iter().map(|chunk| chunk.len as usize).collect()
}
