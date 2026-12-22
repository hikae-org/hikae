//! Identifiers made from contents.
//!
//! No two kinds of identifiers may share a hash function, or one object could
//! pass for another. BLAKE3 separates its keyed mode from the mode that takes a
//! context string, so chunk IDs and entry hashes are apart. A new kind needs its
//! own context string, and a new use of [`ChunkIdKey`] needs a key derived from
//! it, as in [`content_id`].

use wire::Hash32;
use zeroize::Zeroizing;

use crate::suite::{CONTENT_ID, ChunkIdKey, ENTRY_HASH};

/// Without the key, nobody can check whether a known chunk is present.
pub fn chunk_id(key: &ChunkIdKey, data: &[u8]) -> Hash32 {
    Hash32(blake3::keyed_hash(&key.0, data).into())
}

/// Identifies the contents of a file by the root of its manifest. The key is
/// derived, so a chunk with the same bytes gets a different ID.
pub fn content_id(key: &ChunkIdKey, manifest_root: &[u8]) -> Hash32 {
    let key = Zeroizing::new(blake3::derive_key(CONTENT_ID, &key.0));
    Hash32(blake3::keyed_hash(&key, manifest_root).into())
}

/// Takes the entry exactly as it is stored and sent. Needs no key, so a blind
/// node can check the chain of a log.
pub fn entry_hash(raw_entry_bytes: &[u8]) -> Hash32 {
    Hash32(blake3::derive_key(ENTRY_HASH, raw_entry_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::unhex;

    /// The input of the published BLAKE3 test vectors.
    fn input(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// The `keyed_hash` column of `test_vectors/test_vectors.json` in the
    /// BLAKE3 repository, version 1.8.9, cut to 32 bytes.
    #[test]
    fn chunk_ids_match_published_keyed_blake3() {
        let key = ChunkIdKey(*b"whats the Elvish word for friend");
        for (len, expected) in [
            (
                0,
                "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26",
            ),
            (
                1,
                "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b",
            ),
            (
                1025,
                "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69",
            ),
            (
                102400,
                "1c35d1a5811083fd7119f5d5d1ba027b4d01c0c6c49fb6ff2cf75393ea5db4a7",
            ),
        ] {
            assert_eq!(chunk_id(&key, &input(len)).0, unhex(expected), "{len}");
        }
    }

    /// The expected values were computed with a separate implementation of
    /// BLAKE3. A change here makes unchanged files look changed.
    #[test]
    fn content_ids_are_frozen() {
        let key = ChunkIdKey(*b"whats the Elvish word for friend");
        for (len, expected) in [
            (
                0,
                "fa3f5fccc7e6a227dd595c5efba1abdadd75abf8bf0397c783d2b3b047302c6f",
            ),
            (
                3,
                "badaf9c75c75d599dbd1e2e54004249ec225822fe2b6cce5084c2520dc4300c7",
            ),
            (
                5000,
                "37aad05ef44b7ef121f3586c682c180f371a245914ce3c8fcf66c0f08b0a3c48",
            ),
        ] {
            assert_eq!(content_id(&key, &input(len)).0, unhex(expected), "{len}");
        }
    }

    #[test]
    fn content_ids_differ_from_chunk_ids_and_between_folders() {
        let (one, two) = (ChunkIdKey([1; 32]), ChunkIdKey([2; 32]));
        for len in [0, 1, 5000] {
            let data = input(len);
            assert_ne!(content_id(&one, &data), chunk_id(&one, &data), "{len}");
            assert_ne!(content_id(&one, &data), content_id(&two, &data), "{len}");
        }
    }

    /// The expected values were computed with a separate implementation of
    /// BLAKE3. A change here breaks every existing log.
    #[test]
    fn entry_hashes_are_frozen() {
        for (len, expected) in [
            (
                0,
                "94886f37a67e918acab4b18c38d64965650817df9657903e1563455ba485e6d1",
            ),
            (
                3,
                "b6895cfbde6cbe5cd3d48089712af2cb364ec594a67a56b399218fda709e2b29",
            ),
            (
                5000,
                "505034115797fd20976802c98a50873b0fde55c77393aa1491e956b3ac9ef175",
            ),
        ] {
            assert_eq!(entry_hash(&input(len)).0, unhex(expected), "{len}");
        }
    }
}
