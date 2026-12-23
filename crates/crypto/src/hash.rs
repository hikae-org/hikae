//! Identifiers made from contents.
//!
//! No two kinds of identifiers may share a hash function, or one object could
//! pass for another. BLAKE3 separates its keyed mode from the mode that takes a
//! context string, so chunk IDs and entry hashes are apart. A new kind needs its
//! own context string, and a new use of [`ChunkIdKey`] needs a key derived from
//! it, as in [`content_id`].

use wire::{Hash32, RawEntry, encode_unsigned};
use zeroize::Zeroizing;

use crate::suite::{CONTENT_ID, ChunkIdKey, ENTRY_HASH, FOLDER_STATE};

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

/// Covers the entry exactly as it is stored and sent, up to its signatures. They are
/// left out because signing the same entry again gives other bytes.
///
/// Needs no key, so a blind node can check the chain of a log.
pub fn entry_hash(entry: &RawEntry) -> Hash32 {
    hash_unsigned(&encode_unsigned(entry))
}

fn hash_unsigned(bytes: &[u8]) -> Hash32 {
    Hash32(blake3::derive_key(ENTRY_HASH, bytes))
}

/// Identifies the state of a folder. The caller decides how a state becomes bytes.
///
/// Needs no key: every device computes it for itself, and nobody sends it.
pub fn state_hash(encoded: &[u8]) -> Hash32 {
    Hash32(blake3::derive_key(FOLDER_STATE, encoded))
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
                "9d0d5949c903904b7137a4623b81007d0e29aca5d88229c18367f7c5bc2515b5",
            ),
            (
                3,
                "ba83841181ba7261083988090306b42edcd969e3adf0525ffdf6e0f6ba1b8ef5",
            ),
            (
                5000,
                "5fefb6e6dadda7ec447d61452ad5465aefee28f7fd61f4272180f2256827735b",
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
                "0feba85ace114252fb7ffbd6e7a660416be9abbe3829d2d050a63c46cc01cf14",
            ),
            (
                3,
                "7b4573b5acb2a287a8b401c869f82220a566a2bbcc5d7d8f959ae9468e907e4e",
            ),
            (
                5000,
                "4a731fbdc85a2b21f326d2e52ae79fedfe1f7f63ec03fc7ff3c15de4cae12039",
            ),
        ] {
            assert_eq!(hash_unsigned(&input(len)).0, unhex(expected), "{len}");
        }
    }

    /// The expected values were computed with a separate implementation of BLAKE3.
    #[test]
    fn state_hashes_are_pinned() {
        for (len, expected) in [
            (
                0,
                "df9605af595a3d797cde4a3ff11f6a52714a3f8cf877c33fedfb831b94633145",
            ),
            (
                3,
                "70006ddbb0d1d94ab700ad7e01a771b26ddda5a26703ebaab08ce21414ec325e",
            ),
            (
                5000,
                "13e0e6a4361357d52d269118a6864041a031ebf95510e139f121686f31118d78",
            ),
        ] {
            assert_eq!(state_hash(&input(len)).0, unhex(expected), "{len}");
        }
    }
}
