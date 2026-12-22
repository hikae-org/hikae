//! Keys, encryption, signatures and hashes.
//!
//! Nothing here reads the disk, the network, the clock or a random number
//! generator: random bytes come from the caller.

mod aead;
mod hash;
mod kdf;
mod suite;

pub use aead::{open, seal};
pub use hash::{chunk_id, content_id, entry_hash};
pub use kdf::{auth_key, folder_key};
pub use suite::{AuthKey, ChunkIdKey, EpochSecret, FolderKey, SUITE_V1};
pub use zeroize::Zeroizing;

/// Why data was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// Which part is wrong cannot be known.
    #[error("the ciphertext does not match its key, nonce or associated data")]
    Open,
}

#[cfg(test)]
fn unhex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N, "wrong length of a test value");
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}
