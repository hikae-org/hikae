//! Keys, encryption, signatures and hashes.
//!
//! Nothing here reads the disk, the network or the clock. Random bytes come from
//! the caller, except in [`DeviceSecret::sign`].
//!
//! # Reading an entry
//!
//! 1. [`wire::decode_raw`] checks the length of the entry and reads it with its header.
//! 2. [`verify_entry`] checks who wrote it. The caller takes the public keys of the
//!    author from the group. An entry of an unknown author is dropped, and asked for again
//!    when the group changes.
//! 3. The caller decides whether entries of this author count, looking at
//!    [`VerifiedEntry::header`]. Only administrators and members write entries, and a
//!    removed device may have written more of them after its removal.
//! 4. [`ChainVerifier::accept`] checks the place of the entry in its log. An accepted
//!    entry has its number for good, whatever happens next.
//! 5. [`open_entry`] decrypts it and checks the contents. If the epoch is not known yet,
//!    the entry waits, and so do the later entries of this log.
//!
//! Steps 4 and 5 take only a [`VerifiedEntry`], and nothing but [`verify_entry`] makes
//! one, so the signatures cannot be skipped. A blind node has no keys and stops after
//! step 4. Because a full device does not open an entry before that step, both of them see
//! the same logs.
//!
//! An error in the first two steps says nothing about the device in the header, because
//! anyone can write any bytes. Such an entry is dropped. A later error is the fault of
//! the author, and skipping the entry would make devices disagree about the folder. So
//! step 3 has to come first: nothing that a removed device writes, not even an unknown
//! operation, may stop the folder.

mod aead;
mod check;
mod device;
mod entry;
mod hash;
mod kdf;
mod suite;
mod wrap;

pub use device::{DevicePublic, DeviceSecret, HybridSignature, verify};
pub use entry::{ChainError, ChainVerifier, VerifiedEntry, open_entry, seal_entry, verify_entry};
pub use hash::{chunk_id, content_id, entry_hash};
pub use kdf::{auth_key, epoch_id, folder_key};
pub use suite::{AuthKey, ChunkIdKey, EpochSecret, FolderKey, SUITE_V1};
pub use wrap::{WrappedKey, wrap_key};
pub use x_wing::CryptoRng;
/// The traits that a source of random bytes implements to become a [`CryptoRng`].
pub use x_wing::kem::common::rand_core;
pub use zeroize::Zeroizing;

use wire::WireError;

/// Why data was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// Which part is wrong cannot be known.
    #[error("the ciphertext does not match its key, nonce or associated data")]
    Open,
    #[error("the signature is not valid")]
    Signature,
    #[error("the entry names another device as its author")]
    WrongAuthor,
    #[error("the key belongs to another folder or epoch than the entry")]
    WrongKey,
    #[error("the public key is damaged or weak")]
    BadPublicKey,
    #[error("unknown algorithm suite {0}")]
    UnknownSuite(u16),
    #[error("the header of the entry is not valid: {0}")]
    Header(WireError),
    #[error("the body of the entry is not valid: {0}")]
    Body(WireError),
    #[error("the entry does not have one of the standard sizes")]
    EntrySize,
    #[error("the entry is not padded correctly")]
    Padding,
    /// The first entry of a log has zeros instead of a hash, every other entry has
    /// a real hash.
    #[error("the hash of the previous entry does not fit the sequence number")]
    PrevHash,
}

#[cfg(test)]
mod testing {
    use std::convert::Infallible;

    use x_wing::TryCryptoRng;
    use x_wing::kem::common::rand_core::TryRng;

    pub fn unhex<const N: usize>(text: &str) -> [u8; N] {
        assert_eq!(text.len(), 2 * N, "wrong length of a test value");
        std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
    }

    /// Hands out the given bytes in order and panics when they run out.
    pub struct GivenBytes(pub Vec<u8>);

    impl GivenBytes {
        pub fn random(seed: u8) -> Self {
            let mut bytes = vec![0; 256];
            blake3::Hasher::new()
                .update(&[seed])
                .finalize_xof()
                .fill(&mut bytes);
            Self(bytes)
        }
    }

    impl TryRng for GivenBytes {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            unimplemented!()
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            unimplemented!()
        }

        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
            out.copy_from_slice(&self.0.drain(..out.len()).collect::<Vec<_>>());
            Ok(())
        }
    }

    impl TryCryptoRng for GivenBytes {}
}
