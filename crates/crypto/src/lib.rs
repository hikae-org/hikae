//! Keys, encryption, signatures and hashes.
//!
//! Nothing here reads the disk, the network or the clock. Random bytes come from
//! the caller, except in [`DeviceSecret::sign`].
//!
//! # Reading an entry
//!
//! 1. [`wire::decode_raw`] checks the length of the entry and reads it with its header.
//! 2. The caller checks that the folder is known, and takes the public keys of the author
//!    from the group. With them, [`verify_entry`] checks who wrote the entry. An entry of
//!    an unknown folder or author is dropped, and asked for again when the list of folders
//!    or devices changes.
//! 3. The caller decides whether the entry counts, looking at [`VerifiedEntry::header`].
//!    Only administrators and members write entries. If the author has been removed from the
//!    group, an entry counts only if all records about the removal cover it, or if an entry
//!    of a device that is not removed names it, or a later entry of its branch, in `deps`. If
//!    it does not count, it is kept but not applied, because such `deps` may still arrive.
//!    `proto/entry.proto` has all rules about the ends of logs. So far, only the reference model
//!    in `crates/sim` applies them.
//! 4. The place of the entry is checked against the entry that its `prev_hash` names. An
//!    entry in a wrong place is not accepted: for all other rules it does not exist. It stops
//!    nothing, and there is no need to keep it. The user is told. A fork is not an error: a
//!    log can have several branches, and all of them count. But no checkpoint is made and
//!    nothing is cleaned up until the log is closed. [`ChainVerifier::accept`] does this
//!    check for one branch of each log. It refuses the entries of all other branches, even if
//!    nothing is wrong with them. The caller must not take that for a fault of the entry or
//!    of its author. It also does not notice that the previous hash is the one of an entry in
//!    another log. The answer is then the same as for a missing entry or another branch.
//! 5. [`open_entry`] decrypts it and checks the contents. If the epoch is not known yet,
//!    the entry waits, and so do the later entries of its branch. If it counts or also waits for
//!    the entry before it, no checkpoint is made and nothing is cleaned up until it is read, even
//!    if its log is closed, because it is not known which chunks it needs. In a log of a removed
//!    device, an entry that does not count does this only for a time, see `proto/entry.proto`.
//!
//! Steps 4 and 5 take only a [`VerifiedEntry`], and nothing but [`verify_entry`] makes
//! one, so the signatures cannot be skipped. A blind node has no keys and stops after
//! step 4. An entry that cannot be opened stays in its log, so both kinds of devices see the
//! same logs. A blind node does not know the ends of logs and keeps all entries of removed
//! devices.
//!
//! An error in the first two steps says nothing about the device in the header, because
//! anyone can write any bytes. Such an entry is dropped. An error in step 5 is the fault of
//! the author. The entry is not skipped, because that would make devices disagree about
//! the folder. Its branch of the log stops, but the folder does not:
//!
//! - The entry, the later ones in its branch and all entries that depend on them are not
//!   applied.
//! - Entries of other branches and other logs are applied, and the device publishes its own
//!   changes. If the log is its own, it goes on in a new incarnation.
//! - No checkpoint is made and nothing is cleaned up until the log is closed. If the entry
//!   counts and has an unknown field or operation, this lasts until the program is updated and
//!   can read it, even if the log is closed. All this time the user is told which
//!   entry holds this back.
//!
//! Once the entries named in the removal of a device are here, nothing in its logs can make
//! other logs wait, not even an unknown operation.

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
pub use hash::{chunk_id, content_id, entry_hash, state_hash};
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
