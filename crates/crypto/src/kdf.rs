//! Key derivation.

use wire::{EpochId, FolderId, Hash32};
use zeroize::Zeroizing;

use crate::suite::{AUTH_KEY, AuthKey, EPOCH_HASH, EpochSecret, FOLDER_KEY, FolderKey};

/// Names an epoch by its number, counted from 1, and by a hash of its secret.
///
/// Two administrators can start different epochs with the same number. The hash tells
/// them apart, and it ties the header of an entry to the secret behind its key.
pub fn epoch_id(number: u32, secret: &EpochSecret) -> EpochId {
    // Both parts have a fixed length, so no other pair gives the same bytes.
    let mut material = Zeroizing::new([0; 36]);
    material[..4].copy_from_slice(&number.to_be_bytes());
    material[4..].copy_from_slice(&secret.0);
    EpochId {
        number,
        hash: Hash32(blake3::derive_key(EPOCH_HASH, &*material)),
    }
}

/// The key of a folder in the epoch with this number and secret, see [`epoch_id`].
pub fn folder_key(number: u32, secret: &EpochSecret, folder: &FolderId) -> FolderKey {
    // Both parts have a fixed length here too.
    let mut material = Zeroizing::new([0; 48]);
    material[..32].copy_from_slice(&secret.0);
    material[32..].copy_from_slice(&folder.0);
    FolderKey {
        bytes: blake3::derive_key(FOLDER_KEY, &*material),
        folder: *folder,
        epoch: epoch_id(number, secret),
    }
}

pub fn auth_key(epoch: &EpochSecret) -> AuthKey {
    AuthKey(blake3::derive_key(AUTH_KEY, &epoch.0))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::testing::unhex;

    fn epoch() -> EpochSecret {
        EpochSecret(std::array::from_fn(|i| i as u8))
    }

    fn key(secret: &EpochSecret, folder: &FolderId) -> [u8; 32] {
        folder_key(1, secret, folder).bytes
    }

    fn folder() -> FolderId {
        FolderId(std::array::from_fn(|i| 0xf0 + i as u8))
    }

    #[test]
    fn purposes_give_different_keys() {
        let mut keys = BTreeSet::from([
            epoch().0,
            auth_key(&epoch()).0,
            key(&epoch(), &folder()),
            epoch_id(1, &epoch()).hash.0,
        ]);
        assert_eq!(keys.len(), 4);

        // Every bit of the folder ID and of the epoch secret matters.
        for bit in 0..128 {
            let mut other = folder();
            other.0[bit / 8] ^= 1 << (bit % 8);
            assert!(keys.insert(key(&epoch(), &other)), "bit {bit}");
        }
        for bit in 0..256 {
            let mut other = epoch();
            other.0[bit / 8] ^= 1 << (bit % 8);
            assert!(keys.insert(auth_key(&other).0), "bit {bit}");
            assert!(keys.insert(key(&other, &folder())), "bit {bit}");
            assert!(keys.insert(epoch_id(1, &other).hash.0), "bit {bit}");
        }
        // So does every bit of the number.
        for bit in 0..32 {
            let id = epoch_id(1 << bit, &epoch());
            assert_eq!(id.number, 1 << bit);
            assert!(bit == 0 || keys.insert(id.hash.0), "bit {bit}");
        }
    }

    #[test]
    fn folder_key_knows_its_folder_and_epoch() {
        for number in [1, 2, u32::MAX] {
            let key = folder_key(number, &epoch(), &folder());
            assert_eq!(key.folder, folder());
            assert_eq!(key.epoch, epoch_id(number, &epoch()));
        }
    }

    /// The expected values were computed with a separate implementation of
    /// BLAKE3. A change here makes existing data unreadable.
    #[test]
    fn derived_keys_are_frozen() {
        assert_eq!(
            epoch_id(0x0102_0304, &epoch()).hash.0,
            unhex("8627707a87ec759e5d09007e6f99e338cb6536f9d3c528eeb50f7b8c72abac00")
        );
        assert_eq!(
            key(&epoch(), &folder()),
            unhex("215a96d39bd38ac20cbb91d22bd6663553f94d02dafc331cf30f26638b9132ed")
        );
        assert_eq!(
            auth_key(&epoch()).0,
            unhex("73230f3d183394333a4ac8ffbf2fde635c4cc01ae3a198fdd5205f1a2ec4119f")
        );
    }
}
