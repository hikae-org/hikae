//! Key derivation.

use wire::FolderId;
use zeroize::Zeroizing;

use crate::suite::{AUTH_KEY, AuthKey, EpochSecret, FOLDER_KEY, FolderKey};

pub fn folder_key(epoch: &EpochSecret, folder: &FolderId) -> FolderKey {
    // Both parts have a fixed length, so no other pair gives the same bytes.
    let mut material = Zeroizing::new([0; 48]);
    material[..32].copy_from_slice(&epoch.0);
    material[32..].copy_from_slice(&folder.0);
    FolderKey(blake3::derive_key(FOLDER_KEY, &*material))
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

    fn folder() -> FolderId {
        FolderId(std::array::from_fn(|i| 0xf0 + i as u8))
    }

    #[test]
    fn purposes_give_different_keys() {
        let mut keys = BTreeSet::from([
            epoch().0,
            auth_key(&epoch()).0,
            folder_key(&epoch(), &folder()).0,
        ]);
        assert_eq!(keys.len(), 3);

        // Every bit of the folder ID and of the epoch secret matters.
        for bit in 0..128 {
            let mut other = folder();
            other.0[bit / 8] ^= 1 << (bit % 8);
            assert!(keys.insert(folder_key(&epoch(), &other).0), "bit {bit}");
        }
        for bit in 0..256 {
            let mut other = epoch();
            other.0[bit / 8] ^= 1 << (bit % 8);
            assert!(keys.insert(auth_key(&other).0), "bit {bit}");
            assert!(keys.insert(folder_key(&other, &folder()).0), "bit {bit}");
        }
    }

    /// The expected values were computed with a separate implementation of
    /// BLAKE3. A change here makes existing data unreadable.
    #[test]
    fn derived_keys_are_frozen() {
        assert_eq!(
            folder_key(&epoch(), &folder()).0,
            unhex("bb025c6126320fc8b2d8690b91bb6f0852a29116317abf16e5755d10e28a1ffb")
        );
        assert_eq!(
            auth_key(&epoch()).0,
            unhex("6c90ee62041b8b85442b170cf2f6213df5b8a84ab93aca8598ee904811de3497")
        );
    }
}
