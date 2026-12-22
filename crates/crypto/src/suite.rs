//! The algorithm suite and its keys.

use std::fmt;

use zeroize::{ZeroizeOnDrop, Zeroizing};

/// XChaCha20-Poly1305 for encryption, BLAKE3 for hashes and key derivation.
pub const SUITE_V1: u16 = 1;

// Context strings, one for each purpose. They are part of the data format:
// after a change, existing data can no longer be read.
pub(crate) const FOLDER_KEY: &str = "hikae 2026-12-22 v1 folder key";
pub(crate) const AUTH_KEY: &str = "hikae 2026-12-22 v1 auth key";
pub(crate) const CONTENT_ID: &str = "hikae 2026-12-22 v1 content id";
pub(crate) const ENTRY_HASH: &str = "hikae 2026-12-22 v1 entry hash";

// The keys have no `Clone` and no comparison: the first would leave copies that
// nobody clears, the second would leak a key through its timing.
macro_rules! secret {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        ///
        /// Cleared when dropped. Copies that a move, a cipher or a hash leaves
        /// on the stack are not.
        #[derive(ZeroizeOnDrop)]
        // Only for tests: a public `zeroize` would let callers go on using an
        // all-zero key.
        #[cfg_attr(test, derive(zeroize::Zeroize))]
        pub struct $name(pub(crate) [u8; 32]);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

secret! {
    /// The random secret of one epoch of the group. Other keys are derived from
    /// it, and it encrypts nothing itself.
    EpochSecret
}
secret! {
    /// Encrypts the data of one folder during one epoch.
    FolderKey
}
secret! {
    /// Shared by the devices of the group, to prove membership to each other.
    AuthKey
}
secret! {
    /// The random key behind the chunk and content IDs of one folder. It never
    /// changes, so that equal data keeps equal IDs in every epoch.
    ChunkIdKey
}

impl EpochSecret {
    /// The bytes must come from a cryptographic random number generator.
    pub fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(*bytes)
    }
}

impl ChunkIdKey {
    /// The bytes must come from a cryptographic random number generator.
    pub fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(*bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Debug;
    use std::marker::PhantomData;
    use std::mem::needs_drop;

    use zeroize::{Zeroize, ZeroizeOnDrop};

    use super::*;

    /// Whether a type implements a trait. Either answer compiles.
    macro_rules! implements {
        ($type:ty: $bound:path) => {{
            #[allow(dead_code)]
            const ANSWER: bool = {
                struct Probe<T>(PhantomData<T>);
                impl<T: $bound> Probe<T> {
                    const ANSWER: bool = true;
                }
                trait Otherwise {
                    const ANSWER: bool = false;
                }
                impl<T> Otherwise for Probe<T> {}
                Probe::<$type>::ANSWER
            };
            ANSWER
        }};
    }

    macro_rules! answers {
        ($type:ty) => {
            [
                needs_drop::<$type>(),
                implements!($type: ZeroizeOnDrop),
                implements!($type: Clone),
                implements!($type: Copy),
                implements!($type: PartialEq),
            ]
        };
    }

    #[test]
    fn secrets_not_in_debug() {
        fn check(secret: impl Debug, name: &str) {
            assert_eq!(format!("{secret:?}"), format!("{name}(..)"));
            assert_eq!(format!("{secret:#?}"), format!("{name}(..)"));
        }
        check(EpochSecret([0xa7; 32]), "EpochSecret");
        check(FolderKey([0xa7; 32]), "FolderKey");
        check(AuthKey([0xa7; 32]), "AuthKey");
        check(ChunkIdKey([0xa7; 32]), "ChunkIdKey");
    }

    #[test]
    fn secrets_are_cleared_and_never_copied() {
        // The answers for a plain array show that the probe itself works.
        assert_eq!(answers!([u8; 32]), [false, false, true, true, true]);
        let secret = [true, true, false, false, false];
        assert_eq!(answers!(EpochSecret), secret);
        assert_eq!(answers!(FolderKey), secret);
        assert_eq!(answers!(AuthKey), secret);
        assert_eq!(answers!(ChunkIdKey), secret);
    }

    #[test]
    fn clearing_covers_the_bytes() {
        fn check<T: Zeroize>(mut secret: T, bytes: fn(&T) -> [u8; 32]) {
            assert_eq!(bytes(&secret), [0xa7; 32]);
            secret.zeroize();
            assert_eq!(bytes(&secret), [0; 32]);
        }
        check(EpochSecret([0xa7; 32]), |key| key.0);
        check(FolderKey([0xa7; 32]), |key| key.0);
        check(AuthKey([0xa7; 32]), |key| key.0);
        check(ChunkIdKey([0xa7; 32]), |key| key.0);
    }

    #[test]
    fn suite_number_is_pinned() {
        assert_eq!(SUITE_V1, 1);
    }

    #[test]
    fn secrets_keep_the_given_bytes() {
        let bytes = std::array::from_fn(|i| i as u8);
        assert_eq!(EpochSecret::from_bytes(Zeroizing::new(bytes)).0, bytes);
        assert_eq!(ChunkIdKey::from_bytes(Zeroizing::new(bytes)).0, bytes);
    }
}
