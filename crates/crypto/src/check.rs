//! The rule for public keys: a clearly weak key is refused.
//!
//! A weak key silently turns off its half of a hybrid. With two weak signature
//! keys, a signature for any message can be made without a secret.
//!
//! This protects from damaged keys, not from a malicious device: that one can
//! give away its own secrets anyway. The rule does not promise to find every weak
//! key.

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use x_wing::EncapsulationKey;

use crate::{CryptoError, DevicePublic};

/// p = 2^255 - 19, little-endian like every number below.
const P: [u8; 32] = number(0xed, 0xff, 0x7f);

/// The y of all eight Ed25519 points of small order: 0, 1, -1 and the two values
/// of order 8.
///
/// A point of order 8 doubles to one with y = 0, which means x^2 = -y^2. Together
/// with the curve equation this gives d*y^4 + 2*y^2 - 1 = 0, and its only two
/// roots are y and -y. The result was compared with the multiples of [L]Q, where
/// L is the prime order of the main subgroup and [L]Q has order 8.
const SMALL_ORDER_Y: [[u8; 32]; 5] = [
    number(0, 0, 0),
    number(1, 0, 0),
    number(0xec, 0xff, 0x7f),
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
];

const fn number(first: u8, middle: u8, last: u8) -> [u8; 32] {
    let mut bytes = [middle; 32];
    bytes[0] = first;
    bytes[31] = last;
    bytes
}

impl DevicePublic {
    /// Fails if one of the four keys is clearly weak or can never work. Call this
    /// before a device joins the group.
    ///
    /// [`verify`](crate::verify) and [`wrap_key`](crate::wrap_key) check the keys
    /// they use in the same way. An Ed25519 key that is not a point of the curve
    /// passes, but no signature is valid for it.
    pub fn check(&self) -> Result<(), CryptoError> {
        signature_keys(self)?;
        xwing_key(&self.xwing)?;
        Ok(())
    }
}

/// Checks the Ed25519 and ML-DSA-65 keys.
pub(crate) fn signature_keys(pk: &DevicePublic) -> Result<(), CryptoError> {
    // The top bit is the sign of x. The points of small order come in pairs that
    // differ only in it.
    let mut y = pk.ed25519;
    y[31] &= 0x7f;
    // The first 32 bytes are the seed of the matrix, the rest is t1. If t1 is
    // zero, the verification equation no longer contains the key.
    let t1 = &pk.mldsa65[32..];
    if !is_reduced(&y) || SMALL_ORDER_Y.contains(&y) || is_zero(t1) {
        return Err(CryptoError::BadPublicKey);
    }
    Ok(())
}

/// Reads an X-Wing key and checks both of its halves.
pub(crate) fn xwing_key(bytes: &[u8; 1216]) -> Result<EncapsulationKey, CryptoError> {
    // Rejects ML-KEM coefficients that are not below the modulus.
    let key = EncapsulationKey::try_from(&bytes[..]).map_err(|_| CryptoError::BadPublicKey)?;
    let (mlkem, x25519) = bytes.split_at(1184);
    // The last 32 bytes of the ML-KEM key are the seed of the matrix, the rest is
    // t. If t is zero, anyone can compute the ML-KEM secret from the ciphertext.
    let t = &mlkem[..1152];
    // X25519 ignores the top bit and reduces the number, but the recipient mixes
    // in the bytes of its own key and could not open the envelope.
    if is_zero(t) || !is_reduced(x25519) {
        return Err(CryptoError::BadPublicKey);
    }
    reject_small_order(x25519)?;
    Ok(key)
}

/// Fails for a point that turns every X25519 secret into zero. `x_wing` checks
/// this only on the side of the recipient.
fn reject_small_order(point: &[u8]) -> Result<(), CryptoError> {
    // The private key can be any: X25519 makes each a multiple of 8, which sends
    // exactly the points of small order to zero, and the library refuses zero.
    let any = PrivateKey::from_private_key(&X25519, &[1; 32]).expect("any 32 bytes are a key");
    let point = UnparsedPublicKey::new(&X25519, point);
    agreement::agree(&any, point, CryptoError::BadPublicKey, |_| Ok(()))
}

fn is_reduced(number: &[u8]) -> bool {
    number.iter().rev().lt(P.iter().rev())
}

fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};

    use super::*;
    use crate::DeviceSecret;
    use crate::testing::GivenBytes;

    /// Whether a signature made without a secret, with a neutral R and S = 0, fits
    /// one of 200 messages. For a key of order n it fits every n-th on average, and
    /// for a normal key none.
    fn can_be_forged(key: &[u8; 32]) -> bool {
        let mut signature = [0; 64];
        signature[0] = 1;
        let key = UnparsedPublicKey::new(&ED25519, key);
        (0..200).any(|msg| key.verify(&[msg], &signature).is_ok())
    }

    /// The curve has exactly eight points of small order, so eight different weak
    /// keys are all of them. The library refuses the two spellings with x = 0 and
    /// the sign set.
    #[test]
    fn small_order_table_is_correct_and_complete() {
        let mut weak = Vec::new();
        for y in SMALL_ORDER_Y {
            for sign in [0, 0x80] {
                let mut key = y;
                key[31] |= sign;
                if can_be_forged(&key) {
                    weak.push(key);
                }
            }
        }
        weak.sort();
        weak.dedup();
        assert_eq!(weak.len(), 8);

        let normal = DeviceSecret::generate(&mut GivenBytes::random(1)).public();
        assert!(!can_be_forged(&normal.ed25519));
    }

    /// Next to the rejected values: 3 and p - 3 are y of normal points, 2 and p - 2
    /// are normal X25519 keys.
    #[test]
    fn values_near_the_limits_are_accepted() {
        let good = DeviceSecret::generate(&mut GivenBytes::random(1)).public();
        for y in [number(3, 0, 0), number(0xea, 0xff, 0x7f)] {
            for sign in [0, 0x80] {
                let mut pk = good.clone();
                pk.ed25519 = y;
                pk.ed25519[31] |= sign;
                assert_eq!(pk.check(), Ok(()));
            }
        }
        for u in [number(2, 0, 0), number(0xeb, 0xff, 0x7f)] {
            let mut pk = good.clone();
            pk.xwing[1184..].copy_from_slice(&u);
            assert_eq!(pk.check(), Ok(()));
        }
    }
}
