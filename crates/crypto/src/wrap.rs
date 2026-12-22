//! Delivery of an epoch secret to a device that may be offline.
//!
//! The envelope is part of the data format:
//!
//! 1. X-Wing gives `kem_ct` and a shared secret for the key of the recipient.
//! 2. HKDF-SHA256 turns the shared secret into a 32-byte key. The salt is
//!    `hikae 2026-12-22 v1 wrap key`. The info is the suite number as 2
//!    big-endian bytes, `kem_ct` and the X-Wing public key of the recipient. All
//!    three have a fixed length.
//! 3. XChaCha20-Poly1305 seals the epoch secret with that key, a random nonce and
//!    the associated data of the caller.

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use x_wing::{
    DecapsulationKeyRejectNonContrib, Decapsulator, Encapsulate, EncapsulationKey, KeyExport,
    TryDecapsulate,
};
use zeroize::Zeroizing;

use crate::device::{DevicePublic, DeviceSecret};
use crate::suite::{EpochSecret, SUITE_V1, WRAP_KEY};
use crate::{CryptoError, CryptoRng, aead};

/// An epoch secret encrypted for one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedKey {
    pub suite: u16,
    pub kem_ct: [u8; 1120],
    pub nonce: [u8; 24],
    pub sealed: [u8; 48],
}

/// Encrypts `secret` so that only the owner of `to` can read it.
///
/// Anyone who knows the public key can make such an envelope, so it does not
/// prove who sent the secret. That takes a signature over the envelope.
pub fn wrap_key(
    to: &DevicePublic,
    aad: &[u8],
    secret: &EpochSecret,
    rng: &mut impl CryptoRng,
) -> Result<WrappedKey, CryptoError> {
    let (kem_ct, shared) = encapsulate(&to.xwing, rng)?;
    let key = wrapping_key(&shared, SUITE_V1, &kem_ct, &to.xwing);
    let mut nonce = [0; 24];
    rng.fill_bytes(&mut nonce);
    let sealed = aead::seal_with(&key, &nonce, aad, &secret.0);
    Ok(WrappedKey {
        suite: SUITE_V1,
        kem_ct,
        nonce,
        sealed: sealed.try_into().expect("32 bytes and a 16-byte tag"),
    })
}

impl DeviceSecret {
    /// Reads an envelope made by [`wrap_key`] for this device with the same
    /// `aad`.
    pub fn unwrap_key(&self, w: &WrappedKey, aad: &[u8]) -> Result<EpochSecret, CryptoError> {
        if w.suite != SUITE_V1 {
            return Err(CryptoError::UnknownSuite(w.suite));
        }
        let own = self.xwing_key();
        let shared = decapsulate(&own, &w.kem_ct)?;
        let recipient = own.encapsulation_key().to_bytes().into();
        let key = wrapping_key(&shared, w.suite, &w.kem_ct, &recipient);
        let plain = Zeroizing::new(aead::open_with(&key, &w.nonce, aad, &w.sealed)?);
        let secret = plain.as_slice().try_into().expect("48 bytes without a tag");
        Ok(EpochSecret(secret))
    }
}

type SharedSecret = Zeroizing<[u8; 32]>;

fn encapsulate(
    to: &[u8; 1216],
    rng: &mut impl CryptoRng,
) -> Result<([u8; 1120], SharedSecret), CryptoError> {
    // Rejects ML-KEM coefficients that are not below the modulus.
    let key = EncapsulationKey::try_from(&to[..]).map_err(|_| CryptoError::BadPublicKey)?;
    reject_weak_point(&to[1184..])?;
    let (kem_ct, shared) = key.encapsulate_with_rng(rng);
    Ok((kem_ct.into(), Zeroizing::new(shared.into())))
}

/// Fails for a public key that turns every X25519 secret into zero. The hybrid
/// would then rest on ML-KEM alone, and `x_wing` checks this only on the side of
/// the recipient.
fn reject_weak_point(point: &[u8]) -> Result<(), CryptoError> {
    // The private key can be any: X25519 makes each a multiple of 8, which sends
    // exactly the points of small order to zero, and the library refuses zero.
    let any = PrivateKey::from_private_key(&X25519, &[1; 32]).expect("any 32 bytes are a key");
    let point = UnparsedPublicKey::new(&X25519, point);
    agreement::agree(&any, point, CryptoError::BadPublicKey, |_| Ok(()))
}

fn decapsulate(
    key: &DecapsulationKeyRejectNonContrib,
    kem_ct: &[u8; 1120],
) -> Result<SharedSecret, CryptoError> {
    let shared = key
        .try_decapsulate(&(*kem_ct).into())
        .map_err(|_| CryptoError::Open)?;
    Ok(Zeroizing::new(shared.into()))
}

fn wrapping_key(
    shared: &SharedSecret,
    suite: u16,
    kem_ct: &[u8; 1120],
    recipient: &[u8; 1216],
) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    Salt::new(HKDF_SHA256, WRAP_KEY.as_bytes())
        .extract(&shared[..])
        .expand(&[&suite.to_be_bytes(), kem_ct, recipient], HKDF_SHA256)
        .and_then(|output| output.fill(&mut key[..]))
        .expect("32 bytes are a valid output length");
    key
}

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use x_wing::Decapsulate;

    use super::*;
    use crate::suite::SUITE_V1;
    use crate::testing::{GivenBytes, unhex};

    const AAD: &[u8] = b"epoch 7";

    fn device(seed: u8) -> DeviceSecret {
        DeviceSecret::generate(&mut GivenBytes::random(seed))
    }

    fn secret() -> EpochSecret {
        EpochSecret(std::array::from_fn(|i| i as u8))
    }

    fn wrap(to: &DevicePublic) -> Result<WrappedKey, CryptoError> {
        wrap_key(to, AAD, &secret(), &mut GivenBytes::random(9))
    }

    fn draft_vectors() -> Vec<Value> {
        let text = include_str!("../../../testdata/vectors/x-wing-draft-11.json");
        let file: Value = serde_json::from_str(text).unwrap();
        file["vectors"].as_array().unwrap().clone()
    }

    fn field<const N: usize>(vector: &Value, name: &str) -> [u8; N] {
        unhex(vector[name].as_str().unwrap())
    }

    /// Points of small order: 0, 1, both of order 8, and -1, p and p + 1, each
    /// also with the ignored top bit set. A separate implementation of X25519
    /// maps all of them to zero.
    fn weak_points() -> Vec<[u8; 32]> {
        [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ]
        .into_iter()
        .flat_map(|text| {
            let low: [u8; 32] = unhex(text);
            let mut high = low;
            high[31] |= 0x80;
            [low, high]
        })
        .collect()
    }

    #[test]
    fn xwing_draft_11_vectors() {
        let vectors = draft_vectors();
        assert_eq!(vectors.len(), 3);
        for vector in &vectors {
            let mut secret = device(1);
            secret.xwing = field(vector, "sk");
            let public = secret.public().xwing;
            assert_eq!(public, field(vector, "pk"));

            let mut rng = GivenBytes(field::<64>(vector, "eseed").to_vec());
            let (kem_ct, shared) = encapsulate(&public, &mut rng).unwrap();
            assert_eq!(kem_ct, field(vector, "ct"));
            assert_eq!(*shared, field(vector, "ss"));
            assert_eq!(*decapsulate(&secret.xwing_key(), &kem_ct).unwrap(), *shared);
        }
    }

    /// The key and `kem_ct` are the first vector of the draft. `sealed` was
    /// computed from its shared secret with separate implementations of HKDF and
    /// XChaCha20-Poly1305.
    #[test]
    fn wrapped_key_is_frozen() {
        let vector = &draft_vectors()[0];
        let mut to = device(1);
        to.xwing = field(vector, "sk");
        let nonce: [u8; 24] = std::array::from_fn(|i| 0x40 + i as u8);
        let mut rng = GivenBytes([&field::<64>(vector, "eseed")[..], &nonce].concat());

        let wrapped = wrap_key(&to.public(), AAD, &secret(), &mut rng).unwrap();
        let expected = WrappedKey {
            suite: 1,
            kem_ct: field(vector, "ct"),
            nonce,
            sealed: unhex(
                "9c1d181e74ddcae4bce7d0043a2e8ab47c6d9d4bf93f1c0c4a5cb6de4549cf66\
                 9eaaaf24435cd766bd64e399f43192ce",
            ),
        };
        assert_eq!(wrapped, expected);
        assert_eq!(to.unwrap_key(&expected, AAD).unwrap().0, secret().0);
    }

    #[test]
    fn wrap_unwrap_and_wrong_recipient() {
        let (one, two) = (device(1), device(2));
        let wrapped = wrap(&one.public()).unwrap();
        assert_eq!(one.unwrap_key(&wrapped, AAD).unwrap().0, secret().0);

        let open = |device: &DeviceSecret, aad| device.unwrap_key(&wrapped, aad).err();
        assert_eq!(open(&two, AAD), Some(CryptoError::Open));
        assert_eq!(open(&one, b"epoch 8"), Some(CryptoError::Open));
        assert_eq!(open(&one, b""), Some(CryptoError::Open));
    }

    #[test]
    fn damaged_envelope_fails() {
        let to = device(1);
        let good = wrap(&to.public()).unwrap();
        let fails = |bad: &WrappedKey, what: &str, i: usize| {
            let result = to.unwrap_key(bad, AAD).err();
            assert_eq!(result, Some(CryptoError::Open), "{what} {i}");
        };
        // Every byte of the X25519 half, and a sample of the slow ML-KEM half.
        for i in (0..1088).step_by(16).chain(1088..1120) {
            let mut bad = good.clone();
            bad.kem_ct[i] ^= 1;
            fails(&bad, "kem_ct", i);
        }
        for i in 0..24 {
            let mut bad = good.clone();
            bad.nonce[i] ^= 1;
            fails(&bad, "nonce", i);
        }
        for i in 0..48 {
            let mut bad = good.clone();
            bad.sealed[i] ^= 1;
            fails(&bad, "sealed", i);
        }
        // A shortened ciphertext can only arrive padded: the length is fixed.
        for len in [0, 1, 1088, 1119] {
            let mut bad = good.clone();
            bad.kem_ct[len..].fill(0);
            fails(&bad, "shortened kem_ct", len);
        }
        for (i, point) in weak_points().iter().enumerate() {
            let mut bad = good.clone();
            bad.kem_ct[1088..].copy_from_slice(point);
            fails(&bad, "weak point", i);
        }
    }

    /// Anyone can compute the shared secret for a weak point, so this envelope is
    /// sealed correctly. Only the check of the point stops it.
    #[test]
    fn sealed_envelope_with_weak_point_fails() {
        let to = device(1);
        let pk = to.public().xwing;
        let mut bad = wrap(&to.public()).unwrap();
        for point in weak_points() {
            bad.kem_ct[1088..].copy_from_slice(&point);
            let shared = x_wing::DecapsulationKey::from(to.xwing).decapsulate(&bad.kem_ct.into());
            let shared = Zeroizing::new(shared.into());
            let key = wrapping_key(&shared, SUITE_V1, &bad.kem_ct, &pk);
            let sealed = aead::seal_with(&key, &bad.nonce, AAD, &secret().0);
            bad.sealed = sealed.try_into().unwrap();
            let result = to.unwrap_key(&bad, AAD).err();
            assert_eq!(result, Some(CryptoError::Open));
        }
    }

    #[test]
    fn unknown_suite_is_rejected() {
        let to = device(1);
        let mut wrapped = wrap(&to.public()).unwrap();
        assert_eq!(wrapped.suite, SUITE_V1);
        for suite in [0, 2, 0x0100, u16::MAX] {
            wrapped.suite = suite;
            let result = to.unwrap_key(&wrapped, AAD).err();
            assert_eq!(result, Some(CryptoError::UnknownSuite(suite)));
        }
    }

    #[test]
    fn bad_public_keys_are_rejected() {
        let good = device(1).public();
        // The first coefficient takes the low 12 bits of the first two bytes.
        let with_coefficient = |value: u16| {
            let mut pk = good.clone();
            pk.xwing[0] = value as u8;
            pk.xwing[1] = pk.xwing[1] & 0xf0 | (value >> 8) as u8;
            pk
        };
        assert!(wrap(&with_coefficient(3328)).is_ok());

        let mut bad = vec![with_coefficient(3329), with_coefficient(4095)];
        for fill in [0, 0xff] {
            let mut pk = good.clone();
            pk.xwing.fill(fill);
            bad.push(pk);
        }
        for point in weak_points() {
            let mut pk = good.clone();
            pk.xwing[1184..].copy_from_slice(&point);
            bad.push(pk);
        }
        for (i, pk) in bad.iter().enumerate() {
            assert_eq!(wrap(pk), Err(CryptoError::BadPublicKey), "key {i}");
        }
    }

    #[test]
    fn changed_public_key_cannot_be_opened() {
        let to = device(1);
        // The last bit is ignored by X25519 itself.
        for (byte, bit) in [(0, 0), (1183, 0), (1184, 0), (1215, 0), (1215, 7)] {
            let mut pk = to.public();
            pk.xwing[byte] ^= 1 << bit;
            if let Ok(wrapped) = wrap(&pk) {
                let result = to.unwrap_key(&wrapped, AAD).err();
                assert_eq!(result, Some(CryptoError::Open), "byte {byte} bit {bit}");
            }
        }
    }
}
