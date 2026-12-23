//! The keys of a device and its signatures.

use std::fmt;

use aws_lc_rs::signature::{
    ED25519, Ed25519KeyPair, KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use wire::DeviceId;
use x_wing::{DecapsulationKeyRejectNonContrib, Decapsulator, KeyExport};
use zeroize::ZeroizeOnDrop;

use crate::{CryptoError, CryptoRng, check};

/// The private keys of one device, kept as the seeds they are made from.
///
/// Cleared when dropped. Copies that a move or an algorithm leaves on the stack
/// are not.
#[derive(ZeroizeOnDrop)]
// Only for tests, as for the other keys.
#[cfg_attr(test, derive(zeroize::Zeroize))]
pub struct DeviceSecret {
    pub(crate) ed25519: [u8; 32],
    pub(crate) mldsa65: [u8; 32],
    pub(crate) xwing: [u8; 32],
}

/// The public keys of one device. The bytes can be anything until
/// [`check`](Self::check) accepts them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePublic {
    pub ed25519: [u8; 32],
    pub mldsa65: [u8; 1952],
    pub xwing: [u8; 1216],
}

/// Two signatures of the same bytes. Neither is worth anything alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridSignature {
    pub ed25519: [u8; 64],
    pub mldsa65: [u8; 3309],
}

impl fmt::Debug for DeviceSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceSecret(..)")
    }
}

impl DeviceSecret {
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        let mut secret = Self {
            ed25519: [0; 32],
            mldsa65: [0; 32],
            xwing: [0; 32],
        };
        rng.fill_bytes(&mut secret.ed25519);
        rng.fill_bytes(&mut secret.mldsa65);
        rng.fill_bytes(&mut secret.xwing);
        secret
    }

    pub fn public(&self) -> DevicePublic {
        let ed25519 = self.ed25519_pair();
        let mldsa65 = self.mldsa65_pair();
        DevicePublic {
            ed25519: fixed(ed25519.public_key().as_ref()),
            mldsa65: fixed(mldsa65.public_key().as_ref()),
            xwing: self.xwing_key().encapsulation_key().to_bytes().into(),
        }
    }

    /// The name of this device in entries.
    pub fn id(&self) -> DeviceId {
        DeviceId(fixed(self.ed25519_pair().public_key().as_ref()))
    }

    /// Signs `msg` for one purpose, named by `context`.
    ///
    /// ML-DSA mixes in random bytes from the generator of the library, not from
    /// the caller. Signing the same message again gives different bytes, so
    /// nothing may depend on the bytes of a signature.
    ///
    /// # Panics
    ///
    /// If `context` is 4 GiB or longer.
    pub fn sign(&self, context: &str, msg: &[u8]) -> HybridSignature {
        let bytes = signed_bytes(context, msg).expect("the context is shorter than 4 GiB");
        let mut mldsa65 = [0; 3309];
        self.mldsa65_pair()
            .sign(&bytes, &mut mldsa65)
            .expect("the buffer has the length of a signature");
        HybridSignature {
            ed25519: fixed(self.ed25519_pair().sign(&bytes).as_ref()),
            mldsa65,
        }
    }

    fn ed25519_pair(&self) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&self.ed25519).expect("any 32 bytes are a seed")
    }

    fn mldsa65_pair(&self) -> PqdsaKeyPair {
        PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &self.mldsa65).expect("any 32 bytes are a seed")
    }

    pub(crate) fn xwing_key(&self) -> DecapsulationKeyRejectNonContrib {
        self.xwing.into()
    }
}

impl DevicePublic {
    /// The name of this device in entries.
    pub fn id(&self) -> DeviceId {
        DeviceId(self.ed25519)
    }
}

/// Accepts the signature only if both halves are valid and neither key is weak.
pub fn verify(
    pk: &DevicePublic,
    context: &str,
    msg: &[u8],
    s: &HybridSignature,
) -> Result<(), CryptoError> {
    check::signature_keys(pk)?;
    let bytes = signed_bytes(context, msg).ok_or(CryptoError::Signature)?;
    UnparsedPublicKey::new(&ED25519, &pk.ed25519)
        .verify(&bytes, &s.ed25519)
        .map_err(|_| CryptoError::Signature)?;
    UnparsedPublicKey::new(&ML_DSA_65, &pk.mldsa65)
        .verify(&bytes, &s.mldsa65)
        .map_err(|_| CryptoError::Signature)
}

/// What both algorithms sign: the length of the context as 4 big-endian bytes,
/// the context, the message. The length keeps text from moving between the two.
///
/// The context parameter of ML-DSA itself stays empty: Ed25519 has none.
fn signed_bytes(context: &str, msg: &[u8]) -> Option<Vec<u8>> {
    let len = length_prefix(context.len())?;
    Some([&len, context.as_bytes(), msg].concat())
}

fn length_prefix(len: usize) -> Option<[u8; 4]> {
    u32::try_from(len).ok().map(u32::to_be_bytes)
}

fn fixed<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.try_into().expect("the algorithm fixes the length")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{GivenBytes, unhex};

    const CONTEXT: &str = "membership";
    const MSG: &[u8] = b"add a device";

    fn device(seed: u8) -> DeviceSecret {
        DeviceSecret::generate(&mut GivenBytes::random(seed))
    }

    fn check(pk: &DevicePublic, s: &HybridSignature) -> Result<(), CryptoError> {
        verify(pk, CONTEXT, MSG, s)
    }

    #[test]
    fn generated_seeds_are_independent() {
        let bytes: Vec<u8> = (0..96).collect();
        let secret = DeviceSecret::generate(&mut GivenBytes(bytes.clone()));
        let seeds = [secret.ed25519, secret.mldsa65, secret.xwing].concat();
        assert_eq!(seeds, bytes);
    }

    /// RFC 8032, section 7.1, tests 1 to 3.
    #[test]
    fn ed25519_keys_match_published_vectors() {
        for (seed, public) in [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            ),
        ] {
            let mut secret = device(1);
            secret.ed25519 = unhex(seed);
            assert_eq!(secret.public().ed25519, unhex(public));
        }
    }

    /// `ML-DSA-keyGen-FIPS204` in the NIST ACVP-Server repository, test cases 26
    /// to 28. The public keys are long, so their BLAKE3 hashes are compared.
    #[test]
    fn mldsa65_keys_match_published_vectors() {
        for (seed, public) in [
            (
                "89fa68c4fb91ef4b99881feec9c101b9b58387d20ac49067fcd0948ee63abdf7",
                "14a1b897b6586aac053369d36a7a117232f723aec35da08362f5125a54a197f8",
            ),
            (
                "27ccee12fe2bd8bb77367ecd5c81f479c095a190508fb17df51d0b1cb5454772",
                "d723b2465f28315cc4063f8daee4d094b96730e7adae8b0f238ab2a7b566ecf7",
            ),
            (
                "c2d49092e5f46f6ff2850e02456a8722a261111089d3123af6781787e9ef1b5f",
                "6e2d162067156a65f48651df1f2789a22c3ce9c6d746890eb2f0570196bfd671",
            ),
        ] {
            let mut secret = device(1);
            secret.mldsa65 = unhex(seed);
            let hash = blake3::hash(&secret.public().mldsa65);
            assert_eq!(*hash.as_bytes(), unhex(public));
        }
    }

    #[test]
    fn both_signatures_required() {
        let (one, two) = (device(1), device(2));
        let pk = one.public();
        let good = one.sign(CONTEXT, MSG);
        assert_eq!(check(&pk, &good), Ok(()));

        // The other half comes from a wrong key or covers a wrong message.
        for bad in [two.sign(CONTEXT, MSG), one.sign(CONTEXT, b"another")] {
            assert_eq!(check(&pk, &bad), Err(CryptoError::Signature));
            let mixed = HybridSignature {
                ed25519: bad.ed25519,
                ..good.clone()
            };
            assert_eq!(check(&pk, &mixed), Err(CryptoError::Signature));
            let mixed = HybridSignature {
                mldsa65: bad.mldsa65,
                ..good.clone()
            };
            assert_eq!(check(&pk, &mixed), Err(CryptoError::Signature));
        }
    }

    #[test]
    fn context_is_bound() {
        let secret = device(1);
        let pk = secret.public();
        let signature = secret.sign("membership", b"record");
        assert_eq!(verify(&pk, "membership", b"record", &signature), Ok(()));
        for (context, msg) in [
            ("release", &b"record"[..]),
            ("membershiq", b"record"),
            ("", b"membershiprecord"),
            ("membershi", b"precord"),
            ("membershiprecord", b""),
            ("membership", b"recor"),
        ] {
            let result = verify(&pk, context, msg, &signature);
            assert_eq!(result, Err(CryptoError::Signature), "{context}");
        }
    }

    /// The Ed25519 values were computed with a separate implementation. A change
    /// here breaks every existing signature.
    #[test]
    fn signed_bytes_are_frozen() {
        let mut secret = device(1);
        secret.ed25519 = [0xe1; 32];
        let pk = secret.public();
        let signature = secret.sign(CONTEXT, MSG);
        assert_eq!(
            pk.ed25519,
            unhex("25fc32c478a5a4f84e4557a0342e08278c883641b6149bdb0b4a986ab6c2cb78")
        );
        assert_eq!(
            signature.ed25519,
            unhex(
                "453188fd310a40d037caa0b4da9ddac8378da01a3b25bd45d7f0e0c9dd5341be\
                 5bb80cc58365867a354de1eab3cdc405293b0cff5bfa98d500ede9e08c8efb0e"
            )
        );
        UnparsedPublicKey::new(&ML_DSA_65, &pk.mldsa65)
            .verify(b"\0\0\0\x0amembershipadd a device", &signature.mldsa65)
            .unwrap();
    }

    /// RFC 8032 allows two ways to check a signature, and devices that use different
    /// ones would disagree about an entry. The second signature here was made from the
    /// first by adding a point of order 8 to R, with a separate implementation. Only the
    /// check that multiplies by the cofactor accepts it.
    #[test]
    fn ed25519_check_does_not_use_the_cofactor() {
        let key: [u8; 32] =
            unhex("197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d61");
        let good: [u8; 64] = unhex(
            "7767a3242dc9b58bbc68488c1265cc6cc5f26c6f3c88a5d55e901b0734dca572\
             8707bb80ec471ba78f1b96e34c4a7ff6fb61d4e349f747bce9985a3f781e6500",
        );
        let moved: [u8; 64] = unhex(
            "6a84d583f06569edb3f5ed77df65544b27d6948b4f0b2cb76f33dd8413b20719\
             d087b13d24f7d24bb4d0561e129437b452fd1c0f2def72e725307e6bf2f3a300",
        );
        let key = UnparsedPublicKey::new(&ED25519, &key);
        assert!(key.verify(b"cofactor", &good).is_ok());
        assert!(key.verify(b"cofactor", &moved).is_err());
    }

    #[test]
    fn long_context_is_not_cut() {
        assert_eq!(length_prefix(0x0102_0304), Some([1, 2, 3, 4]));
        assert_eq!(length_prefix(u32::MAX as usize), Some([0xff; 4]));
        if let Ok(len) = usize::try_from(1_u64 << 32) {
            assert_eq!(length_prefix(len), None);
            assert_eq!(length_prefix(len + 10), None);
        }
    }

    #[test]
    fn damaged_keys_and_signatures_fail() {
        let secret = device(1);
        let (pk, good) = (secret.public(), secret.sign(CONTEXT, MSG));
        let fails = |pk: &DevicePublic, s: &HybridSignature, what: &str, i: usize| {
            assert_eq!(check(pk, s), Err(CryptoError::Signature), "{what} {i}");
        };
        for i in 0..32 {
            let mut pk = pk.clone();
            pk.ed25519[i] ^= 1;
            fails(&pk, &good, "Ed25519 key", i);
        }
        for i in 0..64 {
            let mut bad = good.clone();
            bad.ed25519[i] ^= 1;
            fails(&pk, &bad, "Ed25519 signature", i);
        }
        for i in 0..1952 {
            let mut pk = pk.clone();
            pk.mldsa65[i] ^= 1;
            fails(&pk, &good, "ML-DSA key", i);
        }
        for i in 0..3309 {
            let mut bad = good.clone();
            bad.mldsa65[i] ^= 1;
            fails(&pk, &bad, "ML-DSA signature", i);
        }
        for fill in [0, 0xff] {
            let bad = HybridSignature {
                ed25519: [fill; 64],
                mldsa65: [fill; 3309],
            };
            fails(&pk, &bad, "filled signature", fill.into());
            let bad = DevicePublic {
                ed25519: [fill; 32],
                mldsa65: [fill; 1952],
                xwing: [fill; 1216],
            };
            assert_eq!(check(&bad, &good), Err(CryptoError::BadPublicKey));
        }
    }

    /// Keys of small order: y is 0, 1, -1 or one of the two values of order 8.
    /// p and p + 1 are 0 and 1 again, not reduced. Each comes with both values of
    /// the top bit, which is the sign of x.
    #[test]
    fn weak_signature_keys_are_rejected() {
        let secret = device(1);
        let (pk, good) = (secret.public(), secret.sign(CONTEXT, MSG));
        assert_eq!(pk.check(), Ok(()));

        let mut bad = Vec::new();
        for y in [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ] {
            for sign in [0, 0x80] {
                let mut pk = pk.clone();
                pk.ed25519 = unhex(y);
                pk.ed25519[31] |= sign;
                bad.push(pk);
            }
        }
        let mut without_t1 = pk.clone();
        without_t1.mldsa65[32..].fill(0);
        bad.push(without_t1);

        for (i, pk) in bad.iter().enumerate() {
            assert_eq!(check(pk, &good), Err(CryptoError::BadPublicKey), "key {i}");
            assert_eq!(pk.check(), Err(CryptoError::BadPublicKey), "key {i}");
        }
    }

    /// Signatures made without any secret, which the library accepts.
    ///
    /// Ed25519: the key and R are the neutral point and S is 0, so the equation
    /// holds for every message.
    ///
    /// ML-DSA: with t1, z and the hint equal to zero, w1 is zero too. What is left
    /// is the challenge `H(mu || w1)`, computed for this message with the SHAKE256
    /// of Python.
    #[test]
    fn forged_signature_for_weak_keys_is_rejected() {
        let mut ed25519 = [0; 64];
        ed25519[0] = 1;
        let mut mldsa65 = [0; 3309];
        let challenge: [u8; 48] = unhex(
            "5ac413293b2c9ce7a1d58e06f761fe83813a6c626c918efaff74ba37e2ca301f\
             e2794e9369cb76a038ecf7b974ddebc0",
        );
        mldsa65[..48].copy_from_slice(&challenge);
        // Zero is stored as 2^19 in 20 bits, so two coefficients take 5 bytes.
        for pair in mldsa65[48..3248].as_chunks_mut().0 {
            *pair = [0, 0, 0x08, 0, 0x80];
        }
        let forged = HybridSignature { ed25519, mldsa65 };

        let secret = device(1);
        let (pk, good) = (secret.public(), secret.sign(CONTEXT, MSG));
        let mut weak = pk.clone();
        weak.ed25519 = [0; 32];
        weak.ed25519[0] = 1;
        weak.mldsa65 = [0; 1952];

        let bytes = signed_bytes(CONTEXT, MSG).unwrap();
        UnparsedPublicKey::new(&ED25519, &weak.ed25519)
            .verify(&bytes, &forged.ed25519)
            .unwrap();
        UnparsedPublicKey::new(&ML_DSA_65, &weak.mldsa65)
            .verify(&bytes, &forged.mldsa65)
            .unwrap();

        // Both halves are weak, then only Ed25519, then only ML-DSA.
        for (pk, signature) in [
            (weak.clone(), forged.clone()),
            (
                DevicePublic {
                    mldsa65: pk.mldsa65,
                    ..weak.clone()
                },
                HybridSignature {
                    mldsa65: good.mldsa65,
                    ..forged.clone()
                },
            ),
            (
                DevicePublic {
                    ed25519: pk.ed25519,
                    ..weak
                },
                HybridSignature {
                    ed25519: good.ed25519,
                    ..forged
                },
            ),
        ] {
            assert_eq!(check(&pk, &signature), Err(CryptoError::BadPublicKey));
        }
    }

    /// Adding the group order to the second half of an Ed25519 signature keeps
    /// the equation true, but gives a second signature for the same message.
    #[test]
    fn non_canonical_ed25519_signature_fails() {
        // 2^252 + 27742317777372353535851937790883648493, little-endian.
        let order: [u8; 32] =
            unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        let secret = device(1);
        let mut signature = secret.sign(CONTEXT, MSG);
        let mut carry = 0;
        for (byte, add) in signature.ed25519[32..].iter_mut().zip(order) {
            let sum = u16::from(*byte) + u16::from(add) + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        let result = check(&secret.public(), &signature);
        assert_eq!(result, Err(CryptoError::Signature));
    }
}
