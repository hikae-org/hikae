//! Authenticated encryption with XChaCha20-Poly1305.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};

use crate::CryptoError;
use crate::suite::FolderKey;

/// Returns the ciphertext followed by a 16-byte tag. `aad` is authenticated but
/// not included.
///
/// The nonce must be random and new for every message: a repeated one leaks the
/// contents of both messages and lets an attacker forge others.
///
/// # Panics
///
/// If `plain` is longer than the cipher allows, about 256 GiB.
pub fn seal(key: &FolderKey, nonce: &[u8; 24], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    seal_with(&key.0, nonce, aad, plain)
}

/// Returns nothing of the plaintext unless all of it is authentic.
pub fn open(
    key: &FolderKey,
    nonce: &[u8; 24],
    aad: &[u8],
    cipher: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    open_with(&key.0, nonce, aad, cipher)
}

pub(crate) fn seal_with(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new(key.into())
        .encrypt(nonce.into(), Payload { msg: plain, aad })
        .expect("the message is shorter than 256 GiB")
}

pub(crate) fn open_with(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    cipher: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    XChaCha20Poly1305::new(key.into())
        .decrypt(nonce.into(), Payload { msg: cipher, aad })
        .map_err(|_| CryptoError::Open)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::unhex;

    const TAG_LEN: usize = 16;

    /// draft-irtf-cfrg-xchacha-03, appendix A.3.
    #[test]
    fn published_xchacha_vectors() {
        // A.3.1, the AEAD.
        let key = FolderKey(unhex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        ));
        let nonce = unhex("404142434445464748494a4b4c4d4e4f5051525354555657");
        let aad: [u8; 12] = unhex("50515253c0c1c2c3c4c5c6c7");
        let plain: [u8; 114] = unhex(
            "\
                4c616469657320616e642047656e746c656d656e206f662074686520636c6173\
                73206f66202739393a204966204920636f756c64206f6666657220796f75206f\
                6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73\
                637265656e20776f756c642062652069742e",
        );
        let cipher: [u8; 114] = unhex(
            "\
                bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
                731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
                2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
                21f9664c97637da9768812f615c68b13b52e",
        );
        let tag: [u8; TAG_LEN] = unhex("c0875924c1c7987947deafd8780acf49");
        let sealed = [&cipher[..], &tag].concat();
        assert_eq!(seal(&key, &nonce, &aad, &plain), sealed);
        assert_eq!(open(&key, &nonce, &aad, &sealed), Ok(plain.to_vec()));

        // A.3.2.2, the stream cipher from block 1, where the AEAD starts too.
        let key = FolderKey(unhex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        ));
        let nonce = unhex("404142434445464748494a4b4c4d4e4f5051525354555658");
        let plain: [u8; 304] = unhex(
            "\
                5468652064686f6c65202870726f6e6f756e6365642022646f6c652229206973\
                20616c736f206b6e6f776e2061732074686520417369617469632077696c6420\
                646f672c2072656420646f672c20616e642077686973746c696e6720646f672e\
                2049742069732061626f7574207468652073697a65206f662061204765726d61\
                6e20736865706865726420627574206c6f6f6b73206d6f7265206c696b652061\
                206c6f6e672d6c656767656420666f782e205468697320686967686c7920656c\
                757369766520616e6420736b696c6c6564206a756d70657220697320636c6173\
                736966696564207769746820776f6c7665732c20636f796f7465732c206a6163\
                6b616c732c20616e6420666f78657320696e20746865207461786f6e6f6d6963\
                2066616d696c792043616e696461652e",
        );
        let cipher: [u8; 304] = unhex(
            "\
                7d0a2e6b7f7c65a236542630294e063b7ab9b555a5d5149aa21e4ae1e4fbce87\
                ecc8e08a8b5e350abe622b2ffa617b202cfad72032a3037e76ffdcdc4376ee05\
                3a190d7e46ca1de04144850381b9cb29f051915386b8a710b8ac4d027b8b050f\
                7cba5854e028d564e453b8a968824173fc16488b8970cac828f11ae53cabd201\
                12f87107df24ee6183d2274fe4c8b1485534ef2c5fbc1ec24bfc3663efaa08bc\
                047d29d25043532db8391a8a3d776bf4372a6955827ccb0cdd4af403a7ce4c63\
                d595c75a43e045f0cce1f29c8b93bd65afc5974922f214a40b7c402cdb91ae73\
                c0b63615cdad0480680f16515a7ace9d39236464328a37743ffc28f4ddb324f4\
                d0f5bbdc270c65b1749a6efff1fbaa09536175ccd29fb9e6057b307320d31683\
                8a9c71f70b5b5907a66f7ea49aadc409",
        );
        let sealed = seal(&key, &nonce, b"", &plain);
        assert_eq!(sealed[..304], cipher);
        assert_eq!(sealed.len(), 304 + TAG_LEN);
    }

    const NONCE: [u8; 24] = *b"twenty-four nonce bytes!";
    const AAD: &[u8] = b"associated data that is longer than one block";
    const PLAIN: &[u8] = b"a message long enough to need more than one block of the stream cipher";

    fn key() -> FolderKey {
        FolderKey(std::array::from_fn(|i| i as u8))
    }

    #[test]
    fn any_flipped_byte_fails() {
        let sealed = seal(&key(), &NONCE, AAD, PLAIN);
        assert_eq!(open(&key(), &NONCE, AAD, &sealed), Ok(PLAIN.to_vec()));

        // Every single bit, so that a comparison that skips some is caught.
        let flip = |bytes: &mut [u8], bit: usize| bytes[bit / 8] ^= 1 << (bit % 8);
        for bit in 0..8 * 32 {
            let mut key = key();
            flip(&mut key.0, bit);
            let result = open(&key, &NONCE, AAD, &sealed);
            assert_eq!(result, Err(CryptoError::Open), "key bit {bit}");
        }
        for bit in 0..8 * NONCE.len() {
            let mut nonce = NONCE;
            flip(&mut nonce, bit);
            let result = open(&key(), &nonce, AAD, &sealed);
            assert_eq!(result, Err(CryptoError::Open), "nonce bit {bit}");
        }
        for bit in 0..8 * AAD.len() {
            let mut aad = AAD.to_vec();
            flip(&mut aad, bit);
            let result = open(&key(), &NONCE, &aad, &sealed);
            assert_eq!(result, Err(CryptoError::Open), "aad bit {bit}");
        }
        for bit in 0..8 * sealed.len() {
            let mut sealed = sealed.clone();
            flip(&mut sealed, bit);
            let result = open(&key(), &NONCE, AAD, &sealed);
            assert_eq!(result, Err(CryptoError::Open), "ciphertext bit {bit}");
        }
    }

    #[test]
    fn changed_length_fails() {
        let sealed = seal(&key(), &NONCE, AAD, PLAIN);
        let fails = |aad: &[u8], sealed: &[u8]| {
            assert_eq!(open(&key(), &NONCE, aad, sealed), Err(CryptoError::Open));
        };
        for len in 0..sealed.len() {
            fails(AAD, &sealed[..len]);
        }
        for len in 0..AAD.len() {
            fails(&AAD[..len], &sealed);
        }
        fails(AAD, &[&sealed[..], &[0]].concat());
        fails(&[AAD, &[0]].concat(), &sealed);
    }

    #[test]
    fn empty_message_is_authenticated() {
        let sealed = seal(&key(), &NONCE, AAD, b"");
        assert_eq!(sealed.len(), TAG_LEN);
        assert_eq!(open(&key(), &NONCE, AAD, &sealed), Ok(vec![]));
        let result = open(&key(), &NONCE, b"", &sealed);
        assert_eq!(result, Err(CryptoError::Open));
    }
}
