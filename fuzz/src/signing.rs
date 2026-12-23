//! Devices that sign entries, and a memory of what they signed.
//!
//! A pair of signatures takes far longer than everything else a target does with an
//! entry, and most inputs repeat the entries of the inputs they were made from. So both
//! signing and checking are done once for the same bytes. Nothing gets around the check:
//! a [`VerifiedEntry`] can only come from [`verify_entry`].

use std::cell::RefCell;
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::LazyLock;

use crypto::rand_core::{TryCryptoRng, TryRng};
use crypto::{CryptoError, DevicePublic, DeviceSecret, VerifiedEntry, entry_hash, verify_entry};
use wire::{DeviceId, Hash32, RawEntry, decode_header};

use crate::within_limit;

/// The devices that sign, with their public keys.
static DEVICES: LazyLock<[(DeviceSecret, DevicePublic); 3]> = LazyLock::new(|| {
    [1, 2, 3].map(|seed| {
        let secret = device([[seed; 32], [seed; 32]]);
        let public = secret.public();
        (secret, public)
    })
});

/// Entries are at least 4 KiB long, and most are not longer.
const REMEMBERED: usize = 4096;

thread_local! {
    static VERIFIED: RefCell<HashMap<Hash32, VerifiedEntry>> = RefCell::default();
}

/// Hands out the given bytes in order.
struct Seeds<'a>(&'a [u8]);

impl TryRng for Seeds<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unimplemented!("a device takes only bytes")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unimplemented!("a device takes only bytes")
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        out.copy_from_slice(self.0.split_off(..out.len()).expect("enough bytes"));
        Ok(())
    }
}

impl TryCryptoRng for Seeds<'_> {}

/// The device with these seeds of its Ed25519 and ML-DSA-65 keys. The key for receiving
/// secrets is not used here.
pub fn device([ed25519, mldsa65]: [[u8; 32]; 2]) -> DeviceSecret {
    let seeds = [ed25519, mldsa65, [0; 32]].concat();
    DeviceSecret::generate(&mut Seeds(&seeds))
}

/// One of the devices, for any number.
pub fn device_id(index: u8) -> DeviceId {
    DEVICES[usize::from(index) % DEVICES.len()].1.id()
}

/// Puts the signatures of a device into the entry with this hash. Returns false and
/// changes nothing if the device is not one of these.
pub fn sign(signer: DeviceId, hash: Hash32, raw: &mut RawEntry) -> bool {
    let Some((secret, public)) = DEVICES.iter().find(|(_, public)| public.id() == signer) else {
        return false;
    };
    let known = VERIFIED.with_borrow(|verified| {
        let entry = verified.get(&hash)?;
        (entry.header().entry.device == public.id())
            .then(|| (entry.raw().ed25519, entry.raw().mldsa65))
    });
    (raw.ed25519, raw.mldsa65) = known.unwrap_or_else(|| {
        // Written here once more on purpose, as `proto/entry.proto` describes it.
        let signature = secret.sign("hikae 2026-12-23 v1-draft entry signature", &hash.0);
        (signature.ed25519, signature.mldsa65)
    });
    true
}

/// [`verify_entry`] with the keys of the device in the header. If it is not known here,
/// the keys of some other device are used, and the entry has to be refused.
pub fn verify(raw: &RawEntry) -> Result<VerifiedEntry, CryptoError> {
    let hash = entry_hash(raw);
    let known = VERIFIED.with_borrow(|verified| verified.get(&hash).cloned());
    if let Some(entry) = known.filter(|entry| entry.raw() == raw) {
        return Ok(entry);
    }
    let header = decode_header(&raw.header_bytes);
    let author = DEVICES
        .iter()
        .map(|(_, public)| public)
        .find(|public| header.is_ok_and(|header| header.entry.device == public.id()))
        .unwrap_or(&DEVICES[0].1);
    let entry = within_limit(|| verify_entry(author, raw.clone()))?;
    assert_eq!(entry.raw(), raw, "the entry changed while it was checked");
    assert_eq!(Ok(*entry.header()), header);
    assert_eq!(entry.hash(), hash);
    VERIFIED.with_borrow_mut(|verified| {
        if verified.len() >= REMEMBERED {
            verified.clear();
        }
        verified.insert(hash, entry.clone());
    });
    Ok(entry)
}
