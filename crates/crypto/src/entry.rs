//! Sealed entries, their signatures and the chain of a log.
//!
//! `proto/entry.proto` describes the bytes of an entry, its hash and signatures, its
//! encryption and padding.

use std::collections::BTreeMap;

use wire::{
    DeviceId, ENTRY_SIZES, EntryBody, EntryHeader, EpochId, FolderId, Hash32, RawEntry, WireError,
    decode_body, decode_header, encode_body, encode_header,
};

use crate::aead::{open, seal};
use crate::suite::{ENTRY_SIGNATURE, FolderKey, SUITE_V1};
use crate::{CryptoError, DevicePublic, DeviceSecret, HybridSignature, entry_hash, verify};

/// Ends the body inside the plaintext.
const MARKER: u8 = 0x80;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const ED25519_LEN: usize = 64;
const MLDSA65_LEN: usize = 3309;
/// Stands for the previous entry in the first entry of a log.
const NO_ENTRY: Hash32 = Hash32([0; 32]);
/// Every epoch is higher than this one.
const NO_EPOCH: EpochId = EpochId {
    number: 0,
    hash: Hash32([0; 32]),
};

/// Encrypts an entry in the smallest standard size that holds it, and signs it.
///
/// The nonce must be random and new for every entry: a repeated one leaks the contents
/// of both entries and lets others forge the encryption.
///
/// Fails if `author` is not the device in the header, if `key` belongs to another folder
/// or epoch, or if other devices would reject the entry whatever its place in the log.
/// Such an entry would stop the log of its author. The place itself is not checked here,
/// so pass the entry to [`verify_entry`] and [`ChainVerifier::accept`] before publishing
/// it.
pub fn seal_entry(
    key: &FolderKey,
    author: &DeviceSecret,
    h: &EntryHeader,
    body: &EntryBody,
    nonce: [u8; 24],
) -> Result<RawEntry, CryptoError> {
    let header_bytes = encode_header(h);
    read_header(&header_bytes)?;
    if (h.entry.seq == 1) != (h.prev_hash == NO_ENTRY) {
        return Err(CryptoError::PrevHash);
    }
    if h.entry.device != author.id() {
        return Err(CryptoError::WrongAuthor);
    }
    check_key(key, h)?;
    let mut plain = encode_body(body);
    read_body(&plain, h)?;
    pad(&mut plain, header_bytes.len());
    let ciphertext = seal(&key.bytes, &nonce, &header_bytes, &plain);
    let mut raw = RawEntry {
        header_bytes,
        nonce,
        ciphertext,
        ed25519: [0; ED25519_LEN],
        mldsa65: [0; MLDSA65_LEN],
    };
    let signature = author.sign(ENTRY_SIGNATURE, &entry_hash(&raw).0);
    raw.ed25519 = signature.ed25519;
    raw.mldsa65 = signature.mldsa65;
    Ok(raw)
}

/// An entry of a standard size that the device in its header has signed. Only
/// [`verify_entry`] makes one.
///
/// This says nothing about the contents, the place in the log, or whether entries of
/// this device still count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEntry {
    raw: RawEntry,
    header: EntryHeader,
    hash: Hash32,
}

impl VerifiedEntry {
    pub fn header(&self) -> &EntryHeader {
        &self.header
    }

    /// The same as [`entry_hash`] of [`raw`](Self::raw).
    pub fn hash(&self) -> Hash32 {
        self.hash
    }

    /// The entry to store and to send.
    pub fn raw(&self) -> &RawEntry {
        &self.raw
    }

    pub fn into_raw(self) -> RawEntry {
        self.raw
    }
}

/// Checks that `author` is the device in the header and that both of its signatures are
/// valid. Needs no folder key, so a blind node can use it too.
///
/// Take the keys from the group, not from the sender of the entry. Whoever knows only
/// the secret of an epoch, like a removed device, cannot write for another device.
///
/// An error says nothing about the device in the header, because the entry may come from
/// anyone:
///
/// - [`CryptoError::BadPublicKey`] is about `author`. A device with such a key should
///   never have been added to the group, see [`DevicePublic::check`].
/// - [`CryptoError::WrongAuthor`] is a mistake of the caller.
/// - With any other error, drop the entry. After [`CryptoError::UnknownSuite`], ask for it
///   again once the program is updated.
///
/// If an entry breaks several rules, the error is about the first of them: the size, the
/// header, the suite, the author, the signatures. The contents are not looked at.
pub fn verify_entry(author: &DevicePublic, raw: RawEntry) -> Result<VerifiedEntry, CryptoError> {
    // `decode_raw` has checked this, but `raw` may have been put together by hand.
    if !has_standard_size(&raw) {
        return Err(CryptoError::EntrySize);
    }
    let header = read_header(&raw.header_bytes)?;
    if header.entry.device != author.id() {
        return Err(CryptoError::WrongAuthor);
    }
    let hash = entry_hash(&raw);
    let signature = HybridSignature {
        ed25519: raw.ed25519,
        mldsa65: raw.mldsa65,
    };
    verify(author, ENTRY_SIGNATURE, &hash.0, &signature)?;
    Ok(VerifiedEntry { raw, header, hash })
}

/// Decrypts an entry and checks all of its contents. Its place in the log is the task of
/// [`ChainVerifier`].
///
/// Before the call, check that the entry counts and add it to its log. The documentation of
/// the [crate] shows the whole order. An error here is not a reason to skip the entry:
///
/// - [`CryptoError::WrongKey`] is a mistake of the caller. The entry was not looked at.
/// - Any other error is the fault of the author, who has signed these bytes. The entry
///   stays in its log and stops its branch: neither it nor a later entry of this branch may
///   be applied, nor an entry that depends on them. With
///   [`WireError::UnknownOp`] or [`WireError::UnknownField`] inside
///   [`CryptoError::Body`], the author probably has a newer version of the program.
///
/// If an entry breaks several rules, the error is about the first of them: the key, the
/// encryption, the padding, the body.
pub fn open_entry(key: &FolderKey, entry: &VerifiedEntry) -> Result<EntryBody, CryptoError> {
    let VerifiedEntry { raw, header, .. } = entry;
    check_key(key, header)?;
    let plain = open(&key.bytes, &raw.nonce, &raw.header_bytes, &raw.ciphertext)?;
    read_body(unpad(&plain)?, header)
}

/// Follows one branch of each log. Checks that its entries come one after another without
/// gaps, and that their epoch never goes back. Needs no keys, so a blind node can use it too.
///
/// A log belongs to one folder, one device and one incarnation of that device.
///
/// # Only one branch
///
/// A log can fork, and then all of its branches count. This type does not do that part of
/// the format. It goes on with the branch whose entry came first, and refuses the entries of
/// all others. For such an entry, [`ChainError::Fork`] means "this is another branch", not
/// "this entry is wrong". Other entries of that branch can also give
/// [`ChainError::BadPrevHash`], [`ChainError::Gap`] or [`ChainError::Old`]. None of these
/// errors says whether the entry has the right place on its own branch. To check that takes
/// the entry named by its `prev_hash`, and this type does not keep it.
///
/// So two devices that receive the branches in a different order accept different entries.
/// Do not decide with this type alone which entries are kept, sent or applied.
///
/// # What an accepted entry proves
///
/// The device in the header wrote this entry and all entries before it in this branch, in
/// this order. So a fork is the doing of that device or of someone who has its secret keys.
/// It does not show ill will: a device restored from a backup writes the same numbers again
/// if it does not start a new incarnation.
///
/// # What it does not prove
///
/// - That the entry can be decrypted. The author may have signed garbage, and without the
///   folder key nobody sees that.
/// - That the epoch in the header is real. Only [`open_entry`] compares it with a secret.
/// - That the log is complete: newer entries may be withheld.
/// - That the entry counts. After a removal, accepted entries of the device may not count any
///   more, and this type cannot take them back. The device can also continue its own logs or
///   start new ones, in an old epoch too. The epoch rule stops this only after an entry in a
///   newer epoch: the device can still start another branch before that entry. The rule does
///   not replace the record about the removal.
///
/// # Memory
///
/// The number, the hash and the epoch of one entry are kept for each log, whatever its
/// length. The author chooses the folder and the incarnation, and each one is a separate
/// log. So before calling [`accept`](Self::accept), check that the folder is known, and
/// limit the number of incarnations of each device.
#[derive(Debug, Default)]
pub struct ChainVerifier {
    last: BTreeMap<Log, Last>,
}

/// Folder, device and incarnation.
type Log = (FolderId, DeviceId, u64);

/// The last accepted entry of a log, on the only branch that is followed.
#[derive(Debug, Clone, Copy)]
struct Last {
    seq: u64,
    hash: Hash32,
    epoch: EpochId,
}

/// Why an entry was not added to the branch that a [`ChainVerifier`] follows. Except for
/// [`OlderEpoch`](Self::OlderEpoch), the entry can still be right on another branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ChainError {
    /// If the entry belongs to the branch that is followed, accept the missing entries first,
    /// then this one again. That does not help an entry of another branch.
    #[error("entries before this one are missing")]
    Gap,
    /// This is another branch of the log, which is not an error of the format. The entry has
    /// the number of the last accepted one and another hash. Keep it: all branches count, but
    /// this verifier follows only one. It has not checked the place of the entry on its own
    /// branch.
    #[error("a different entry with this number was accepted before")]
    Fork,
    /// The entry before it may be on another branch. The number 1 and a hash of zeros are only
    /// right together, so an entry with just one of them can never be accepted.
    #[error("the entry names a different previous entry")]
    BadPrevHash,
    /// Not a failure by itself: an old entry may simply arrive again. Its hash is no
    /// longer known here, so the caller has to compare [`VerifiedEntry::hash`] with the
    /// stored entries of this number. If it differs from all of them, it is on another branch.
    #[error("the entry is older than the last accepted one")]
    Old,
    /// The entry follows the last accepted one, so it can never be accepted, on any branch.
    /// Epochs are ordered by number and then by hash.
    #[error("the entry uses an older epoch than the entry before it")]
    OlderEpoch,
}

impl ChainVerifier {
    /// Adds the next entry to the branch that is followed and returns the hash of the entry.
    /// The first entry of a log that is accepted starts this branch.
    ///
    /// The last accepted entry may arrive again: that changes nothing and gives the same
    /// hash. It may come with other signatures, because they are not part of the hash. An
    /// error changes nothing either.
    ///
    /// If an entry breaks several rules, the error is about the first of them: the number,
    /// the previous hash, the epoch. The epoch comes last because it is compared with the
    /// entry before this one, and only the previous hash shows which entry that is.
    pub fn accept(&mut self, entry: &VerifiedEntry) -> Result<Hash32, ChainError> {
        let VerifiedEntry { header, hash, .. } = entry;
        let (device, incarnation) = header.entry.log();
        let log = (header.folder, device, incarnation);
        let seq = header.entry.seq;
        // Numbers start at 1, so a new log acts as if entry 0 was accepted.
        let last = self.last.get(&log).copied().unwrap_or(Last {
            seq: 0,
            hash: NO_ENTRY,
            epoch: NO_EPOCH,
        });
        if seq < last.seq {
            return Err(ChainError::Old);
        }
        if seq - last.seq > 1 {
            return Err(ChainError::Gap);
        }
        if seq == last.seq {
            return if *hash == last.hash {
                Ok(*hash)
            } else {
                Err(ChainError::Fork)
            };
        }
        if header.prev_hash != last.hash {
            return Err(ChainError::BadPrevHash);
        }
        let epoch = header.epoch;
        if epoch < last.epoch {
            return Err(ChainError::OlderEpoch);
        }
        let hash = *hash;
        self.last.insert(log, Last { seq, hash, epoch });
        Ok(hash)
    }
}

fn read_header(bytes: &[u8]) -> Result<EntryHeader, CryptoError> {
    let header = decode_header(bytes).map_err(CryptoError::Header)?;
    if header.suite != SUITE_V1 {
        return Err(CryptoError::UnknownSuite(header.suite));
    }
    Ok(header)
}

/// Without this check, an entry sealed with a wrong key would look like garbage to
/// everyone else, and its author would not learn about it.
fn check_key(key: &FolderKey, header: &EntryHeader) -> Result<(), CryptoError> {
    if (key.folder, key.epoch) != (header.folder, header.epoch) {
        return Err(CryptoError::WrongKey);
    }
    Ok(())
}

/// Rejects a body that names the log of its own entry in `deps`. An entry follows
/// the earlier entries of its branch anyway, and with a later one or itself it would
/// wait forever. An author that wants to name another branch of its log does that in a new
/// incarnation.
fn read_body(bytes: &[u8], header: &EntryHeader) -> Result<EntryBody, CryptoError> {
    let body = decode_body(bytes).map_err(CryptoError::Body)?;
    let own = header.entry.log();
    if body.deps.iter().any(|dep| dep.entry.log() == own) {
        return Err(CryptoError::Body(WireError::BadValue("deps")));
    }
    Ok(body)
}

fn has_standard_size(raw: &RawEntry) -> bool {
    ENTRY_SIZES.contains(&encoded_len(raw.header_bytes.len(), raw.ciphertext.len()))
}

fn pad(plain: &mut Vec<u8>, header_len: usize) {
    let len = ENTRY_SIZES
        .into_iter()
        .map(|size| ciphertext_len(header_len, size) - TAG_LEN)
        .find(|len| plain.len() < *len)
        .expect("the largest size holds every valid body with every header");
    plain.push(MARKER);
    plain.resize(len, 0);
}

fn unpad(plain: &[u8]) -> Result<&[u8], CryptoError> {
    match plain.iter().rposition(|byte| *byte != 0) {
        Some(end) if plain[end] == MARKER => Ok(&plain[..end]),
        _ => Err(CryptoError::Padding),
    }
}

/// The length of the result of [`encode_raw`](wire::encode_raw). Each of the five fields
/// has one byte for its number, then its length, then its bytes. An empty field is not
/// written.
fn encoded_len(header_len: usize, ciphertext_len: usize) -> usize {
    [
        header_len,
        NONCE_LEN,
        ciphertext_len,
        ED25519_LEN,
        MLDSA65_LEN,
    ]
    .into_iter()
    .filter(|len| *len > 0)
    .map(|len| 1 + varint_len(len) + len)
    .sum()
}

/// Seven bits of a number take one byte.
fn varint_len(number: usize) -> usize {
    (number.max(1).ilog2() / 7 + 1) as usize
}

/// How long a ciphertext makes an entry exactly `size` bytes long, for a standard size and
/// any valid header.
fn ciphertext_len(header_len: usize, size: usize) -> usize {
    let field = size - encoded_len(header_len, 0);
    // The length of the bytes takes as much space as that of the whole field would: with
    // a header of up to 154 bytes, neither of them is near 2^7 or 2^14.
    field - 1 - varint_len(field)
}

#[cfg(test)]
mod tests {
    use wire::{EntryRef, MAX_BODY_BYTES, encode_raw};

    use super::*;

    fn entry_of(header: &EntryHeader, ciphertext: Vec<u8>) -> RawEntry {
        RawEntry {
            header_bytes: encode_header(header),
            nonce: [0; NONCE_LEN],
            ciphertext,
            ed25519: [0; ED25519_LEN],
            mldsa65: [0; MLDSA65_LEN],
        }
    }

    const HEADER: EntryHeader = EntryHeader {
        suite: SUITE_V1,
        folder: FolderId([1; 16]),
        entry: EntryRef {
            device: DeviceId([2; 32]),
            incarnation: 3,
            seq: 1,
        },
        prev_hash: NO_ENTRY,
        epoch: EpochId {
            number: 4,
            hash: Hash32([5; 32]),
        },
    };

    /// How long a header can be. Numbers have only one form, so this is true for the
    /// headers of all devices.
    fn longest_header() -> usize {
        let header = EntryHeader {
            suite: u16::MAX,
            entry: EntryRef {
                incarnation: u64::MAX,
                seq: u64::MAX,
                ..HEADER.entry
            },
            epoch: EpochId {
                number: u32::MAX,
                ..HEADER.epoch
            },
            ..HEADER
        };
        encode_header(&header).len()
    }

    #[test]
    fn every_size_is_reached_with_every_header() {
        assert_eq!(longest_header(), 154);
        for header_len in 1..=longest_header() {
            for size in ENTRY_SIZES {
                let raw = RawEntry {
                    header_bytes: vec![0; header_len],
                    ..entry_of(&HEADER, vec![0; ciphertext_len(header_len, size)])
                };
                assert_eq!(encode_raw(&raw).len(), size, "{header_len}");
                assert!(has_standard_size(&raw), "{header_len}");
            }
        }
    }

    #[test]
    fn every_body_fits_with_every_header() {
        for header_len in 1..=longest_header() {
            let mut plain = vec![0; MAX_BODY_BYTES];
            pad(&mut plain, header_len);
            let len = encoded_len(header_len, plain.len() + TAG_LEN);
            assert_eq!(len, 256 * 1024, "{header_len}");
        }
    }

    /// An entry that passed its checks somewhere else. These tests are only about the
    /// chain.
    fn entry(seq: u64, prev_hash: Hash32, fill: u8) -> VerifiedEntry {
        let mut header = HEADER;
        header.entry.seq = seq;
        header.prev_hash = prev_hash;
        let len = ciphertext_len(encode_header(&header).len(), ENTRY_SIZES[0]);
        let raw = entry_of(&header, vec![fill; len]);
        let hash = entry_hash(&raw);
        VerifiedEntry { raw, header, hash }
    }

    #[test]
    fn numbers_do_not_overflow() {
        let hash = Hash32([6; 32]);
        let log = (FolderId([1; 16]), DeviceId([2; 32]), 3);
        let seq = u64::MAX - 1;
        let mut chain = ChainVerifier::default();
        let epoch = HEADER.epoch;
        chain.last.insert(log, Last { seq, hash, epoch });

        let last = entry(u64::MAX, hash, 7);
        let last_hash = chain.accept(&last).unwrap();
        assert_eq!(chain.accept(&last), Ok(last_hash));
        let other = entry(u64::MAX, hash, 8);
        assert_eq!(chain.accept(&other), Err(ChainError::Fork));
        for seq in [1, 2, u64::MAX - 1] {
            for prev_hash in [NO_ENTRY, last_hash] {
                let old = entry(seq, prev_hash, 7);
                assert_eq!(chain.accept(&old), Err(ChainError::Old), "{seq}");
            }
        }
    }

    #[test]
    fn only_the_last_entry_is_remembered() {
        let mut chain = ChainVerifier::default();
        assert!(chain.accept(&entry(2, NO_ENTRY, 0)).is_err());
        assert!(chain.last.is_empty());
        let mut prev_hash = NO_ENTRY;
        for seq in 1..=50 {
            prev_hash = chain.accept(&entry(seq, prev_hash, 0)).unwrap();
        }
        assert_eq!(chain.last.len(), 1);
    }
}
