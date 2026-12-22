//! Sealed entries and the chain of a log.
//!
//! The plaintext of an entry is the encoded body, the byte 0x80 and zeros. There
//! are as many zeros as it takes to make the whole encoded entry exactly 4, 16,
//! 64 or 256 KiB long, so its size says little about its contents. The author
//! takes the smallest size that fits, but readers accept a larger one. The
//! associated data is the encoded header as it lies in the entry.

use std::collections::BTreeMap;

use wire::{
    DeviceId, EntryBody, EntryHeader, EntryRef, EpochId, FolderId, Hash32, RawEntry, WireError,
    decode_body, decode_header, encode_body, encode_header, encode_raw,
};

use crate::suite::{FolderKey, SUITE_V1};
use crate::{CryptoError, entry_hash, open, seal};

/// Lengths of an encoded entry.
const SIZES: [usize; 4] = [4 * 1024, 16 * 1024, 64 * 1024, 256 * 1024];
/// Ends the body inside the plaintext.
const MARKER: u8 = 0x80;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// Stands for the previous entry in the first entry of a log.
const NO_ENTRY: Hash32 = Hash32([0; 32]);
/// No epoch is lower than this one.
const LOWEST_EPOCH: EpochId = EpochId {
    number: 0,
    hash: Hash32([0; 32]),
};

/// Encrypts an entry in the smallest standard size that holds it.
///
/// `key` must belong to the folder and the epoch in `h`. This function cannot
/// check that, and readers will not be able to open an entry sealed with another
/// key. The nonce must be random and new for every entry, see [`seal`].
///
/// Fails if other devices would reject the entry whatever its place in the log.
/// Such an entry would stop the log of its author. The place itself is not
/// checked here, so pass the entry to [`ChainVerifier::accept`] before publishing
/// it.
pub fn seal_entry(
    key: &FolderKey,
    h: &EntryHeader,
    body: &EntryBody,
    nonce: [u8; 24],
) -> Result<RawEntry, CryptoError> {
    let header_bytes = encode_header(h);
    read_header(&header_bytes)?;
    if (h.entry.seq == 1) != (h.prev_hash == NO_ENTRY) {
        return Err(CryptoError::PrevHash);
    }
    let mut plain = encode_body(body);
    read_body(&plain, h)?;
    pad(&mut plain, header_bytes.len());
    let ciphertext = seal(key, &nonce, &header_bytes, &plain);
    Ok(RawEntry {
        header_bytes,
        nonce,
        ciphertext,
    })
}

/// Decrypts an entry and checks all of it, except its place in the log. That is
/// the task of [`ChainVerifier`].
///
/// Success proves that the author had `key`, but not that it is the device named
/// in the header: all full devices of the group share this key, and a revoked
/// device still has the keys of older epochs.
///
/// [`CryptoError::Padding`] and [`CryptoError::Body`] prove the same: the entry
/// comes from someone with the key, but this version cannot use it. Skipping it
/// would make devices disagree about the folder. After any other error, the entry
/// may come from anyone.
pub fn open_entry(key: &FolderKey, raw: &RawEntry) -> Result<EntryBody, CryptoError> {
    let header = read_header(&raw.header_bytes)?;
    check_size(raw)?;
    let plain = open(key, &raw.nonce, &raw.header_bytes, &raw.ciphertext)?;
    read_body(unpad(&plain)?, &header)
}

/// Checks that the entries of each log follow each other without gaps and forks,
/// and that their epoch never goes back. Needs no keys, so a blind node can use it
/// too.
///
/// A log belongs to one folder, one device and one incarnation of that device.
///
/// # What the chain does not prove
///
/// The chain shows only that each entry names the hash of the one before it. It
/// does not show who made an entry: anyone can put any device ID into a header
/// and compute a matching hash. So without the folder key:
///
/// - An accepted entry may be forged, and its ciphertext may be garbage.
/// - [`ChainError::Fork`] and [`ChainError::BadPrevHash`] do not accuse the device
///   named in the header. Either of the two entries may be forged.
///
/// A device that has the key must open an entry with [`open_entry`] and only then
/// accept it. Otherwise a forged entry takes the place of the real one, which then
/// looks like a fork. A blind node must know from elsewhere that the sender
/// belongs to the group.
///
/// Nor does the chain show that it is complete: newer entries may be withheld.
///
/// # What the epoch rule does not cover
///
/// Someone who has only the keys of older epochs cannot continue a log whose last
/// accepted entry is in a newer epoch. This is true only if every entry is opened
/// with the key of the epoch in its header: without keys, any epoch can be named
/// there. Nothing more follows from the rule. With an old key it is still possible
/// to:
///
/// - Start a new incarnation of any device. It is a new log, and its first entry
///   may be in any epoch.
/// - Continue a log that has no entry in a newer epoch yet.
/// - Continue a log whose entries in the newer epoch were withheld by a blind node.
///   The rule knows only the entries accepted here.
///
/// So this rule does not replace a decision about which entries still count after
/// a device is revoked.
///
/// # Memory
///
/// The number, the hash and the epoch of one entry are kept for each log, whatever
/// its length. Anyone can invent logs, so check that the folder and the device are
/// known before calling [`accept`](Self::accept). This is not enough: the sender
/// also chooses the incarnation, and each one is a separate log. So limit the
/// number of incarnations of each device too.
#[derive(Debug, Default)]
pub struct ChainVerifier {
    last: BTreeMap<Log, Last>,
}

/// Folder, device and incarnation.
type Log = (FolderId, DeviceId, u32);

/// The last accepted entry of a log.
#[derive(Debug, Clone, Copy)]
struct Last {
    seq: u64,
    hash: Hash32,
    epoch: EpochId,
}

/// Why an entry was not added to its log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ChainError {
    #[error(transparent)]
    Entry(#[from] CryptoError),
    /// Accept the missing entries first, then this one again.
    #[error("entries before this one are missing")]
    Gap,
    #[error("a different entry with this number was accepted before")]
    Fork,
    /// For the first entry of a log, the hash must be all zeros.
    #[error("the entry names a different previous entry")]
    BadPrevHash,
    /// Not a failure by itself: an old entry may simply arrive again. Its hash is
    /// no longer known here, so the caller has to compare [`entry_hash`] with the
    /// stored entry of this number. If they differ, it is a fork.
    #[error("the entry is older than the last accepted one")]
    Old,
    /// Epochs are ordered by number and then by hash.
    #[error("the entry uses an older epoch than the entry before it")]
    OlderEpoch,
}

impl ChainVerifier {
    /// Adds the next entry to its log and returns the hash of the entry.
    ///
    /// The last accepted entry may arrive again: that changes nothing and gives
    /// the same hash. An error changes nothing either.
    ///
    /// If an entry breaks several rules, the error is about the first of them: the
    /// header, the size, the number, the previous hash, the epoch. The epoch comes
    /// last because it is compared with the entry before this one, and only the
    /// previous hash shows which entry that is.
    pub fn accept(&mut self, raw: &RawEntry) -> Result<Hash32, ChainError> {
        let header = read_header(&raw.header_bytes)?;
        check_size(raw)?;
        let EntryRef {
            device,
            incarnation,
            seq,
        } = header.entry;
        let log = (header.folder, device, incarnation);
        // Numbers start at 1, so a new log acts as if entry 0 was accepted.
        let last = self.last.get(&log).copied().unwrap_or(Last {
            seq: 0,
            hash: NO_ENTRY,
            epoch: LOWEST_EPOCH,
        });
        if seq < last.seq {
            return Err(ChainError::Old);
        }
        if seq - last.seq > 1 {
            return Err(ChainError::Gap);
        }
        let hash = entry_hash(&encode_raw(raw));
        if seq == last.seq {
            return if hash == last.hash {
                Ok(hash)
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

/// Rejects a body that names the log of its own entry in `deps`. An entry follows
/// the earlier entries of its log anyway, and with a later one or itself it would
/// wait forever.
fn read_body(bytes: &[u8], header: &EntryHeader) -> Result<EntryBody, CryptoError> {
    let body = decode_body(bytes).map_err(CryptoError::Body)?;
    let own = header.entry;
    let is_own = |dep: &EntryRef| (dep.device, dep.incarnation) == (own.device, own.incarnation);
    if body.deps.iter().any(is_own) {
        return Err(CryptoError::Body(WireError::BadValue("deps")));
    }
    Ok(body)
}

fn check_size(raw: &RawEntry) -> Result<(), CryptoError> {
    let size = encoded_len(raw.header_bytes.len(), raw.ciphertext.len());
    if !SIZES.contains(&size) {
        return Err(CryptoError::EntrySize);
    }
    Ok(())
}

fn pad(plain: &mut Vec<u8>, header_len: usize) {
    let len = SIZES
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

/// The length of the result of [`encode_raw`]. Each of the three fields has one
/// byte for its number, then its length, then its bytes.
fn encoded_len(header_len: usize, ciphertext_len: usize) -> usize {
    [header_len, NONCE_LEN, ciphertext_len]
        .into_iter()
        .map(|len| 1 + varint_len(len) + len)
        .sum()
}

/// Seven bits of a number take one byte.
fn varint_len(number: usize) -> usize {
    (number.max(1).ilog2() / 7 + 1) as usize
}

/// How long a ciphertext makes an entry exactly `size` bytes long.
fn ciphertext_len(header_len: usize, size: usize) -> usize {
    (0..size)
        .rev()
        .find(|len| encoded_len(header_len, *len) == size)
        .expect("the length field does not grow near a standard size")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `encode_header` gives at most 151 bytes, but the header of another device may
    /// spell its numbers with more bytes than needed.
    #[test]
    fn every_size_is_reached_with_every_header() {
        for header_len in 1..=400 {
            for size in SIZES {
                let raw = RawEntry {
                    header_bytes: vec![0; header_len],
                    nonce: [0; 24],
                    ciphertext: vec![0; ciphertext_len(header_len, size)],
                };
                assert_eq!(encode_raw(&raw).len(), size, "{header_len}");
                assert_eq!(check_size(&raw), Ok(()), "{header_len}");
            }
        }
    }

    const EPOCH: EpochId = EpochId {
        number: 4,
        hash: Hash32([5; 32]),
    };

    fn entry(seq: u64, prev_hash: Hash32, fill: u8) -> RawEntry {
        let header_bytes = encode_header(&EntryHeader {
            suite: SUITE_V1,
            folder: FolderId([1; 16]),
            entry: EntryRef {
                device: DeviceId([2; 32]),
                incarnation: 3,
                seq,
            },
            prev_hash,
            epoch: EPOCH,
        });
        let ciphertext = vec![fill; ciphertext_len(header_bytes.len(), SIZES[0])];
        RawEntry {
            header_bytes,
            nonce: [0; 24],
            ciphertext,
        }
    }

    #[test]
    fn numbers_do_not_overflow() {
        let hash = Hash32([6; 32]);
        let log = (FolderId([1; 16]), DeviceId([2; 32]), 3);
        let seq = u64::MAX - 1;
        let mut chain = ChainVerifier::default();
        let epoch = EPOCH;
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
