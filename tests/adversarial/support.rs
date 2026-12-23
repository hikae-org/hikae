//! Devices that only write and read log entries, built from the real crates.

use std::collections::BTreeMap;
use std::convert::Infallible;

use crypto::rand_core::{TryCryptoRng, TryRng};
use crypto::{
    ChainError, ChainVerifier, CryptoError, DevicePublic, DeviceSecret, EpochSecret, FolderKey,
    SUITE_V1, Zeroizing, entry_hash, epoch_id, folder_key, open_entry, seal_entry, verify_entry,
};
use wire::{
    DeviceId, EntryBody, EntryHeader, EntryRef, EpochId, FolderId, Hash32, LogHead, NodeId, Op,
    RawEntry, decode_raw, encode_raw,
};

pub const FOLDER: FolderId = FolderId([0xf0; 16]);

/// The devices of the group. A number stands for the keys of a device.
pub const LAPTOP: u8 = 0xa1;
pub const PHONE: u8 = 0xb2;
pub const DESKTOP: u8 = 0xc3;
/// Was a member once, and still has the old epoch secrets and copies of all logs.
pub const REMOVED: u8 = 0xd4;

struct Repeat(u8);

impl TryRng for Repeat {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_ne_bytes([self.0; 4]))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from_ne_bytes([self.0; 8]))
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        out.fill(self.0);
        Ok(())
    }
}

impl TryCryptoRng for Repeat {}

fn keys(device: u8) -> DeviceSecret {
    DeviceSecret::generate(&mut Repeat(device))
}

/// An epoch together with its secret, as a member of the group knows it.
#[derive(Clone, Copy)]
pub struct Epoch {
    pub id: EpochId,
    secret: [u8; 32],
}

impl Epoch {
    pub fn new(number: u32) -> Self {
        let secret = [number as u8; 32];
        Self {
            id: epoch_id(number, &EpochSecret::from_bytes(Zeroizing::new(secret))),
            secret,
        }
    }

    pub fn key(&self, folder: &FolderId) -> FolderKey {
        let secret = EpochSecret::from_bytes(Zeroizing::new(self.secret));
        folder_key(self.id.number, &secret, folder)
    }
}

/// Replaces the signatures of an entry with those of `device`. An attacker can sign
/// anything, but only with its own keys.
pub fn signed_by(device: u8, raw: RawEntry) -> RawEntry {
    let context = "hikae 2026-12-23 v1-draft entry signature";
    let signature = keys(device).sign(context, &entry_hash(&raw).0);
    RawEntry {
        ed25519: signature.ed25519,
        mldsa65: signature.mldsa65,
        ..raw
    }
}

/// The writing end of one log. A clone is a second writer of the same log: a
/// device restored from a backup, or someone who pretends to be that device.
#[derive(Clone)]
pub struct Author {
    device: u8,
    /// Whose keys sign the entries.
    signer: u8,
    folder: FolderId,
    last: EntryRef,
    last_hash: Hash32,
}

impl Author {
    pub fn new(device: u8, incarnation: u64) -> Self {
        Self::in_folder(FOLDER, device, incarnation)
    }

    pub fn in_folder(folder: FolderId, device: u8, incarnation: u64) -> Self {
        Self {
            device,
            signer: device,
            folder,
            last: EntryRef {
                device: keys(device).id(),
                incarnation,
                seq: 0,
            },
            last_hash: Hash32([0; 32]),
        }
    }

    /// The same log, written by a device that does not have the keys of its author.
    pub fn faked_by(self, attacker: u8) -> Self {
        Self {
            signer: attacker,
            ..self
        }
    }

    /// The last entry, as other devices name it.
    pub fn head(&self) -> LogHead {
        LogHead {
            entry: self.last,
            hash: self.last_hash,
        }
    }

    pub fn next(&self) -> EntryRef {
        EntryRef {
            seq: self.last.seq + 1,
            ..self.last
        }
    }

    pub fn header(&self, epoch: &Epoch) -> EntryHeader {
        EntryHeader {
            suite: SUITE_V1,
            folder: self.folder,
            entry: self.next(),
            prev_hash: self.last_hash,
            epoch: epoch.id,
        }
    }

    /// What the device itself does with its next entry.
    pub fn seal(
        &self,
        key: &FolderKey,
        epoch: &Epoch,
        body: &EntryBody,
    ) -> Result<RawEntry, CryptoError> {
        seal_entry(key, &keys(self.device), &self.header(epoch), body, NONCE)
    }

    /// Returns the next entry as it is sent.
    pub fn write(&mut self, epoch: &Epoch, body: &EntryBody) -> Vec<u8> {
        let mut raw = self
            .seal(&epoch.key(&self.folder), epoch, body)
            .expect("the author follows the format");
        // The keys of the device change only the signatures. Everything else takes no
        // more than the epoch secret, so an attacker gets the same bytes.
        if self.signer != self.device {
            raw = signed_by(self.signer, raw);
        }
        self.last = self.next();
        self.last_hash = entry_hash(&raw);
        encode_raw(&raw)
    }
}

/// Real devices take a random nonce. No test here depends on it.
pub const NONCE: [u8; 24] = [7; 24];

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    UnknownAuthor,
    NotVerified(CryptoError),
    UnknownEpoch,
    NotOpened(CryptoError),
    NotNext(ChainError),
}

/// The reading end: checks the author, opens an entry with the key its header asks for
/// and only then adds it to its log.
#[derive(Default)]
pub struct Reader {
    members: BTreeMap<DeviceId, DevicePublic>,
    epochs: Vec<Epoch>,
    chain: ChainVerifier,
    pub entries: BTreeMap<(FolderId, EntryRef), (Hash32, EntryBody)>,
}

impl Reader {
    pub fn new(epochs: &[Epoch]) -> Self {
        let members = [LAPTOP, PHONE, DESKTOP].map(|device| keys(device).public());
        Self {
            members: members.into_iter().map(|keys| (keys.id(), keys)).collect(),
            epochs: epochs.to_vec(),
            ..Self::default()
        }
    }

    pub fn receive(&mut self, bytes: &[u8]) -> Result<EntryBody, Refusal> {
        let (raw, header) = decode_raw(bytes).expect("every sender here follows the encoding");
        let author = self
            .members
            .get(&header.entry.device)
            .ok_or(Refusal::UnknownAuthor)?;
        let entry = verify_entry(author, raw).map_err(Refusal::NotVerified)?;
        let epoch = self
            .epochs
            .iter()
            .find(|epoch| epoch.id == header.epoch)
            .ok_or(Refusal::UnknownEpoch)?;
        let body = open_entry(&epoch.key(&header.folder), &entry).map_err(Refusal::NotOpened)?;
        let hash = self.chain.accept(&entry).map_err(Refusal::NotNext)?;
        self.entries
            .insert((header.folder, header.entry), (hash, body.clone()));
        Ok(body)
    }

    /// Whether exactly this entry is here, not just one with its number.
    pub fn has(&self, head: &LogHead) -> bool {
        let entry = self.entries.get(&(FOLDER, head.entry));
        entry.is_some_and(|(hash, _)| *hash == head.hash)
    }

    pub fn has_hash(&self, wanted: Hash32) -> bool {
        self.entries.values().any(|(hash, _)| *hash == wanted)
    }
}

pub fn body(ops: Vec<Op>) -> EntryBody {
    EntryBody {
        deps: vec![],
        wall_time_ms: 0,
        ops,
    }
}

pub fn rename(name: &str) -> EntryBody {
    body(vec![Op::Move {
        node: NodeId([1; 16]),
        parent: NodeId([2; 16]),
        name: name.into(),
    }])
}
