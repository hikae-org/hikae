//! Devices that only write and read log entries, built from the real crates.

use std::collections::BTreeMap;

use crypto::{
    ChainError, ChainVerifier, CryptoError, EpochSecret, FolderKey, SUITE_V1, Zeroizing,
    entry_hash, folder_key, open_entry, seal_entry,
};
use wire::{
    DeviceId, EntryBody, EntryHeader, EntryRef, EpochId, FolderId, Hash32, NodeId, Op, decode_raw,
    encode_raw,
};

pub const FOLDER: FolderId = FolderId([0xf0; 16]);

/// An epoch together with its secret, as a member of the group knows it.
#[derive(Clone, Copy)]
pub struct Epoch {
    pub id: EpochId,
    secret: [u8; 32],
}

impl Epoch {
    pub fn new(number: u32) -> Self {
        let byte = number as u8;
        Self {
            id: EpochId {
                number,
                hash: Hash32([byte ^ 0xe0; 32]),
            },
            secret: [byte; 32],
        }
    }

    pub fn key(&self, folder: &FolderId) -> FolderKey {
        let secret = EpochSecret::from_bytes(Zeroizing::new(self.secret));
        folder_key(&secret, folder)
    }
}

/// The writing end of one log. A clone is a second writer of the same log: a
/// device restored from a backup, or someone who pretends to be that device.
#[derive(Clone)]
pub struct Author {
    folder: FolderId,
    last: EntryRef,
    last_hash: Hash32,
}

impl Author {
    pub fn new(device: u8, incarnation: u32) -> Self {
        Self::in_folder(FOLDER, device, incarnation)
    }

    pub fn in_folder(folder: FolderId, device: u8, incarnation: u32) -> Self {
        Self {
            folder,
            last: EntryRef {
                device: DeviceId([device; 32]),
                incarnation,
                seq: 0,
            },
            last_hash: Hash32([0; 32]),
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

    /// Returns the next entry as it is sent.
    pub fn write(&mut self, epoch: &Epoch, body: &EntryBody) -> Vec<u8> {
        let header = self.header(epoch);
        let raw = seal_entry(&epoch.key(&self.folder), &header, body, NONCE)
            .expect("the author follows the format");
        let bytes = encode_raw(&raw);
        self.last = header.entry;
        self.last_hash = entry_hash(&bytes);
        bytes
    }
}

/// Real devices take a random nonce. No test here depends on it.
pub const NONCE: [u8; 24] = [7; 24];

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    UnknownEpoch,
    NotOpened(CryptoError),
    NotNext(ChainError),
}

/// The reading end: opens an entry with the key its header asks for and only then
/// adds it to its log.
#[derive(Default)]
pub struct Reader {
    epochs: Vec<Epoch>,
    chain: ChainVerifier,
    pub entries: BTreeMap<(FolderId, EntryRef), (Hash32, EntryBody)>,
}

impl Reader {
    pub fn new(epochs: &[Epoch]) -> Self {
        Self {
            epochs: epochs.to_vec(),
            ..Self::default()
        }
    }

    pub fn receive(&mut self, bytes: &[u8]) -> Result<EntryBody, Refusal> {
        let (raw, header) = decode_raw(bytes).expect("every sender here follows the encoding");
        let epoch = self
            .epochs
            .iter()
            .find(|epoch| epoch.id == header.epoch)
            .ok_or(Refusal::UnknownEpoch)?;
        let body = open_entry(&epoch.key(&header.folder), &raw).map_err(Refusal::NotOpened)?;
        let hash = self.chain.accept(&raw).map_err(Refusal::NotNext)?;
        self.entries
            .insert((header.folder, header.entry), (hash, body.clone()));
        Ok(body)
    }
}

pub fn body(ops: Vec<Op>) -> EntryBody {
    EntryBody {
        lamport: 1,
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
