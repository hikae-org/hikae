//! Identifiers. Their order is the order the synchronization rules use.

use crate::limits::MAX_OPS_PER_ENTRY;
use crate::ops::NodeKind;
use crate::reader::{Field, Fields, Slot};
use crate::{WireError, proto};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FolderId(pub [u8; 16]);

/// A file, a folder or a symbolic link. It survives renames.
///
/// The first 15 bytes are random, the last one is the kind. So a node never becomes something
/// else, whatever other devices write about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub [u8; 16]);

impl NodeId {
    /// The root of a folder. It can only be a parent: no operation creates, moves or
    /// deletes it.
    pub const ROOT: Self = Self([0; 16]);

    /// `None` if this is not an ID of a node. No entry that was read has such an ID.
    pub fn kind(self) -> Option<NodeKind> {
        match self.0[15] {
            1 => Some(NodeKind::File),
            2 => Some(NodeKind::Dir),
            3 => Some(NodeKind::Symlink),
            _ if self == Self::ROOT => Some(NodeKind::Dir),
            _ => None,
        }
    }
}

/// The Ed25519 public key of a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId(pub [u8; 32]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash32(pub [u8; 32]);

/// The place of an entry in the log of its device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryRef {
    pub device: DeviceId,
    /// A random number, never zero. A device takes a new one when it starts a new log,
    /// for example after it is restored from a backup.
    pub incarnation: u64,
    /// Counted from 1.
    pub seq: u64,
}

/// An entry together with its hash. The number alone is not enough: after a fork, two
/// entries have the same one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LogHead {
    pub entry: EntryRef,
    pub hash: Hash32,
}

/// The operation that created a version, or a [`Pin`](crate::ops::Op::Pin).
///
/// A version is a [`Put`](crate::ops::Op::Put) or any [`Create`](crate::ops::Op::Create) of a
/// folder. The entry does not have to be in [`EntryBody::deps`](crate::entry::EntryBody::deps).
/// A name of anything else has no effect, which is not an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VersionId {
    /// An earlier operation of the entry that holds this ID. An entry cannot contain
    /// its own hash.
    SameEntry {
        /// Position in [`EntryBody::ops`](crate::entry::EntryBody::ops), counted from 0.
        op: u16,
    },
    /// An operation of the entry with this hash.
    OtherEntry {
        hash: Hash32,
        /// As in [`SameEntry`](Self::SameEntry).
        op: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EpochId {
    /// Counted from 1.
    pub number: u32,
    pub hash: Hash32,
}

impl EntryRef {
    /// The log this entry belongs to within its folder.
    pub fn log(&self) -> (DeviceId, u64) {
        (self.device, self.incarnation)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut device = Slot::new("device");
        let mut incarnation = Slot::new("incarnation");
        let mut seq = Slot::new("seq");
        for field in Fields::new(bytes) {
            let field = field?;
            match field.number {
                1 => device.scalar(field, Field::array)?,
                2 => incarnation.scalar(field, Field::fixed64)?,
                3 => seq.scalar(field, Field::u64)?,
                _ => return Err(field.unknown()),
            }
        }
        Ok(Self {
            device: DeviceId(device.required()?),
            incarnation: incarnation.required_nonzero()?,
            seq: seq.required_nonzero()?,
        })
    }

    pub(crate) fn to_proto(self) -> proto::EntryRef {
        proto::EntryRef {
            device: self.device.0.to_vec(),
            incarnation: self.incarnation,
            seq: self.seq,
        }
    }
}

impl LogHead {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut entry = Slot::new("entry");
        let mut hash = Slot::new("hash");
        for field in Fields::new(bytes) {
            let field = field?;
            match field.number {
                1 => entry.message(field, EntryRef::decode)?,
                2 => hash.scalar(field, Field::array)?,
                _ => return Err(field.unknown()),
            }
        }
        Ok(Self {
            entry: entry.required()?,
            hash: Hash32(hash.required()?),
        })
    }

    pub(crate) fn to_proto(self) -> proto::LogHead {
        proto::LogHead {
            entry: Some(self.entry.to_proto()),
            hash: self.hash.0.to_vec(),
        }
    }
}

impl VersionId {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut entry_hash = Slot::new("entry_hash");
        let mut op = Slot::new("op");
        for field in Fields::new(bytes) {
            let field = field?;
            match field.number {
                1 => entry_hash.scalar(field, Field::array)?,
                2 => op.scalar(field, |field| {
                    field
                        .u16()
                        .filter(|op| usize::from(*op) < MAX_OPS_PER_ENTRY)
                })?,
                _ => return Err(field.unknown()),
            }
        }
        let op = op.or_zero();
        Ok(match entry_hash.optional() {
            Some(hash) => Self::OtherEntry {
                hash: Hash32(hash),
                op,
            },
            None => Self::SameEntry { op },
        })
    }

    pub(crate) fn to_proto(self) -> proto::VersionId {
        let (entry_hash, op) = match self {
            Self::SameEntry { op } => (None, op),
            Self::OtherEntry { hash, op } => (Some(hash.0.to_vec()), op),
        };
        proto::VersionId {
            entry_hash,
            op: op.into(),
        }
    }
}

impl EpochId {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut number = Slot::new("epoch number");
        let mut hash = Slot::new("epoch hash");
        for field in Fields::new(bytes) {
            let field = field?;
            match field.number {
                1 => number.scalar(field, Field::u32)?,
                2 => hash.scalar(field, Field::array)?,
                _ => return Err(field.unknown()),
            }
        }
        Ok(Self {
            number: number.required_nonzero()?,
            hash: Hash32(hash.required()?),
        })
    }

    pub(crate) fn to_proto(self) -> proto::Epoch {
        proto::Epoch {
            number: self.number,
            hash: self.hash.0.to_vec(),
        }
    }
}
