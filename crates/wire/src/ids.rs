//! Identifiers. Their order is the order the synchronization rules use.

use crate::limits::MAX_OPS_PER_ENTRY;
use crate::reader::{Field, Fields, Slot};
use crate::{WireError, proto};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FolderId(pub [u8; 16]);

/// A file, a folder or a symbolic link. It survives renames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub [u8; 16]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId(pub [u8; 32]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash32(pub [u8; 32]);

/// The place of an entry in the log of its device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryRef {
    pub device: DeviceId,
    /// Grows when the device is restored from a backup and starts a new log.
    pub incarnation: u32,
    /// Counted from 1.
    pub seq: u64,
}

/// The operation that created a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VersionId {
    pub entry: EntryRef,
    /// Position in [`EntryBody::ops`](crate::entry::EntryBody::ops), counted from 0.
    pub op: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EpochId {
    pub number: u32,
    pub hash: Hash32,
}

impl EntryRef {
    /// The log this entry belongs to within its folder.
    pub(crate) fn log(&self) -> (DeviceId, u32) {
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
                2 => incarnation.scalar(field, Field::u32)?,
                3 => seq.scalar(field, Field::u64)?,
                _ => return Err(field.unknown()),
            }
        }
        Ok(Self {
            device: DeviceId(device.required()?),
            incarnation: incarnation.or_zero(),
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

impl VersionId {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut entry = Slot::new("entry");
        let mut op = Slot::new("op");
        for field in Fields::new(bytes) {
            let field = field?;
            match field.number {
                1 => entry.message(field, EntryRef::decode)?,
                2 => op.scalar(field, |field| {
                    field
                        .u16()
                        .filter(|op| usize::from(*op) < MAX_OPS_PER_ENTRY)
                })?,
                _ => return Err(field.unknown()),
            }
        }
        Ok(Self {
            entry: entry.required()?,
            op: op.or_zero(),
        })
    }

    pub(crate) fn to_proto(self) -> proto::VersionId {
        proto::VersionId {
            entry: Some(self.entry.to_proto()),
            op: self.op.into(),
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
            number: number.or_zero(),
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
