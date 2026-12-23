//! What a device has received: log entries, and records that cut logs.

use std::collections::{BTreeMap, BTreeSet};

use crypto::VerifiedEntry;
use wire::{DeviceId, EntryBody, EntryRef, EpochId, Hash32, LogHead};

/// A device and its incarnation, as [`EntryRef::log`] gives them.
pub type LogId = (DeviceId, u64);

/// An entry with valid signatures, written by an administrator or a member of the group, who
/// may have been removed since.
///
/// Its place in the log is not checked yet, and neither is whether it counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub at: EntryRef,
    pub hash: Hash32,
    /// 32 zero bytes in the first entry of a log.
    pub prev_hash: Hash32,
    pub epoch: EpochId,
    pub content: Content,
}

/// What is known about the encrypted part of an entry.
///
/// If one entry arrives several times, the largest of `Locked < NewerFormat < Damaged < Opened`
/// stays, whatever the order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Opened(EntryBody),
    /// The secret of the epoch is not known yet, so the branch waits.
    Locked,
    /// The entry could not be decrypted, or its contents break the format.
    Damaged,
    /// The entry has an unknown operation or field, so the program has to be updated.
    NewerFormat,
}

impl Entry {
    pub fn from_verified(entry: &VerifiedEntry, content: Content) -> Self {
        let header = entry.header();
        Self {
            at: header.entry,
            hash: entry.hash(),
            prev_hash: header.prev_hash,
            epoch: header.epoch,
            content,
        }
    }

    /// How other entries and cuts name this one.
    pub fn head(&self) -> LogHead {
        LogHead {
            entry: self.at,
            hash: self.hash,
        }
    }
}

/// An entry that a cut names. The log is known from the cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct End {
    pub seq: u64,
    pub hash: Hash32,
}

/// A record that says where logs end. Several of them can be about one log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cut {
    /// The device was removed from the group. This is about all of its logs.
    Device {
        device: DeviceId,
        /// By incarnation, one end for each branch of the log. A log that is not here, or that
        /// has no ends, ends before its first entry.
        logs: BTreeMap<u64, BTreeSet<End>>,
    },
    /// One log was closed. The device stays in the group, and its other logs go on.
    Log {
        log: LogId,
        /// `None` if the log ends before its first entry.
        end: Option<End>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    Entry(Entry),
    Cut(Cut),
}
