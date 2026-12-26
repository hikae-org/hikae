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

/// Entries in the logs of all devices, one for each branch of a log. A log without any is the same as
/// one that is not here.
pub type LastEntries = BTreeMap<LogId, BTreeSet<End>>;

/// A record that says where logs end. Several of them can be about one log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cut {
    /// The device was removed from the group. This is about all of its logs.
    Device {
        device: DeviceId,
        /// What the administrator had: the last entries that acted by themselves there, for the logs
        /// of all devices in this folder. Those of `device` itself are the ends of its logs, and any
        /// other log of it ends before its first entry.
        ///
        /// Two removals with different lists are two records, even if [`ends`](Cut::ends) are the
        /// same: each list has to confirm a deletion alone, and they are never put together.
        list: LastEntries,
    },
    /// One log was closed. The device stays in the group, and its other logs go on.
    Log {
        log: LogId,
        /// `None` if the log ends before its first entry.
        end: Option<End>,
    },
}

impl Cut {
    /// Where this record says that logs end. For a removal, that is the part of its list about the
    /// removed device. This is not enough to tell two removals apart.
    pub fn ends(&self) -> LastEntries {
        match self {
            Self::Device { device, list } => {
                let own = list.iter().filter(|((of, _), _)| of == device);
                own.map(|(log, ends)| (*log, ends.clone())).collect()
            }
            Self::Log { log, end } => LastEntries::from([(*log, end.iter().copied().collect())]),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    Entry(Entry),
    Cut(Cut),
}
