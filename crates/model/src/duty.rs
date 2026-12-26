//! What a device has to remember, to write and to keep on its disk because of entries that are lost or
//! do not act any more.
//!
//! So far, these are only types. Nothing fills them yet.
//!
//! Operations that a device has to write are a `Vec<Op>`. It has what fits into one entry, in this
//! order, and is empty if there is nothing to write. The caller writes the entry and asks again, until
//! it is empty.

use std::collections::{BTreeMap, BTreeSet};

use wire::{LogHead, Op};

use crate::input::LastEntries;

/// What an entry has done on this device. The larger one stays, also if the entry is lost, does not act
/// any more or is declined later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mark {
    /// It has acted here, by itself or by name, but it was always declined. So an
    /// [`Ack`](Op::Ack) can include it, but this device does not bring its operations back.
    Acted,
    /// It has acted here and was not declined at that time. It does not matter whether the files have
    /// changed.
    Applied,
}

/// All entries that have acted on this device. The caller keeps this in its database, together with
/// the entries.
pub type Memory = BTreeMap<LogHead, Remembered>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remembered {
    pub mark: Mark,
    /// The operations of an [applied](Mark::Applied) entry. The device needs them if it has written the
    /// entry itself and nobody has it any more. `None` if the device does not know them, for example
    /// after it was restored from an old copy.
    pub ops: Option<Vec<Op>>,
}

/// Whether a version that is on the disk of this device may be taken away or replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnDisk {
    /// Its entry acts, is not declined, and nothing has closed the version. So it stays.
    Open,
    /// An acting operation has closed it, so it may go.
    Closed,
    /// Its entry is declined, and an answer about it is carried out, so it may go.
    Declined,
    /// Its entry is declined, but no answer is carried out yet. The version stays until these entries are
    /// here and can be read.
    Waits(BTreeSet<LogHead>),
    /// Only the user can decide: the entry of the version is missing or does not act, or all answers
    /// about it were lifted here once.
    Ask,
}

/// What an [`Ack`](Op::Ack) at the end of a branch would confirm.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Confirmation {
    /// All that it could confirm on any device, also what is not accepted here.
    pub entries: BTreeSet<LogHead>,
    /// Those that are not here or have never acted here. The device may write the `Ack` only if there
    /// are none.
    pub in_the_way: BTreeSet<LogHead>,
}

/// What an administrator writes to remove a device. Both parts come from one state, so nothing else may
/// arrive between them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BeforeRemoval {
    /// The answers that would not be in force any more after the removal. The administrator repeats them
    /// first.
    pub settles: Vec<Op>,
    /// The list for the record. The entries that the administrator writes with `settles` are not here,
    /// so it has to put the last of them in the place of the end of its own log.
    pub list: LastEntries,
}
