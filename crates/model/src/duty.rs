//! What a device has to remember, to write and to keep on its disk because of entries that are lost or
//! do not act any more.
//!
//! So far, these are only types. Nothing fills them yet.
//!
//! Operations that a device has to write are a `Vec<Op>`. They stand in the entry in this order, and
//! nothing else is in it. The operations alone fit into one entry. If they do not fit together with
//! `deps`, the caller first writes an entry that has only the `deps`. After each entry, the caller
//! inserts it and asks again, until the `Vec` is empty: then there is nothing to write.
//!
//! How names are divided into operations and entries is free, so two programs can differ in this. To
//! compare them, compare the names.

use std::collections::{BTreeMap, BTreeSet};

use wire::{LogHead, Op};

use crate::input::LastEntries;

/// What an entry has done on this device. The larger one stays, also if the entry is lost, does not act
/// any more or is declined later.
///
/// The model sets marks at the end of each call that adds entries or cuts, from the state after the
/// whole call: every entry that acts then gets `Acted` if it is declined, and `Applied` if not. States
/// between the entries of one call do not exist. So if X:2 answers X:1 and both come in one call, X:1 is
/// `Acted`. If X:1 comes in an earlier call, it is `Applied`.
///
/// The caller stores new entries and their marks in one transaction. At the start of the program, it
/// gives back the marks and all cuts first, and then all entries in one call. Cuts that arrive together
/// are one call too.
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

/// Answers that a [`Restate`](Op::Restate) has lifted on this device at least once: for each entry,
/// the entries whose [`Settle`](Op::Settle) of it was lifted. [`OnDisk`] needs this, because a lost
/// `Restate` does not lift anything any more.
///
/// The model adds to it at the same moment as it sets a [`Mark`]. Each `Restate` in an entry that acts
/// by itself then adds every entry that it names, together with every row of its `against`. It does not
/// matter whether the entry with the answer is here, whether it has such an answer, or whether the named
/// entry has ever acted here. An entry that acts only by name adds nothing.
///
/// Nothing is ever taken out. The caller keeps this in its database, together with [`Memory`].
pub type Lifted = BTreeMap<LogHead, BTreeSet<LogHead>>;

/// Whether a version that is on the disk of this device may be taken away or replaced.
///
/// The first one of these that fits:
///
/// 1. `Closed`, also if the entry of the version is missing, declined or does not act.
/// 2. If the entry of the version is declined: `Declined`, `Waits` or `Ask`, also if this entry is
///    missing or does not act. For this, take the answers about it that are in force and that no
///    `Restate` lifts now, without those that were [`Lifted`] here once. If none is left, it is `Ask`. If
///    at least one of them is carried out, it is `Declined`. Otherwise it is `Waits`.
/// 3. `Open`, if the entry of the version acts.
/// 4. `Ask`.
///
/// An answer is *carried out* if the entry that has it acts, by itself or by name, and is not declined.
/// If that entry is declined, an answer about it has to be carried out instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnDisk {
    /// Its entry acts and is not declined, and nothing has closed the version. So it stays.
    Open,
    /// An operation in effect has closed it, so it may go. This operation names the version in its
    /// `base` on the same node, and its entry acts and is not declined. For a `Delete` of a removed
    /// device, a list also has to confirm it for this version.
    Closed,
    /// Its entry is declined, and an answer about it is carried out, so it may go.
    Declined,
    /// Its entry is declined, but no answer is carried out yet. The version stays until one of them is.
    ///
    /// These are the entries with these answers, not what they wait for themselves: that is in their
    /// [`Stop`](crate::snapshot::Stop)s. If one of them is declined, the entries with the answers about
    /// it are here instead of it. All of these do not act, and it is enough if one of them does later.
    /// Never empty.
    Waits(BTreeSet<LogHead>),
    /// Only the user can decide. Until then, the version stays.
    Ask,
}

/// What an [`Ack`](Op::Ack) would confirm if the device wrote it into the next entry of a log, with all
/// `deps` that this entry needs. The entry itself is not here. It has no [`Restate`](Op::Restate): a
/// device writes that into an entry before it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Confirmation {
    /// All that it could confirm on any device:
    ///
    /// - the entries before the new one on its branch;
    /// - the entries that `deps` name, in the new entry and in the others of this branch, and all
    ///   entries before those;
    /// - the entries that a `Restate` names in one of all these. The entries before such a name are not
    ///   added, and neither is what a `Restate` in a named entry names.
    ///
    /// It does not matter whether an entry is accepted, acts or can be read here: elsewhere it can act.
    /// If an entry is missing, its name is here, and nobody knows what is before it.
    pub entries: BTreeSet<LogHead>,
    /// Those of `entries` that are not here or have no [`Mark`]. The device may write the `Ack` only if
    /// there are none. If some will never come, it needs a new incarnation.
    pub in_the_way: BTreeSet<LogHead>,
}

/// What an administrator has to do next to remove a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeforeRemoval {
    /// First repeat these answers. They are [`Settle`](Op::Settle)s, at least one, and as many as fit
    /// into one entry. The administrator writes this entry, inserts it and asks again.
    ///
    /// They name every entry that is here and is declined only by answers that do not outlast the
    /// removal. Such an answer is from the device to be removed, or its entry does not belong to the
    /// list: the list does not name it, it is not before a named one, and no [`Restate`](Op::Restate)
    /// in all of these names it. Answers that are lifted do not count.
    Settle(Vec<Op>),
    /// All answers are safe. This is the list for the record: for each log of each device, removed or
    /// not, the last entry of each branch that acts by itself. A log without such an entry is not here,
    /// and neither are the logs that the caller has left out because the record would be too large.
    ///
    /// It belongs to this state. If an entry or a cut arrives before the record is signed, ask again.
    Remove(LastEntries),
}
