//! The state of a folder.
//!
//! Some words have one meaning in all of this module:
//!
//! - An entry is *accepted* once the entry before it is accepted and its place in the log is
//!   right. The first entry of a log has none before it.
//! - An accepted entry *counts* if its device was not removed, if all removals of its device
//!   cover it, or if an entry of a device that was not removed vouches for it.
//! - An entry *acts* if it counts, can be read, does not wait for anything, and the entry
//!   before it acts. Only then do its operations change the folder.
//! - An entry *covers* itself, the entries before it, all entries that it or those name in
//!   `deps`, and the entries before these. The `deps` of other logs do not add anything.
//! - The author of an entry *had seen* what the entry covers. For `base`, `Pin` and `Unpin`,
//!   this includes the entries that stand in for a named entry that does not act, even those
//!   that are left out of the logical time because of a circle.

use std::collections::{BTreeMap, BTreeSet};

use wire::{EntryRef, Hash32, LogHead, Manifest, Mtime, NodeId, NodeKind, VersionId};

use crate::input::LogId;

/// An operation of a known entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpId {
    pub entry: Hash32,
    /// Position in [`EntryBody::ops`](wire::EntryBody::ops), counted from 0.
    pub op: u16,
}

impl From<OpId> for VersionId {
    fn from(id: OpId) -> Self {
        Self::OtherEntry {
            hash: id.entry,
            op: id.op,
        }
    }
}

/// The place of an operation among all operations of the folder. Values are compared field by
/// field, from the first to the last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Order {
    /// The logical time of the entry: one more than the largest time among the entries it
    /// follows, and 1 if there are none.
    pub time: u64,
    pub at: EntryRef,
    /// Decides between two branches of one log.
    pub entry: Hash32,
    pub op: u16,
}

/// Depends only on the entries and cuts that have arrived, not on their order, nor on the
/// device that computes it or on what this device has applied before.
///
/// Entries in a wrong place change nothing here, see [`Misplaced`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// The logs that have an entry that counts, a stop or a missing end. All lists of a
    /// [`LogView`] can be empty: a closed log whose first entry is damaged has nothing to show.
    pub logs: BTreeMap<LogId, LogView>,
    /// Every node that an acting entry creates, writes or moves, deleted ones too. Being named
    /// as a parent is not enough.
    pub nodes: BTreeMap<NodeId, NodeView>,
    /// The pins in force, each with the version it keeps. Nodes without pins are left out.
    pub pins: BTreeMap<NodeId, BTreeSet<(OpId, OpId)>>,
    pub notices: BTreeSet<Notice>,
}

/// A log with all of its branches. Entries that do not count are not shown here, except with
/// [`Stop::Previous`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogView {
    /// The last acting entry of every branch and its logical time. Without a fork, there is at
    /// most one.
    pub tips: BTreeMap<LogHead, u64>,
    /// Where a branch does not go on, and why. Later entries of the branch are not listed.
    pub stops: BTreeMap<LogHead, Stop>,
    pub end: LogEnd,
    /// Named by the cuts of this log, but not accepted: the entry is missing or in a wrong
    /// place, or this is so for one before it. It is always the named entry that is listed. A
    /// name whose hash belongs to another number or log is a missing entry.
    pub missing_ends: BTreeSet<LogHead>,
}

/// A cut of a log is here if all entries that it names in this log are accepted, readable or
/// not. A cut before the first entry is always here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogEnd {
    /// There are no cuts of this log.
    Open,
    /// There are cuts, but none of them is here.
    Waiting,
    /// At least one cut is here, so nothing waits for entries of this log any more.
    Closed,
}

/// If there are several reasons, the first one that fits is given: `Previous`, then an
/// unreadable content, then `Dependencies`.
///
/// A closed log shows only `Dependencies` and `Locked`. For the others,
/// [`Notice::Recoverable`] tells what is lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// The entry before this one is missing or in a wrong place. So this one is not accepted,
    /// but it is shown anyway. Only the first such entry of a branch is.
    ///
    /// The name comes from this entry alone: the same log, the number before its own, and its
    /// `prev_hash`. Not used for a removed device or a closed log.
    Previous(LogHead),
    /// The names in `deps` of this entry that make it wait, exactly as they are there. These
    /// entries do not act, whether they have arrived or not, and no cut of their logs is here.
    /// What they wait for themselves is not listed.
    Dependencies(BTreeSet<LogHead>),
    Locked,
    Damaged,
    NewerFormat,
}

/// Why an entry will never be accepted. For all other rules it does not exist, so an entry
/// after it waits with [`Stop::Previous`]. If there are several reasons, the first one in this
/// list is given.
///
/// `FirstEntry` is checked at once, the others when the entry before is accepted. Until then,
/// the entry waits.
///
/// This is not a part of [`Snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Misplaced {
    /// Only one of the two holds: the number is 1, the previous hash is zero.
    FirstEntry,
    /// The entry before it belongs to another log.
    OtherLog,
    /// The number is not one more than the number of the entry before it.
    Number,
    /// The epoch is lower than the one of the entry before it. Epochs are compared by number,
    /// then by hash.
    OlderEpoch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeView {
    pub id: NodeId,
    /// `None` if no acting entry creates the node.
    pub kind: Option<NodeKind>,
    /// The smallest `Create` of the node, which also decides its kind.
    pub created: Option<Order>,
    /// The parent and the name, before any rule about how names are shown. The parent can be
    /// unknown or not a folder.
    pub place: Option<(NodeId, String)>,
    /// The versions that nothing has closed, the largest order first.
    pub versions: Vec<VersionView>,
    /// Whether the node has a version here or, if it is a folder, holds a shown node at any
    /// depth.
    pub shown: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionView {
    /// Names the same operation as `order`.
    pub id: OpId,
    pub order: Order,
    /// `None` for a folder. Its versions are the operations that create it.
    pub file: Option<FileVersion>,
}

/// The contents of a file, or the target of a symbolic link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileVersion {
    pub manifest: Manifest,
    pub mtime: Mtime,
    pub exec: bool,
}

/// Something that the user has to know. What a branch waits for is in [`LogView::stops`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Notice {
    /// This `Move` would have put a node into itself, so it was skipped. A `Create` that would
    /// do so only gives the node no place, see `NoParent`. There is no message about a second
    /// `Create` of a node either.
    MoveSkipped(OpId),
    /// This `Put` writes into a folder, or its target of a symbolic link has a wrong form.
    NoEffect(OpId),
    /// A shown node that nothing creates.
    NoCreate(NodeId),
    /// A shown node that was created, but has no place, or its parent is not a folder.
    NoParent(NodeId),
    /// All versions of the node are closed, at least one of them by a `Delete`. And there is an
    /// acting rename, not a skipped one, that is not covered by any entry whose `Delete` closed
    /// a version of the node. It does not matter whether the node is shown.
    RenamedAndDeleted(NodeId),
    /// Two different entries of this log that count, readable or not, have the same number. Not
    /// shown once the log is closed.
    Forked(LogId),
    /// This `Delete` of a removed device has no effect until the user confirms it. At least one
    /// version that it would close is still there. As for any `Delete`, that is a version of
    /// the same node, from an acting entry that its author had seen.
    UnconfirmedDelete(OpId),
    /// This `Unpin` of a removed device has no effect until the user confirms it. At least one
    /// pin that it would cancel is still in force. The conditions are the same as for a
    /// `Delete`.
    UnconfirmedUnpin(OpId),
    /// Two versions of the node have the same contents, but only one is executable.
    ExecDiffers(NodeId),
    /// The changes of a chain can be restored. A chain is made of the readable entries of a
    /// branch that will not act by themselves any more, and this is the last of them. It begins
    /// after the last acting entry or after a missing one. An unreadable entry does not split a
    /// chain, a missing one does.
    ///
    /// The message ends when the last entry of the chain acts, or when every version that a
    /// `Put` of the chain makes and no later `Put` or `Delete` of the chain names in `base` is
    /// there again: the same node has a version with the same manifest from an acting entry
    /// that the entry with the lost version does not cover. If the chain begins after a missing
    /// entry, accepted entries of the log with a smaller number than the entry with the lost
    /// version are taken as covered too. If it has no such versions, only the first case ends
    /// the message.
    Recoverable(LogHead),
}
