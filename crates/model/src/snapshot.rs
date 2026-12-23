//! The state of a folder.
//!
//! Some words have one meaning in all of this module:
//!
//! - An entry is *accepted* once the entry before it is accepted and its place in the log is
//!   right. The first entry of a log has none before it.
//! - An accepted entry *counts*, unless its device was removed and neither the removals nor
//!   an entry of another device keep it.
//! - An entry *acts* if it counts, can be read, does not wait for anything, and the entry
//!   before it acts. Only then do its operations change the folder.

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
    /// Only logs about which [`LogView`] has something to say in `tips`, `stops` or
    /// `missing_ends`.
    pub logs: BTreeMap<LogId, LogView>,
    /// Every node that an acting entry creates, writes or moves, deleted ones too. Being named
    /// as a parent is not enough.
    pub nodes: BTreeMap<NodeId, NodeView>,
    /// The pins in force, each with the version it keeps. Nodes without pins are left out.
    pub pins: BTreeMap<NodeId, BTreeSet<(OpId, OpId)>>,
    pub notices: BTreeSet<Notice>,
}

/// A log with all of its branches. Entries that do not count are not shown here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogView {
    /// The last acting entry of every branch and its logical time. Without a fork, there is at
    /// most one.
    pub tips: BTreeMap<LogHead, u64>,
    /// Where a branch does not go on, and why. Later entries of the branch are not listed.
    pub stops: BTreeMap<LogHead, Stop>,
    pub end: LogEnd,
    /// Named by the cuts of this log, but not accepted yet.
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

/// If there are several reasons, an unreadable content comes before missing dependencies.
///
/// A closed log shows only `Dependencies` and `Locked`. For the others,
/// [`Notice::Recoverable`] tells what is lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// The entry before this one is not accepted, so nothing is known about the place of this
    /// one. Not used for a removed device.
    Previous(LogHead),
    /// The entry waits for these entries, which it names itself, exactly as it names them.
    Dependencies(BTreeSet<LogHead>),
    Locked,
    Damaged,
    NewerFormat,
}

/// Why an entry is not accepted, now or ever. For all other rules it does not exist, so an
/// entry after it waits with [`Stop::Previous`]. If there are several reasons, the first one
/// in this list is given.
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
    /// This `Move` would have put a folder into itself.
    MoveSkipped(OpId),
    /// This `Put` writes into a folder, or its target of a symbolic link has a wrong form.
    NoEffect(OpId),
    /// A shown node that nothing creates.
    NoCreate(NodeId),
    /// A shown node that was created, but has no place, or its parent is not a folder.
    NoParent(NodeId),
    /// All versions of the node are closed, and there is an acting rename that none of the
    /// devices that deleted the node had seen.
    RenamedAndDeleted(NodeId),
    /// Two different entries of this log that count have the same number. Not shown once the
    /// log is closed.
    Forked(LogId),
    /// This `Delete` of a removed device has no effect until the user confirms it. At least one
    /// version that it would close is still there.
    UnconfirmedDelete(OpId),
    /// This `Unpin` of a removed device has no effect until the user confirms it. At least one
    /// pin that it names is still in force.
    UnconfirmedUnpin(OpId),
    /// Two versions of the node have the same contents, but only one is executable.
    ExecDiffers(NodeId),
    /// The last readable entry of a branch that will not act by itself any more. The changes of
    /// the entries up to it can be restored.
    Recoverable(LogHead),
}
