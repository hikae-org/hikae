//! The state of a folder.
//!
//! Some words have one meaning in all of this module:
//!
//! - An entry is *accepted* once the entry before it is accepted and its place in the log is
//!   right. The first entry of a log has none before it.
//! - A cut *covers* the entries that it names and those before them, as far as they are accepted.
//! - An accepted entry *counts* if its device was not removed, if all removals of its device
//!   cover it, or if an entry of a device that was not removed vouches for it.
//! - An entry *acts* if it counts, can be read, does not wait for anything, and the entry
//!   before it acts. Only then do its operations change the folder.
//! - A log *has gone past its cuts* if it has an acting entry that none of them covers.
//! - An entry is *settled* if a [`Settle`](wire::Op::Settle) names it, as the last of its entries or
//!   as one of those before it, and this `Settle` is in an acting entry of a device that was not
//!   removed. A settled entry can be missing, readable or not. A `Settle` changes only
//!   [`Notice::Recoverable`]: it does not vouch for an entry and closes no version.
//!
//! A name in `base`, `Pin` or `Unpin` has an effect if it names an operation of the right kind on
//! the same node, in an entry that acts. It does not matter whether `deps` name that entry.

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
/// A closed log does not show `Previous` and `Damaged`: [`Notice::Recoverable`] tells what is lost
/// after them. But a log that has gone past its cuts shows them again. The others are always
/// shown, because such an entry waits and can still act.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// The entry before this one is missing or in a wrong place, or it belongs to another log and
    /// is not accepted. So this one is not accepted either, but it is shown anyway. Only the first
    /// such entry of a branch is.
    ///
    /// The name comes from this entry alone: the same log, the number before its own, and its
    /// `prev_hash`. Not used for a removed device.
    Previous(LogHead),
    /// The names in `deps` of this entry that make it wait, exactly as they are there. These
    /// entries do not act, whether they have arrived or not, and no cut of their logs is here.
    /// What they wait for themselves is not listed.
    Dependencies(BTreeSet<LogHead>),
    Locked,
    Damaged,
    /// Only an update of the program ends this. Until then, the entries after this one wait too.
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
    /// As the ID tells it. `None` if no acting entry creates the node.
    pub kind: Option<NodeKind>,
    /// The smallest `Create` of the node. No other one can give it a place.
    pub created: Option<Order>,
    /// The parent and the name, before any rule about how names are shown. The parent can be a
    /// folder that nothing creates.
    pub place: Option<(NodeId, String)>,
    /// The versions that nothing has closed, the largest order first.
    pub versions: Vec<VersionView>,
    /// Whether the node has a version here or, if it is a folder, holds a shown node at any
    /// depth.
    ///
    /// A folder that nothing creates is not shown. The nodes in it are shown as if they had no
    /// parent, so they do not keep any folder above it.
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
    /// This `Move` would have put a node into itself, so it was skipped. All places count for this,
    /// also those of folders that nothing creates, because their `Create` can arrive later.
    ///
    /// If the smallest `Create` would do so, no `Create` gives the node a place, see `NoParent`.
    /// There is no message about a second `Create` of a node either.
    MoveSkipped(OpId),
    /// A shown file or symbolic link that nothing creates.
    NoCreate(NodeId),
    /// A shown node that was created, but has no place. Or any shown node, created or not, that lies
    /// in a folder that nothing creates. So a node can have both this message and `NoCreate`.
    NoParent(NodeId),
    /// All versions of the node are closed, at least one of them by a `Delete`. And there is an
    /// acting rename, not a skipped one, that nobody had seen whose `Delete` closed a version of
    /// the node. It does not matter whether the node is shown.
    ///
    /// The author of a `Delete` had seen a rename if its entry, or one before it on its branch, is
    /// in the log of the rename and has the same number or a larger one, or names such an entry in
    /// `deps`. The branches of a log are not told apart here.
    RenamedAndDeleted(NodeId),
    /// Two different entries of this log that count, readable or not, have the same number. Not
    /// shown once the log is closed.
    Forked(LogId),
    /// This `Delete` of a removed device has no effect until the user confirms it. At least one
    /// version that it would close is still there. As for any `Delete`, that is a version of
    /// the same node from an acting entry.
    UnconfirmedDelete(OpId),
    /// This `Unpin` of a removed device has no effect until the user confirms it. At least one
    /// pin that it would cancel is still in force. The conditions are the same as for a
    /// `Delete`.
    UnconfirmedUnpin(OpId),
    /// Two versions of the node have the same contents, but only one is executable.
    ExecDiffers(NodeId),
    /// Changes are lost and can be restored. A readable entry is lost if it will not act by itself
    /// any more. This is so in two cases:
    ///
    /// - Its device was removed, and it does not count or an entry before it is missing.
    /// - Its log is closed, and an entry before it on its branch is damaged or missing.
    ///
    /// An entry after one that is shown with [`Stop::NewerFormat`] is not lost.
    ///
    /// The lost entries of a branch after its last acting entry, or after a missing one, are a
    /// chain. An unreadable entry does not split a chain, a missing one does. If all of a chain is
    /// in a longer one, only the longer one matters.
    ///
    /// There is one message for a chain, with its last entry that is not settled. It is there while
    /// an entry of the chain that is not settled has a `Create`, `Put`, `Move`, `Delete`, `Pin` or
    /// `Unpin`. Nothing else ends it. A later `Put` or `Delete` of the chain does not, because a
    /// thief can have written it, and neither do equal contents or a name in the `base` of another
    /// entry.
    Recoverable(LogHead),
}
