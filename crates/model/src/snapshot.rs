//! The state of a folder.
//!
//! Nothing follows a [`Restate`](wire::Op::Restate) yet. What is still going to change because of it
//! is marked with **Earlier rule**: the text before the mark is what the state is now, and the mark
//! says what comes instead.
//!
//! Some words have one meaning in all of this module:
//!
//! - An entry is *accepted* once the entry before it is accepted and its place in the log is
//!   right. The first entry of a log has none before it.
//! - A cut *covers* the entries that it names and those before them, as far as they are accepted.
//! - An accepted entry *counts* if its device was not removed, if all removals of its device
//!   cover it, or if an entry of a device that was not removed vouches for it.
//!   **Earlier rule**: nobody will vouch, and only the removals decide. The `Restate` of others does
//!   not make an entry count either.
//! - An entry *acts* if it counts, can be read, does not wait for anything, and the entry
//!   before it acts. Only then do its operations change the folder.
//!   **Earlier rule**: this will be called acting *by itself*, and such an entry also waits until
//!   everything that its own `Restate`s name is here and can be read. An entry that they name acts
//!   too, *by name*, even if it does not count. [`Snapshot::declined`] tells which operations do not
//!   run although their entry acts.
//! - A log *has gone past its cuts* if it has an acting entry that none of them covers.
//!   **Earlier rule**: only entries that act by themselves will matter for this.
//! - An entry is *settled* if a [`Settle`](wire::Op::Settle) names it, and this `Settle` is in an
//!   acting entry of a device that was not removed. If the log, the number and the hash do not
//!   belong together, or the entry is missing, nothing is settled yet, and nothing waits for it.
//!   This only ends [`Notice::Recoverable`] for the settled entry. It acts, or does not act, as
//!   before. The `Settle` also counts for [`Order::time`], even if nothing is settled.
//!   **Earlier rule**: such an entry will be declined, see [`Snapshot::declined`].
//! - A readable entry is *lost* if it does not act and will not act by itself any more. See
//!   [`Notice::Recoverable`].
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
    /// follows, and 1 if there are none. It follows the entry before it, those in its `deps`, and
    /// the entry of each [`Settle`](wire::Op::Settle) in it, whether its device was removed or not.
    /// If a named entry does not act or is not here, the acting entries of its log with
    /// smaller numbers stand in, except this entry itself and those that follow it by real names.
    /// It makes no difference which entries that do not act are here.
    ///
    /// **Earlier rule**: an entry will not follow what a `Settle` names, but the last entry that each
    /// `Restate` in it names, even if the `Restate` itself does nothing.
    ///
    /// So an acting entry has a larger time than all acting entries that its author had seen. There
    /// is one exception: the entries that stand in for others would make a circle together with real
    /// names. Those are left out, and an older name or place can win. For this, some entries must not
    /// act here, because they are missing, cannot be read or do not count, and there has to be a fork
    /// or a made-up name. Without a fork, a made-up name does this only if another entry of the
    /// circle needs one to stand in and does not follow the entry with the made-up name by real
    /// names.
    ///
    /// The order is right once the entries that were really named act. A new name for the node helps
    /// too. None of this changes which versions are closed.
    pub time: u64,
    pub at: EntryRef,
    /// Decides between two branches of one log.
    pub entry: Hash32,
    pub op: u16,
}

/// Depends only on the entries and cuts that have arrived, not on their order, nor on the
/// device that computes it or on what this device has applied before.
///
/// Entries in a wrong place change nothing here, see [`Misplaced`]. **Earlier rule**: such an entry
/// will be able to act by name.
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
    /// The `Pin`s that are not in force only because their version is not there: its entry is missing,
    /// cannot be read, does not act or is declined. Each is given with the name of this version. If the
    /// version comes, the pin is in force and moves to `pins`.
    ///
    /// The entry of the `Pin` acts and is not declined, and no `Unpin` in effect has cancelled it. A
    /// name that can never be a version of this node is not here.
    ///
    /// Always empty so far.
    pub idle_pins: BTreeMap<NodeId, BTreeSet<(OpId, OpId)>>,
    /// Questions that nobody can ask yet. The key is an operation of a removed device and what it is
    /// about: a `Delete` and one version that it would close, or an `Unpin` and one `Pin` that it
    /// would cancel. Without the waiting, each pair would be in a [`Notice::UnconfirmedDelete`] or a
    /// [`Notice::UnconfirmedUnpin`]. As long as it is here, it is not in such a notice, and the files
    /// stay as they are.
    ///
    /// The value is never empty. It has the entries that this device waits for, each with the log that
    /// ends the waiting for it once it is closed. All lists of removals of the author are taken
    /// together. Such an entry is missing here or cannot be read, for any reason, and it is one of these:
    ///
    /// - an entry that a list names, or one before it. The log is its own.
    /// - an entry that a [`Restate`](wire::Op::Restate) in one of those names. The log is the one of the
    ///   entry with the `Restate`. If several name it, each log is here, and all have to be closed.
    ///
    /// Nothing waits because of a log that is closed already, as in [`LogEnd::Closed`]. Nobody knows
    /// what is before a missing entry, so only its own name is here.
    ///
    /// Always empty so far.
    pub postponed: BTreeMap<(OpId, OpId), BTreeSet<(LogHead, LogId)>>,
    /// The entries whose `Create`, `Put`, `Move`, `Delete`, `Pin` and `Unpin` operations do not run
    /// because of an answer, a [`Settle`](wire::Op::Settle). Their other operations stay as they are.
    /// These are the names of all answers that are in force and that
    /// no [`Restate`](wire::Op::Restate) has lifted, exactly as they are written, whether such an
    /// entry is here or not.
    ///
    /// Always empty so far.
    pub declined: BTreeSet<LogHead>,
}

/// A log with all of its branches. Entries that do not count are not shown here, except with
/// [`Stop::Previous`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogView {
    /// The last acting entry of every branch and its logical time. Without a fork, there is at
    /// most one. **Earlier rule**: an entry that acts only by name will not be one.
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
    /// At least one cut is here, so nothing waits for entries of this log any more. **Earlier rule**:
    /// this will only be so for names in `deps`. An entry with a `Restate` always waits for what that
    /// names.
    Closed,
}

/// If there are several reasons, only the first one that fits is given, in this order:
///
/// 1. `Previous`;
/// 2. `Locked`, `Damaged` or `NewerFormat`, whichever the content is;
/// 3. `Dependencies`, with all names in `deps` that make the entry wait;
/// 4. `Restated`, with all such entries of every `Restate` in it.
///
/// So as long as `deps` make the entry wait, nothing is said about its `Restate`s.
///
/// The reason is chosen first. Then a closed log does not show `Previous`, `Damaged`, and a `Restated`
/// that has a `Missing` or a `Damaged` entry: [`Notice::Recoverable`] tells what is lost. But a log that
/// has gone past its cuts shows them again. The others are shown in a closed log too, because such an
/// entry waits and can still act. But the entry has to count, and the entry before it has to act,
/// unless it is the first entry of its log.
///
/// The others do not say that nothing is lost: entries after this one can be, and with `Dependencies`
/// also this one, if a `Restate` in it names a missing or damaged entry.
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
    /// The entries that the [`Restate`](wire::Op::Restate)s of this entry name and that are missing or
    /// cannot be read, each with the reason. Once all of them are here and can be read, this entry acts,
    /// also in a closed log.
    ///
    /// No cut ends the waiting, neither one of their logs nor one of the log of this entry. But if
    /// the log of this entry is closed and one of them is `Missing` or `Damaged`, this entry is
    /// lost, and [`Notice::Recoverable`] is shown instead of this. If all of them are `Locked` or
    /// `NewerFormat`, nothing is lost, and this is shown in a closed log too.
    ///
    /// Of each `Restate`, an entry that is missing is the last one here: nobody knows the name of
    /// the one before it. An entry that is here, but cannot be read, does not end the count.
    ///
    /// Not used so far.
    Restated(BTreeMap<LogHead, Unusable>),
    Locked,
    Damaged,
    /// Only an update of the program ends this, not the end of the log.
    NewerFormat,
}

/// Why nobody can use an entry that somebody has named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unusable {
    /// It is not here, or the log, the number and the hash do not belong together.
    Missing,
    Locked,
    NewerFormat,
    Damaged,
}

/// Why an entry will never be accepted. For all other rules it does not exist, so an entry
/// after it waits with [`Stop::Previous`]. If there are several reasons, the first one in this
/// list is given.
///
/// **Earlier rule**: if an entry that counts names it in a `Restate`, it will be kept and can act by
/// name. It is not accepted then either.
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
    ///
    /// It does not matter whether the author of the rename had seen the `Delete`: it may have had no
    /// effect at that time. Without this message, the node would then just be gone.
    RenamedAndDeleted(NodeId),
    /// Two different entries of this log that count, readable or not, have the same number. Not
    /// shown once the log is closed.
    Forked(LogId),
    /// This `Delete` of a removed device has not closed `versions`, and the user has to decide about
    /// them. Its entry acts, and nothing else has closed them. As for any `Delete`, these are versions
    /// of the same node from acting entries.
    ///
    /// There is at least one. A version that the `Delete` names and that is not here is closed, does
    /// not act, or needs no decision. The type allows that the `Delete` closes some versions and
    /// waits for the user because of others. So far, it closes all of them or none.
    ///
    /// To delete, a device writes its own `Delete` of these versions. To keep them, it writes them
    /// again: a `Put` for each different content of a file, or a `Create` of the same folder and
    /// after it a `Delete` of its earlier versions.
    UnconfirmedDelete {
        delete: OpId,
        versions: BTreeSet<OpId>,
    },
    /// This `Unpin` of a removed device has not cancelled `pins`, and the user has to decide about
    /// them. These are the operations that pin, not the versions that they keep. They are still in
    /// force, and there is at least one. The conditions are the same as for a `Delete`.
    ///
    /// To unpin, a device writes its own `Unpin`. To keep the version pinned, it writes a new `Pin`
    /// and after it an `Unpin` of the earlier ones.
    UnconfirmedUnpin { unpin: OpId, pins: BTreeSet<OpId> },
    /// Two versions of the node have the same contents, but only one is executable.
    ExecDiffers(NodeId),
    /// Changes are lost. A readable entry that does not act is lost in two cases:
    ///
    /// - Its device was removed, and it does not count.
    /// - Its log is closed, and an entry before it on its branch is damaged or missing. It does not
    ///   matter whether another one before it waits. Until the log is closed, a stop is shown
    ///   instead. **Earlier rule**: the same will be so if a [`Restate`](wire::Op::Restate) in this
    ///   entry, or in one before it on its branch, names a damaged or missing entry.
    ///
    /// First, settled entries are left out, and entries without a `Create`, `Put`, `Move`, `Delete`,
    /// `Pin` or `Unpin`. The other lost entries of one branch that have no missing entry between
    /// them are a chain. There is one message for a chain, with its last entry. A chain that is a
    /// part of another one has no message of its own.
    ///
    /// Nothing else ends the message. A later `Put` or `Delete` of the chain does not, because a
    /// thief can have written it, and neither do equal contents or a name in the `base` of another
    /// entry.
    Recoverable(LogHead),
}
