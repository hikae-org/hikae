//! Renames that nobody had seen who deleted the node.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use wire::NodeId;

use crate::log::{EntryNo, Logs, OpNo};
use crate::seen::LogNo;

/// The renames and deletions of all nodes.
///
/// Who had seen a rename depends only on its log and number. So for every log, it is enough to
/// know the largest number that somebody had seen.
#[derive(Debug, Clone, Default)]
pub(crate) struct Renames {
    /// Each with the log and the number of its entry. Skipped moves are left out.
    moves: BTreeSet<(NodeId, LogNo, u64, OpNo)>,
    /// The entries with a `Delete` that closes a version of the node.
    deletions: BTreeSet<(NodeId, EntryNo)>,
    /// For each log that has renamed the node, the largest number that one of these entries has
    /// seen.
    seen: BTreeMap<(NodeId, LogNo), u64>,
}

impl Renames {
    /// Adds a `Move` that is not skipped.
    pub(crate) fn add(&mut self, logs: &Logs, id: NodeId, no: OpNo) {
        let (log, seq) = logs.number(no.entry);
        self.moves.insert((id, log, seq, no));
        if !self.seen.contains_key(&(id, log)) {
            let by = self.deletions.range((id, 0)..=(id, EntryNo::MAX));
            let seen = by.map(|(_, by)| logs.last_seen(*by, log)).max();
            self.seen.insert((id, log), seen.unwrap_or(0));
        }
    }

    pub(crate) fn remove(&mut self, logs: &Logs, id: NodeId, no: OpNo) {
        let (log, seq) = logs.number(no.entry);
        self.moves.remove(&(id, log, seq, no));
    }

    /// Adds an entry with a `Delete` that closes a version of the node. The answer is whether this
    /// can end a message.
    pub(crate) fn add_deletion(&mut self, logs: &Logs, id: NodeId, by: EntryNo) -> bool {
        if !self.deletions.insert((id, by)) {
            return false;
        }
        let mut is_renamed = false;
        for ((_, log), seen) in self.seen.range_mut((id, 0)..=(id, LogNo::MAX)) {
            *seen = (*seen).max(logs.last_seen(by, *log));
            is_renamed = true;
        }
        is_renamed
    }

    /// The nodes with a rename that nobody had seen who closed a version of the node by a
    /// `Delete`. There is at least one such `Delete`. A node can be there several times.
    pub(crate) fn unseen(&self) -> impl Iterator<Item = NodeId> {
        let unseen = self.seen.iter().filter(|((id, log), seen)| {
            let later = (
                Bound::Excluded((*id, *log, **seen, OpNo::LAST)),
                Bound::Included((*id, *log, u64::MAX, OpNo::LAST)),
            );
            let mut deletions = self.deletions.range((*id, 0)..=(*id, EntryNo::MAX));
            self.moves.range(later).next().is_some() && deletions.next().is_some()
        });
        unseen.map(|((id, _), _)| *id)
    }
}
