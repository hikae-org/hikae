//! Renames that nobody had seen who deleted the node.

use std::collections::{BTreeMap, BTreeSet};

use wire::{NodeId, NodeKind};

use crate::log::{EntryNo, Logs, OpNo};
use crate::seen::LogNo;

/// The last rename of a node in one log.
#[derive(Debug, Clone, Copy, Default)]
struct Rename {
    seq: u64,
    /// It has been compared with so many deletions of the node, in the order of arrival.
    compared: usize,
    /// The largest number of the log that one of these deletions had seen. It can be too small,
    /// but only if none of them had seen the rename.
    seen: u64,
}

/// The renames and deletions of all nodes. A *deletion* is an entry with a `Delete` that closes a
/// version of the node.
///
/// Whether a deletion had seen a rename depends only on the log and the number of the rename. So
/// in every log, only the last rename of a node matters.
///
/// Thousands of logs can rename a file that thousands of entries delete. To compare each with
/// each would take too long. But for the message, one rename that nobody had seen is enough. So
/// only the first of [`unseen`](Self::unseen) is compared with all deletions. The next one has its
/// turn when it turns out that somebody had seen the first.
#[derive(Debug, Clone, Default)]
pub(crate) struct Renames {
    /// The last renames without those in `seen`.
    unseen: BTreeMap<(NodeId, LogNo), Rename>,
    /// The last renames that a deletion had seen, together with all earlier ones of the same log.
    /// It does not matter if they are skipped later.
    seen: BTreeMap<(NodeId, LogNo), Rename>,
    /// All renames of folders, each with the log and the number of its entry. If the last one is
    /// skipped, the one before it matters. Moves of files are never skipped.
    moves: BTreeSet<(NodeId, LogNo, u64, OpNo)>,
    deletions: Deletions,
    /// Nodes with new renames or deletions.
    changed: BTreeSet<NodeId>,
    /// The nodes with a deletion and a rename that no deletion had seen.
    renamed: BTreeSet<NodeId>,
}

#[derive(Debug, Clone, Default)]
struct Deletions {
    /// In the order of arrival.
    of_node: BTreeMap<NodeId, Vec<EntryNo>>,
    /// The same, each with its log.
    by_log: BTreeSet<(NodeId, LogNo, EntryNo)>,
}

impl Renames {
    /// Adds a `Move` that is not skipped, or not skipped any more.
    pub(crate) fn add(&mut self, logs: &Logs, id: NodeId, no: OpNo) {
        let (log, seq) = logs.number(no.entry);
        if id.kind() == Some(NodeKind::Dir) {
            self.moves.insert((id, log, seq, no));
        }
        self.changed.insert(id);
        let known = self.seen.remove(&(id, log)).unwrap_or_default();
        let rename = self.unseen.entry((id, log)).or_insert(known);
        rename.seq = rename.seq.max(seq);
    }

    /// Takes back the `Move` of a folder that is skipped now.
    pub(crate) fn remove(&mut self, logs: &Logs, id: NodeId, no: OpNo) {
        let (log, seq) = logs.number(no.entry);
        self.moves.remove(&(id, log, seq, no));
        if self.unseen.remove(&(id, log)).is_none() {
            // A deletion had seen the last one, and so all before it.
            return;
        }
        self.changed.insert(id);
        let others = (id, log, 0, OpNo::FIRST)..=(id, log, u64::MAX, OpNo::LAST);
        if let Some(&(.., seq, _)) = self.moves.range(others).next_back() {
            // What is known about a later one does not help here.
            let rename = Rename {
                seq,
                ..Rename::default()
            };
            self.unseen.insert((id, log), rename);
        }
    }

    pub(crate) fn add_deletion(&mut self, logs: &Logs, id: NodeId, by: EntryNo) {
        let (log, _) = logs.number(by);
        if self.deletions.by_log.insert((id, log, by)) {
            self.deletions.of_node.entry(id).or_default().push(by);
            self.changed.insert(id);
        }
    }

    /// Has to be called when all renames and deletions of a call are here. `changed` gets every
    /// node that [`unseen`](Self::unseen) has now and did not have before, or the other way round.
    pub(crate) fn settle(&mut self, logs: &Logs, changed: &mut BTreeSet<NodeId>) {
        for id in std::mem::take(&mut self.changed) {
            let has_changed = if self.find_unseen(logs, id) {
                self.renamed.insert(id)
            } else {
                self.renamed.remove(&id)
            };
            if has_changed {
                changed.insert(id);
            }
        }
    }

    /// Whether the node has a deletion and a rename that no deletion had seen.
    fn find_unseen(&mut self, logs: &Logs, id: NodeId) -> bool {
        if self.deletions.of(id).is_empty() {
            return false;
        }
        let logs_of_node = (id, LogNo::MIN)..=(id, LogNo::MAX);
        while let Some((&key, rename)) = self.unseen.range_mut(logs_of_node.clone()).next() {
            self.deletions.compare(logs, key, rename);
            if rename.seen < rename.seq {
                return true;
            }
            self.seen.insert(key, *rename);
            self.unseen.remove(&key);
        }
        false
    }

    /// The nodes with a deletion and a rename that nobody had seen who deleted the node.
    pub(crate) fn unseen(&self) -> impl Iterator<Item = NodeId> {
        self.renamed.iter().copied()
    }
}

impl Deletions {
    fn of(&self, id: NodeId) -> &[EntryNo] {
        self.of_node.get(&id).map_or(&[], Vec::as_slice)
    }

    /// Compares a rename with the deletions that are new to it, until one of them had seen it.
    ///
    /// Goes through the new deletions or through the logs that can have seen the rename, whichever
    /// is shorter. Both ways are long only if many logs name the rename after their deletions, or
    /// if the deletions are on many branches of one log.
    fn compare(&self, logs: &Logs, (id, log): (NodeId, LogNo), rename: &mut Rename) {
        let all = self.of(id);
        let mut few = 4;
        while rename.seen < rename.seq && rename.compared < all.len() {
            let new = &all[rename.compared..];
            let new = &new[..few.min(new.len())];
            let last = self.in_few_logs(logs, (id, log), rename.seq, new.len());
            rename.compared = match last {
                Some(_) => all.len(),
                None => rename.compared + new.len(),
            };
            let deletions = last.as_deref().unwrap_or(new).iter();
            let last_seen = deletions.map(|by| logs.last_seen(*by, log)).max();
            rename.seen = last_seen.unwrap_or(0);
            few *= 4;
        }
    }

    /// Only deletions in this log or in those that name it can have seen the rename with this
    /// number. This gives the last ones of them, or `None` if there are not less than `limit`.
    fn in_few_logs(
        &self,
        logs: &Logs,
        (id, log): (NodeId, LogNo),
        seq: u64,
        limit: usize,
    ) -> Option<Vec<EntryNo>> {
        let naming = logs.naming(log, seq).chain([log]).take(limit);
        let naming: Vec<LogNo> = naming.collect();
        if naming.len() == limit {
            return None;
        }
        let last = naming.into_iter().flat_map(|log| self.last(logs, id, log));
        let last: Vec<EntryNo> = last.take(limit).collect();
        (last.len() < limit).then_some(last)
    }

    /// The last deletion of a node in this log, which had seen all that those before it had seen.
    /// If the log has a fork, all of them.
    fn last(&self, logs: &Logs, id: NodeId, log: LogNo) -> impl Iterator<Item = EntryNo> {
        let all = (id, log, EntryNo::MIN)..=(id, log, EntryNo::MAX);
        let mut all = self.by_log.range(all).rev().map(|(.., by)| *by);
        let last = all.next();
        let is_forked = last.is_some_and(|by| logs.is_forked(logs.head(by).entry.log()));
        let others = all.take(if is_forked { usize::MAX } else { 0 });
        last.into_iter().chain(others)
    }
}
