//! Renames that nobody had seen who deleted the node.
//!
//! In the worst case, a rename is compared with every deletion of the node, but only once: what is
//! known about a rename stays while the rename is skipped. So small entries that skip many renames
//! and bring them back again and again do not repeat this work.
//!
//! The one time can be long. 100 to 190 MB of entries that are written for this purpose can take 10
//! to 20 seconds. This is accepted: hundreds of logs would have to rename the same thousand
//! folders, and a thousand entries that do not know of each other would have to delete all of
//! them. Devices that follow the rules do not come near this.

use std::collections::{BTreeMap, BTreeSet};

use wire::{NodeId, NodeKind};

use crate::log::{EntryNo, Logs, OpNo};
use crate::seen::LogNo;

/// Of the first `compared` deletions of a node, one had seen the number `seq` of a log, and none had
/// seen a larger one.
#[derive(Debug, Clone, Copy)]
struct LastSeen {
    seq: u64,
    compared: usize,
}

/// The renames and deletions of all nodes. A *deletion* is an entry with a `Delete` that closes a
/// version of the node.
///
/// Whether a deletion had seen a rename depends only on the log and the number of the rename. So
/// in every log, only the last rename of a node matters.
///
/// Thousands of logs can rename a file that thousands of entries delete. To compare each with
/// each would take too long. But for the message, one rename that nobody had seen is enough. So
/// only the last rename in the first log is compared with all deletions. The next log has its turn
/// when it turns out that somebody had seen this rename.
#[derive(Debug, Clone, Default)]
pub(crate) struct Renames {
    /// The renames that are not skipped, each with the log and the number of its entry. Those that
    /// a deletion is known to have seen are not here. If the last rename of a folder is skipped,
    /// the one before it matters. A rename of a file is never skipped, so only the last one in
    /// each log is here.
    unseen: BTreeSet<(NodeId, LogNo, u64, OpNo)>,
    /// So many of the first deletions of the node had not seen this number of the log, and so no
    /// larger one. Only numbers of renames that were compared are here, and a larger number is here
    /// only if more is known about it.
    ///
    /// They stay when the rename of a folder is skipped, because an older move can make it work
    /// again at any time. They go when a deletion is found that had seen them. So there is at most
    /// one for each `Move` of a folder, and one for all renames of a file in a log.
    compared: BTreeMap<(NodeId, LogNo, u64), usize>,
    /// The largest number of each log that a deletion is known to have seen. The renames up to it
    /// do not matter any more, skipped or not.
    seen: BTreeMap<(NodeId, LogNo), LastSeen>,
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
        if self
            .seen
            .get(&(id, log))
            .is_some_and(|last| seq <= last.seq)
        {
            return;
        }
        if id.kind() != Some(NodeKind::Dir)
            && let Some(last) = self.last_unseen(id, log)
        {
            if seq <= last.2 {
                return;
            }
            self.unseen.remove(&last);
        }
        self.unseen.insert((id, log, seq, no));
        self.changed.insert(id);
    }

    /// Takes back the `Move` of a folder that is skipped now.
    pub(crate) fn remove(&mut self, logs: &Logs, id: NodeId, no: OpNo) {
        let (log, seq) = logs.number(no.entry);
        if self.unseen.remove(&(id, log, seq, no)) {
            self.changed.insert(id);
        }
    }

    /// The last rename of a node in this log.
    fn last_unseen(&self, id: NodeId, log: LogNo) -> Option<(NodeId, LogNo, u64, OpNo)> {
        let all = (id, log, 0, OpNo::FIRST)..=(id, log, u64::MAX, OpNo::LAST);
        self.unseen.range(all).next_back().copied()
    }

    /// The first log with a rename of a node, and the number of the last one there.
    fn first_unseen(&self, id: NodeId) -> Option<(LogNo, u64)> {
        let all = (id, LogNo::MIN, 0, OpNo::FIRST)..=(id, LogNo::MAX, u64::MAX, OpNo::LAST);
        let (_, log, ..) = *self.unseen.range(all).next()?;
        let (.., seq, _) = self.last_unseen(id, log)?;
        Some((log, seq))
    }

    /// So many of the first deletions are known not to have seen this number, which is larger than
    /// the one in `seen`.
    fn known(&self, id: NodeId, log: LogNo, seq: u64) -> usize {
        let last = self.seen.get(&(id, log)).map_or(0, |last| last.compared);
        let mut compared = self.compared.range((id, log, 0)..=(id, log, seq));
        compared
            .next_back()
            .map_or(last, |(_, known)| last.max(*known))
    }

    fn set_known(&mut self, id: NodeId, log: LogNo, seq: u64, known: usize) {
        // For a file, a smaller number does not matter any more.
        let is_dir = id.kind() == Some(NodeKind::Dir);
        let others = (id, log, if is_dir { seq } else { 0 })..=(id, log, u64::MAX);
        while let Some((&other, less)) = self.compared.range(others.clone()).next()
            && *less <= known
        {
            self.compared.remove(&other);
        }
        self.compared.insert((id, log, seq), known);
    }

    pub(crate) fn add_deletion(&mut self, logs: &Logs, id: NodeId, by: EntryNo) {
        let (log, _) = logs.number(by);
        if self.deletions.by_log.insert((id, log, by)) {
            self.deletions.of_node.entry(id).or_default().push(by);
            self.changed.insert(id);
        }
    }

    /// Forgets everything about these nodes. What still counts has to be added again.
    pub(crate) fn forget_nodes(&mut self, ids: &BTreeSet<NodeId>) {
        self.unseen.retain(|(id, ..)| !ids.contains(id));
        self.compared.retain(|(id, ..), _| !ids.contains(id));
        self.seen.retain(|(id, _), _| !ids.contains(id));
        self.deletions.of_node.retain(|id, _| !ids.contains(id));
        self.deletions.by_log.retain(|(id, ..)| !ids.contains(id));
        self.changed.extend(ids);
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
        while let Some((log, seq)) = self.first_unseen(id) {
            let known = self.known(id, log, seq);
            let last = self.deletions.last_seen(logs, (id, log), seq, known);
            if last.seq < seq {
                if last.compared > known {
                    self.set_known(id, log, seq, last.compared);
                }
                return true;
            }
            self.forget(id, log, last.seq);
            self.seen.insert((id, log), last);
        }
        false
    }

    /// Forgets the renames up to this number, because a deletion had seen them.
    fn forget(&mut self, id: NodeId, log: LogNo, seq: u64) {
        let renames = (id, log, 0, OpNo::FIRST)..=(id, log, seq, OpNo::LAST);
        while let Some(rename) = self.unseen.range(renames.clone()).next().copied() {
            self.unseen.remove(&rename);
        }
        let numbers = (id, log, 0)..=(id, log, seq);
        while let Some((&number, _)) = self.compared.range(numbers.clone()).next() {
            self.compared.remove(&number);
        }
    }

    /// The nodes with a deletion and a rename that nobody had seen who deleted the node.
    pub(crate) fn unseen(&self) -> impl Iterator<Item = NodeId> {
        self.renamed.iter().copied()
    }

    /// How many renames are kept, how many of them were compared, and for how many logs of a node
    /// it is known what a deletion had seen.
    #[cfg(test)]
    pub(crate) fn sizes(&self) -> [usize; 3] {
        [self.unseen.len(), self.compared.len(), self.seen.len()]
    }
}

impl Deletions {
    fn of(&self, id: NodeId) -> &[EntryNo] {
        self.of_node.get(&id).map_or(&[], Vec::as_slice)
    }

    /// Compares the rename with this number and the deletions after the first `compared`, until one
    /// of them had seen it. If none had, the number in the answer is smaller, but it can be wrong.
    ///
    /// Goes through the new deletions or through the logs that can have seen the rename, whichever
    /// is shorter. Both ways are long only if many logs name the rename after their deletions, or
    /// if the deletions are on many branches of one log.
    fn last_seen(
        &self,
        logs: &Logs,
        (id, log): (NodeId, LogNo),
        seq: u64,
        compared: usize,
    ) -> LastSeen {
        let all = self.of(id);
        let mut known = LastSeen { seq: 0, compared };
        let mut few = 4;
        while known.seq < seq && known.compared < all.len() {
            let new = &all[known.compared..];
            let new = &new[..few.min(new.len())];
            let last = self.in_few_logs(logs, (id, log), seq, new.len());
            known.compared = match last {
                Some(_) => all.len(),
                None => known.compared + new.len(),
            };
            let deletions = last.as_deref().unwrap_or(new).iter();
            let last_seen = deletions.map(|by| logs.last_seen(*by, log)).max();
            known.seq = last_seen.unwrap_or(0);
            few *= 4;
        }
        known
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
        let is_forked = last.is_some_and(|by| logs.has_fork(logs.head(by).entry.log()));
        let others = all.take(if is_forked { usize::MAX } else { 0 });
        last.into_iter().chain(others)
    }
}
