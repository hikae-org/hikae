//! Checks an end state against the history itself.
//!
//! Neither check computes the state. They ask what must never happen: that a change is gone and
//! nobody is told, and that a removed device gets something in that no honest device had applied.

use std::collections::{BTreeMap, BTreeSet};

use model::input::{Content, Cut, End, Entry, Input, LogId};
use model::snapshot::{Notice, OpId, Snapshot};
use wire::{DeviceId, EntryRef, Hash32, LogHead, NodeId, NodeKind, Op, VersionId};

#[cfg(feature = "reference")]
use crate::deliver::name_before;
use crate::deliver::{entries, received};
use crate::generate::{Event, Run};

/// The changes that are gone although the user is not told and nobody has decided about them.
///
/// `end` is the state of a device that was not removed, at the end of the history. Only readable
/// entries count that such a device has.
///
/// - If an entry acts, its versions have to be in the state, or an operation on the same node in an
///   acting entry has to name them. Every `Create` of a folder is a version. It is not enough that
///   equal contents are there. If the entry has a deletion or an unpinning that has no effect, the
///   user has to be asked about it, whether the entry is settled or not.
/// - If an entry does not act, but has changes, somebody has to have settled it, or there is a
///   message about it, or its branch shows a stop. A stop is not enough if the entry will not act
///   any more: in a closed log behind a damaged or missing entry, or if its author was removed and
///   it does not count. Then the user has to learn that it is lost. An entry in a wrong place is
///   told about elsewhere, but this says nothing about those after it.
pub fn lost_versions(run: &Run, end: &Snapshot) -> Vec<OpId> {
    let removed = run.story.removed();
    let left = run.devices().into_iter().filter(|id| !removed.contains(id));
    let inputs = run.story.numbered();
    let inputs: Vec<Input> = left
        .flat_map(|id| received(&inputs, &run.events_of(id)))
        .collect();
    let known = Known::new(&inputs);
    let acting = known.acting(end);
    let closed = known.closed(&acting, end);
    let settled = known.settled(&acting);

    let mut lost = Vec::new();
    for entry in known.entries.values() {
        if !acting.contains(&entry.hash) {
            let is_explained = settled.contains(&entry.hash)
                || known.refused.contains(&entry.hash)
                || known.is_reported(entry, end);
            if !is_explained {
                let changes = ops(entry).filter(|(_, op)| is_change(op));
                lost.extend(changes.map(|(id, _)| id));
            }
            continue;
        }
        let may_delete = known.may_delete(entry);
        for (id, change) in ops(entry) {
            let is_there =
                |node, version| closed.contains(&(node, version)) || is_open(end, node, version);
            let is_safe = match change {
                Op::Put { node, .. } => is_there(*node, id),
                Op::Create { node, .. } if node.kind() == Some(NodeKind::Dir) => {
                    is_there(*node, id)
                }
                Op::Delete { .. } if !may_delete => {
                    let mut waiting = named_by(id, change);
                    end.notices.contains(&Notice::UnconfirmedDelete(id))
                        || !waiting.any(|(node, version)| is_open(end, node, version))
                }
                Op::Unpin { .. } if !may_delete => {
                    let mut waiting = named_by(id, change);
                    end.notices.contains(&Notice::UnconfirmedUnpin(id))
                        || !waiting.any(|(node, pin)| is_pinned(end, node, pin))
                }
                _ => true,
            };
            if !is_safe {
                lost.push(id);
            }
        }
    }
    lost
}

/// Whether the operation changes something for the user.
pub(crate) fn is_change(op: &Op) -> bool {
    match op {
        Op::Create { .. }
        | Op::Put { .. }
        | Op::Move { .. }
        | Op::Delete { .. }
        | Op::Pin { .. }
        | Op::Unpin { .. } => true,
        Op::PackAdded { .. } | Op::PackRetired { .. } | Op::Ack { .. } | Op::Settle { .. } => false,
    }
}

fn is_open(end: &Snapshot, node: NodeId, id: OpId) -> bool {
    let versions = end.nodes.get(&node).map(|node| &node.versions);
    versions
        .into_iter()
        .flatten()
        .any(|version| version.id == id)
}

fn is_pinned(end: &Snapshot, node: NodeId, pin: OpId) -> bool {
    let mut pins = end.pins.get(&node).into_iter().flatten();
    pins.any(|(id, _)| *id == pin)
}

/// The names of missing entries, see [`Known::missing`].
#[cfg(feature = "reference")]
pub(crate) struct Missing {
    pub(crate) needed: BTreeSet<LogHead>,
    /// The device has applied these, but they are settled, or their log was closed before them. The
    /// rules do not say clearly whether it asks for them, so both answers are right.
    pub(crate) undecided: BTreeSet<LogHead>,
}

/// The entries and cuts that somebody has.
pub(crate) struct Known<'a> {
    entries: BTreeMap<Hash32, &'a Entry>,
    accepted: BTreeSet<Hash32>,
    /// In a wrong place. For the rules, these do not exist.
    refused: BTreeSet<Hash32>,
    removals: Vec<(DeviceId, &'a BTreeMap<u64, BTreeSet<End>>)>,
    closings: Vec<(LogId, Option<End>)>,
}

impl<'a> Known<'a> {
    pub(crate) fn new(inputs: &'a [Input]) -> Self {
        let removals = inputs.iter().filter_map(|input| match input {
            Input::Cut(Cut::Device { device, logs }) => Some((*device, logs)),
            _ => None,
        });
        let closings = inputs.iter().filter_map(|input| match input {
            Input::Cut(Cut::Log { log, end }) => Some((*log, *end)),
            _ => None,
        });
        let mut known = Self {
            entries: entries(inputs),
            accepted: BTreeSet::new(),
            refused: BTreeSet::new(),
            removals: removals.collect(),
            closings: closings.collect(),
        };
        loop {
            let before = known.accepted.len() + known.refused.len();
            for (hash, entry) in &known.entries {
                let is_checked = known.accepted.contains(hash) || known.refused.contains(hash);
                if let Some(is_right) = known.is_in_place(entry).filter(|_| !is_checked) {
                    let set = match is_right {
                        true => &mut known.accepted,
                        false => &mut known.refused,
                    };
                    set.insert(*hash);
                }
            }
            if known.accepted.len() + known.refused.len() == before {
                return known;
            }
        }
    }

    pub(crate) fn is_refused(&self, hash: Hash32) -> bool {
        self.refused.contains(&hash)
    }

    /// `None` as long as the entry before it is not accepted.
    fn is_in_place(&self, entry: &Entry) -> Option<bool> {
        let is_first = entry.prev_hash == Hash32([0; 32]);
        if is_first || entry.at.seq == 1 {
            return Some(is_first && entry.at.seq == 1);
        }
        let prev = self.accepted.get(&entry.prev_hash)?;
        let prev = &self.entries[prev];
        Some(
            prev.at.log() == entry.at.log()
                && prev.at.seq + 1 == entry.at.seq
                && prev.epoch <= entry.epoch,
        )
    }

    /// The entry and those before it on its branch, up to one that is missing or refused.
    pub(crate) fn branch(&self, hash: Hash32) -> impl Iterator<Item = &'a Entry> {
        let first = self.entries.get(&hash).copied();
        std::iter::successors(first, |entry| {
            let prev = *self.entries.get(&entry.prev_hash)?;
            let is_there = prev.at.log() == entry.at.log() && !self.refused.contains(&prev.hash);
            is_there.then_some(prev)
        })
    }

    fn acting(&self, end: &Snapshot) -> BTreeSet<Hash32> {
        self.before(end.logs.values().flat_map(|log| log.tips.keys()))
    }

    /// These entries and all before them on their branches.
    pub(crate) fn before<'b>(
        &self,
        ends: impl IntoIterator<Item = &'b LogHead>,
    ) -> BTreeSet<Hash32> {
        ends.into_iter()
            .flat_map(|end| self.branch(end.hash))
            .map(|entry| entry.hash)
            .collect()
    }

    /// The accepted entry that all parts of this name fit.
    fn named(&self, name: &LogHead) -> Option<&'a Entry> {
        let entry = *self.entries.get(&name.hash)?;
        (entry.head() == *name && self.accepted.contains(&name.hash)).then_some(entry)
    }

    /// For every removal of the author, the ends of the log of this entry. An end that is not
    /// accepted comes with `None`.
    fn removals_of(&self, at: &EntryRef) -> impl Iterator<Item = Vec<(u64, Option<&'a Entry>)>> {
        let removals = self.removals.iter();
        let of_author = removals.filter(|(device, _)| *device == at.device);
        of_author.map(|(_, logs)| {
            let ends = logs.get(&at.incarnation).into_iter().flatten();
            ends.map(|end| {
                let entry = EntryRef {
                    seq: end.seq,
                    ..*at
                };
                let hash = end.hash;
                (end.seq, self.named(&LogHead { entry, hash }))
            })
            .collect()
        })
    }

    fn covers(&self, ends: &[(u64, Option<&Entry>)], entry: &Entry) -> bool {
        let here = ends.iter().filter_map(|(_, end)| *end);
        here.flat_map(|end| self.branch(end.hash))
            .any(|covered| covered.hash == entry.hash)
    }

    /// Whether all removals of the author cover the entry. True if there are none.
    fn is_kept(&self, entry: &Entry) -> bool {
        self.removals_of(&entry.at)
            .all(|ends| self.covers(&ends, entry))
    }

    /// Whether the deletions in this entry need nobody's confirmation.
    pub(crate) fn may_delete(&self, entry: &Entry) -> bool {
        let removals: Vec<_> = self.removals_of(&entry.at).collect();
        if removals.is_empty() || removals.iter().any(|ends| self.covers(ends, entry)) {
            return true;
        }
        let mut ends = removals.iter().flatten();
        !removals.iter().any(is_here) && ends.any(|(seq, end)| end.is_none() && entry.at.seq < *seq)
    }

    /// The versions that acting entries close.
    fn closed(&self, acting: &BTreeSet<Hash32>, end: &Snapshot) -> BTreeSet<(NodeId, OpId)> {
        let mut closed = BTreeSet::new();
        for entry in acting.iter().map(|hash| &self.entries[hash]) {
            let may_delete = self.may_delete(entry);
            for (id, change) in ops(entry) {
                let is_unconfirmed = matches!(change, Op::Delete { .. })
                    && (!may_delete || end.notices.contains(&Notice::UnconfirmedDelete(id)));
                let closes = matches!(change, Op::Put { .. } | Op::Delete { .. });
                if closes && !is_unconfirmed {
                    closed.extend(named_by(id, change));
                }
            }
        }
        closed
    }

    /// What the acting entries of devices settle that are still members. The entries that a
    /// `Settle` names are counted back from the last one, whether they can be read or not.
    pub(crate) fn settled(&self, acting: &BTreeSet<Hash32>) -> BTreeSet<Hash32> {
        let mut settled = BTreeSet::new();
        for entry in acting.iter().filter_map(|hash| self.entries.get(hash)) {
            if self.is_removed(entry.at.device) {
                continue;
            }
            for (_, op) in ops(entry) {
                let Op::Settle { last, count } = op else {
                    continue;
                };
                // It does not have to be accepted: an entry before it may be missing.
                let is_real = self.entries.get(&last.hash).map(|entry| entry.head()) == Some(*last)
                    && !self.refused.contains(&last.hash);
                if is_real {
                    let named = self.branch(last.hash).take(*count as usize);
                    settled.extend(named.map(|entry| entry.hash));
                }
            }
        }
        settled
    }

    fn is_removed(&self, device: DeviceId) -> bool {
        self.removals.iter().any(|(removed, _)| *removed == device)
    }

    /// The entries that a device vouches for which was not removed.
    pub(crate) fn vouched(&self) -> BTreeSet<Hash32> {
        let members = self.entries.values().copied();
        let members = members.filter(|entry| !self.is_removed(entry.at.device));
        members
            .flat_map(|entry| self.vouched_by(entry))
            .map(|entry| entry.hash)
            .collect()
    }

    /// The entries that a device which has just this has to ask others for.
    ///
    /// - What an entry names in `deps`, or as the one before it. If the device of that entry was
    ///   removed, the entry has to count, because a thief can make up names.
    /// - What a cut names, and what somebody vouches for. If such an entry is here, but not accepted, the
    ///   one that is missing before it.
    ///
    /// - The last entries of the branches that it has applied, whoever has written them. If such an
    ///   entry is here again, but not accepted, the one that is missing before it. So the whole
    ///   branch comes back, one entry at a time.
    ///
    /// A hash belongs to one entry. If that one is here, there is no other one with this hash.
    ///
    /// `applied` has the names of these last entries, and `acting` what acts now.
    #[cfg(feature = "reference")]
    pub(crate) fn missing(
        &self,
        applied: &BTreeSet<LogHead>,
        acting: &BTreeSet<Hash32>,
    ) -> Missing {
        let vouched = self.vouched();
        let mut missing = BTreeSet::new();
        let mut wanted: Vec<LogHead> = Vec::new();
        for entry in self.entries.values() {
            let is_accepted = self.accepted.contains(&entry.hash);
            let is_removed = self.is_removed(entry.at.device);
            let is_counted = is_accepted && (vouched.contains(&entry.hash) || self.is_kept(entry));
            if self.refused.contains(&entry.hash) || is_removed && !is_counted {
                continue;
            }
            missing.extend(deps(entry));
            if !is_accepted {
                missing.insert(name_before(entry));
            }
            if is_accepted && !is_removed && self.can_be_read(entry) {
                wanted.extend(deps(entry));
            }
        }
        let name = |(device, incarnation): LogId, end: &End| LogHead {
            entry: EntryRef {
                device,
                incarnation,
                seq: end.seq,
            },
            hash: end.hash,
        };
        for (device, logs) in &self.removals {
            for (incarnation, ends) in *logs {
                wanted.extend(ends.iter().map(|end| name((*device, *incarnation), end)));
            }
        }
        for (log, end) in &self.closings {
            wanted.extend(end.iter().map(|end| name(*log, end)));
        }
        missing.extend(wanted.into_iter().map(|name| self.first_missing(name)));
        let settled = self.settled_names(acting);
        let applied = applied.iter().map(|name| self.first_missing(*name));
        let (undecided, applied): (BTreeSet<LogHead>, BTreeSet<LogHead>) = applied
            .partition(|name| settled.contains(name) || self.is_behind_a_closing(&name.entry));
        missing.extend(applied);
        let is_missing = |name: &LogHead| !self.entries.contains_key(&name.hash);
        missing.retain(is_missing);
        let undecided = undecided.difference(&missing).copied();
        Missing {
            undecided: undecided.filter(is_missing).collect(),
            needed: missing,
        }
    }

    /// The name itself, or if its entry is here and waits, the one that is missing before it. If
    /// nothing is missing, the name of an entry that is here.
    #[cfg(feature = "reference")]
    fn first_missing(&self, mut name: LogHead) -> LogHead {
        while let Some(entry) = self.entries.get(&name.hash)
            && entry.head() == name
            && !self.accepted.contains(&name.hash)
            && !self.refused.contains(&name.hash)
        {
            name = name_before(entry);
        }
        name
    }

    /// The names that the acting entries of members settle, whether their entries are here or not.
    #[cfg(feature = "reference")]
    fn settled_names(&self, acting: &BTreeSet<Hash32>) -> BTreeSet<LogHead> {
        let mut names = BTreeSet::new();
        let entries = acting.iter().filter_map(|hash| self.entries.get(hash));
        for entry in entries.filter(|entry| !self.is_removed(entry.at.device)) {
            for (_, op) in ops(entry) {
                let Op::Settle { last, count } = op else {
                    continue;
                };
                let mut next = Some(*last);
                for _ in 0..*count {
                    let Some(name) = next else {
                        break;
                    };
                    names.insert(name);
                    let entry = self.entries.get(&name.hash);
                    let entry = entry.filter(|entry| entry.head() == name && name.entry.seq > 1);
                    next = entry.map(|entry| name_before(entry));
                }
            }
        }
        names
    }

    /// Whether somebody has closed the log at an end that the missing entry is not before: the end is
    /// here, or has a smaller number. A removal does not count.
    #[cfg(feature = "reference")]
    fn is_behind_a_closing(&self, at: &EntryRef) -> bool {
        let mut closings = self.closings.iter().filter(|(log, _)| *log == at.log());
        closings.any(|(_, end)| {
            end.is_none_or(|End { seq, hash }| {
                let entry = EntryRef { seq, ..*at };
                seq < at.seq || self.named(&LogHead { entry, hash }).is_some()
            })
        })
    }

    /// Whether an entry before this one is damaged or missing. This one has to be in its place, as far
    /// as this is known.
    pub(crate) fn is_broken_before(&self, hash: Hash32) -> bool {
        if self.refused.contains(&hash) {
            return false;
        }
        let mut first = hash;
        for before in self.branch(hash).skip(1) {
            if before.content == Content::Damaged {
                return true;
            }
            first = before.hash;
        }
        self.entries
            .get(&first)
            .is_none_or(|first| first.at.seq > 1)
    }

    /// The entries with changes that do not act and will not do so by themselves any more, except the
    /// settled ones.
    fn lost(&self, acting: &BTreeSet<Hash32>) -> BTreeSet<Hash32> {
        let settled = self.settled(acting);
        let vouched = self.vouched();
        let is_lost = |entry: &&&Entry| {
            !acting.contains(&entry.hash)
                && !settled.contains(&entry.hash)
                && !self.refused.contains(&entry.hash)
                && ops(entry).any(|(_, op)| is_change(op))
                && self.waits_for_nothing(entry, &vouched)
        };
        let lost = self.entries.values().filter(is_lost);
        lost.map(|entry| entry.hash).collect()
    }

    /// Whether an entry that does not act will never do so by itself: its author was removed and it
    /// does not count, or its log is closed and something before it is damaged or missing.
    fn waits_for_nothing(&self, entry: &Entry, vouched: &BTreeSet<Hash32>) -> bool {
        let is_counted = self.accepted.contains(&entry.hash)
            && (vouched.contains(&entry.hash) || self.is_kept(entry));
        self.is_removed(entry.at.device) && !is_counted
            || self.has_an_end(&entry.at) && self.is_broken_before(entry.hash)
    }

    /// The lost entries of the chain that ends with this one, which is the first of the result.
    pub(crate) fn chain(&self, last: Hash32, acting: &BTreeSet<Hash32>) -> Vec<&'a Entry> {
        let lost = self.lost(acting);
        let branch = self.branch(last);
        branch.filter(|entry| lost.contains(&entry.hash)).collect()
    }

    /// Whether the user can have this entry back without new operations. `messages` has the last
    /// entries of the chains that the user is told about.
    pub(crate) fn may_vouch(
        &self,
        name: &LogHead,
        acting: &BTreeSet<Hash32>,
        messages: &BTreeSet<LogHead>,
    ) -> bool {
        let mut chains = messages.iter().map(|last| self.chain(last.hash, acting));
        chains.any(|chain| chain.iter().any(|entry| entry.head() == *name))
            && !self.is_broken_before(name.hash)
            && self.branch(name.hash).all(is_read)
    }

    /// Whether a device may write every `Settle` of this entry.
    ///
    /// All settled entries have to be there, readable and not acting. The user has to be asked about
    /// all that have changes, in one message. Or else the device remembers them as its own ones,
    /// behind a damaged or missing entry, and has written again what is in them. If the user was
    /// asked, nobody can tell whether something is missing or the user does not need it.
    pub(crate) fn may_settle(
        &self,
        new: &Entry,
        acting: &BTreeSet<Hash32>,
        messages: &BTreeSet<LogHead>,
        wrote: &BTreeSet<Hash32>,
    ) -> bool {
        let settled = self.settled(acting);
        let chains = messages.iter().map(|last| self.chain(last.hash, acting));
        let chains: Vec<Vec<&Entry>> = chains.collect();
        let mut own = Vec::new();
        for (_, op) in ops(new) {
            let Op::Settle { last, count } = op else {
                continue;
            };
            let named: Vec<&Entry> = self.branch(last.hash).take(*count as usize).collect();
            let is_dead = |entry: &&Entry| is_read(entry) && !acting.contains(&entry.hash);
            if named.len() != *count as usize || !named.iter().all(is_dead) {
                return false;
            }
            let changed = named.iter().copied();
            let changed = changed.filter(|entry| ops(entry).any(|(_, op)| is_change(op)));
            let changed: Vec<&Entry> = changed.collect();
            let mut chains = chains.iter();
            if chains.any(|chain| changed.iter().all(|entry| chain.contains(entry))) {
                continue;
            }
            let is_own = |e: &&Entry| wrote.contains(&e.hash) && self.is_broken_before(e.hash);
            if !changed.iter().all(is_own) {
                return false;
            }
            own.extend(changed.into_iter().filter(|e| !settled.contains(&e.hash)));
        }
        self.is_written_again(new, &own, acting)
    }

    /// Whether everything in these entries is there again, in `new` or before it on its branch. The
    /// last one of them comes first. What they take away need not be named if it is gone already.
    fn is_written_again(&self, new: &Entry, lost: &[&Entry], acting: &BTreeSet<Hash32>) -> bool {
        let branch = [new].into_iter().chain(self.branch(new.prev_hash));
        let branch: Vec<&Entry> = branch.collect();
        let acting = acting.iter().filter_map(|hash| self.entries.get(hash));
        let acting: Vec<&Entry> = acting.copied().collect();
        let taken = |entries: &[&Entry]| -> BTreeSet<(NodeId, OpId)> {
            let ops = entries.iter().flat_map(|entry| ops(entry));
            ops.flat_map(|(id, op)| named_by(id, op)).collect()
        };
        let (taken, gone) = (taken(&branch), taken(&acting));
        let is_open = |node: NodeId, id: OpId| {
            let mut ops = acting.iter().flat_map(|entry| ops(entry));
            let is_there = ops.any(|(other, op)| match op {
                Op::Create { node: new, .. }
                | Op::Put { node: new, .. }
                | Op::Pin { node: new, .. } => other == id && *new == node,
                _ => false,
            });
            is_there && !gone.contains(&(node, id))
        };
        let takes_away_again = |(node, id)| taken.contains(&(node, id)) || !is_open(node, id);
        // Only the last place of a node counts.
        let mut moved = BTreeSet::new();
        lost.iter().all(|entry| {
            let mut changes: Vec<(OpId, &Op)> = ops(entry).collect();
            changes.reverse();
            changes.into_iter().all(|(id, change)| match change {
                Op::Create { node, .. } if node.kind() != Some(NodeKind::Dir) => {
                    let mut ops = branch.iter().chain(&acting).flat_map(|entry| ops(entry));
                    ops.any(|(_, op)| matches!(op, Op::Create { node: new, .. } if new == node))
                }
                Op::Move { node, .. } => {
                    let mut ops = branch.iter().flat_map(|entry| ops(entry));
                    !moved.insert(*node) || ops.any(|(_, op)| op == change)
                }
                Op::Create { node, .. } | Op::Put { node, .. } | Op::Pin { node, .. } => {
                    taken.contains(&(*node, id)) && named_by(id, change).all(takes_away_again)
                }
                _ => named_by(id, change).all(takes_away_again),
            })
        })
    }

    /// The last entries of the chains that are lost behind a damaged or missing entry.
    pub(crate) fn broken_chains(&self, acting: &BTreeSet<Hash32>) -> BTreeSet<LogHead> {
        let mut lost = self.lost(acting);
        lost.retain(|hash| self.is_broken_before(*hash));
        let before = lost.iter().flat_map(|hash| self.branch(*hash).skip(1));
        let before: BTreeSet<Hash32> = before.map(|entry| entry.hash).collect();
        let last = lost.difference(&before);
        last.map(|hash| self.entries[hash].head()).collect()
    }

    /// The entries that a device which has just this has applied.
    fn applied(&self) -> BTreeSet<Hash32> {
        let vouched = self.vouched();
        let counting = self.accepted.iter().map(|hash| self.entries[hash]);
        let counting: Vec<&Entry> = counting
            .filter(|entry| is_read(entry))
            .filter(|entry| vouched.contains(&entry.hash) || self.is_kept(entry))
            .collect();
        let mut applied: BTreeSet<Hash32> = BTreeSet::new();
        loop {
            let before = applied.len();
            for entry in &counting {
                let follows = entry.at.seq == 1 || applied.contains(&entry.prev_hash);
                let has = |dep: &LogHead| {
                    let named = self.named(dep);
                    named.is_some_and(|named| applied.contains(&named.hash))
                        || self.has_an_end(&dep.entry)
                };
                if follows && deps(entry).iter().all(has) {
                    applied.insert(entry.hash);
                }
            }
            if applied.len() == before {
                return applied;
            }
        }
    }

    /// Whether some entry has only been applied because one of these devices vouches for it.
    pub(crate) fn acts_because_of(&self, devices: &BTreeSet<DeviceId>) -> bool {
        let others = self.entries.values().copied();
        let others = others
            .filter(|entry| !devices.contains(&entry.at.device))
            .filter(|entry| !self.is_removed(entry.at.device));
        let vouched = others.flat_map(|entry| self.vouched_by(entry));
        let vouched: BTreeSet<Hash32> = vouched.map(|entry| entry.hash).collect();
        let mut applied = self.applied().into_iter();
        applied.any(|hash| !vouched.contains(&hash) && !self.is_kept(self.entries[&hash]))
    }

    /// Whether nothing waits for the entries of this log, because one of its ends is here.
    pub(crate) fn has_an_end(&self, at: &EntryRef) -> bool {
        let mut closings = self.closings.iter().filter(|(log, _)| *log == at.log());
        self.removals_of(at).any(|ends| is_here(&ends))
            || closings.any(|(_, end)| {
                end.is_none_or(|End { seq, hash }| {
                    let entry = EntryRef { seq, ..*at };
                    self.named(&LogHead { entry, hash }).is_some()
                })
            })
    }

    /// Whether the user learns that this entry does not act.
    fn is_reported(&self, entry: &Entry, end: &Snapshot) -> bool {
        let stops = end.logs.get(&entry.at.log()).map(|log| &log.stops);
        let stops = |entry: &Entry| stops.is_some_and(|stops| stops.contains_key(&entry.head()));
        let is_offered = end.notices.iter().any(|notice| match notice {
            Notice::Recoverable(last) => self.branch(last.hash).any(|e| e.hash == entry.hash),
            _ => false,
        });
        // The rest of the branch waits with the entry that has stopped.
        let waits = || self.branch(entry.hash).any(stops);
        is_offered || !self.waits_for_nothing(entry, &self.vouched()) && waits()
    }

    /// Whether the entry and all before it can be read.
    fn can_be_read(&self, entry: &Entry) -> bool {
        self.branch(entry.hash).all(is_read)
    }

    /// The entries that this one vouches for if its author was not removed, and those before them.
    fn vouched_by(&self, entry: &'a Entry) -> impl Iterator<Item = &'a Entry> {
        let can_vouch = self.accepted.contains(&entry.hash) && self.can_be_read(entry);
        let named = deps(entry).iter().filter(move |_| can_vouch);
        named
            .filter_map(|dep| self.named(dep))
            .flat_map(|named| self.branch(named.hash))
    }
}

fn is_read(entry: &Entry) -> bool {
    matches!(entry.content, Content::Opened(_))
}

/// Whether all entries that a removal names in a log are accepted here.
fn is_here(ends: &Vec<(u64, Option<&Entry>)>) -> bool {
    ends.iter().all(|(_, end)| end.is_some())
}

fn deps(entry: &Entry) -> &[LogHead] {
    match &entry.content {
        Content::Opened(body) => &body.deps,
        _ => &[],
    }
}

fn ops(entry: &Entry) -> impl Iterator<Item = (OpId, &Op)> {
    let ops = match &entry.content {
        Content::Opened(body) => &body.ops[..],
        _ => &[],
    };
    let entry = entry.hash;
    let ids = (0..).map(move |op| OpId { entry, op });
    ids.zip(ops)
}

/// The versions or pins that the operation takes away if it has an effect, each with the node it is
/// about.
fn named_by(id: OpId, op: &Op) -> impl Iterator<Item = (NodeId, OpId)> {
    let (node, base) = match op {
        Op::Put { node, base, .. } | Op::Delete { node, base } => (*node, &base[..]),
        Op::Unpin { node, pins } => (*node, &pins[..]),
        _ => (NodeId::ROOT, &[][..]),
    };
    base.iter().map(move |version| match *version {
        VersionId::SameEntry { op } => (node, OpId { op, ..id }),
        VersionId::OtherEntry { hash, op } => (node, OpId { entry: hash, op }),
    })
}

/// The acting entries of removed devices that no honest device had a reason to apply.
///
/// `end` is the state of a device that was not removed, at the end of the history. An entry is
/// fine if all removals of its device cover it, as far as the devices know that are left.
/// Otherwise some honest device must have applied it at one of these moments:
///
/// - The device did not know of a removal of the author, or all removals that it knew covered the
///   entry.
/// - Or a stolen device had vouched for the entry, and this device did not know yet that the
///   stolen one was removed too. Until then, it has all rights of a member.
/// - Or an honest one had, because its user wanted the entry back, or one after it.
///
/// Honest devices only name what acts for them. So if one of them vouches for an entry, this has
/// to be true for it or for another honest device before it, and vouching itself is not a reason.
///
/// It is not enough that the device had the entry: if this one still waited, it was not applied.
pub fn imposed(run: &Run, end: &Snapshot) -> Vec<LogHead> {
    let inputs = run.story.numbered();
    let removed = run.story.removed();
    let left = run.devices().into_iter().filter(|id| !removed.contains(id));
    let end_inputs: Vec<Input> = left
        .flat_map(|id| received(&inputs, &run.events_of(id)))
        .collect();
    let known = Known::new(&end_inputs);
    let acting = known.acting(end);
    let mut suspects: Vec<&Entry> = acting
        .iter()
        .map(|hash| known.entries[hash])
        .filter(|entry| !known.is_kept(entry))
        .collect();
    let hash = |step| match &inputs[step] {
        Input::Entry(entry) => entry.hash,
        Input::Cut(_) => unreachable!("only entries can be wanted"),
    };
    let wanted = run.wanted.iter();
    let wanted: Vec<(Hash32, Hash32)> = wanted.map(|(a, b)| (hash(a), hash(b))).collect();
    for device in run.devices().difference(&run.stolen) {
        let events = run.events_of(*device);
        for count in 1..=events.len() {
            if suspects.is_empty() {
                return vec![];
            }
            // Only something new can be a reason.
            if matches!(events[count - 1], Event::Lost(_) | Event::Restored(_)) {
                continue;
            }
            let had = received(&inputs, &events[..count]);
            let had = Known::new(&had);
            let applied = had.applied();
            suspects.retain(|entry| {
                !applied.contains(&entry.hash) || !had_a_reason(&run.stolen, &wanted, &had, entry)
            });
        }
    }
    suspects.into_iter().map(Entry::head).collect()
}

/// Whether an entry that a device has applied is there because of its author, of a thief, or of a
/// user. `wanted` has the entries that vouch for others because users wanted these back.
fn had_a_reason(
    stolen: &BTreeSet<DeviceId>,
    wanted: &[(Hash32, Hash32)],
    had: &Known,
    entry: &Entry,
) -> bool {
    if had.is_kept(entry) {
        return true;
    }
    let is_wanted = wanted.iter().any(|(voucher, wanted)| {
        let voucher = had.entries.get(voucher).copied();
        voucher
            .filter(|voucher| !had.is_removed(voucher.at.device))
            .is_some_and(|voucher| had.vouched_by(voucher).any(|named| named.hash == *wanted))
            && had.branch(*wanted).any(|before| before.hash == entry.hash)
    });
    if is_wanted {
        return true;
    }
    let is_member = |device: DeviceId| stolen.contains(&device) && !had.is_removed(device);
    let members = had
        .entries
        .values()
        .copied()
        .filter(|e| is_member(e.at.device));
    members
        .flat_map(|other| had.vouched_by(other))
        .any(|vouched| vouched.hash == entry.hash)
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "reference")]
    use std::collections::BTreeMap;
    use std::collections::BTreeSet;

    use model::input::{Content, Entry, Input, LogId};
    use wire::{
        ChunkRef, DeviceId, Hash32, LogHead, Manifest, Mtime, NodeId, NodeKind, Op, VersionId,
    };

    use super::Known;
    use crate::story::{StepNo, Story, node_id, settle, version};

    const A: LogId = (DeviceId([1; 32]), 1);
    const B: LogId = (DeviceId([2; 32]), 1);
    const X: LogId = (DeviceId([3; 32]), 1);
    const FILE: NodeId = node_id(1, NodeKind::File);
    const FOLDER: NodeId = node_id(2, NodeKind::Dir);

    fn entry(inputs: &[Input], step: StepNo) -> &Entry {
        match &inputs[step.0] {
            Input::Entry(entry) => entry,
            Input::Cut(_) => panic!("{step:?} is a cut"),
        }
    }

    /// Whether the last entry may have its `Settle` operations. Everything of A and B acts, `messages`
    /// are for the user, and `wrote` are the entries that the author remembers.
    fn may_settle(story: &Story, messages: &[StepNo], wrote: &[StepNo]) -> bool {
        let inputs: Vec<Input> = story.numbered().into_values().collect();
        let (new, before) = inputs.split_last().expect("an entry");
        let Input::Entry(new) = new else {
            panic!("the last step is a cut");
        };
        let known = Known::new(before);
        let acting = known.entries.values().filter(|e| e.at.device != X.0);
        let acting = acting.map(|entry| entry.hash).collect();
        let messages = messages.iter().map(|step| entry(&inputs, *step).head());
        let messages: BTreeSet<LogHead> = messages.collect();
        let wrote = wrote.iter().map(|step| entry(&inputs, *step).hash);
        known.may_settle(new, &acting, &messages, &wrote.collect())
    }

    fn put(base: &[VersionId]) -> Op {
        let id = Hash32([1; 32]);
        Op::Put {
            node: FILE,
            base: base.to_vec(),
            manifest: Manifest::Inline(vec![ChunkRef { id, len: 1 }]),
            mtime: Mtime { secs: 0, nanos: 0 },
            exec: false,
        }
    }

    fn rename(name: &str) -> Op {
        Op::Move {
            node: FILE,
            parent: NodeId::ROOT,
            name: name.to_owned(),
        }
    }

    fn create(node: NodeId) -> Op {
        Op::Create {
            node,
            parent: NodeId::ROOT,
            name: "a".to_owned(),
        }
    }

    /// What a device has to ask for that has applied `applied` and has everything but `lost`, and what
    /// is not decided. Everything of A and B acts.
    #[cfg(feature = "reference")]
    fn missing(
        story: &Story,
        applied: &[StepNo],
        lost: &[StepNo],
    ) -> (BTreeSet<StepNo>, BTreeSet<StepNo>) {
        let inputs = story.numbered();
        let here = inputs.iter().filter(|(step, _)| !lost.contains(step));
        let here: Vec<Input> = here.map(|(_, input)| input.clone()).collect();
        let known = Known::new(&here);
        let acting = known.entries.values().filter(|e| e.at.device != X.0);
        let acting = acting.map(|entry| entry.hash).collect();
        let heads = inputs.iter().filter_map(|(step, input)| match input {
            Input::Entry(entry) => Some((entry.head(), *step)),
            Input::Cut(_) => None,
        });
        let steps: BTreeMap<LogHead, StepNo> = heads.collect();
        let applied = steps.iter().filter(|(_, step)| applied.contains(step));
        let missing = known.missing(&applied.map(|(head, _)| *head).collect(), &acting);
        let [needed, undecided] = [missing.needed, missing.undecided]
            .map(|names| names.iter().map(|name| steps[name]).collect());
        (needed, undecided)
    }

    #[cfg(feature = "reference")]
    #[test]
    fn device_asks_for_what_it_had_applied() {
        let none = BTreeSet::new;
        for log in [A, X] {
            let mut story = Story::default();
            let first = story.write(log, None, &[], vec![]);
            let second = story.write(log, Some(first), &[], vec![]);
            let third = story.write(log, Some(second), &[], vec![]);
            let ask = |lost: &[StepNo]| missing(&story, &[third], lost);
            assert_eq!(ask(&[]), (none(), none()));
            assert_eq!(ask(&[third]), (BTreeSet::from([third]), none()));
            // Nobody knows the name of the second one before the third one is here again.
            let lost = [first, second, third];
            assert_eq!(ask(&lost), (BTreeSet::from([third]), none()));
            assert_eq!(ask(&lost[..2]), (BTreeSet::from([second]), none()));
            assert_eq!(ask(&lost[..1]), (BTreeSet::from([first]), none()));
            // It has applied nothing.
            assert_eq!(missing(&story, &[], &[third]), (none(), none()));
        }
    }

    /// The device can only vouch for an entry that is here.
    #[cfg(feature = "reference")]
    #[test]
    fn device_asks_for_applied_entries_of_removed_devices() {
        let mut story = Story::default();
        let x1 = story.write(X, None, &[], vec![]);
        let x2 = story.write(X, Some(x1), &[], vec![]);
        let x3 = story.write(X, Some(x2), &[], vec![]);
        story.cut_device(X.0, &[x1]);
        let only = |step| (BTreeSet::from([step]), BTreeSet::new());
        assert_eq!(missing(&story, &[x3], &[x2, x3]), only(x3));
        assert_eq!(missing(&story, &[x3], &[x2]), only(x2));
        // Another device had X:3, and this one has not applied it.
        let nothing = (BTreeSet::new(), BTreeSet::new());
        assert_eq!(missing(&story, &[x1], &[x2]), nothing);
    }

    #[cfg(feature = "reference")]
    #[test]
    fn applied_entries_that_somebody_has_given_up_are_undecided() {
        let undecided = |step| (BTreeSet::new(), BTreeSet::from([step]));
        let needed = |step| (BTreeSet::from([step]), BTreeSet::new());
        let mut story = Story::default();
        let x1 = story.write(X, None, &[], vec![]);
        let x2 = story.write(X, Some(x1), &[], vec![]);
        let x3 = story.write(X, Some(x2), &[], vec![]);

        let mut closed = story.clone();
        closed.cut_log(X, Some(x2));
        assert_eq!(missing(&closed, &[x3], &[x3]), undecided(x3));
        // The closing itself names X:2, and needs what is before it.
        assert_eq!(missing(&closed, &[x2], &[x2]), needed(x2));
        assert_eq!(missing(&closed, &[x3], &[x1]), needed(x1));
        let mut empty = story.clone();
        empty.cut_log(X, None);
        assert_eq!(missing(&empty, &[x3], &[x3]), undecided(x3));

        let settled = |count| {
            let mut story = story.clone();
            story.write(A, None, &[], vec![settle(x3, count)]);
            story
        };
        assert_eq!(missing(&settled(1), &[x3], &[x3]), undecided(x3));
        // As long as X is a member, the device needs X:2 for X:3 anyway.
        assert_eq!(missing(&settled(2), &[x3], &[x2]), needed(x2));
        for (count, expected) in [(2, undecided(x2)), (1, needed(x2))] {
            let mut removed = settled(count);
            removed.cut_device(X.0, &[]);
            assert_eq!(missing(&removed, &[x3], &[x2]), expected);
        }
        assert_eq!(missing(&settled(0), &[x3], &[x3]), needed(x3));
        // Whoever was removed settles nothing.
        let mut removed = settled(1);
        removed.cut_device(A.0, &[]);
        assert_eq!(missing(&removed, &[x3], &[x3]), needed(x3));
    }

    /// B has settled X:2, and the user of A has not seen that entry.
    #[test]
    fn nobody_settles_what_is_settled() {
        let mut story = Story::default();
        story.cut_device(X.0, &[]);
        let x1 = story.write(X, None, &[], vec![rename("b")]);
        let x2 = story.write(X, Some(x1), &[], vec![rename("c")]);
        let x3 = story.write(X, Some(x2), &[], vec![rename("d")]);
        let with = |is_settled: bool, ops: Vec<Op>| {
            let mut story = story.clone();
            if is_settled {
                story.write(B, None, &[], vec![settle(x2, 1)]);
            }
            story.write(A, None, &[], ops);
            may_settle(&story, &[x3], &[])
        };
        assert!(with(false, vec![settle(x3, 3)]));
        assert!(!with(true, vec![settle(x3, 3)]));
        assert!(with(true, vec![settle(x3, 1), settle(x1, 1)]));
        assert!(!with(false, vec![settle(x3, 4)]));
    }

    /// An own entry that only waits can still act.
    #[test]
    fn author_settles_only_behind_a_loss() {
        let is_right = |first: Option<Content>, remembers: bool| {
            let mut story = Story::default();
            let x1 = match first {
                None => story.write(X, None, &[], vec![]),
                Some(content) => story.unreadable(X, None, content),
            };
            let x2 = story.write(X, Some(x1), &[], vec![rename("b")]);
            let ops = vec![rename("b"), settle(x2, 1)];
            story.write((X.0, 2), None, &[], ops);
            let wrote = [x2];
            may_settle(&story, &[], if remembers { &wrote } else { &[] })
        };
        assert!(is_right(Some(Content::Damaged), true));
        assert!(!is_right(Some(Content::Damaged), false));
        assert!(!is_right(None, true));
        assert!(!is_right(Some(Content::Locked), true));
    }

    /// If the user was not asked, everything has to be there again. A has written the `known`
    /// operations, and the lost entry has the `lost` ones.
    #[test]
    fn author_writes_everything_again_before_it_settles() {
        let is_right = |known: &[Op], lost: Op, new: Vec<Op>| {
            let mut story = Story::default();
            let a1 = story.write(A, None, &[], known.to_vec());
            let x1 = story.unreadable(X, None, Content::Damaged);
            let x2 = story.write(X, Some(x1), &[], vec![lost]);
            assert_eq!([a1, x2], [A1, X2]);
            let ops = [new.clone(), vec![settle(x2, 1)]].concat();
            let mut together = story.clone();
            together.write((X.0, 2), None, &[], ops);
            let is_right = may_settle(&together, &[], &[x2]);
            // The `Settle` can also come later on the same branch.
            let first = story.write((X.0, 2), None, &[], new);
            story.write((X.0, 2), Some(first), &[], vec![settle(x2, 1)]);
            assert_eq!(may_settle(&story, &[], &[x2]), is_right);
            is_right
        };
        const A1: StepNo = StepNo(0);
        const X2: StepNo = StepNo(2);
        let same = |op| VersionId::SameEntry { op };
        let unpin = |pin| {
            let pins = vec![pin];
            Op::Unpin { node: FILE, pins }
        };
        let pin = |version| Op::Pin {
            node: FILE,
            version,
        };
        let delete = |node, version| {
            let base = vec![version];
            Op::Delete { node, base }
        };
        let file = [create(FILE), put(&[]), pin(same(1))];
        let (v1, p1, lost) = (version(A1, 1), version(A1, 2), version(X2, 0));

        // What is lost, what has to come, and something that is too little.
        type Lost<'a> = (&'a [Op], Op, Vec<Op>, Vec<Op>);
        let cases: [Lost<'_>; 8] = [
            (&[], create(FILE), vec![create(FILE)], vec![]),
            (
                &[],
                create(FOLDER),
                vec![create(FOLDER), delete(FOLDER, lost)],
                vec![create(FOLDER)],
            ),
            (&file, put(&[v1]), vec![put(&[v1, lost])], vec![put(&[v1])]),
            (
                &file,
                put(&[v1]),
                vec![put(&[v1, lost])],
                vec![put(&[lost])],
            ),
            (&file, rename("b"), vec![rename("b")], vec![rename("c")]),
            (
                &file,
                delete(FILE, v1),
                vec![delete(FILE, v1)],
                vec![delete(FOLDER, v1)],
            ),
            (&file, pin(v1), vec![pin(v1), unpin(lost)], vec![pin(v1)]),
            (&file, unpin(p1), vec![unpin(p1)], vec![unpin(v1)]),
        ];
        for (known, change, enough, too_little) in cases {
            let name = format!("{change:?}");
            assert!(is_right(known, change.clone(), enough), "{name}");
            assert!(!is_right(known, change.clone(), too_little), "{name}");
            assert!(!is_right(known, change, vec![]), "{name}");
        }
        // It is gone already, so nobody has to delete it again.
        let gone = [create(FILE), put(&[]), delete(FILE, same(1))];
        assert!(is_right(&gone, delete(FILE, v1), vec![]));
    }

    /// Nobody can vouch behind an entry that cannot be read.
    #[test]
    fn whole_branch_has_to_be_read_for_vouching() {
        let may_vouch = |content: Option<Content>| {
            let mut story = Story::default();
            story.cut_device(X.0, &[]);
            let x1 = match content {
                None => story.write(X, None, &[], vec![]),
                Some(content) => story.unreadable(X, None, content),
            };
            let x2 = story.write(X, Some(x1), &[], vec![rename("b")]);
            let inputs: Vec<Input> = story.numbered().into_values().collect();
            let name = entry(&inputs, x2).head();
            let known = Known::new(&inputs);
            known.may_vouch(&name, &BTreeSet::new(), &BTreeSet::from([name]))
        };
        assert!(may_vouch(None));
        for content in [Content::Locked, Content::NewerFormat, Content::Damaged] {
            assert!(!may_vouch(Some(content)));
        }
    }
}
