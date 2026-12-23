//! Checks an end state against the history itself.
//!
//! Neither check computes the state. They ask what must never happen: that a change is gone and
//! nobody is told, and that a removed device gets something in that no honest device had applied.

use std::collections::{BTreeMap, BTreeSet};

use model::input::{Content, Cut, End, Entry, Input, LogId};
use model::snapshot::{Notice, OpId, Snapshot, Stop};
use wire::{DeviceId, EntryRef, Hash32, LogHead, NodeId, NodeKind, Op, VersionId};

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
///   message about it, or its branch shows a stop. In a closed log, a damaged or missing entry is
///   not enough: the user has to learn what is lost behind it. An entry in a wrong place is told
///   about elsewhere, but this says nothing about those after it.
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
    fn may_delete(&self, entry: &Entry) -> bool {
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
    fn vouched(&self) -> BTreeSet<Hash32> {
        let members = self.entries.values().copied();
        let members = members.filter(|entry| !self.is_removed(entry.at.device));
        members
            .flat_map(|entry| self.vouched_by(entry))
            .map(|entry| entry.hash)
            .collect()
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
            let is_counted = self.accepted.contains(&entry.hash)
                && (vouched.contains(&entry.hash) || self.is_kept(entry));
            !acting.contains(&entry.hash)
                && !settled.contains(&entry.hash)
                && !self.refused.contains(&entry.hash)
                && ops(entry).any(|(_, op)| is_change(op))
                && (self.is_removed(entry.at.device) && !is_counted
                    || self.has_an_end(&entry.at) && self.is_broken_before(entry.hash))
        };
        let lost = self.entries.values().filter(is_lost);
        lost.map(|entry| entry.hash).collect()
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

    /// Whether a device may settle these entries. All of them have to be there, readable and not
    /// acting. The user has to be asked about all that have changes, in one message, or else the
    /// device remembers them as its own ones, behind a damaged or missing entry.
    pub(crate) fn may_settle(
        &self,
        last: &LogHead,
        count: u32,
        acting: &BTreeSet<Hash32>,
        messages: &BTreeSet<LogHead>,
        wrote: &BTreeSet<Hash32>,
    ) -> bool {
        let named: Vec<&Entry> = self.branch(last.hash).take(count as usize).collect();
        let changed = named.iter().filter(|e| ops(e).any(|(_, op)| is_change(op)));
        let is_own = |e: &&&Entry| wrote.contains(&e.hash) && self.is_broken_before(e.hash);
        let mut chains = messages.iter().map(|last| self.chain(last.hash, acting));
        named.len() == count as usize
            && named
                .iter()
                .all(|entry| is_read(entry) && !acting.contains(&entry.hash))
            && (changed.clone().all(|entry| is_own(&entry))
                || chains.any(|chain| changed.clone().all(|entry| chain.contains(entry))))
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

    /// Whether nothing waits for the entries of this log, because one of its ends is here.
    fn has_an_end(&self, at: &EntryRef) -> bool {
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
        let is_closed = self.has_an_end(&entry.at);
        let waits = |entry: &Entry| match stops.and_then(|stops| stops.get(&entry.head())) {
            // In a closed log, nobody waits for a better entry any more.
            Some(Stop::Damaged | Stop::Previous(_)) => !is_closed,
            Some(Stop::Dependencies(_) | Stop::Locked | Stop::NewerFormat) => true,
            None => false,
        };
        let is_offered = end.notices.iter().any(|notice| match notice {
            Notice::Recoverable(last) => self.branch(last.hash).any(|e| e.hash == entry.hash),
            _ => false,
        });
        // The rest of the branch waits with the entry that has stopped.
        is_offered || self.branch(entry.hash).any(waits)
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
///
/// Honest devices only name what acts for them. So if one of them vouches for an entry, this has
/// to be true for it or for another honest device before it, and vouching itself is not a reason,
/// except if the user wanted the entry back.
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
    // What the user of a device wanted back.
    for (step, wanted) in &run.wanted {
        let hash = |step| match &inputs[step] {
            Input::Entry(entry) => entry.hash,
            Input::Cut(_) => unreachable!("only entries can be wanted"),
        };
        if known.entries.contains_key(&hash(step)) {
            let wanted: BTreeSet<Hash32> = known.branch(hash(wanted)).map(|e| e.hash).collect();
            suspects.retain(|entry| !wanted.contains(&entry.hash));
        }
    }
    for device in run.devices().difference(&run.stolen) {
        let events = run.events_of(*device);
        for count in 1..=events.len() {
            if suspects.is_empty() {
                return vec![];
            }
            // Only something new can be a reason.
            if matches!(events[count - 1], Event::Restored(_)) {
                continue;
            }
            let had = received(&inputs, &events[..count]);
            let had = Known::new(&had);
            let applied = had.applied();
            suspects.retain(|entry| {
                !applied.contains(&entry.hash) || !had_a_reason(&run.stolen, &had, entry)
            });
        }
    }
    suspects.into_iter().map(Entry::head).collect()
}

/// Whether an entry that a device has applied is there because of its author, or of a thief.
fn had_a_reason(stolen: &BTreeSet<DeviceId>, had: &Known, entry: &Entry) -> bool {
    if had.is_kept(entry) {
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
