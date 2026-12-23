//! Checks an end state against the history itself.
//!
//! Neither check computes the state. They ask what must never happen: that a change is gone and
//! nobody is told, and that a removed device gets something in that no honest device had.

use std::collections::{BTreeMap, BTreeSet};

use model::input::{Content, Cut, End, Entry, Input};
use model::snapshot::{Notice, OpId, Snapshot};
use wire::{DeviceId, EntryRef, Hash32, LogHead, NodeId, NodeKind, Op, VersionId};

use crate::deliver::{entries, received};
use crate::generate::{Event, Run};

/// The versions that are neither in the state nor closed, and about which the user is not told
/// either.
///
/// `end` is the state of a device that was not removed, at the end of the history. Only versions
/// in readable entries count that such a device has. Every operation that creates a folder is a
/// version of it. It is not enough that equal contents are there: a version has to be named.
///
/// The versions of a chain that does not act are nobody's loss either if the chain has closed
/// them itself. This has to be so in every chain that they belong to. The message about a chain
/// ends when all of its contents are closed, and then its folders are not lost either.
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
    let chains = known.chains(&acting);

    let mut lost = Vec::new();
    for entry in known.entries.values() {
        for (id, change) in ops(entry) {
            let (node, is_folder) = match change {
                Op::Put { node, .. } => (*node, false),
                Op::Create { node, .. } if node.kind() == Some(NodeKind::Dir) => (*node, true),
                _ => continue,
            };
            let is_safe = if closed.contains(&(node, id)) {
                true
            } else if acting.contains(&entry.hash) {
                is_open(end, node, id)
            } else {
                known.is_reported(entry, end)
                    || chains
                        .iter()
                        .filter(|chain| chain.entries.contains(&entry.hash))
                        .all(|chain| match is_folder {
                            true => chain.is_over(&closed),
                            false => chain.closed.contains(&(node, id)),
                        })
            };
            if !is_safe {
                lost.push(id);
            }
        }
    }
    lost
}

fn is_open(end: &Snapshot, node: NodeId, id: OpId) -> bool {
    let versions = end.nodes.get(&node).map(|node| &node.versions);
    versions
        .into_iter()
        .flatten()
        .any(|version| version.id == id)
}

/// The entries and removals that somebody has.
struct Known<'a> {
    entries: BTreeMap<Hash32, &'a Entry>,
    accepted: BTreeSet<Hash32>,
    /// In a wrong place. For the rules, these do not exist.
    refused: BTreeSet<Hash32>,
    removals: Vec<(DeviceId, &'a BTreeMap<u64, BTreeSet<End>>)>,
}

/// The end of a branch that does not act, back to the last acting entry or to a missing one.
struct Chain {
    entries: BTreeSet<Hash32>,
    contents: BTreeSet<(NodeId, OpId)>,
    /// What its own operations close.
    closed: BTreeSet<(NodeId, OpId)>,
}

impl Chain {
    /// Whether nobody has to be told about the chain, as all of its contents are closed.
    fn is_over(&self, closed: &BTreeSet<(NodeId, OpId)>) -> bool {
        let mut contents = self.contents.iter();
        !self.contents.is_empty()
            && contents.all(|one| self.closed.contains(one) || closed.contains(one))
    }
}

impl<'a> Known<'a> {
    fn new(inputs: &'a [Input]) -> Self {
        let removals = inputs.iter().filter_map(|input| match input {
            Input::Cut(Cut::Device { device, logs }) => Some((*device, logs)),
            _ => None,
        });
        let mut known = Self {
            entries: entries(inputs),
            accepted: BTreeSet::new(),
            refused: BTreeSet::new(),
            removals: removals.collect(),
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
    fn branch(&self, hash: Hash32) -> impl Iterator<Item = &'a Entry> {
        let first = self.entries.get(&hash).copied();
        std::iter::successors(first, |entry| {
            let prev = *self.entries.get(&entry.prev_hash)?;
            let is_there = prev.at.log() == entry.at.log() && !self.refused.contains(&prev.hash);
            is_there.then_some(prev)
        })
    }

    fn acting(&self, end: &Snapshot) -> BTreeSet<Hash32> {
        let tips = end.logs.values().flat_map(|log| log.tips.keys());
        tips.flat_map(|tip| self.branch(tip.hash))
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
        let is_here = |ends: &Vec<(u64, Option<&Entry>)>| ends.iter().all(|(_, end)| end.is_some());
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
                if !is_unconfirmed {
                    closed.extend(closed_by(id, change));
                }
            }
        }
        closed
    }

    /// All chains, whether anybody is told about them or not.
    fn chains(&self, acting: &BTreeSet<Hash32>) -> Vec<Chain> {
        let is_readable = |entry: &&Entry| matches!(entry.content, Content::Opened(_));
        let is_stopped =
            |entry: &&Entry| !acting.contains(&entry.hash) && !self.refused.contains(&entry.hash);
        let back = |last: &Entry| self.branch(last.hash).take_while(is_stopped);
        let readable = self
            .entries
            .values()
            .copied()
            .filter(is_readable)
            .filter(is_stopped);
        let readable: Vec<&Entry> = readable.collect();
        let followed: BTreeSet<Hash32> = readable
            .iter()
            .flat_map(|last| back(last).skip(1))
            .map(|entry| entry.hash)
            .collect();
        let ends = readable.iter().filter(|e| !followed.contains(&e.hash));
        ends.map(|last| {
            let changes = || back(last).flat_map(ops);
            let contents = changes().filter_map(|(id, op)| match op {
                Op::Put { node, .. } => Some((*node, id)),
                _ => None,
            });
            Chain {
                entries: back(last).map(|entry| entry.hash).collect(),
                contents: contents.collect(),
                closed: changes().flat_map(|(id, op)| closed_by(id, op)).collect(),
            }
        })
        .collect()
    }

    /// Whether the user learns that this entry does not act.
    fn is_reported(&self, entry: &Entry, end: &Snapshot) -> bool {
        let log = end.logs.get(&entry.at.log());
        let stops = |entry: &Entry| log.is_some_and(|log| log.stops.contains_key(&entry.head()));
        let is_offered = end.notices.iter().any(|notice| match notice {
            Notice::Recoverable(last) => self.branch(last.hash).any(|e| e.hash == entry.hash),
            _ => false,
        });
        // The rest of the branch waits with the entry that has stopped. The user also sees an
        // entry in a wrong place, but not in the state.
        let is_refused = |entry: &Entry| {
            self.refused.contains(&entry.hash) || self.refused.contains(&entry.prev_hash)
        };
        is_offered
            || self
                .branch(entry.hash)
                .any(|entry| stops(entry) || is_refused(entry))
    }

    /// Whether the entry and all before it can be read.
    fn can_be_read(&self, entry: &Entry) -> bool {
        self.branch(entry.hash)
            .all(|entry| matches!(entry.content, Content::Opened(_)))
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

/// What the operation closes if it has an effect, each with the node it is about.
fn closed_by(id: OpId, op: &Op) -> impl Iterator<Item = (NodeId, OpId)> {
    let (node, base) = match op {
        Op::Put { node, base, .. } | Op::Delete { node, base } => (*node, &base[..]),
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
/// Otherwise some honest device must have had it at a moment when it counted there:
///
/// - The device did not know of a removal of the author, or all removals that it knew covered the
///   entry.
/// - Or a stolen device had vouched for the entry, and this device did not know yet that the
///   stolen one was removed too. Until then, it has all rights of a member.
///
/// Honest devices only name what acts for them. So if one of them vouches for an entry, this has
/// to be true for it or for another honest device before it, and vouching itself is not a reason.
///
/// Whether the entry waited for something else at that moment is not checked.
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
            suspects.retain(|entry| !had_a_reason(&run.stolen, &had, entry));
        }
    }
    suspects.into_iter().map(Entry::head).collect()
}

fn had_a_reason(stolen: &BTreeSet<DeviceId>, had: &Known, entry: &Entry) -> bool {
    // Without everything before it, the device could not apply the entry.
    if !had.accepted.contains(&entry.hash) || !had.can_be_read(entry) {
        return false;
    }
    if had.is_kept(entry) {
        return true;
    }
    let is_member = |device: DeviceId| {
        stolen.contains(&device) && !had.removals.iter().any(|(removed, _)| *removed == device)
    };
    let members = had
        .entries
        .values()
        .copied()
        .filter(|e| is_member(e.at.device));
    members
        .flat_map(|other| had.vouched_by(other))
        .any(|vouched| vouched.hash == entry.hash)
}
