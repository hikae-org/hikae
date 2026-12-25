//! What devices write about entries that do not act: because the user has decided something, or
//! because they are the authors and write everything again.

use std::collections::{BTreeMap, BTreeSet};

use model::input::Content;
use wire::{DeviceId, Hash32, NodeKind, Op, VersionId};

use super::{Sight, View, World, version_of};
use crate::oracle::{Known, is_change};
use crate::story::{Body, StepNo, settle, step_of};

/// What a device writes.
#[derive(Default)]
pub(super) struct Answer {
    pub(super) ops: Vec<Op>,
    /// The user wants this entry back, and it is enough to vouch for it.
    pub(super) wanted: Option<StepNo>,
    /// Goes into the entry after the one with `ops`.
    pub(super) later: Vec<Op>,
}

impl Answer {
    pub(super) fn is_empty(&self) -> bool {
        self.ops.is_empty() && self.wanted.is_none()
    }
}

/// An entry that the user can have back.
#[derive(Clone, Copy)]
pub(super) struct Offer {
    step: StepNo,
    before: Before,
}

/// What comes before an entry on its branch.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Before {
    /// Everything is there and can be read, so somebody can vouch for the entry.
    Whole,
    /// Something is damaged or missing.
    Broken,
    /// Something cannot be read yet. Until it can, the user has to wait.
    Unknown,
}

/// The lost entries that a device can do something about.
#[derive(Default)]
pub(super) struct Lost {
    /// One list for every message, the last entry first.
    offers: Vec<Vec<Offer>>,
    /// Those that the device has written itself and remembers. It does not have to ask.
    own: BTreeSet<StepNo>,
    /// What somebody has settled.
    settled: BTreeSet<StepNo>,
    /// Entries in a wrong place. For the rules, these do not exist, and no branch goes on there.
    refused: BTreeSet<StepNo>,
}

impl World<'_> {
    /// `messages` has the last entry of every chain that the user is told about.
    pub(super) fn find_lost(
        &self,
        device: usize,
        messages: &[StepNo],
        acting: &BTreeSet<StepNo>,
    ) -> Lost {
        let state = &self.devices[device];
        let mut own = state.now().wrote.clone();
        // The device has not noticed yet that its log has stopped.
        if state.careless {
            own.clear();
        }
        own.retain(|step| !acting.contains(step) && self.has_change(*step));
        if own.is_empty() && messages.is_empty() {
            return Lost::default();
        }
        let inputs = self.inputs_of(device);
        let known = Known::new(&inputs);
        let acting = acting.iter().map(|step| self.hash(*step)).collect();
        let steps = |hashes: BTreeSet<Hash32>| -> BTreeSet<StepNo> {
            hashes.iter().map(|hash| self.by_hash[hash]).collect()
        };
        let settled = steps(known.settled(&acting));
        own.retain(|step| known.is_broken_before(self.hash(*step)) && !settled.contains(step));
        let mut refused = state.now().steps();
        refused.retain(|step| self.is_entry(*step) && known.is_refused(self.hash(*step)));
        let offers = messages.iter().map(|last| {
            let chain = known.chain(self.hash(*last), &acting);
            let offers = chain.into_iter().map(|entry| {
                let mut before = known.branch(entry.hash).skip(1);
                let is_unknown = before
                    .any(|entry| matches!(entry.content, Content::Locked | Content::NewerFormat));
                Offer {
                    step: self.by_hash[&entry.hash],
                    before: match known.is_broken_before(entry.hash) {
                        _ if is_unknown => Before::Unknown,
                        true => Before::Broken,
                        false => Before::Whole,
                    },
                }
            });
            offers.collect()
        });
        Lost {
            offers: offers
                .filter(|chain: &Vec<Offer>| !chain.is_empty())
                .collect(),
            own,
            settled,
            refused: refused.into_iter().collect(),
        }
    }

    pub(super) fn has_change(&self, step: StepNo) -> bool {
        self.ops_of(step).iter().any(is_change)
    }

    pub(super) fn ops_of(&self, step: StepNo) -> &[Op] {
        match &self.story.entry(step).body {
            Body::Readable { ops, .. } => ops,
            Body::Unreadable(_) => &[],
        }
    }

    /// Something that waits for a decision of the user or that the device has lost.
    pub(super) fn answer(&mut self, device: usize, sight: &Sight) -> Answer {
        let id = self.devices[device].id;
        let can_do_more = !sight.lost.own.is_empty() || !sight.lost.offers.is_empty();
        let (authors, ops) = self.decide(sight);
        if !ops.is_empty() && (!can_do_more || self.random.below(4) > 0) {
            self.answered.extend(authors);
            self.answered.insert(id);
            return Answer {
                ops,
                ..Answer::default()
            };
        }
        if !sight.lost.own.is_empty() && self.random.below(4) > 0 {
            self.answered.insert(id);
            return self.write_again(device, sight);
        }
        let offers: Vec<&Vec<Offer>> = sight.lost.offers.iter().collect();
        // A long chain can have something in it that cannot be read.
        let longest = offers.iter().copied().max_by_key(|chain| chain.len());
        let any = self.random.pick(&offers);
        let Some(chain) = longest.filter(|_| self.random.once_in(2)).or(any) else {
            return Answer::default();
        };
        let answer = self.answer_message(device, sight, chain);
        if !answer.is_empty() {
            let author = self.story.entry(chain[0].step).log.0;
            self.answered.extend([author, id]);
        }
        answer
    }

    /// The acting entries of removed devices that no removal covers. What they delete or unpin
    /// waits for the user.
    pub(super) fn powerless(&self, device: usize, acting: &BTreeSet<StepNo>) -> BTreeSet<StepNo> {
        let removals: Vec<(DeviceId, BTreeSet<StepNo>)> = self
            .removals(device)
            .map(|(removed, ends)| (removed, self.with_earlier(&ends)))
            .collect();
        let is_powerless = |step: &StepNo| {
            let author = self.story.entry(*step).log.0;
            let mut removals = removals.iter().filter(|(removed, _)| *removed == author);
            removals.clone().next().is_some() && !removals.any(|(_, kept)| kept.contains(step))
        };
        acting.iter().copied().filter(is_powerless).collect()
    }

    /// The user agrees to what removed devices delete or unpin, or not. Returns these devices too.
    fn decide(&mut self, sight: &Sight) -> (BTreeSet<DeviceId>, Vec<Op>) {
        let view = &sight.view;
        let mut waiting = Vec::new();
        for step in &sight.powerless {
            let author = self.story.entry(*step).log.0;
            let names = |version: &VersionId| match *version {
                VersionId::SameEntry { op } => version_of((*step, op)),
                VersionId::OtherEntry { .. } => *version,
            };
            for op in self.ops_of(*step) {
                match op {
                    Op::Delete { node, base } => {
                        let mut base: Vec<VersionId> = base.iter().map(names).collect();
                        let open = view.open(*node);
                        base.retain(|version| open.contains(version));
                        if !base.is_empty() {
                            waiting.push((author, Op::Delete { node: *node, base }));
                        }
                    }
                    Op::Unpin { node, pins } => {
                        let mut pins: Vec<VersionId> = pins.iter().map(names).collect();
                        let pinned = view.pins_of(*node);
                        pins.retain(|pin| pinned.contains(pin));
                        if !pins.is_empty() {
                            waiting.push((author, Op::Unpin { node: *node, pins }));
                        }
                    }
                    _ => {}
                }
            }
        }
        // At most one answer about each node.
        let mut nodes = BTreeSet::new();
        let (mut authors, mut ops) = (BTreeSet::new(), Vec::new());
        while !waiting.is_empty() && (nodes.is_empty() || self.random.below(4) > 0) {
            let (author, op) = waiting.swap_remove(self.random.below(waiting.len()));
            let (Op::Delete { node, .. } | Op::Unpin { node, .. }) = &op else {
                continue;
            };
            if !nodes.insert(*node) {
                continue;
            }
            authors.insert(author);
            // Few files are deleted alone, and a folder can be deleted with all that is in it.
            let is_file = matches!(op, Op::Delete { .. }) && node.kind() != Some(NodeKind::Dir);
            let kept = match self.random.below(if is_file { 4 } else { 2 }) {
                0 => vec![],
                _ => self.keep(view, &op),
            };
            ops.extend(if kept.is_empty() { vec![op] } else { kept });
        }
        (authors, ops)
    }

    /// Writes again what this operation would take away.
    fn keep(&self, view: &View, op: &Op) -> Vec<Op> {
        let mut ops: Vec<Op> = Vec::new();
        match op {
            // If nothing has given the folder a place, there is nothing to write again.
            Op::Delete { node, .. } if node.kind() == Some(NodeKind::Dir) => {
                if let Some((parent, name)) = view.place(*node).cloned() {
                    ops.push(Op::Create {
                        node: *node,
                        parent,
                        name,
                    });
                    ops.push(op.clone());
                }
            }
            Op::Delete { node, base } => {
                for version in base {
                    let Some(Op::Put {
                        manifest,
                        mtime,
                        exec,
                        ..
                    }) = self.operation(version)
                    else {
                        continue;
                    };
                    let is_same = |op: &&mut Op| matches!(op, Op::Put { manifest: other, .. } if other == manifest);
                    match ops.iter_mut().find(is_same) {
                        Some(Op::Put { base, .. }) => base.push(*version),
                        _ => ops.push(Op::Put {
                            node: *node,
                            base: vec![*version],
                            manifest: manifest.clone(),
                            mtime: *mtime,
                            exec: *exec,
                        }),
                    }
                }
            }
            Op::Unpin { node, pins } => {
                let versions: BTreeSet<VersionId> =
                    pins.iter().filter_map(|pin| view.pinned_by(pin)).collect();
                let new = versions.into_iter().map(|version| Op::Pin {
                    node: *node,
                    version,
                });
                ops.extend(new);
                ops.push(op.clone());
            }
            _ => {}
        }
        ops
    }

    /// An author writes everything again that is lost on one branch. It does not wait until the
    /// log is closed.
    fn write_again(&mut self, device: usize, sight: &Sight) -> Answer {
        let Lost {
            own,
            settled,
            refused,
            ..
        } = &sight.lost;
        let steps: Vec<StepNo> = own.iter().copied().collect();
        let any = self.random.pick(&steps).expect("something is lost");
        let last = match self.random.once_in(4) {
            true => any,
            false => *steps.last().expect("something is lost"),
        };
        let branch = self.branch(last);
        let lost: BTreeSet<StepNo> = branch.filter(|step| own.contains(step)).collect();
        let ops = self.written_again(device, sight, &lost);
        let wrote = &self.devices[device].now().wrote;
        let settles = self.settles(&lost, |step| {
            let is_done = settled.contains(&step) || !self.has_change(step);
            wrote.contains(&step) && self.is_readable(step) && is_done && !refused.contains(&step)
        });
        self.together(ops, settles)
    }

    /// The entry and those before it. An entry in a wrong place can name one of another log, but that
    /// is not its branch.
    fn branch(&self, last: StepNo) -> impl Iterator<Item = StepNo> {
        let log = self.story.entry(last).log;
        std::iter::successors(Some(last), |step| self.story.entry(*step).prev)
            .take_while(move |step| self.story.entry(*step).log == log)
    }

    pub(super) fn is_readable(&self, step: StepNo) -> bool {
        matches!(self.story.entry(step).body, Body::Readable { .. })
    }

    /// The user wants something back of a chain that is lost, or needs nothing of it.
    fn answer_message(&mut self, device: usize, sight: &Sight, chain: &[Offer]) -> Answer {
        let chosen = match self.random.once_in(4) {
            true => self.random.below(chain.len()),
            false => 0,
        };
        let steps = |chain: &[Offer]| chain.iter().map(|offer| offer.step).collect();
        let wanted: BTreeSet<StepNo> = steps(&chain[chosen..]);
        let everything = View::new(&self.story, &wanted, &BTreeSet::new());
        let nodes = everything.nodes.keys();
        let mut versions =
            nodes.flat_map(|node| everything.versions(*node).into_iter().map(|v| (*node, v)));
        // Then the user is told that somebody has written it again.
        let is_done = versions.clone().next().is_some()
            && versions.all(|(node, version)| sight.view.closes(node, &version));
        let needs_nothing = self.random.once_in(3) || (is_done && self.random.below(4) > 0);
        let (ops, answered) = match chain[chosen].before {
            _ if needs_nothing => (vec![], steps(chain)),
            Before::Unknown => return Answer::default(),
            Before::Whole => {
                return Answer {
                    wanted: Some(chain[chosen].step),
                    ..Answer::default()
                };
            }
            Before::Broken => (self.written_again(device, sight, &wanted), wanted),
        };
        let settles = self.settles(&answered, |step| {
            let is_known = self.devices[device].has(step) && self.is_readable(step);
            is_known && !self.has_change(step)
        });
        self.together(ops, settles)
    }

    /// The `Settle` operations never come before the others, and not on another branch.
    fn together(&mut self, mut ops: Vec<Op>, settles: Vec<Op>) -> Answer {
        let later = match !ops.is_empty() && self.random.once_in(4) {
            true => settles,
            false => {
                ops.extend(settles);
                vec![]
            }
        };
        Answer {
            ops,
            wanted: None,
            later,
        }
    }

    /// Names all these entries of one branch and only them. Between them, there may be some that
    /// nobody has to decide about.
    fn settles(&self, entries: &BTreeSet<StepNo>, is_nothing: impl Fn(StepNo) -> bool) -> Vec<Op> {
        let mut ops = Vec::new();
        // The last entry, the number of entries up to the first one so far, and the number of those
        // before it that only count if there is another one.
        let mut row: Option<(StepNo, u32, u32)> = None;
        let branch = entries.last().map(|last| self.branch(*last));
        for step in branch.into_iter().flatten() {
            if Some(&step) < entries.first() {
                break;
            }
            row = match row {
                Some((last, count, more)) if entries.contains(&step) => {
                    Some((last, count + more + 1, 0))
                }
                Some((last, count, more)) if is_nothing(step) => Some((last, count, more + 1)),
                Some((last, count, _)) => {
                    ops.push(settle(last, count));
                    None
                }
                None => entries.contains(&step).then_some((step, 1, 0)),
            };
        }
        ops.extend(row.map(|(last, count, _)| settle(last, count)));
        ops
    }

    /// All changes of lost entries of one branch, except contents, folders and pins that this branch
    /// of the device has already. `base` names all versions of these entries, so that they stay closed if the
    /// entries act after all, and those acting ones that the entries have closed.
    fn written_again(&self, device: usize, sight: &Sight, entries: &BTreeSet<StepNo>) -> Vec<Op> {
        let nobody = BTreeSet::new();
        let old = View::new(&self.story, entries, &nobody);
        let view = &sight.view;
        let here = match self.can_continue(device, &sight.tips) {
            true => self.with_earlier(self.devices[device].now().last.as_slice()),
            false => BTreeSet::new(),
        };
        let here = View::new(&self.story, &here, &nobody);
        let (mut creates, mut moves) = (Vec::new(), Vec::new());
        let (mut puts, mut deletes, mut pins) = (Vec::new(), Vec::new(), Vec::new());
        // The number of the new operation among `puts`.
        let mut new: BTreeMap<VersionId, usize> = BTreeMap::new();
        // Whoever moves one of these creates it again.
        let kept = view.kept_folders();
        for (node, guess) in &old.nodes {
            let node = *node;
            let is_folder = node.kind() == Some(NodeKind::Dir);
            let versions = old.versions(node);
            let open = old.open(node);
            let is_done =
                !versions.is_empty() && versions.iter().all(|version| here.closes(node, version));
            let is_new = match is_folder {
                true => !open.is_empty() && !is_done,
                false => !view.is_created(node),
            };
            let is_kept = kept.contains(&node);
            let place = match &guess.moved {
                Some(moved) if is_kept => Some(moved),
                _ => guess.created.as_ref().filter(|_| is_new),
            };
            if let Some((parent, name)) = place.cloned() {
                creates.push(Op::Create { node, parent, name });
            }
            // The view only guesses where the node is, so that is no reason to leave this out.
            if let Some((parent, name)) = guess.moved.clone() {
                moves.push(Op::Move { node, parent, name });
            }
            if is_done {
                continue;
            }
            let mut base = view.open(node);
            base.retain(|version| old.closes(node, version));
            base.extend(&versions);
            if is_folder || open.is_empty() {
                if !base.is_empty() {
                    deletes.push(Op::Delete { node, base });
                }
                continue;
            }
            // Every version that is open stays one, and the first one takes the place of all others.
            base.retain(|version| !open[1..].contains(version));
            for version in &open {
                if let Some(Op::Put {
                    manifest,
                    mtime,
                    exec,
                    ..
                }) = self.operation(version)
                {
                    let base = match *version == open[0] {
                        true => base.clone(),
                        false => vec![*version],
                    };
                    new.insert(*version, puts.len());
                    puts.push(Op::Put {
                        node,
                        base,
                        manifest: manifest.clone(),
                        mtime: *mtime,
                        exec: *exec,
                    });
                }
            }
        }
        let first_put = creates.len() + moves.len();
        for node in old.pinned_nodes() {
            let own = old.all_pins_of(node);
            if !own.is_empty() && own.iter().all(|pin| here.unpins(node, pin)) {
                continue;
            }
            for pin in old.pins_of(node) {
                let version = old.pinned_by(&pin).expect("the pin is there");
                let version = match new.get(&version) {
                    Some(put) => VersionId::SameEntry {
                        op: (first_put + put) as u16,
                    },
                    None => version,
                };
                pins.push(Op::Pin { node, version });
            }
            let mut gone = view.pins_of(node);
            gone.retain(|pin| old.unpins(node, pin));
            gone.extend(own);
            if !gone.is_empty() {
                pins.push(Op::Unpin { node, pins: gone });
            }
        }
        [creates, moves, puts, deletes, pins].concat()
    }

    /// The operation of another entry that a version names.
    fn operation(&self, version: &VersionId) -> Option<&Op> {
        let VersionId::OtherEntry { hash, op } = version else {
            return None;
        };
        self.ops_of(step_of(*hash)?).get(usize::from(*op))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use model::input::{Content, Input, LogId};
    use wire::{
        ChunkRef, DeviceId, Hash32, LogHead, Manifest, Mtime, NodeId, NodeKind, Op, VersionId,
    };

    use super::Answer;
    use crate::deliver::everything_received;
    use crate::generate::{Event, Knobs, Look, Seen, World};
    use crate::oracle::is_change;
    use crate::story::{StepNo, Story, node_id, settle, version};

    /// The first device of every world.
    const A: LogId = (DeviceId([1; 32]), 1);
    const B: LogId = (DeviceId([2; 32]), 1);
    const X: LogId = (DeviceId([3; 32]), 1);
    const FILE: NodeId = node_id(1, NodeKind::File);
    const FOLDER: NodeId = node_id(2, NodeKind::Dir);

    /// Devices that go on with this history. A has all of it.
    fn world<'a>(seed: u64, story: &Story, look: Look<'a>) -> World<'a> {
        let mut worlds = (0..).map(|i| World::new(1000 * seed + i, &Knobs::ALL, look));
        let enough = worlds.find(|world| world.devices.len() > 2);
        let mut world = enough.expect("most worlds are large enough");
        world.story = story.clone();
        for step in story.numbers() {
            world.build(step);
            world.record(0, Event::Got(step));
            if world.is_entry(step) && story.entry(step).log.0 == A.0 {
                let save = world.devices[0].now_mut();
                (save.log, save.last) = (story.entry(step).log, Some(step));
                save.wrote.insert(step);
            }
        }
        world
    }

    fn put(content: u8, base: &[VersionId]) -> Op {
        let id = Hash32([content; 32]);
        Op::Put {
            node: FILE,
            base: base.to_vec(),
            manifest: Manifest::Inline(vec![ChunkRef { id, len: 1 }]),
            mtime: Mtime { secs: 0, nanos: 0 },
            exec: false,
        }
    }

    fn create(node: NodeId) -> Op {
        Op::Create {
            node,
            parent: NodeId::ROOT,
            name: "a".to_owned(),
        }
    }

    fn rename(name: &str) -> Op {
        Op::Move {
            node: FILE,
            parent: NodeId::ROOT,
            name: name.to_owned(),
        }
    }

    fn delete(node: NodeId, version: VersionId) -> Op {
        let base = vec![version];
        Op::Delete { node, base }
    }

    fn pin(version: VersionId) -> Op {
        Op::Pin {
            node: FILE,
            version,
        }
    }

    fn unpin(pin: VersionId) -> Op {
        let pins = vec![pin];
        Op::Unpin { node: FILE, pins }
    }

    /// What A writes to have the entry X:2 back, which has these operations. X:1 is damaged, and A
    /// has written the `known` ones.
    fn again(known: Vec<Op>, lost: impl Fn(StepNo) -> Vec<Op>) -> Vec<Op> {
        let mut story = Story::default();
        let a1 = story.write(A, None, &[], known);
        let x1 = story.unreadable(X, None, Content::Damaged);
        let x2 = story.write(X, Some(x1), &[], lost(a1));
        assert_eq!([a1, x2], [A1, X2]);
        let world = world(0, &story, &everything_received);
        world.written_again(0, &world.sight(0), &BTreeSet::from([x2]))
    }

    const A1: StepNo = StepNo(0);
    const X2: StepNo = StepNo(2);

    /// Nothing may be missing, and nothing else comes with it.
    #[test]
    fn every_kind_of_change_is_written_again() {
        let file = || {
            vec![
                create(FILE),
                put(1, &[]),
                pin(VersionId::SameEntry { op: 1 }),
            ]
        };
        let (v1, p1) = (version(A1, 1), version(A1, 2));
        let lost = |op: u16| version(X2, op);

        // A new file, and new contents.
        let new = again(vec![], |_| vec![create(FILE), put(2, &[])]);
        assert_eq!(new, [create(FILE), put(2, &[lost(1)])]);
        let new = again(file(), |_| vec![put(2, &[v1])]);
        assert_eq!(new, [put(2, &[v1, lost(0)])]);
        // The new folder does not come twice if the lost entry acts after all.
        let new = again(vec![], |_| vec![create(FOLDER)]);
        assert_eq!(new, [create(FOLDER), delete(FOLDER, lost(0))]);
        let new = again(vec![create(FOLDER)], |_| {
            vec![delete(FOLDER, version(A1, 0))]
        });
        assert_eq!(new, [delete(FOLDER, version(A1, 0))]);
        let new = again(file(), |_| vec![delete(FILE, v1)]);
        assert_eq!(new, [delete(FILE, v1)]);
        let new = again(file(), |_| vec![rename("b"), rename("c")]);
        assert_eq!(new, [rename("c")]);
        let new = again(file(), |_| vec![pin(v1)]);
        assert_eq!(new, [pin(v1), unpin(lost(0))]);
        let new = again(file(), |_| vec![unpin(p1)]);
        assert_eq!(new, [unpin(p1)]);
        // The pin follows the contents.
        let new = again(file(), |_| {
            vec![put(2, &[v1]), pin(VersionId::SameEntry { op: 0 })]
        });
        let same = VersionId::SameEntry { op: 0 };
        assert_eq!(new, [put(2, &[v1, lost(0)]), pin(same), unpin(lost(1))]);
    }

    /// Where a node is depends on the order of all moves, and that is up to the rules.
    #[test]
    fn move_is_written_again_wherever_the_node_is() {
        let known = vec![create(FILE), put(1, &[]), rename("b")];
        assert_eq!(again(known, |_| vec![rename("b")]), [rename("b")]);
    }

    fn settles(answer: &Answer) -> Vec<Op> {
        let ops = answer.ops.iter().chain(&answer.later);
        let settles = ops.filter(|op| matches!(op, Op::Settle { .. }));
        settles.cloned().collect()
    }

    /// B has already decided about X:2, when it had only that. If A named it too, the message
    /// about it would not come back after a removal of B.
    #[test]
    fn what_is_settled_is_not_settled_again() {
        let mut story = Story::default();
        let x1 = story.write(X, None, &[], vec![put(1, &[])]);
        let x2 = story.write(X, Some(x1), &[], vec![put(2, &[])]);
        let x3 = story.write(X, Some(x2), &[], vec![rename("b")]);
        story.cut_device(X.0, &[]);
        let b1 = story.write(B, None, &[], vec![settle(x2, 1)]);
        let inputs = story.numbered();
        let head = |step: StepNo| -> LogHead {
            match &inputs[&step] {
                Input::Entry(entry) => entry.head(),
                Input::Cut(_) => unreachable!("{step:?} is an entry"),
            }
        };
        let (tip, message) = (head(b1), head(x3));
        let look = |_: &BTreeSet<LogHead>, _: &[Input], _| Seen {
            tips: BTreeSet::from([tip]),
            vouch: BTreeSet::new(),
            lost: BTreeSet::from([message]),
        };
        let mut count = 0;
        for seed in 0..50 {
            let mut world = world(seed, &story, &look);
            let sight = world.sight(0);
            let [chain] = &sight.lost.offers[..] else {
                panic!("there is one message");
            };
            let answer = world.answer_message(0, &sight, chain);
            // Otherwise A vouches for it.
            if answer.wanted.is_none() {
                assert_eq!(settles(&answer), [settle(x3, 1), settle(x1, 1)]);
                assert!(!answer.ops.iter().any(is_change));
                count += 1;
            }
        }
        assert!(count > 0);
    }

    /// The user wants only a part of a chain back. The rest is not settled, and the user is still
    /// told about it.
    #[test]
    fn only_what_is_restored_is_settled() {
        let mut story = Story::default();
        let x1 = story.unreadable(X, None, Content::Damaged);
        let x2 = story.write(X, Some(x1), &[], vec![put(1, &[])]);
        let v2 = version(x2, 0);
        let x3 = story.write(X, Some(x2), &[], vec![put(2, &[v2])]);
        let v3 = version(x3, 0);
        let x4 = story.write(X, Some(x3), &[], vec![rename("b")]);
        story.cut_log(X, None);
        let chain = [x4, x3, x2];
        // What comes back up to each of these entries.
        let again = [
            vec![rename("b"), put(2, &[v2, v3])],
            vec![put(2, &[v2, v3])],
            vec![put(1, &[v2])],
        ];
        let mut found = BTreeSet::new();
        for seed in 0..100 {
            let mut world = world(seed, &story, &everything_received);
            let left = |world: &World| -> Vec<Vec<StepNo>> {
                let offers = world.sight(0).lost.offers.into_iter();
                let steps = |chain: Vec<_>| {
                    chain
                        .iter()
                        .map(|offer: &super::Offer| offer.step)
                        .collect()
                };
                offers.map(steps).collect()
            };
            assert_eq!(left(&world), [chain]);
            let sight = world.sight(0);
            let answer = world.answer_message(0, &sight, &sight.lost.offers[0]);
            let changes = answer.ops.iter().filter(|op| is_change(op));
            let changes: Vec<Op> = changes.cloned().collect();
            if changes.is_empty() {
                // The user needs nothing of it.
                assert_eq!(settles(&answer), [settle(x4, 3)]);
                continue;
            }
            let chosen = again.iter().position(|again| *again == changes);
            let chosen = chosen.expect("a part of the chain up to one of its entries");
            let count = (chain.len() - chosen) as u32;
            assert_eq!(settles(&answer), [settle(chain[chosen], count)]);
            world.write_answer(0, &sight, answer);
            let rest: Vec<&[StepNo]> = match chosen {
                0 => vec![],
                _ => vec![&chain[..chosen]],
            };
            assert_eq!(left(&world), rest);
            found.insert(chosen);
        }
        assert_eq!(found, BTreeSet::from([0, 1, 2]));
    }

    /// The first entry of the second log names one of the first log as the one before it. Behind it,
    /// another branch begins.
    #[test]
    fn settle_stays_in_its_log() {
        let mut story = Story::default();
        let a1 = story.unreadable(A, None, Content::Damaged);
        let a2 = story.write(A, Some(a1), &[], vec![put(1, &[])]);
        let other = story.write((A.0, 2), Some(a2), &[], vec![]);
        let last = story.write((A.0, 2), Some(other), &[], vec![put(2, &[])]);
        assert_eq!(settled_by_author(&story), [vec![a2], vec![last]]);
    }

    /// An entry in a wrong place is as good as missing, so nothing goes through it.
    #[test]
    fn settle_does_not_go_through_a_refused_entry() {
        let mut story = Story::default();
        let a1 = story.unreadable(A, None, Content::Damaged);
        let a2 = story.write(A, Some(a1), &[], vec![put(1, &[])]);
        let a3 = story.write(A, Some(a2), &[], vec![]);
        let a4 = story.write(A, Some(a3), &[], vec![put(2, &[])]);
        assert_eq!(
            all_settles(&story),
            [vec![settle(a2, 1)], vec![settle(a4, 3)]]
        );
        story.set_number(a3, 9);
        let both = vec![settle(a4, 1), settle(a2, 1)];
        assert_eq!(all_settles(&story), [vec![settle(a2, 1)], both]);
    }

    /// The different ways in which A, the author, settles what is lost.
    fn all_settles(story: &Story) -> Vec<Vec<Op>> {
        let mut found: Vec<Vec<Op>> = Vec::new();
        for seed in 0..50 {
            let mut world = world(seed, story, &everything_received);
            let sight = world.sight(0);
            let settles = settles(&world.write_again(0, &sight));
            if !found.contains(&settles) {
                found.push(settles);
            }
        }
        found.sort_by_key(Vec::len);
        found.sort_by_key(|settles| match settles[0] {
            Op::Settle { last, .. } => crate::story::step_of(last.hash),
            _ => None,
        });
        found
    }

    fn settled_by_author(story: &Story) -> Vec<Vec<StepNo>> {
        let all = all_settles(story).into_iter();
        let steps = |settles: Vec<Op>| {
            let steps = settles.into_iter().map(|op| match op {
                Op::Settle { last, count: 1 } => crate::story::step_of(last.hash).expect("a step"),
                op => panic!("{op:?}"),
            });
            steps.collect()
        };
        all.map(steps).collect()
    }
}
