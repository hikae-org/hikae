//! Attacks the rules about cut logs, vouching, lost entries and logical time on the reference.
//!
//! These rules decide what is left of a folder after a stolen device is removed. Most tests go
//! through all histories of a small size. In such a history, the entries are numbered in the
//! order in which they were written, and a set of entries is a bit mask. What to expect comes
//! from a few functions that are written from the specification for such masks, not from the
//! reference.
//!
//! The ignored tests take long. To run them:
//! `cargo test --release -p hikae-sim --test cut_rules large -- --ignored`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};

use hikae_sim::reference::{covered, rejected, run, to_vouch};
use hikae_sim::story::{StepNo, Story, settle, version};
use model::input::{Content, Cut, End, Entry, Input, LogId};
use model::snapshot::{LogEnd, Notice, OpId, Snapshot, Stop};
use wire::{ChunkRef, DeviceId, EpochId, Hash32, LogHead, Manifest, Mtime, NodeId, Op, VersionId};

// Notation

// The order of the devices is A < B < C < X < Y.
const A: LogId = (DeviceId([0x0a; 32]), 1);
const B: LogId = (DeviceId([0x0b; 32]), 1);
const C: LogId = (DeviceId([0x0c; 32]), 1);
const X: LogId = (DeviceId([0x0f; 32]), 1);
const Y: LogId = (DeviceId([0x10; 32]), 1);
/// Another log of device X.
const X_NEW: LogId = (DeviceId([0x0f; 32]), 2);

const ROOT: NodeId = NodeId::ROOT;
// Files that several entries change.
const F: NodeId = node_id(0xf1, 1);
const G: NodeId = node_id(0xf2, 1);
// Folders.
const D: NodeId = node_id(0xd1, 2);
const E: NodeId = node_id(0xd2, 2);

/// The last byte of an ID is the kind of the node: 1 is a file, 2 is a folder.
const fn node_id(byte: u8, kind: u8) -> NodeId {
    let mut id = [byte; 16];
    id[15] = kind;
    NodeId(id)
}

/// A file that only this entry writes. So the state shows whether the entry acts, and its time.
fn own(entry: usize) -> NodeId {
    node_id(entry as u8 + 1, 1)
}

fn create(node: NodeId, parent: NodeId, name: &str) -> Op {
    Op::Create {
        node,
        parent,
        name: name.to_owned(),
    }
}

fn put(node: NodeId, base: &[VersionId], content: u8) -> Op {
    Op::Put {
        node,
        base: base.to_vec(),
        manifest: Manifest::Inline(vec![ChunkRef {
            id: Hash32([content; 32]),
            len: 1,
        }]),
        mtime: Mtime { secs: 0, nanos: 0 },
        exec: false,
    }
}

fn rename(node: NodeId, parent: NodeId, name: &str) -> Op {
    Op::Move {
        node,
        parent,
        name: name.to_owned(),
    }
}

fn delete(node: NodeId, base: &[VersionId]) -> Op {
    Op::Delete {
        node,
        base: base.to_vec(),
    }
}

// Small histories

/// A set of entries: the bit of an entry is its number.
type Set = u32;

fn one(entry: usize) -> Set {
    1 << entry
}

fn has(set: Set, entry: usize) -> bool {
    set & one(entry) != 0
}

fn members(set: Set) -> impl Iterator<Item = usize> + Clone {
    (0..Set::BITS as usize).filter(move |entry| has(set, *entry))
}

/// All sets of these entries, the empty one first.
fn subsets(of: Set) -> impl Iterator<Item = Set> {
    let mut next = Some(0);
    std::iter::from_fn(move || {
        let set = next?;
        next = (set != of).then(|| (set.wrapping_sub(of)) & of);
        Some(set)
    })
}

/// An entry of a small history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Item {
    /// Position in the list of logs.
    log: usize,
    prev: Option<usize>,
    deps: Set,
}

/// The entry and those before it on its branch.
fn branch(items: &[Item], entry: usize) -> Set {
    let before = std::iter::successors(Some(entry), |entry| items[*entry].prev);
    before.fold(0, |set, entry| set | one(entry))
}

/// What the author of the entry had seen, as far as the entry tells: its branch, everything that
/// the branch names, and what comes before the named entries.
fn saw(items: &[Item], entry: usize) -> Set {
    let own = branch(items, entry);
    let named = members(own).flat_map(|entry| members(items[entry].deps));
    named.fold(own, |set, named| set | branch(items, named))
}

/// All histories of one size.
#[derive(Clone, Copy)]
struct Space {
    logs: &'static [LogId],
    entries: usize,
    /// A log can have several first entries.
    roots: bool,
}

impl Space {
    /// Calls `visit` for every history with exactly this many entries. Smaller ones appear when
    /// some entries are missing. Some histories come more than once, with their entries in another
    /// order.
    ///
    /// An entry can follow any earlier one of its log, so all forks are here. Of each other log, it
    /// names nothing, one entry, or two on different branches. Names that would add nothing,
    /// because its branch has seen the entry already, are left out.
    fn each(self, visit: &mut dyn FnMut(&[Item])) {
        self.extend(&mut Vec::new(), visit);
    }

    fn extend(self, items: &mut Vec<Item>, visit: &mut dyn FnMut(&[Item])) {
        if items.len() == self.entries {
            visit(items);
            return;
        }
        for item in self.next(items) {
            // Two neighbours that do not depend on each other could trade places. Only one of the
            // two orders is needed.
            if let Some((last, before)) = items.split_last() {
                let last_no = before.len();
                let is_independent = item.prev != Some(last_no) && !has(item.deps, last_no);
                if is_independent && item < *last {
                    continue;
                }
            }
            items.push(item);
            self.extend(items, visit);
            items.pop();
        }
    }

    fn next(self, items: &[Item]) -> Vec<Item> {
        let of_log = |log| (0..items.len()).filter(move |entry| items[*entry].log == log);
        let mut found = Vec::new();
        for log in 0..self.logs.len() {
            let is_new = of_log(log).next().is_none();
            let first = (is_new || self.roots).then_some(None);
            for prev in first.into_iter().chain(of_log(log).map(Some)) {
                let seen = prev.map_or(0, |prev| saw(items, prev));
                let mut choices = vec![0];
                for other in (0..self.logs.len()).filter(|other| *other != log) {
                    let names = of_log(other).fold(0, |set, entry| set | one(entry)) & !seen;
                    let names = subsets(names).filter(|names| {
                        names.count_ones() <= 2 && is_on_different_branches(items, *names)
                    });
                    let names: Vec<Set> = names.collect();
                    choices = choices
                        .iter()
                        .flat_map(|deps| names.iter().map(move |names| deps | names))
                        .collect();
                }
                found.extend(choices.into_iter().map(|deps| Item { log, prev, deps }));
            }
        }
        found
    }

    /// Like [`each`](Self::each), but in several threads.
    fn each_in_parallel(self, visit: impl Fn(&[Item]) + Sync) {
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                let visit = &visit;
                scope.spawn(move || {
                    let mut number = 0;
                    self.each(&mut |items| {
                        if number % THREADS == thread {
                            visit(items);
                        }
                        number += 1;
                    });
                });
            }
        });
    }
}

const THREADS: u64 = 4;

/// None of the entries comes before another one.
fn is_on_different_branches(items: &[Item], entries: Set) -> bool {
    members(entries).all(|entry| branch(items, entry) & entries == one(entry))
}

/// A cut of one or more logs of a small history.
#[derive(Debug, Clone)]
struct SmallCut {
    input: Input,
    is_removal: bool,
    /// The logs that it is about, as a bit mask.
    logs: u32,
    ends: Set,
}

#[derive(Clone)]
struct History {
    logs: Vec<LogId>,
    items: Vec<Item>,
    story: Story,
    entries: Vec<Entry>,
    /// Entries that can be read.
    readable: Set,
}

impl History {
    /// `ops` tells what an entry does. Entry `i` is step `i` of the story.
    fn new(logs: &[LogId], items: &[Item], ops: impl Fn(usize) -> Vec<Op>) -> Self {
        let mut history = Self {
            logs: logs.to_vec(),
            items: Vec::new(),
            story: Story::default(),
            entries: Vec::new(),
            readable: 0,
        };
        for (number, item) in items.iter().enumerate() {
            history.write(*item, ops(number));
        }
        history.build();
        history
    }

    /// The entry has no real contents before [`build`](Self::build).
    fn write(&mut self, item: Item, ops: Vec<Op>) -> usize {
        let deps: Vec<StepNo> = members(item.deps).map(StepNo).collect();
        let log = self.logs[item.log];
        self.story.write(log, item.prev.map(StepNo), &deps, ops);
        self.items.push(item);
        self.readable |= one(self.items.len() - 1);
        self.items.len() - 1
    }

    fn build(&mut self) {
        let inputs = self.story.numbered().into_values();
        let contents: Vec<Content> = self.entries.drain(..).map(|entry| entry.content).collect();
        self.entries = inputs
            .map(|input| match input {
                Input::Entry(entry) => entry,
                Input::Cut(cut) => panic!("cuts are not steps here: {cut:?}"),
            })
            .collect();
        for (entry, content) in self.entries.iter_mut().zip(contents) {
            entry.content = content;
        }
    }

    /// What this device knows about the encrypted part. The entry and its hash stay the same.
    ///
    /// Returns what it knew before.
    fn set_content(&mut self, entry: usize, content: Content) -> Content {
        if matches!(content, Content::Opened(_)) {
            self.readable |= one(entry);
        } else {
            self.readable &= !one(entry);
        }
        std::mem::replace(&mut self.entries[entry].content, content)
    }

    /// The operations of an entry that can be read.
    fn ops(&self, entry: usize) -> impl Iterator<Item = (usize, &Op)> {
        let ops = match &self.entries[entry].content {
            Content::Opened(body) => &body.ops[..],
            _ => &[],
        };
        ops.iter().map(move |op| (entry, op))
    }

    /// Whether the entry has a `Delete` that names a version of the other one.
    fn deletes(&self, entry: usize, other: usize) -> bool {
        let hash = self.entries[other].hash;
        self.ops(entry).any(|(_, op)| {
            matches!(op, Op::Delete { .. }) && base(op).iter().any(|version| version.entry == hash)
        })
    }

    fn all(&self) -> Set {
        one(self.items.len()) - 1
    }

    /// Two entries of one log have the same number.
    fn has_fork(&self) -> bool {
        let places: BTreeSet<_> = self.entries.iter().map(|entry| entry.at).collect();
        places.len() < self.entries.len()
    }

    fn of_log(&self, log: usize) -> Set {
        let entries = (0..self.items.len()).filter(|entry| self.items[*entry].log == log);
        entries.fold(0, |set, entry| set | one(entry))
    }

    fn of_device(&self, device: DeviceId) -> Set {
        let logs = (0..self.logs.len()).filter(|log| self.logs[*log].0 == device);
        logs.fold(0, |set, log| set | self.of_log(log))
    }

    fn branch(&self, entry: usize) -> Set {
        branch(&self.items, entry)
    }

    fn branches(&self, entries: Set) -> Set {
        members(entries).fold(0, |set, entry| set | self.branch(entry))
    }

    /// Those that have no other of them after them on their branch.
    fn last_of_branches(&self, entries: Set) -> Set {
        let before = members(entries).fold(0, |set, entry| set | self.branch(entry) & !one(entry));
        entries & !before
    }

    fn head(&self, entry: usize) -> LogHead {
        self.entries[entry].head()
    }

    fn heads(&self, entries: Set) -> BTreeSet<LogHead> {
        members(entries).map(|entry| self.head(entry)).collect()
    }

    fn find(&self, hash: Hash32) -> usize {
        let mut entries = self.entries.iter();
        let found = entries.position(|entry| entry.hash == hash);
        found.expect("only entries of this history are named")
    }

    fn find_all<'a>(&self, heads: impl IntoIterator<Item = &'a LogHead>) -> Set {
        let heads = heads.into_iter();
        heads.fold(0, |set, head| set | one(self.find(head.hash)))
    }

    // Cuts

    fn removal(&self, device: DeviceId, ends: Set) -> SmallCut {
        let mut logs: BTreeMap<u64, BTreeSet<End>> = BTreeMap::new();
        for end in members(ends) {
            let entry = &self.entries[end];
            assert_eq!(entry.at.device, device);
            let end = End {
                seq: entry.at.seq,
                hash: entry.hash,
            };
            logs.entry(entry.at.incarnation).or_default().insert(end);
        }
        let about = (0..self.logs.len()).filter(|log| self.logs[*log].0 == device);
        SmallCut {
            input: Input::Cut(Cut::Device { device, logs }),
            is_removal: true,
            logs: about.fold(0, |set, log| set | 1 << log),
            ends,
        }
    }

    fn closing(&self, log: usize, end: Option<usize>) -> SmallCut {
        let named = end.map(|end| End {
            seq: self.entries[end].at.seq,
            hash: self.entries[end].hash,
        });
        SmallCut {
            input: Input::Cut(Cut::Log {
                log: self.logs[log],
                end: named,
            }),
            is_removal: false,
            logs: 1 << log,
            ends: end.map_or(0, one),
        }
    }

    /// Every log is closed before its first entry, so nothing waits and all entries count.
    fn all_closed(&self) -> Vec<SmallCut> {
        (0..self.logs.len())
            .map(|log| self.closing(log, None))
            .collect()
    }

    /// Every removal of the device that is possible: it names one end for each branch, and it can
    /// leave out any branch or log.
    fn removals(&self, device: DeviceId) -> Vec<SmallCut> {
        subsets(self.of_device(device))
            .filter(|ends| is_on_different_branches(&self.items, *ends))
            .map(|ends| self.removal(device, ends))
            .collect()
    }

    /// Every way to close the log.
    fn closings(&self, log: usize) -> Vec<SmallCut> {
        let ends = members(self.of_log(log)).map(Some);
        std::iter::once(None)
            .chain(ends)
            .map(|end| self.closing(log, end))
            .collect()
    }

    // What the specification says about sets of entries. `here` is what has arrived.

    /// An entry is accepted once all entries before it are. The places are right in all histories
    /// here, unless a test says something else.
    fn accepted(&self, here: Set) -> Set {
        let accepted = members(here).filter(|entry| self.branch(*entry) & !here == 0);
        accepted.fold(0, |set, entry| set | one(entry))
    }

    /// The entries that the cut names and those before them, as far as they are accepted.
    fn covered_by(&self, cut: &SmallCut, here: Set) -> Set {
        self.branches(cut.ends & self.accepted(here))
    }

    fn is_removed(&self, log: usize, cuts: &[SmallCut]) -> bool {
        let mut cuts = cuts.iter();
        cuts.any(|cut| cut.is_removal && cut.logs & 1 << log != 0)
    }

    /// The entries of removed devices that all removals of the device cover, and all entries of
    /// other devices.
    fn kept_by_removals(&self, here: Set, cuts: &[SmallCut]) -> Set {
        let mut kept = self.accepted(here);
        for cut in cuts.iter().filter(|cut| cut.is_removal) {
            let of_others = (0..self.logs.len()).filter(|log| cut.logs & 1 << log == 0);
            let of_others = of_others.fold(0, |set, log| set | self.of_log(log));
            kept &= of_others | self.covered_by(cut, here);
        }
        kept
    }

    /// The entries that an entry of a device that was not removed names, and those before them.
    /// The naming entry and all before it are here and can be read.
    fn vouched_for(&self, here: Set, cuts: &[SmallCut]) -> Set {
        self.vouched_for_by(0..self.logs.len(), here, cuts)
    }

    /// The same for the entries of some logs only.
    fn vouched_for_by(
        &self,
        logs: impl Iterator<Item = usize>,
        here: Set,
        cuts: &[SmallCut],
    ) -> Set {
        let of_logs = logs.fold(0, |set, log| set | self.of_log(log));
        let accepted = self.accepted(here);
        let vouching = members(accepted & of_logs).filter(|entry| {
            !self.is_removed(self.items[*entry].log, cuts)
                && self.branch(*entry) & !self.readable == 0
        });
        vouching.fold(0, |set, entry| {
            set | self.branches(self.items[entry].deps & accepted)
        })
    }

    fn counted(&self, here: Set, cuts: &[SmallCut]) -> Set {
        self.kept_by_removals(here, cuts) | self.vouched_for(here, cuts)
    }

    /// At least one cut of the log is here: all entries that it names in this log are accepted.
    fn is_closed(&self, log: usize, here: Set, cuts: &[SmallCut]) -> bool {
        let missing = self.of_log(log) & !self.accepted(here);
        let mut cuts = cuts.iter();
        cuts.any(|cut| cut.logs & 1 << log != 0 && cut.ends & missing == 0)
    }

    /// Whether a `Delete` in this entry has an effect. This is asked only for acting entries.
    fn may_delete(&self, entry: usize, here: Set, cuts: &[SmallCut]) -> bool {
        let log = self.items[entry].log;
        if !self.is_removed(log, cuts) {
            return true;
        }
        let removals = cuts
            .iter()
            .filter(|cut| cut.is_removal && cut.logs & 1 << log != 0);
        // Ends of this log that are named, but not accepted.
        let missing = self.of_log(log) & !self.accepted(here);
        let number = |entry: usize| self.entries[entry].at.seq;
        removals
            .clone()
            .any(|cut| has(self.covered_by(cut, here), entry))
            || removals.clone().all(|cut| cut.ends & missing != 0)
                && removals
                    .flat_map(|cut| members(cut.ends & missing))
                    .any(|end| number(entry) < number(end))
    }

    /// The entries that somebody has settled. A `Settle` names one and tells how many to count,
    /// back along the branch. It does not matter what is in them, but a missing one ends the
    /// branch.
    ///
    /// It counts only in an acting entry of a device that was not removed, and only if the log, the
    /// number and the hash of the named entry are right.
    fn settled(&self, acting: Set, here: Set, cuts: &[SmallCut]) -> Set {
        let mut settled = 0;
        let mut by = acting;
        for entry in members(acting) {
            if self.is_removed(self.items[entry].log, cuts) {
                by &= !one(entry);
            }
        }
        for (_, op) in members(by).flat_map(|entry| self.ops(entry)) {
            let Op::Settle { last, count } = op else {
                continue;
            };
            let mut next = members(here).find(|entry| self.head(*entry) == *last);
            let mut left = *count;
            while let Some(entry) = next.filter(|_| left > 0) {
                settled |= one(entry);
                left -= 1;
                next = self.items[entry].prev.filter(|prev| has(here, *prev));
            }
        }
        settled
    }

    /// The entries that can be read, but do not act and will not act by themselves any more: those
    /// of removed devices that do not count, and in closed logs those after a damaged or a missing
    /// one.
    fn lost(&self, acting: Set, here: Set, cuts: &[SmallCut]) -> Set {
        let damaged = members(here)
            .filter(|entry| matches!(self.entries[*entry].content, Content::Damaged))
            .fold(0, |set, entry| set | one(entry));
        let counted = self.counted(here, cuts);
        let lost = members(here & self.readable & !acting).filter(|entry| {
            let log = self.items[*entry].log;
            let before = self.branch(*entry) & !one(*entry);
            self.is_removed(log, cuts) && !has(counted, *entry)
                || self.is_closed(log, here, cuts) && before & (damaged | !here) != 0
        });
        lost.fold(0, |set, entry| set | one(entry))
    }

    fn changes_files(&self, entry: usize) -> bool {
        self.ops(entry).any(|(_, op)| {
            matches!(
                op,
                Op::Create { .. }
                    | Op::Put { .. }
                    | Op::Move { .. }
                    | Op::Delete { .. }
                    | Op::Pin { .. }
                    | Op::Unpin { .. }
            )
        })
    }

    /// The lost entries that the user is asked about: they change files, and nobody has settled
    /// them.
    fn asked_about(&self, acting: Set, here: Set, cuts: &[SmallCut]) -> Set {
        let left = self.lost(acting, here, cuts) & !self.settled(acting, here, cuts);
        members(left)
            .filter(|entry| self.changes_files(*entry))
            .fold(0, |set, entry| set | one(entry))
    }

    /// The last entry of each chain. A chain has all of these entries on one branch, up to a
    /// missing one. If it is a part of another chain, it is left out.
    fn ends_of_chains(&self, entries: Set, here: Set) -> Set {
        let is_continued = |entry: usize| {
            members(entries & !one(entry)).any(|later| {
                let after = self.branch(later) & !self.branch(entry);
                has(self.branch(later), entry) && after & !here == 0
            })
        };
        let ends = members(entries).filter(|entry| !is_continued(*entry));
        ends.fold(0, |set, entry| set | one(entry))
    }

    /// How an honest device settles these entries, each as the last entry and the count. One
    /// `Settle` is for entries that follow each other. Between them, there can be only entries that
    /// it has read and that change no files. All others would be settled without anybody having
    /// seen what they do.
    fn settle_only(&self, asked: Set, acting: Set, here: Set, settled: Set) -> Vec<(usize, u32)> {
        let is_skipped = |entry: usize| {
            has(here & self.readable & !acting & !settled, entry) && !self.changes_files(entry)
        };
        let mut found = BTreeSet::new();
        for end in members(self.ends_of_chains(asked, here)) {
            let branch = std::iter::successors(Some(end), |entry| self.items[*entry].prev);
            // The last entry of this part, how many have been counted, and how many of them are up
            // to the first one that has to be settled.
            let mut part: Option<(usize, u32, u32)> = None;
            for entry in branch {
                part = match part {
                    _ if has(asked, entry) => {
                        let (last, counted, _) = part.unwrap_or((entry, 0, 0));
                        Some((last, counted + 1, counted + 1))
                    }
                    Some((last, counted, needed)) if is_skipped(entry) => {
                        Some((last, counted + 1, needed))
                    }
                    _ => {
                        found.extend(part.map(|(last, _, needed)| (last, needed)));
                        None
                    }
                };
            }
            found.extend(part.map(|(last, _, needed)| (last, needed)));
        }
        found.into_iter().collect()
    }

    /// The logical time of each acting entry, and for each of them, all entries that any links lead
    /// to from there. This is before links are left out, so it shows the circles.
    fn times(&self, acting: Set) -> (BTreeMap<usize, u64>, BTreeMap<usize, Set>) {
        let number = |entry: usize| self.entries[entry].at.seq;
        let mut real = BTreeMap::new();
        let mut replaced = BTreeMap::new();
        for entry in members(acting) {
            let Item { prev, deps, .. } = self.items[entry];
            real.insert(entry, prev.map_or(0, one) | deps & acting);
            let instead = members(deps & !acting).flat_map(|named| {
                let same_log = self.of_log(self.items[named].log) & acting;
                members(same_log).filter(move |other| number(*other) < number(named))
            });
            replaced.insert(entry, instead.fold(0, |set, other| set | one(other)));
        }
        let mut reached: BTreeMap<usize, Set> = members(acting)
            .map(|entry| (entry, real[&entry] | replaced[&entry]))
            .collect();
        for _ in members(acting) {
            for entry in members(acting) {
                let further = members(reached[&entry]).fold(0, |set, next| set | reached[&next]);
                *reached.get_mut(&entry).expect("it acts") |= further;
            }
        }
        let mut times = BTreeMap::new();
        while times.len() < real.len() {
            for entry in members(acting) {
                let kept = members(replaced[&entry]).filter(|other| !has(reached[other], entry));
                let links = members(real[&entry]).chain(kept);
                let known: Option<Vec<u64>> = links.map(|link| times.get(&link).copied()).collect();
                if let Some(known) = known {
                    times.insert(entry, 1 + known.into_iter().max().unwrap_or(0));
                }
            }
        }
        (times, reached)
    }

    // What the reference says

    fn receive(&self, here: Set, cuts: &[SmallCut]) -> Vec<Input> {
        let entries = members(here).map(|entry| Input::Entry(self.entries[entry].clone()));
        let cuts = cuts.iter().map(|cut| cut.input.clone());
        entries.chain(cuts).collect()
    }

    fn state(&self, here: Set, cuts: &[SmallCut]) -> State {
        let state = self.state_of(&self.receive(here, cuts));
        assert_eq!(state.acting & !here, 0, "{}", self.describe(here, cuts));
        state
    }

    fn state_of(&self, inputs: &[Input]) -> State {
        RUNS.fetch_add(1, Ordering::Relaxed);
        let snapshot = run(inputs);
        let tips = snapshot.logs.values().flat_map(|log| log.tips.keys());
        State {
            acting: self.branches(self.find_all(tips)),
            snapshot,
        }
    }

    /// Everything that is needed to see a failure again.
    fn describe(&self, here: Set, cuts: &[SmallCut]) -> String {
        let mut text = String::from("\n");
        let name = |entry: usize| {
            let at = self.entries[entry].at;
            format!(
                "#{entry}({:x}/{}:{})",
                at.device.0[0], at.incarnation, at.seq
            )
        };
        let names = |set: Set| members(set).map(name).collect::<Vec<_>>().join(", ");
        for (entry, item) in self.items.iter().enumerate() {
            let prev = item.prev.map_or("nothing".to_owned(), name);
            let missing = if has(here, entry) { "" } else { ", missing" };
            let unreadable = if has(self.readable, entry) {
                ""
            } else {
                ", unreadable"
            };
            text += &format!(
                "{} after {prev}, names [{}]{missing}{unreadable}\n",
                name(entry),
                names(item.deps)
            );
        }
        for cut in cuts {
            let kind = if cut.is_removal { "removal" } else { "closing" };
            text += &format!("{kind} of logs {:b} at [{}]\n", cut.logs, names(cut.ends));
        }
        text
    }
}

/// How often the reference worked out a state.
static RUNS: AtomicU64 = AtomicU64::new(0);

struct State {
    snapshot: Snapshot,
    acting: Set,
}

impl State {
    /// The logical time of an entry that acts and that writes its [`own`] file.
    fn time(&self, entry: usize) -> u64 {
        self.snapshot.nodes[&own(entry)].versions[0].order.time
    }

    fn open_versions(&self) -> BTreeSet<OpId> {
        let nodes = self.snapshot.nodes.values();
        nodes
            .flat_map(|node| node.versions.iter().map(|version| version.id))
            .collect()
    }

    /// Some branch waits for an entry of this log.
    fn waits_for(&self, log: LogId) -> bool {
        let mut stops = self
            .snapshot
            .logs
            .values()
            .flat_map(|log| log.stops.values());
        stops.any(|stop| match stop {
            Stop::Dependencies(names) => names.iter().any(|name| name.entry.log() == log),
            _ => false,
        })
    }

    /// Some branch waits for an entry of another log.
    fn is_waiting(&self) -> bool {
        let mut stops = self
            .snapshot
            .logs
            .values()
            .flat_map(|log| log.stops.values());
        stops.any(|stop| matches!(stop, Stop::Dependencies(_)))
    }
}

/// Each entry writes only its [`own`] file.
fn own_files(entry: usize) -> Vec<Op> {
    vec![put(own(entry), &[], 1)]
}

/// Every third entry.
const DELETIONS: Set = 0b100100;

/// All entries change the file f, one after another: an entry names the versions that its author
/// had seen and that nothing seen had closed. Some entries delete them, the others write a new
/// version. Each entry also gives the file a name: every second one creates it, the others rename
/// it.
fn edits(items: &[Item], entry: usize, deletions: Set) -> Vec<Op> {
    let is_deletion = |entry: usize| has(deletions, entry);
    let seen = saw(items, entry) & !one(entry);
    let is_closed = |version: usize| {
        members(seen).any(|other| other != version && has(saw(items, other), version))
    };
    let current = members(seen).filter(|other| !is_deletion(*other) && !is_closed(*other));
    let base: Vec<VersionId> = current.map(|other| version(StepNo(other), 0)).collect();
    let name = format!("name {entry}");
    vec![
        if is_deletion(entry) {
            delete(F, &base)
        } else {
            put(F, &base, entry as u8)
        },
        if entry.is_multiple_of(2) {
            create(F, ROOT, &name)
        } else {
            rename(F, ROOT, &name)
        },
    ]
}

/// The versions that a `Put` or a `Delete` names.
fn base(op: &Op) -> Vec<OpId> {
    let (Op::Put { base, .. } | Op::Delete { base, .. }) = op else {
        return Vec::new();
    };
    let base = base.iter().map(|version| match version {
        VersionId::OtherEntry { hash, op } => OpId {
            entry: *hash,
            op: *op,
        },
        VersionId::SameEntry { .. } => panic!("no entry here names its own operations"),
    });
    base.collect()
}

fn small(logs: &'static [LogId], entries: usize) -> Space {
    Space {
        logs,
        entries,
        roots: true,
    }
}

fn permutations(inputs: &[Input]) -> Vec<Vec<Input>> {
    if inputs.is_empty() {
        return vec![vec![]];
    }
    let mut all = Vec::new();
    for first in 0..inputs.len() {
        let mut rest = inputs.to_vec();
        let first = rest.remove(first);
        for mut order in permutations(&rest) {
            order.insert(0, first.clone());
            all.push(order);
        }
    }
    all
}

/// All ways to take three, with repetitions. So lists of one and two are here too.
fn lists_of_three(cuts: &[SmallCut]) -> Vec<Vec<SmallCut>> {
    let mut lists = Vec::new();
    for one in 0..cuts.len() {
        for two in one..cuts.len() {
            for three in two..cuts.len() {
                lists.push(vec![
                    cuts[one].clone(),
                    cuts[two].clone(),
                    cuts[three].clone(),
                ]);
            }
        }
    }
    lists
}

/// Without the messages about changes that can be restored.
fn without_offers(mut snapshot: Snapshot) -> Snapshot {
    snapshot
        .notices
        .retain(|notice| !matches!(notice, Notice::Recoverable(_)));
    snapshot
}

/// Each entry is given as its log, the entry before it, and the entries that it names.
fn items(list: &[(usize, Option<usize>, &[usize])]) -> Vec<Item> {
    let item = |(log, prev, deps): &(usize, Option<usize>, &[usize])| Item {
        log: *log,
        prev: *prev,
        deps: deps.iter().fold(0, |set, dep| set | one(*dep)),
    };
    list.iter().map(item).collect()
}

/// The states of a history for every set of entries that can have arrived. The cuts are always
/// here.
struct Table<'a> {
    history: &'a History,
    cuts: &'a [SmallCut],
    states: Vec<State>,
}

impl<'a> Table<'a> {
    fn new(history: &'a History, cuts: &'a [SmallCut]) -> Self {
        let states = (0..=history.all()).map(|here| history.state(here, cuts));
        Self {
            history,
            cuts,
            states: states.collect(),
        }
    }

    fn each(&self) -> impl Iterator<Item = (Set, &State)> {
        (0..).zip(&self.states)
    }

    fn describe(&self, here: Set) -> String {
        self.history.describe(here, self.cuts)
    }

    fn check_what_acts(&self) {
        for (here, state) in self.each() {
            check_what_acts(self.history, here, self.cuts, state);
        }
    }
}

/// The logs for most tests: two logs of one stolen device, two stolen devices, and one stolen
/// device among two others.
const LOGS: [&[LogId]; 3] = [&[X, X_NEW, B], &[X, Y, B], &[X, B, C]];

/// Every cut that is possible: the removals of X and Y, and all ways to close any log.
fn single_cuts(history: &History) -> Vec<SmallCut> {
    let stolen = [X.0, Y.0].into_iter();
    let stolen = stolen.filter(|device| history.logs.iter().any(|log| log.0 == *device));
    let mut cuts: Vec<SmallCut> = stolen.flat_map(|device| history.removals(device)).collect();
    cuts.extend((0..history.logs.len()).flat_map(|log| history.closings(log)));
    cuts
}

/// No cut, every cut, and, if `most` is 2, every pair of cuts.
fn cut_lists(history: &History, most: usize) -> Vec<Vec<SmallCut>> {
    let single = single_cuts(history);
    let mut lists = vec![vec![]];
    lists.extend(single.iter().map(|cut| vec![cut.clone()]));
    if most == 2 {
        for (number, one) in single.iter().enumerate() {
            let pairs = single[number + 1..].iter();
            lists.extend(pairs.map(|two| vec![one.clone(), two.clone()]));
        }
    }
    lists
}

// Cut logs and logical time

/// An entry acts if it counts, can be read, follows an acting entry or none, and waits for nothing.
/// It waits for a named entry that does not act, as long as no cut of the log of that entry is
/// here. Nothing else is shown as waiting.
///
/// Other tests ask the reference what acts and what waits. They call this first, so that a wrong
/// answer cannot make them skip something.
fn check_what_acts(history: &History, here: Set, cuts: &[SmallCut], state: &State) {
    let counted = history.counted(here, cuts);
    for entry in members(here) {
        let what = || format!("#{entry} {}", history.describe(here, cuts));
        let Item { log, prev, deps } = history.items[entry];
        let can_act = has(counted & history.readable, entry)
            && prev.is_none_or(|prev| has(state.acting, prev));
        let awaited = members(deps & !state.acting)
            .filter(|named| !history.is_closed(history.items[*named].log, here, cuts))
            .fold(0, |set, named| set | one(named));
        let acts = has(state.acting, entry);
        assert_eq!(acts, can_act && awaited == 0, "{}", what());
        let view = state.snapshot.logs.get(&history.logs[log]);
        let stop = view.and_then(|view| view.stops.get(&history.head(entry)));
        let stop = stop.filter(|stop| matches!(stop, Stop::Dependencies(_)));
        let expected = Stop::Dependencies(history.heads(awaited));
        let expected = (can_act && awaited != 0).then_some(&expected);
        assert_eq!(stop, expected, "{}", what());
    }
}

/// If no cut of a log is here, an entry waits for those that it names and that do not act. Once
/// one is here, nothing waits for this log, whether its entries can be read or not.
#[test]
fn missing_cut_entry_is_awaited() {
    for logs in LOGS {
        small(logs, 3).each_in_parallel(|items| {
            let mut history = History::new(logs, items, own_files);
            for cuts in cut_lists(&history, 2) {
                Table::new(&history, &cuts).check_what_acts();
            }
            // The same if one of the entries cannot be read.
            for entry in 0..items.len() {
                let readable = history.set_content(entry, Content::Damaged);
                for cuts in cut_lists(&history, 1) {
                    Table::new(&history, &cuts).check_what_acts();
                }
                history.set_content(entry, readable);
            }
        });
    }

    // X:1 acts. X:3 is missing, and both cuts name missing entries: X:3 itself, and another first
    // entry. Then one of them arrives.
    let list = items(&[
        (0, None, &[]),
        (0, Some(0), &[]),
        (0, Some(1), &[]),
        (0, None, &[]),
        (1, None, &[0]),
        (2, None, &[2]),
    ]);
    let mut history = History::new(&[X, B, C], &list, own_files);
    let cuts = [history.closing(0, Some(2)), history.closing(0, Some(3))];
    let here = one(0) | one(4) | one(5);
    let state = history.state(here, &cuts);
    assert_eq!(state.snapshot.logs[&X].end, LogEnd::Waiting);
    assert_eq!(state.acting, one(0) | one(4));
    // It is the first entry of the log, so nothing before it is missing.
    for content in [Content::Damaged, Content::NewerFormat, Content::Locked] {
        history.set_content(3, content);
        let state = history.state(here | one(3), &cuts);
        assert_eq!(state.snapshot.logs[&X].end, LogEnd::Closed);
        assert_eq!(state.acting, one(0) | one(4) | one(5));
    }
}

/// The result is the same in any order, and what a device sees on the way depends only on what has
/// arrived so far.
#[test]
fn cut_may_arrive_at_any_moment() {
    small(&[X, B], 3).each_in_parallel(|items| {
        let history = History::new(&[X, B], items, own_files);
        for cuts in cut_lists(&history, 2) {
            let inputs = history.receive(history.all(), &cuts);
            let state = history.state_of(&inputs).snapshot;
            for order in permutations(&inputs) {
                assert_eq!(history.state_of(&order).snapshot, state);
            }
        }
    });
}

/// Without vouching, only what all removals cover counts, and one more removal can only make it
/// less.
#[test]
fn removals_intersect() {
    let logs: &[LogId] = &[X, X_NEW];
    small(logs, 3).each_in_parallel(|items| {
        let history = History::new(logs, items, own_files);
        let removals = history.removals(X.0);
        for list in lists_of_three(&removals) {
            for here in subsets(history.all()) {
                let state = history.state(here, &list);
                let covered = list.iter().fold(history.all(), |covered, removal| {
                    covered & history.covered_by(removal, here)
                });
                let what = || history.describe(here, &list);
                assert_eq!(state.acting & !covered, 0, "{}", what());
                // Some can still wait for another log of the device. All others act.
                assert_eq!(history.counted(here, &list), covered, "{}", what());
                check_what_acts(&history, here, &list, &state);
                let mut reversed = history.receive(here, &list);
                reversed.reverse();
                assert_eq!(run(&reversed), state.snapshot, "{}", what());
            }
        }
    });
}

/// Closing a log ends the waiting for it, and changes nothing else: what has acted goes on, and the
/// same entries count.
#[test]
fn closing_changes_only_waiting() {
    for logs in LOGS {
        small(logs, 3).each_in_parallel(|items| {
            let history = History::new(logs, items, own_files);
            for mut cuts in cut_lists(&history, 1) {
                let before = Table::new(&history, &cuts);
                before.check_what_acts();
                let is_waiting: Vec<bool> = before.states.iter().map(State::is_waiting).collect();
                let acting: Vec<Set> = before.states.iter().map(|state| state.acting).collect();
                for log in 0..logs.len() {
                    // What the cut names matters only for when it is here.
                    let ends = history.last_of_branches(history.of_log(log));
                    for end in std::iter::once(None).chain(members(ends).map(Some)) {
                        cuts.push(history.closing(log, end));
                        let after = Table::new(&history, &cuts);
                        for (here, state) in after.each() {
                            let acted = acting[here as usize];
                            assert_eq!(acted & !state.acting, 0, "{}", after.describe(here));
                            if !is_waiting[here as usize] {
                                assert_eq!(acted, state.acting, "{}", after.describe(here));
                            }
                        }
                        // `counted` in this check does not know about closed logs.
                        after.check_what_acts();
                        cuts.pop();
                    }
                }
            }
        });
    }
}

/// Entries of a removed device that do not count can be taken away. Only the offer to restore them
/// goes with them.
#[test]
fn uncounted_entries_do_not_matter() {
    for logs in LOGS {
        small(logs, 3).each_in_parallel(|items| {
            let history = History::new(logs, items, |entry| edits(items, entry, DELETIONS));
            for cuts in cut_lists(&history, 2) {
                check_uncounted(&history, &cuts);
            }
        });
    }
}

fn check_uncounted(history: &History, cuts: &[SmallCut]) {
    if !cuts.iter().any(|cut| cut.is_removal) {
        return;
    }
    // What decides which entries a removal covers, and whether a cut is here, has to stay.
    let needed = cuts
        .iter()
        .fold(0, |set, cut| set | history.branches(cut.ends));
    for here in subsets(history.all()) {
        let counted = history.counted(here, cuts);
        let of_removed = members(here)
            .filter(|entry| history.is_removed(history.items[*entry].log, cuts))
            .fold(0, |set, entry| set | one(entry));
        let uncounted = of_removed & !counted & !needed;
        if uncounted == 0 {
            continue;
        }
        let state = without_offers(history.state(here, cuts).snapshot);
        let rest = history.state(here & !uncounted, cuts).snapshot;
        assert_eq!(
            state,
            without_offers(rest),
            "{}",
            history.describe(here, cuts)
        );
    }
}

/// An entry in a wrong place changes nothing, whatever it names and whatever names it. It is as if
/// it had never arrived.
#[test]
fn misplaced_entry_changes_nothing() {
    let logs: &[LogId] = &[X, B, C];
    small(logs, 3).each_in_parallel(|items| {
        for (wrong, mistake) in (0..items.len()).flat_map(|w| MISTAKES.map(|m| (w, m))) {
            let Some(history) = with_mistake(logs, items, wrong, mistake) else {
                continue;
            };
            let prev = history.items[wrong].prev;
            // The number 1 and a previous entry do not go together, and this is seen at once.
            let is_seen_at_once = prev.is_none() || matches!(mistake, Mistake::FirstNumber);
            for cuts in cut_lists(&history, 1) {
                for here in subsets(history.all() & !one(wrong)) {
                    let inputs = history.receive(here | one(wrong), &cuts);
                    // All else needs the entry before it. As long as this is not accepted,
                    // nobody knows that the place is wrong.
                    let is_known = is_seen_at_once
                        || prev.is_some_and(|prev| has(history.accepted(here), prev));
                    let what = || format!("#{wrong} {mistake:?} {}", history.describe(here, &cuts));
                    if is_known {
                        let without = run(&history.receive(here, &cuts));
                        assert_eq!(run(&inputs), without, "{}", what());
                    }
                    let refused = rejected(&inputs);
                    let is_refused = refused.contains_key(&history.head(wrong));
                    assert_eq!(is_refused, is_known, "{}", what());
                }
            }
        }
    });
}

#[derive(Debug, Clone, Copy)]
enum Mistake {
    /// The number does not fit the entry before it, or a first entry has a later number.
    Number,
    /// An entry with the number 1 after another one.
    FirstNumber,
    /// The epoch is older than that of the entry before it.
    Epoch,
    /// The entry before it is in another log.
    OtherLog,
}

const MISTAKES: [Mistake; 4] = [
    Mistake::Number,
    Mistake::FirstNumber,
    Mistake::Epoch,
    Mistake::OtherLog,
];

/// `None` if the entry cannot have this mistake.
fn with_mistake(logs: &[LogId], items: &[Item], wrong: usize, mistake: Mistake) -> Option<History> {
    let epoch = |number| EpochId {
        number,
        hash: Hash32([7; 32]),
    };
    let mut history = History::new(logs, items, own_files);
    let prev = items[wrong].prev;
    let number = history.entries[wrong].at.seq;
    match (mistake, prev) {
        (Mistake::Number, _) => history.story.set_number(StepNo(wrong), number + 1),
        (Mistake::FirstNumber, Some(_)) => history.story.set_number(StepNo(wrong), 1),
        (Mistake::Epoch, Some(_)) => {
            for first in (0..items.len()).filter(|entry| items[*entry].prev.is_none()) {
                history.story.set_epoch(StepNo(first), epoch(5));
            }
            history.story.set_epoch(StepNo(wrong), epoch(4));
        }
        (Mistake::OtherLog, None) => {
            let other = (0..wrong).find(|entry| {
                let item = items[*entry];
                item.log != items[wrong].log
            })?;
            let mut list = items.to_vec();
            list[wrong].prev = Some(other);
            return Some(History::new(logs, &list, own_files));
        }
        _ => return None,
    }
    history.build();
    Some(history)
}

/// An entry after the end of its log that somebody names arrives last. Until then, nobody waits for
/// it. In the end, it makes no difference that it was late.
#[test]
fn late_entry_gives_the_same_state() {
    small(&[X, B], 4).each_in_parallel(|items| {
        let history = History::new(&[X, B], items, own_files);
        let named = members(history.of_log(1)).fold(0, |set, entry| set | items[entry].deps);
        for cut in single_cuts(&history)
            .into_iter()
            .filter(|cut| cut.logs == 1)
        {
            let late = history.last_of_branches(history.of_log(0));
            for late in members(late & named & !history.branches(cut.ends)) {
                let cuts = std::slice::from_ref(&cut);
                let early = history.state(history.all() & !one(late), cuts);
                let what = || history.describe(history.all(), cuts);
                assert!(!early.is_waiting(), "{}", what());
                let state = history.state(history.all(), cuts);
                assert!(has(state.acting, late), "{}", what());

                let mut inputs = history.receive(history.all(), cuts);
                let entry = inputs.remove(late);
                inputs.push(entry);
                assert_eq!(run(&inputs), state.snapshot, "{}", what());
            }
        }
    });
}

/// An entry that arrives never ends the effect of another entry, and neither does the key that
/// opens one. A single operation can lose its effect, but only a `Delete` of a removed device that
/// was allowed by its number alone.
#[test]
fn arrived_entry_cancels_nothing() {
    for logs in LOGS {
        small(logs, 3).each_in_parallel(|items| {
            let mut history = History::new(logs, items, |entry| edits(items, entry, DELETIONS));
            for cuts in cut_lists(&history, 2) {
                let table = Table::new(&history, &cuts);
                table.check_what_acts();
                check_arrivals(&table);
            }
            for cuts in cut_lists(&history, 1) {
                let opened = Table::new(&history, &cuts);
                let opened: Vec<Set> = opened.states.iter().map(|state| state.acting).collect();
                for entry in 0..items.len() {
                    let readable = history.set_content(entry, Content::Locked);
                    for (here, state) in Table::new(&history, &cuts).each() {
                        let lost = state.acting & !opened[here as usize];
                        assert_eq!(lost, 0, "#{entry} {}", history.describe(here, &cuts));
                    }
                    history.set_content(entry, readable);
                }
            }
        });
    }

    // B:1 writes the file, X:1a deletes it, and B:2 vouches for X:1a. The removal of X names X:2b,
    // which is missing, so the smaller number of X:1a is enough. Once X:2b arrives, it is on
    // another branch, and the version of B:1 is back.
    let list = items(&[
        (1, None, &[]),
        (0, None, &[]),
        (0, None, &[0]),
        (0, Some(1), &[]),
        (1, Some(0), &[2]),
    ]);
    let history = History::new(&[X, B], &list, |entry| edits(&list, entry, DELETIONS));
    let end = 3;
    let cuts = [history.removal(X.0, one(end))];
    let version = |entry: usize| OpId {
        entry: history.entries[entry].hash,
        op: 0,
    };
    let before = history.state(history.all() & !one(end), &cuts);
    assert_eq!(before.acting, one(0) | one(2) | one(4));
    assert_eq!(before.open_versions(), BTreeSet::from([version(4)]));
    let after = history.state(history.all(), &cuts);
    assert_eq!(after.acting, history.all());
    let all = BTreeSet::from([version(0), version(end), version(4)]);
    assert_eq!(after.open_versions(), all);
    assert!(check_arrivals(&Table::new(&history, &cuts)) > 0);
}

/// Returns how often a `Delete` that was allowed by its number alone lost its effect.
fn check_arrivals(table: &Table) -> u64 {
    let history = table.history;
    let mut lost_effect = 0;
    for (here, state) in table.each() {
        for new in members(history.all() & !here) {
            let later_here = here | one(new);
            let later = &table.states[later_here as usize];
            let what = || format!("#{new} {}", table.describe(here));
            assert_eq!(state.acting & !later.acting, 0, "{}", what());

            // Versions that were closed before and are not any more.
            for version in later.open_versions().difference(&state.open_versions()) {
                let made_by = history.find(version.entry);
                if !has(state.acting, made_by) {
                    continue;
                }
                let deleted_by_number = members(state.acting).any(|entry| {
                    history.deletes(entry, made_by)
                        && history.may_delete(entry, here, table.cuts)
                        && !history.may_delete(entry, later_here, table.cuts)
                });
                assert!(deleted_by_number, "{}", what());
                lost_effect += 1;
            }
        }
    }
    lost_effect
}

/// If the author of an entry had seen another one and both act, the entry has a larger time. This
/// has to hold although only names are left of what is missing.
///
/// The only exception is a circle: links and replacements lead from the seen entry to the one that
/// named it. That is the later entry or one before it on its branch. If several of them named it,
/// they are all in the circle. See [`circle_can_hide_who_was_later`]. Without a fork,
/// there are no circles at all.
#[test]
fn later_entry_has_a_later_time() {
    small(&[X, B], 5).each_in_parallel(|items| {
        let history = History::new(&[X, B], items, own_files);
        check_times(&Table::new(&history, &history.all_closed()));
    });
    small(&[X, B, C], 4).each_in_parallel(|items| {
        let history = History::new(&[X, B, C], items, own_files);
        check_times(&Table::new(&history, &history.all_closed()));
    });

    for list in [
        two_renames_after_a_missing_entry(),
        circle_with_one_replacement(),
    ] {
        let history = History::new(&[C, X, B], &list, own_files);
        check_times(&Table::new(&history, &history.all_closed()));
    }
}

fn check_times(table: &Table) {
    let history = table.history;
    table.check_what_acts();
    let has_fork = history.has_fork();
    for (here, state) in table.each() {
        let (times, reached) = history.times(state.acting);
        let mut acting = members(state.acting);
        let has_circle = acting.any(|entry| has(reached[&entry], entry));
        assert!(has_fork || !has_circle, "{}", table.describe(here));
        for entry in members(state.acting) {
            let what = || format!("#{entry} {}", table.describe(here));
            assert_eq!(state.time(entry), times[&entry], "{}", what());
            let seen = saw(&history.items, entry) & state.acting & !one(entry);
            let branch = history.branch(entry);
            for seen in members(seen) {
                let mut named_by = members(branch)
                    .filter(|by| has(history.branches(history.items[*by].deps), seen));
                let is_in_a_circle =
                    !has(branch, seen) && named_by.all(|by| has(reached[&seen], by));
                assert!(
                    is_in_a_circle || state.time(entry) > state.time(seen),
                    "it is not later than #{seen}, {}",
                    what()
                );
            }
        }
    }
}

/// The scenario `replaced_entries_keep_the_order`: C:1, C:2, X:1 names C:2, X:2, B:1 names C:2 and
/// X:2.
fn two_renames_after_a_missing_entry() -> Vec<Item> {
    items(&[
        (0, None, &[]),
        (0, Some(0), &[]),
        (1, None, &[1]),
        (1, Some(2), &[]),
        (2, None, &[1, 3]),
    ])
}

/// The scenario `replacement_cannot_make_a_circle`: X:1, X:2a, X:3a, B:1 names X:3a, X:2b names
/// B:1.
fn circle_with_one_replacement() -> Vec<Item> {
    items(&[
        (1, None, &[]),
        (1, Some(0), &[]),
        (1, Some(1), &[]),
        (2, None, &[2]),
        (1, Some(0), &[3]),
    ])
}

/// The scenario `circle_can_hide_who_was_later`: A:1, Y:1a, Y:2a, X:1 names Y:2a, X:2, B:1 names
/// X:2, Y:1b names B:1. X:1, B:1 and Y:1b name A:1 too. Y:1a and Y:2a are missing. X:1 and B:1
/// rename the file of A:1.
///
/// B had seen X:1, so B:1 is later. But without X:2, Y:1b takes the place of Y:2a, and X:1 takes
/// the place of X:2. Together with the real link from Y:1b to B:1, this is a circle, so both
/// replacements are left out. Nothing says any more that B:1 is later, and the older name wins.
/// Once X:2 arrives, the order is right.
///
/// No rule can do better with what has arrived. In another history, X:2 follows an X:1b that is
/// missing, and Y:2 follows Y:1b. The same four entries arrive and name the same places. But X:1
/// comes after Y:1b, and Y:1b after B:1, so there the name from X:1 is the right one.
#[test]
fn circle_can_hide_who_was_later() {
    let list = items(&[
        (0, None, &[]),
        (1, None, &[]),
        (1, Some(1), &[]),
        (2, None, &[0, 2]),
        (2, Some(3), &[]),
        (3, None, &[0, 4]),
        (1, None, &[0, 5]),
    ]);
    let [a1, x1, x2, b1, y1] = [0, 3, 4, 5, 6];
    let history = History::new(&[A, Y, X, B], &list, |entry| {
        let mut ops = vec![create(own(entry), ROOT, &format!("{entry}.txt"))];
        ops.extend(own_files(entry));
        match entry {
            0 => ops.extend([create(F, ROOT, "a.txt"), put(F, &[], 1)]),
            3 => ops.push(rename(F, ROOT, "old.txt")),
            5 => ops.push(rename(F, ROOT, "new.txt")),
            _ => {}
        }
        ops
    });
    assert!(has(saw(&history.items, b1), x1));
    let cuts = [history.closing(2, Some(x1)), history.closing(1, Some(y1))];

    let without = one(a1) | one(x1) | one(b1) | one(y1);
    for (here, times, name) in [
        (without, vec![(a1, 1), (x1, 2), (b1, 2), (y1, 3)], "old.txt"),
        (
            without | one(x2),
            vec![(a1, 1), (x1, 2), (x2, 3), (b1, 4), (y1, 5)],
            "new.txt",
        ),
    ] {
        let state = history.state(here, &cuts);
        assert_eq!(state.acting, here);
        for (entry, time) in times {
            assert_eq!(state.time(entry), time, "#{entry}");
        }
        let place = state.snapshot.nodes[&F].place.as_ref();
        assert_eq!(place.map(|(_, name)| &name[..]), Some(name));
        assert!(!state.is_waiting());
        assert_eq!(state.snapshot.notices, BTreeSet::new());
        for order in permutations(&history.receive(here, &cuts)) {
            assert_eq!(run(&order), state.snapshot);
        }
    }
}

/// Names of missing entries can lead from one branch of a fork to the other and back. The times are
/// still found, and the order of arrival does not matter.
#[test]
fn time_has_no_loops() {
    let circles = AtomicU64::new(0);
    small(&[X, B], 5).each_in_parallel(|items| {
        let history = History::new(&[X, B], items, own_files);
        let cuts = history.all_closed();
        for here in subsets(history.all()) {
            let acting = history.accepted(here);
            let (_, reached) = history.times(acting);
            if !members(acting).any(|entry| has(reached[&entry], entry)) {
                continue;
            }
            circles.fetch_add(1, Ordering::Relaxed);
            let mut inputs = history.receive(here, &cuts);
            let state = history.state_of(&inputs).snapshot;
            inputs.reverse();
            for _ in 0..inputs.len() {
                inputs.rotate_left(1);
                assert_eq!(run(&inputs), state, "{}", history.describe(here, &cuts));
            }
        }
    });
    assert!(circles.into_inner() > 100);
}

/// A removal that names one log of the device ends all others before their first entry, also those
/// that nobody knew then. Their entries need somebody who vouches for them.
#[test]
fn unnamed_log_counts_for_nothing() {
    let logs: &[LogId] = &[X, X_NEW, B];
    small(logs, 4).each_in_parallel(|items| {
        let history = History::new(logs, items, own_files);
        for removal in history.removals(X.0) {
            if removal.ends & history.of_log(1) != 0 {
                continue;
            }
            let cuts = [removal];
            let state = history.state(history.all(), &cuts);
            let named_by_b = members(history.of_log(2))
                .fold(0, |set, entry| set | history.branches(items[entry].deps));
            assert_eq!(
                state.acting & history.of_log(1),
                named_by_b & history.of_log(1),
                "{}",
                history.describe(history.all(), &cuts)
            );
        }
    });
}

/// If a cut takes away only entries without operations, or lets such entries act, no node gets
/// other versions. The times change, and the order of the versions with them.
///
/// The exception has a rule of its own: a `Delete` that no removal covers needs the user.
#[test]
fn active_versions_do_not_depend_on_time() {
    for logs in LOGS {
        small(logs, 3).each_in_parallel(|items| {
            for deletions in [0, DELETIONS] {
                let history = History::new(logs, items, |entry| edits(items, entry, deletions));
                for cuts in cut_lists(&history, 2) {
                    let state = history.state(history.all(), &cuts);
                    check_versions(&history, &state, history.all(), &cuts);
                }
            }
        });
    }

    let compared = AtomicU64::new(0);
    for logs in LOGS {
        small(logs, 4).each_in_parallel(|items| {
            // Every second entry is empty, in both ways.
            for empty in [0b0101, 0b1010] {
                let ops = |entry| {
                    if has(empty, entry) {
                        vec![]
                    } else {
                        edits(items, entry, DELETIONS)
                    }
                };
                let history = History::new(logs, items, ops);
                let all = history.all();
                let before = history.state(all, &[]);
                check_versions(&history, &before, all, &[]);
                for cut in single_cuts(&history) {
                    let cuts = [cut];
                    let after = history.state(all, &cuts);
                    check_versions(&history, &after, all, &cuts);
                    let has_unconfirmed =
                        members(after.acting).any(|entry| !history.may_delete(entry, all, &cuts));
                    let changed = before.acting ^ after.acting;
                    if changed & !empty == 0 && !has_unconfirmed {
                        compared.fetch_add(u64::from(changed != 0), Ordering::Relaxed);
                        assert_eq!(
                            before.open_versions(),
                            after.open_versions(),
                            "{}",
                            history.describe(all, &cuts)
                        );
                    }
                }
            }
        });
    }
    assert!(compared.into_inner() > 100);
}

/// A version is there if its entry acts and no acting operation names it. A name from an entry that
/// does not act closes nothing, and a name of a version that does not act closes nothing instead.
fn check_versions(history: &History, state: &State, here: Set, cuts: &[SmallCut]) {
    check_what_acts(history, here, cuts, state);
    let mut open = BTreeSet::new();
    for (entry, op) in members(state.acting).flat_map(|entry| history.ops(entry)) {
        if matches!(op, Op::Put { .. }) {
            open.insert(OpId {
                entry: history.entries[entry].hash,
                op: 0,
            });
        }
    }
    for (entry, op) in members(state.acting).flat_map(|entry| history.ops(entry)) {
        let is_effective = match op {
            Op::Put { .. } => true,
            Op::Delete { .. } => history.may_delete(entry, here, cuts),
            _ => false,
        };
        if is_effective {
            for version in base(op) {
                open.remove(&version);
            }
        }
    }
    assert_eq!(
        state.open_versions(),
        open,
        "{}",
        history.describe(here, cuts)
    );
}

// Devices that exchange what they have

/// The devices of the thief. All others are honest.
const STOLEN: [DeviceId; 2] = [X.0, Y.0];

/// An honest device. It sees only what it has received.
#[derive(Clone)]
struct Device {
    /// The log that it writes now.
    log: usize,
    last: Option<usize>,
    got: Vec<Input>,
    here: Set,
    cuts: Vec<SmallCut>,
    /// The entries that have acted after some delivery. A restored device knows only what its copy
    /// has.
    applied: Set,
    /// Those that have acted while no removal that the device knew left them out, also before it
    /// was restored.
    applied_unaware: Set,
    /// Those that have acted although a removal that the device knew left them out, because
    /// another stolen device had vouched for them, and this one did not know yet that the other
    /// one is removed. Also before it was restored.
    applied_through_a_thief: Set,
    vouched: usize,
    /// It wrote an entry that names all that it had to vouch for, and still had to.
    is_unsettled: bool,
}

#[derive(Clone)]
struct World {
    history: History,
    devices: Vec<Device>,
    /// Entries that the thief hands out in the end.
    hidden: Set,
    cuts: Vec<SmallCut>,
    /// In an exchange, the removals arrive before the entries.
    cuts_first: bool,
    /// The next entry has this too.
    settle: Option<Op>,
}

impl World {
    /// The entries are those of the thief. Nobody has them yet. Each device writes the log with
    /// this number.
    fn new(logs: &[LogId], items: &[Item], devices: &[usize]) -> Self {
        let device = |log: &usize| Device {
            log: *log,
            last: None,
            got: Vec::new(),
            here: 0,
            cuts: Vec::new(),
            applied: 0,
            applied_unaware: 0,
            applied_through_a_thief: 0,
            vouched: 0,
            is_unsettled: false,
        };
        Self {
            history: History::new(logs, items, own_files),
            devices: devices.iter().map(device).collect(),
            hidden: 0,
            cuts: Vec::new(),
            cuts_first: false,
            settle: None,
        }
    }

    fn device_id(&self, device: usize) -> DeviceId {
        self.history.logs[self.devices[device].log].0
    }

    fn is_removed(&self, device: usize) -> bool {
        self.history
            .is_removed(self.devices[device].log, &self.cuts)
    }

    fn acting(&self, device: usize) -> Set {
        let device = &self.devices[device];
        let state = self.history.state_of(&device.got);
        assert_eq!(state.acting & !device.here, 0);
        check_what_acts(&self.history, device.here, &device.cuts, &state);
        state.acting
    }

    fn receive(&mut self, device: usize, input: Input) {
        self.devices[device].got.push(input);
        let acting = self.acting(device);
        let history = &self.history;
        let receiver = &mut self.devices[device];
        let kept = history.kept_by_removals(receiver.here, &receiver.cuts);
        receiver.applied |= acting;
        receiver.applied_unaware |= acting & kept;
        for thief in STOLEN {
            let logs = (0..history.logs.len()).filter(|log| history.logs[*log].0 == thief);
            let vouched = history.vouched_for_by(logs, receiver.here, &receiver.cuts);
            let of_others = !history.of_device(thief);
            receiver.applied_through_a_thief |= acting & !kept & vouched & of_others;
        }
    }

    fn give(&mut self, device: usize, entries: Set) {
        for entry in members(entries & !self.devices[device].here) {
            self.devices[device].here |= one(entry);
            self.receive(device, Input::Entry(self.history.entries[entry].clone()));
            self.vouch(device);
        }
    }

    fn give_cut(&mut self, device: usize, cut: &SmallCut) {
        let known = &mut self.devices[device].cuts;
        if known.iter().all(|other| other.input != cut.input) {
            known.push(cut.clone());
            self.receive(device, cut.input.clone());
            self.vouch(device);
        }
    }

    /// Adds an entry to the log of the device.
    fn write(&mut self, device: usize, deps: Set) -> usize {
        let Device { log, last, .. } = self.devices[device];
        let mut ops = own_files(self.history.items.len());
        ops.extend(self.settle.take());
        let item = Item {
            log,
            prev: last,
            deps,
        };
        let entry = self.history.write(item, ops);
        self.history.build();
        self.devices[device].last = Some(entry);
        self.devices[device].here |= one(entry);
        self.receive(device, Input::Entry(self.history.entries[entry].clone()));
        entry
    }

    /// An ordinary entry. It names the last acting entries of other logs that this log has not
    /// named yet.
    fn publish(&mut self, device: usize) -> usize {
        let Device { log, last, .. } = self.devices[device];
        let named = last.map_or(0, |last| saw(&self.history.items, last));
        let ends = self.history.last_of_branches(self.acting(device));
        self.write(device, ends & !named & !self.history.of_log(log))
    }

    /// The last entries of the branches of removed devices that have acted here and do not act any
    /// more. A removed device vouches for nothing.
    fn to_vouch(&self, device: usize) -> Set {
        let Device { log, got, cuts, .. } = &self.devices[device];
        let ends = self
            .history
            .find_all(&to_vouch(got, self.device_id(device)));
        let of_removed = (0..self.history.logs.len())
            .filter(|log| self.history.is_removed(*log, cuts))
            .fold(0, |set, log| set | self.history.of_log(log));
        let mut lost = self.devices[device].applied & !self.acting(device) & of_removed;
        if self.history.is_removed(*log, cuts) {
            lost = 0;
        }
        let expected = self.history.last_of_branches(lost);
        assert_eq!(ends, expected, "{}", self.describe());
        ends
    }

    /// A device does this after each delivery. As long as it knows no removal, there is nothing to
    /// vouch for.
    fn vouch(&mut self, device: usize) {
        if !self.devices[device].cuts.iter().any(|cut| cut.is_removal) {
            return;
        }
        let ends = self.to_vouch(device);
        if ends != 0 {
            self.write(device, ends);
            let is_unsettled = self.to_vouch(device) != 0;
            self.devices[device].vouched += 1;
            self.devices[device].is_unsettled |= is_unsettled;
        }
    }

    /// An honest administrator removes a device. It names what it has applied itself.
    fn remove(&mut self, administrator: usize, device: DeviceId) -> SmallCut {
        let applied = self.acting(administrator) & self.history.of_device(device);
        let ends = self.history.last_of_branches(applied);
        let cut = self.history.removal(device, ends);
        // The same names again are the same record.
        if self.cuts.iter().all(|other| other.input != cut.input) {
            self.cuts.push(cut.clone());
        }
        self.give_cut(administrator, &cut);
        cut
    }

    /// The device is as it was after so many deliveries, and starts a new log.
    fn restore(&mut self, device: usize, deliveries: usize, log: usize) {
        let mut got = std::mem::take(&mut self.devices[device].got);
        got.truncate(deliveries);
        let known = std::mem::take(&mut self.devices[device].cuts);
        let restored = &mut self.devices[device];
        (restored.log, restored.last) = (log, None);
        (restored.here, restored.applied) = (0, 0);
        for input in got {
            match &input {
                Input::Entry(entry) => {
                    self.devices[device].here |= one(self.history.find(entry.hash));
                }
                Input::Cut(_) => {
                    let cut = known.iter().find(|cut| cut.input == input);
                    self.devices[device].cuts.extend(cut.cloned());
                }
            }
            self.receive(device, input);
        }
    }

    /// Everybody gives everything to everybody, until there is nothing new. What only a restored
    /// device had is lost.
    fn exchange(&mut self) {
        for round in 0.. {
            // Each removal can lead to new entries, and these have to be handed out too.
            assert!(round <= 2 + self.cuts.len(), "the exchange does not end");
            let mut is_done = true;
            for device in 0..self.devices.len() {
                let known = self
                    .devices
                    .iter()
                    .fold(self.hidden, |set, other| set | other.here);
                let Device { here, cuts, .. } = &self.devices[device];
                is_done &= known & !here == 0 && cuts.len() == self.cuts.len();
                if !self.cuts_first {
                    self.give(device, known);
                }
                for cut in self.cuts.clone() {
                    self.give_cut(device, &cut);
                }
                self.give(device, known);
            }
            if is_done {
                return;
            }
        }
    }

    // What has to hold after an exchange

    fn describe(&self) -> String {
        self.history.describe(self.devices[0].here, &self.cuts)
    }

    fn honest(&self) -> impl Iterator<Item = usize> {
        (0..self.devices.len()).filter(|device| !self.is_removed(*device))
    }

    fn check_nothing_applied_is_lost(&self) {
        for device in self.honest() {
            let acting = self.acting(device);
            for other in self.honest() {
                let lost = self.devices[other].applied & !acting;
                assert_eq!(lost, 0, "{}", self.describe());
            }
        }
    }

    fn check_vouching_has_ended(&self) {
        for device in self.honest() {
            assert_eq!(self.to_vouch(device), 0, "{}", self.describe());
        }
    }

    /// What acts although some removal leaves it out.
    fn brought_in(&self, device: usize) -> Set {
        let Device { here, .. } = self.devices[device];
        self.acting(device) & !self.history.kept_by_removals(here, &self.cuts)
    }

    /// What some honest device has applied in this way. Nobody can do this for its own entries. A
    /// device that a bad administrator has removed is still honest.
    fn applied(&self, how: impl Fn(&Device) -> Set) -> Set {
        (0..self.devices.len()).fold(0, |set, device| {
            let own = self.history.of_device(self.device_id(device));
            set | how(&self.devices[device]) & !own
        })
    }

    /// What acts for none of the three reasons:
    ///
    /// 1. All removals of its device cover it.
    /// 2. An honest device has applied it while no removal that this device knew left it out.
    /// 3. Another stolen device has vouched for it, and an honest one has applied it before it
    ///    knew of the removal of the other one.
    fn imposed(&self, device: usize) -> Set {
        self.brought_in(device)
            & !self.applied(|honest| honest.applied_unaware)
            & !self.applied(|honest| honest.applied_through_a_thief)
    }

    fn check_nothing_is_imposed(&self) {
        for device in self.honest() {
            assert_eq!(self.imposed(device), 0, "{}", self.describe());
        }
    }

    /// With one stolen device, the first two reasons are enough. The third one is not asked.
    fn check_one_thief(&self) {
        let unaware = self.applied(|honest| honest.applied_unaware);
        for device in self.honest() {
            let imposed = self.brought_in(device) & !unaware;
            assert_eq!(imposed, 0, "{}", self.describe());
        }
    }
}

/// The two logs of the stolen device, then those of the honest ones.
const RAID: &[LogId] = &[X, X_NEW, A, B, C];

/// Everything that can happen around the removal of the stolen device X with this many entries.
///
/// - Before anybody knows of the removal, each honest device has received any set of the entries. B
///   may have written an entry then.
/// - A removes X. Perhaps a bad administrator does it too, and names any entries or none.
/// - The others learn of the removals in both orders. The rest of the entries arrives between them
///   or after them, or never. Entries that never arrive can be named by the bad administrator.
/// - Then everybody exchanges everything.
fn each_raid(entries: usize, devices: usize, visit: impl Fn(World, bool) + Sync) {
    let space = Space {
        logs: &RAID[..2],
        entries,
        roots: true,
    };
    space.each_in_parallel(|items| {
        let all = one(items.len()) - 1;
        let bad = History::new(RAID, items, own_files).removals(X.0);
        let bad: Vec<Option<SmallCut>> = std::iter::once(None)
            .chain(bad.into_iter().map(Some))
            .collect();
        // The sets of all devices in one number.
        for had in 0..one(entries * devices) {
            let had = |device: usize| had >> (entries * device) & all;
            let everything = (0..devices).fold(0, |set, device| set | had(device)) == all;
            for bad in &bad {
                for choice in 0..16 {
                    let [b_writes, bad_first, between, never] =
                        [1, 2, 4, 8].map(|bit| choice & bit != 0);
                    // Combinations that make no difference.
                    if bad.is_none() && (bad_first || between) || never && (everything || between) {
                        continue;
                    }
                    let mut world = World::new(RAID, items, &(2..2 + devices).collect::<Vec<_>>());
                    for device in 0..devices {
                        world.give(device, had(device));
                    }
                    if b_writes {
                        world.publish(1);
                    }
                    world.remove(0, X.0);
                    // The same removal twice would be one record.
                    let honest = world.cuts[0].input.clone();
                    world
                        .cuts
                        .extend(bad.clone().filter(|bad| bad.input != honest));
                    let mut cuts = world.cuts.clone();
                    if bad_first {
                        cuts.reverse();
                    }
                    for device in 1..devices {
                        for cut in &cuts {
                            world.give_cut(device, cut);
                            if between {
                                world.give(device, all);
                            }
                        }
                    }
                    if !never {
                        world.hidden = all;
                    }
                    world.exchange();
                    visit(world, bad.is_some());
                }
            }
        }
    });
}

/// The raids with 2 entries and 2 devices, each with whether there is a bad administrator. Several
/// tests look at them.
static RAIDS: LazyLock<Vec<(World, bool)>> = LazyLock::new(|| {
    let raids = Mutex::new(Vec::new());
    each_raid(2, 2, |world, is_bad| {
        raids
            .lock()
            .expect("no test has failed")
            .push((world, is_bad));
    });
    raids.into_inner().expect("no test has failed")
});

// The thief and the bad administrator

/// An entry of the stolen device acts only if all removals cover it, or if an honest device has
/// applied it while no removal that this device knew left it out.
#[test]
fn thief_imposes_nothing() {
    for (world, _) in RAIDS.iter() {
        world.check_one_thief();
    }
}

/// The scenario `removed_voucher_is_replaced_by_another`, step by step. X was removed before
/// anybody had its entry. But another stolen device vouches for the entry, so B applies it. Then
/// the other device is removed too. Its entry does not vouch any more, but B has to vouch for what
/// it has applied, and the entry of X stays.
///
/// This cannot change without losing data somewhere else: if Y is honest and X:1 was its only copy
/// of some work, B receives exactly the same.
#[test]
fn second_stolen_device_brings_in_an_entry() {
    let [x1, y1] = [0, 1];
    let list = items(&[(0, None, &[]), (1, None, &[x1])]);
    let mut world = World::new(&[X, Y, A, B, C], &list, &[2, 3, 4]);
    let first = world.remove(0, X.0);
    world.give_cut(1, &first);
    world.give(1, one(x1));
    assert_eq!(world.acting(1), 0);
    world.give(1, one(y1));
    assert_eq!(world.acting(1), one(x1) | one(y1));

    // C knows of both removals before it has any entry, so it applies neither.
    let second = world.remove(0, Y.0);
    world.give_cut(2, &first);
    world.give_cut(2, &second);
    world.give(2, one(x1) | one(y1));
    assert_eq!(world.acting(2), 0);
    assert_eq!(world.devices[2].applied, 0);

    world.exchange();
    for device in 0..3 {
        let entries = one(x1) | one(y1);
        assert_eq!(world.acting(device) & entries, entries);
    }
    world.check_nothing_is_imposed();
    // Y:1 has the second reason, and X:1 has only the third one.
    assert_eq!(
        world.applied(|honest| honest.applied_unaware) & 0b11,
        one(y1)
    );
    let through_a_thief = world.applied(|honest| honest.applied_through_a_thief);
    assert_eq!(through_a_thief, one(x1));
    world.devices[1].applied_through_a_thief = 0;
    assert_eq!(world.imposed(1), one(x1));

    // Now B has applied X:1 before any removal, and Y:1 arrives after both. This is too late for
    // the third reason, and Y:1 itself does not act.
    let mut world = World::new(&[X, Y, A, B], &list, &[2, 3]);
    world.give(1, one(x1));
    for stolen in STOLEN {
        let removal = world.remove(0, stolen);
        world.give_cut(1, &removal);
    }
    world.give(1, one(y1));
    assert_eq!(world.acting(1) & 0b11, one(x1));
    world.check_nothing_is_imposed();
    assert_eq!(world.applied(|honest| honest.applied_through_a_thief), 0);
}

/// Two stolen devices, removed one after the other. What gets in although a removal leaves it out
/// has one of the three reasons, and it stays the same for all.
#[test]
fn two_stolen_devices_bring_in_only_what_was_applied() {
    let through_a_thief = AtomicU64::new(0);
    each_double_raid(&[X, Y, A, B], 2, |world| {
        world.check_nothing_is_imposed();
        world.check_nothing_applied_is_lost();
        world.check_vouching_has_ended();
        let unaware = world.applied(|honest| honest.applied_unaware);
        let needs_the_third = world.brought_in(0) & !unaware != 0;
        through_a_thief.fetch_add(u64::from(needs_the_third), Ordering::Relaxed);
    });
    assert!(through_a_thief.into_inner() > 10);
}

/// B has some entries before the first removal and some more before the second one. A has some
/// before both.
fn each_double_raid(logs: &'static [LogId], entries: usize, visit: impl Fn(World) + Sync) {
    let space = Space {
        logs: &logs[..2],
        entries,
        roots: true,
    };
    space.each_in_parallel(|items| {
        let all = one(items.len()) - 1;
        for had_a in subsets(all) {
            for had_b in subsets(all) {
                for then_b in subsets(all & !had_b) {
                    for choice in 0..4 {
                        let mut world = World::new(logs, items, &[2, 3]);
                        world.give(0, had_a);
                        world.give(1, had_b);
                        if choice & 1 != 0 {
                            world.publish(1);
                        }
                        let mut stolen = [X.0, Y.0];
                        if choice & 2 != 0 {
                            stolen.reverse();
                        }
                        let first = world.remove(0, stolen[0]);
                        world.give_cut(1, &first);
                        world.give(1, then_b);
                        let second = world.remove(0, stolen[1]);
                        world.give_cut(1, &second);
                        world.hidden = all;
                        world.exchange();
                        visit(world);
                    }
                }
            }
        }
    });
}

/// The scenario `forged_entry_cannot_use_a_missing_end`. A has X:1, X:2 and X:3 and removes X after
/// X:3, but B has only X:1. The thief writes another X:2 and gives it to B. Its number is smaller
/// than the one that the removal names, but it is on another branch.
#[test]
fn thief_cannot_use_a_missing_cut_entry() {
    let list = items(&[
        (0, None, &[]),
        (0, Some(0), &[]),
        (0, Some(1), &[]),
        (0, Some(0), &[]),
    ]);
    let forged = 3;
    // The other two arrive before the forged entry, after it, and one before and one after.
    for [before, after] in [[0, 0b110], [0b010, 0b100], [0b100, 0b010], [0b110, 0]] {
        let mut world = World::new(&[X, A, B], &list, &[1, 2]);
        world.give(0, 0b111);
        world.give(1, one(0));
        let removal = world.remove(0, X.0);
        world.give_cut(1, &removal);
        world.give(1, before);
        world.give(1, one(forged));
        assert!(!has(world.acting(1), forged));
        let entry = world.publish(1);
        assert!(!has(world.history.items[entry].deps, forged));
        assert!(!has(world.acting(1), forged));
        world.give(1, after);
        assert_eq!(world.acting(1) & 0b1111, 0b111);
        world.exchange();
        assert_eq!(world.acting(0), world.acting(1));
        assert!(!has(world.acting(0), forged));
    }
}

/// The scenarios `removed_device_cannot_vouch_for_itself` and
/// `two_removed_devices_cannot_help_each_other`. A stolen device names a hidden entry in an entry
/// that all removals cover. When the hidden entry arrives, this does not help it.
#[test]
fn hidden_entries_stay_out() {
    // X:1, X:2, then X_NEW:1 or Y:1 names X:2.
    for logs in [[X, X_NEW, A, B], [X, Y, A, B]] {
        let list = items(&[(0, None, &[]), (0, Some(0), &[]), (1, None, &[1])]);
        let hidden = 1;
        for b_has_first in [false, true] {
            let mut world = World::new(&logs, &list, &[2, 3]);
            // X:1 is closed there, so A does not wait for X:2 when it applies the third entry.
            let closing = world.history.closing(0, Some(0));
            world.cuts.push(closing.clone());
            world.give_cut(0, &closing);
            world.give(0, one(0) | one(2));
            assert_eq!(world.acting(0), one(0) | one(2));
            if b_has_first {
                world.give(1, one(0));
            }
            let mut stolen: Vec<DeviceId> = logs[..2].iter().map(|log| log.0).collect();
            stolen.dedup();
            for device in stolen {
                let removal = world.remove(0, device);
                world.give_cut(1, &removal);
            }
            world.exchange();
            world.publish(0);
            world.publish(1);
            world.hidden = one(hidden);
            world.exchange();
            for device in 0..2 {
                let acting = world.acting(device);
                assert!(!has(acting, hidden), "{}", world.describe());
                assert_eq!(acting & 0b111, one(0) | one(2), "{}", world.describe());
                world.publish(device);
            }
            world.exchange();
            assert!(!has(world.acting(0), hidden), "{}", world.describe());
        }
    }
}

/// A removal by a bad administrator is added to an honest one. Whatever it names, no more entries
/// count than before. And it takes nothing away that an honest device has applied.
#[test]
fn bad_administrator_can_only_narrow() {
    small(&[X, X_NEW, B], 3).each_in_parallel(|items| {
        let history = History::new(&[X, X_NEW, B], items, own_files);
        let of_thief = history.of_device(X.0);
        let removals = history.removals(X.0);
        for honest in &removals {
            for bad in &removals {
                let cuts = [honest.clone(), bad.clone()];
                for (here, state) in Table::new(&history, &cuts).each() {
                    let counted = history.counted(here, &cuts[..1]);
                    let more = state.acting & of_thief & !counted;
                    assert_eq!(more, 0, "{}", history.describe(here, &cuts));
                }
            }
        }
    });
    for (world, is_bad) in RAIDS.iter() {
        if *is_bad {
            world.check_nothing_applied_is_lost();
        }
    }
}

/// The honest cut names only what the administrator has applied. So its entries are not missing
/// after an exchange, and nobody waits for this log any more, whatever others name.
#[test]
fn nobody_waits_forever() {
    for (world, _) in RAIDS.iter() {
        for device in world.honest() {
            let state = world.history.state_of(&world.devices[device].got);
            assert!(!state.is_waiting(), "{}", world.describe());
        }
    }

    // An entry never arrives. The bad administrator names it, and so does somebody else.
    let waited = AtomicU64::new(0);
    small(&[X, B], 4).each_in_parallel(|items| {
        let history = History::new(&[X, B], items, own_files);
        let of_thief = history.of_log(0);
        for missing in members(of_thief) {
            let here = history.all() & !one(missing);
            let bad = history.removal(X.0, one(missing));
            let honest_ends = history.accepted(here);
            let mut honest = history.removals(X.0);
            honest.extend(history.closings(0));
            honest.retain(|cut| cut.ends & !honest_ends == 0);
            if history.state(here, std::slice::from_ref(&bad)).waits_for(X) {
                waited.fetch_add(1, Ordering::Relaxed);
            }
            for cut in honest {
                let cuts = [bad.clone(), cut];
                let state = history.state(here, &cuts);
                assert!(!state.waits_for(X), "{}", history.describe(here, &cuts));
            }
        }
    });
    // Without the honest cut, there is something to wait for.
    assert!(waited.into_inner() > 100);
}

/// A `Delete` of a removed device has an effect only if some removal covers it. As long as no
/// removal of the log is here, it is enough that its number is smaller than that of a missing end.
#[test]
fn deletion_needs_a_removal_that_covers_it() {
    small(&[X, B], 3).each_in_parallel(|items| check_deletions(items, 2));
    small(&[X, B], 4).each_in_parallel(|items| check_deletions(items, 1));

    // X:1a to X:5a, X:2c to X:4c after X:1a, X:1b to X:3b. X:3b is missing. B vouches for X:4c.
    let list = items(&[
        (0, None, &[]),
        (0, Some(0), &[]),
        (0, Some(1), &[]),
        (0, Some(2), &[]),
        (0, Some(3), &[]),
        (0, Some(0), &[]),
        (0, Some(5), &[]),
        (0, Some(6), &[]),
        (0, None, &[]),
        (0, Some(8), &[]),
        (0, Some(9), &[]),
        (1, None, &[7]),
    ]);
    let history = with_deletions(&list);
    let [five_a, four_c, three_b] = [5, 8, 11];
    let here = history.all() & !one(three_b);
    let is_deleted = |here: Set, ends: Set| {
        let state = history.state(here, &[history.removal(X.0, ends)]);
        assert!(has(state.acting, four_c));
        state.snapshot.nodes[&own(four_c)].versions.is_empty()
    };
    assert!(!is_deleted(here, one(five_a) | one(three_b)));
    // If X:5a is missing too, nobody can tell which branch it is on.
    assert!(is_deleted(here & !one(five_a), one(five_a) | one(three_b)));
    assert!(is_deleted(here, one(four_c) | one(three_b)));
}

/// #0 is an entry of A with a version of each file. Each of the other entries deletes the version
/// that has its number, if it is an entry of X.
fn with_deletions(items: &[Item]) -> History {
    let mut list = vec![Item {
        log: 0,
        prev: None,
        deps: 0,
    }];
    list.extend(items.iter().map(|item| Item {
        log: item.log + 1,
        prev: item.prev.map(|prev| prev + 1),
        deps: item.deps << 1,
    }));
    let count = list.len();
    History::new(&[A, X, B], &list, |entry| match list[entry].log {
        0 => (0..count).map(|file| put(own(file), &[], 1)).collect(),
        1 => vec![delete(own(entry), &[version(StepNo(0), entry as u16)])],
        _ => vec![],
    })
}

fn check_deletions(items: &[Item], most: usize) {
    let history = with_deletions(items);
    let of_thief = history.of_log(1);
    let removals = history.removals(X.0);
    for (number, first) in removals.iter().enumerate() {
        for second in &removals[number..] {
            if most == 1 && first.ends != second.ends {
                continue;
            }
            // A record that only closes the log changes nothing here.
            for closings in 0..2 {
                let mut cuts = vec![first.clone(), second.clone()];
                cuts.extend(history.closings(1).into_iter().take(closings));
                for here in subsets(history.all()).filter(|here| has(*here, 0)) {
                    let state = history.state(here, &cuts);
                    check_what_acts(&history, here, &cuts, &state);
                    let what = || history.describe(here, &cuts);
                    for entry in members(state.acting & of_thief) {
                        let is_deleted = state.snapshot.nodes[&own(entry)].versions.is_empty();
                        let is_reported =
                            state
                                .snapshot
                                .notices
                                .contains(&Notice::UnconfirmedDelete(OpId {
                                    entry: history.entries[entry].hash,
                                    op: 0,
                                }));
                        let expected = history.may_delete(entry, here, &cuts);
                        assert_eq!(is_deleted, expected, "#{entry} {}", what());
                        assert_eq!(is_reported, !expected, "#{entry} {}", what());
                    }
                }
            }
        }
    }
}

// Vouching

/// After an exchange, everything acts that has ever acted for a device that was not removed.
#[test]
fn nothing_applied_is_lost() {
    for (world, _) in RAIDS.iter() {
        world.check_nothing_applied_is_lost();
        for device in world.honest() {
            assert_eq!(
                world.acting(device),
                world.acting(0),
                "{}",
                world.describe()
            );
        }
    }
}

#[test]
fn vouching_settles_in_one_step() {
    let mut count = 0;
    for (world, _) in RAIDS.iter() {
        for device in &world.devices {
            assert!(!device.is_unsettled, "{}", world.describe());
            count += device.vouched;
        }
    }
    assert!(count > 100);
}

/// Only a removal can lead to a new entry that vouches, and to one at most.
#[test]
fn vouching_ends() {
    for (world, _) in RAIDS.iter() {
        world.check_vouching_has_ended();
        for device in &world.devices {
            assert!(device.vouched <= world.cuts.len(), "{}", world.describe());
        }
    }
}

/// B vouches, and is restored from a copy that it made at any moment before. Perhaps A has received
/// what B wrote, perhaps it is lost. What B had applied counts only if the copy has it.
#[test]
fn restored_device_vouches_again() {
    // The last log is for B after it was restored.
    const LOGS: &[LogId] = &[X, X_NEW, A, B, (B.0, 2)];
    let repeated = AtomicU64::new(0);
    small(&LOGS[..2], 2).each_in_parallel(|items| {
        let all = one(items.len()) - 1;
        for (had_a, had_b) in subsets(all).flat_map(|a| subsets(all).map(move |b| (a, b))) {
            for is_lost in [false, true] {
                let mut world = World::new(LOGS, items, &[2, 3]);
                world.give(0, had_a);
                world.give(1, had_b);
                let removal = world.remove(0, X.0);
                world.give_cut(1, &removal);
                let vouched = world.devices[1].vouched == 1;
                if vouched && !is_lost {
                    let written = world.devices[1].last.expect("it has vouched");
                    world.give(0, one(written));
                }
                let deliveries = world.devices[1].got.len() - usize::from(vouched);
                let named = vouched.then(|| world.history.items[items.len()].deps);
                for (copy, cuts_first) in
                    (0..=deliveries).flat_map(|copy| [(copy, false), (copy, true)])
                {
                    let mut world = world.clone();
                    world.cuts_first = cuts_first;
                    world.restore(1, copy, 4);
                    if copy == deliveries {
                        // The copy has the removal, but not what B wrote then.
                        assert_eq!(world.to_vouch(1), named.unwrap_or(0));
                        repeated.fetch_add(u64::from(vouched), Ordering::Relaxed);
                        // The same if something else arrives before B looks.
                        let mut world = world.clone();
                        let other = world.write(0, 0);
                        world.devices[1].here |= one(other);
                        let other = Input::Entry(world.history.entries[other].clone());
                        world.receive(1, other);
                        assert_eq!(world.to_vouch(1), named.unwrap_or(0));
                    }
                    world.vouch(1);
                    world.hidden = all;
                    world.exchange();
                    world.check_nothing_applied_is_lost();
                    world.check_vouching_has_ended();
                    world.check_one_thief();
                }
            }
        }
    });
    assert!(repeated.into_inner() > 10);

    // B applies X:1 and learns that X was removed. C:1 arrives before B looks.
    let list = items(&[(0, None, &[]), (1, None, &[])]);
    let history = History::new(&[X, C], &list, own_files);
    let [x1, c1] = [0, 1].map(|entry: usize| Input::Entry(history.entries[entry].clone()));
    let got = [x1, history.removal(X.0, 0).input, c1];
    assert_eq!(history.state_of(&got).acting, one(1));
    assert_eq!(history.find_all(&to_vouch(&got, B.0)), one(0));
}

/// B vouches for X and is removed. C vouches for both and is removed too. A does it then.
#[test]
fn removed_voucher_is_replaced() {
    const LOGS: &[LogId] = &[X, X_NEW, A, B, C];
    small(&LOGS[..2], 2).each_in_parallel(|items| {
        let all = one(items.len()) - 1;
        for had_b in subsets(all) {
            // When C learns of the first removal, and whether A names what B wrote.
            for choice in 0..8 {
                let mut world = World::new(LOGS, items, &[2, 3, 4]);
                world.give(1, had_b);
                let removal = world.remove(0, X.0);
                world.give_cut(1, &removal);
                let of_b = world.devices[1].here;
                // Of X, and what B wrote itself.
                let applied = world.devices[1].applied;
                if choice & 1 != 0 {
                    world.give_cut(2, &removal);
                }
                world.give(2, of_b);
                assert_eq!(applied & !world.acting(2), 0, "{}", world.describe());
                if choice & 2 != 0 {
                    world.give(0, of_b);
                }
                let removal = world.remove(0, B.0);
                if choice & 4 != 0 {
                    world.give_cut(2, &removal);
                }
                world.exchange();
                world.check_nothing_applied_is_lost();
                assert_eq!(applied & !world.acting(0), 0, "{}", world.describe());

                world.remove(0, C.0);
                world.exchange();
                world.check_nothing_applied_is_lost();
                world.check_vouching_has_ended();
                let of_c = world.history.of_device(C.0);
                assert_eq!(
                    (applied | of_c) & !world.acting(0),
                    0,
                    "{}",
                    world.describe()
                );
            }
        }
    });
}

/// B:1 names X:1 and C:1. As long as C:1 is missing, B:1 waits, but X:1 counts already.
#[test]
fn waiting_entry_can_vouch() {
    let list = items(&[(0, None, &[]), (1, None, &[]), (2, None, &[0, 1])]);
    let history = History::new(&[X, C, B], &list, own_files);
    let cuts = [history.removal(X.0, 0)];
    let state = history.state(one(0) | one(2), &cuts);
    assert_eq!(state.acting, one(0));
    assert!(state.waits_for(C));
    assert_eq!(history.state(history.all(), &cuts).acting, history.all());
    // Nobody vouches yet.
    assert_eq!(history.state(one(0) | one(1), &cuts).acting, one(1));
}

/// B:2 names X:1. It vouches once it and B:1 can be read, and not before.
#[test]
fn unreadable_entry_cannot_vouch() {
    let list = items(&[(0, None, &[]), (1, None, &[]), (1, Some(1), &[0])]);
    let mut history = History::new(&[X, B], &list, own_files);
    let cuts = [history.removal(X.0, 0)];
    assert_eq!(history.state(history.all(), &cuts).acting, history.all());
    assert_eq!(history.state(history.all() & !one(1), &cuts).acting, 0);
    for unreadable in [1, 2] {
        for content in [Content::Damaged, Content::NewerFormat, Content::Locked] {
            let readable = history.set_content(unreadable, content);
            let state = history.state(history.all(), &cuts);
            assert!(
                !has(state.acting, 0),
                "{}",
                history.describe(history.all(), &cuts)
            );

            // The same entry again, but now it can be read.
            let mut inputs = history.receive(history.all(), &cuts);
            history.set_content(unreadable, readable);
            inputs.push(Input::Entry(history.entries[unreadable].clone()));
            assert_eq!(history.state_of(&inputs).acting, history.all());
        }
    }
}

/// A:1 creates the files f and g, the first version is operation 1 and 3. X:1 changes f, X:2
/// changes it again.
fn two_edits() -> (Story, [StepNo; 3]) {
    let mut story = Story::default();
    let first = [
        create(F, ROOT, "f"),
        put(F, &[], 1),
        create(G, ROOT, "g"),
        put(G, &[], 1),
    ];
    let a1 = story.write(A, None, &[], first.to_vec());
    let x1 = story.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], 2)]);
    let x2 = story.write(X, Some(x1), &[], vec![put(F, &[version(x1, 0)], 3)]);
    (story, [a1, x1, x2])
}

fn hash(story: &Story, step: StepNo) -> Hash32 {
    match &story.numbered()[&step] {
        Input::Entry(entry) => entry.hash,
        Input::Cut(cut) => panic!("{step:?} is a cut: {cut:?}"),
    }
}

/// The state in the end, which is the same in any order.
fn state_of(story: &Story) -> Snapshot {
    let inputs = story.build();
    let state = run(&inputs);
    for order in permutations(&inputs) {
        assert_eq!(run(&order), state);
    }
    state
}

fn versions(state: &Snapshot, node: NodeId) -> Vec<Hash32> {
    let versions = state.nodes[&node].versions.iter();
    versions.map(|version| version.id.entry).collect()
}

/// The scenario `deletion_past_a_removal_waits_for_the_owner`, then the user of B confirms the
/// deletion.
#[test]
fn confirmed_deletion_counts() {
    let (mut story, [a1, ..]) = two_edits();
    let x1 = story.write(X_NEW, None, &[a1], vec![]);
    let x2 = story.write(X_NEW, Some(x1), &[], vec![delete(G, &[version(a1, 3)])]);
    let b1 = story.write(B, None, &[a1, x2], vec![]);
    story.cut_device(X.0, &[x1]);
    let state = run(&story.build());
    let waiting = Notice::UnconfirmedDelete(OpId {
        entry: hash(&story, x2),
        op: 0,
    });
    assert_eq!(versions(&state, G), [hash(&story, a1)]);
    assert!(state.notices.contains(&waiting));

    story.write(B, Some(b1), &[], vec![delete(G, &[version(a1, 3)])]);
    let state = run(&story.build());
    assert_eq!(versions(&state, G), []);
    assert!(!state.nodes[&G].shown);
    assert!(!state.notices.contains(&waiting));
}

/// The scenario `unnamed_entry_past_a_removal_is_offered`, then the user of B restores what came
/// after the removal.
#[test]
fn restored_entry_counts() {
    let (mut story, [a1, x1, x2]) = two_edits();
    let b1 = story.write(B, None, &[a1, x1], vec![]);
    story.cut_device(X.0, &[x1]);
    let state = state_of(&story);
    assert_eq!(versions(&state, F), [hash(&story, x1)]);
    assert_eq!(state.notices.len(), 1);

    story.write(B, Some(b1), &[x2], vec![]);
    let state = state_of(&story);
    assert_eq!(versions(&state, F), [hash(&story, x2)]);
    assert_eq!(state.notices, BTreeSet::new());
}

// Broken entries

/// X:1, X:2, X:3, then B:1 names X:2 and C:1 names X:3.
fn named_after_a_broken_entry() -> History {
    let list = items(&[
        (0, None, &[]),
        (0, Some(0), &[]),
        (0, Some(1), &[]),
        (1, None, &[1]),
        (2, None, &[2]),
    ]);
    History::new(&[X, B, C], &list, own_files)
}

/// X:2 is broken or missing, and the log ends after X:1. B:1 and C:1 act, whatever has arrived of
/// the rest.
#[test]
fn broken_entry_past_a_cut_blocks_nobody() {
    let mut history = named_after_a_broken_entry();
    for content in [Content::Damaged, Content::NewerFormat, Content::Locked] {
        history.set_content(1, content);
        for cut in [history.closing(0, Some(0)), history.removal(X.0, one(0))] {
            let cuts = [cut];
            for rest in subsets(one(1) | one(2)) {
                let here = rest | one(0) | one(3) | one(4);
                let state = history.state(here, &cuts);
                assert_eq!(
                    state.acting,
                    one(0) | one(3) | one(4),
                    "{}",
                    history.describe(here, &cuts)
                );
                assert!(!state.is_waiting());
            }
            // Without the end of the log, both wait.
            let state = history.state(history.all() & !one(0), &cuts);
            assert_eq!(state.acting, 0);
        }
    }
}

/// X was removed before its first entry. C:1 names X:3, but X:2 before it is broken. If X:2 is
/// missing, nobody knows that X:1 comes before X:3.
#[test]
fn nobody_can_vouch_for_a_broken_entry() {
    let mut history = named_after_a_broken_entry();
    let cuts = [history.removal(X.0, 0)];
    let here = history.all() & !one(3);
    for content in [Content::Damaged, Content::NewerFormat, Content::Locked] {
        history.set_content(1, content);
        assert_eq!(history.state(here, &cuts).acting, one(0) | one(4));
        assert_eq!(history.state(here & !one(1), &cuts).acting, one(4));
    }
}

/// X:2 has an operation that an old program does not know. The program is updated before the cut
/// arrives, after it, or after B has vouched. In the end, there is no difference to a device that
/// could read X:2 at once.
#[test]
fn updated_program_reads_the_rest() {
    let list = items(&[
        (0, None, &[]),
        (0, Some(0), &[]),
        (0, Some(1), &[]),
        (1, None, &[2]),
    ]);
    let mut history = History::new(&[X, B], &list, |entry| edits(&list, entry, DELETIONS));
    for cut in [
        history.removal(X.0, one(0)),
        history.closing(0, Some(0)),
        history.removal(X.0, 0),
    ] {
        let new = history.receive(history.all(), std::slice::from_ref(&cut));
        let expected = history.state_of(&new);
        assert_eq!(expected.acting, history.all());
        let readable = history.set_content(1, Content::NewerFormat);
        let old = history.receive(history.all(), &[cut]);
        history.set_content(1, readable);
        assert_eq!(history.state_of(&old).acting, one(0) | one(3));
        for order in permutations(&old) {
            let unread = order.iter().position(|input| *input == old[1]);
            for updated in unread.expect("it is there") + 1..=order.len() {
                let mut order = order.clone();
                order.insert(updated, new[1].clone());
                assert_eq!(run(&order), expected.snapshot);
            }
        }
    }
}

// Lost and settled entries

/// Compares the messages about lost entries with the rules. Then takes every `Settle` away: apart
/// from these messages, nothing may change. The entries keep their hashes for this, so everything
/// else can be compared.
///
/// Returns the entries that the messages name.
fn check_messages(history: &History, here: Set, cuts: &[SmallCut]) -> Set {
    let mut inputs = history.receive(here, cuts);
    let state = history.state_of(&inputs);
    check_what_acts(history, here, cuts, &state);
    let what = || history.describe(here, cuts);
    let named = state
        .snapshot
        .notices
        .iter()
        .filter_map(|notice| match notice {
            Notice::Recoverable(head) => Some(head),
            _ => None,
        });
    let named = history.find_all(named);
    let asked = history.asked_about(state.acting, here, cuts);
    assert_eq!(named, history.ends_of_chains(asked, here), "{}", what());

    for input in &mut inputs {
        if let Input::Entry(entry) = input
            && let Content::Opened(body) = &mut entry.content
        {
            // They come last, so the numbers of the other operations stay.
            body.ops.retain(|op| !matches!(op, Op::Settle { .. }));
        }
    }
    let without = history.state_of(&inputs).snapshot;
    assert_eq!(
        without_offers(state.snapshot),
        without_offers(without),
        "{}",
        what()
    );
    named
}

/// What has become of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    Read,
    /// It can be read, but it changes no files.
    Empty,
    Damaged,
    /// The secret is missing, or a newer program is needed.
    Unread,
    Missing,
}

/// Takes the entry away or makes it unreadable. Returns those that are still here.
fn suffer(history: &mut History, entry: usize, fate: Fate, here: Set) -> Set {
    let content = match fate {
        Fate::Read | Fate::Empty => return here,
        Fate::Missing => return here & !one(entry),
        Fate::Damaged => Content::Damaged,
        Fate::Unread if entry.is_multiple_of(2) => Content::Locked,
        Fate::Unread => Content::NewerFormat,
    };
    history.set_content(entry, content);
    here
}

/// All lists with one of the choices in each place. The choices can depend on the place.
fn lists<T: Clone>(length: usize, choices: impl Fn(usize) -> Vec<T>) -> Vec<Vec<T>> {
    let mut lists = vec![vec![]];
    for place in 0..length {
        let choices = choices(place);
        let longer = lists.iter().flat_map(|list: &Vec<T>| {
            choices.iter().map(move |choice| {
                let mut list = list.clone();
                list.push(choice.clone());
                list
            })
        });
        lists = longer.collect();
    }
    lists
}

fn in_parallel<T: Sync>(list: &[T], visit: impl Fn(&T) + Sync) {
    std::thread::scope(|scope| {
        for thread in 0..THREADS as usize {
            let visit = &visit;
            let part = list.iter().skip(thread).step_by(THREADS as usize);
            scope.spawn(move || part.for_each(visit));
        }
    });
}

/// An earlier operation of the same entry.
fn earlier(op: u16) -> VersionId {
    VersionId::SameEntry { op }
}

/// A `Settle`: the last entry and the count.
type Answer = (usize, u32);

const LOSS: &[LogId] = &[A, Y, X, C, B];

/// Changes of X that can be lost.
///
/// A:1 creates two files, and Y:1 is empty. Then come the entries of X, and each changes something
/// else. C:1 perhaps names one of them, and perhaps settles something. B:1 writes the contents and
/// the name of X again, and its `Put` names every version of X. This alone ends no message. Then
/// B:1 settles something. It names Y:1, so it waits as long as that is missing.
#[derive(Clone)]
struct Loss {
    /// For each entry of X, the one before it.
    before: Vec<Option<usize>>,
    fates: Vec<Fate>,
    named_by_c: Option<usize>,
    settled_by_c: Option<Answer>,
    settled_by_b: Vec<Answer>,
}

impl Loss {
    const FIRST: usize = 2;

    fn of_x(&self) -> std::ops::Range<usize> {
        Self::FIRST..Self::FIRST + self.fates.len()
    }

    fn c1(&self) -> usize {
        self.of_x().end
    }

    fn b1(&self) -> usize {
        self.of_x().end + 1
    }

    /// As everybody sees it who has all of it.
    fn history(&self) -> History {
        let mut list = items(&[(0, None, &[]), (1, None, &[])]);
        list.extend(self.before.iter().map(|prev| Item {
            log: 2,
            prev: *prev,
            deps: if prev.is_none() { one(0) } else { 0 },
        }));
        for (log, deps) in [(3, one(0) | self.named_by_c.map_or(0, one)), (4, 0b11)] {
            let prev = None;
            list.push(Item { log, prev, deps });
        }
        History::new(LOSS, &list, |entry| self.ops(entry))
    }

    fn ops(&self, entry: usize) -> Vec<Op> {
        let of_a = |op| version(StepNo(0), op);
        let answer = |(last, count): &Answer| settle(StepNo(*last), *count);
        if entry == 0 {
            let (node, version) = (G, earlier(3));
            return vec![
                create(F, ROOT, "f"),
                put(F, &[], 1),
                create(G, ROOT, "g"),
                put(G, &[], 1),
                Op::Pin { node, version },
            ];
        }
        if entry == self.c1() {
            return self.settled_by_c.iter().map(answer).collect();
        }
        if entry == self.b1() {
            let mut base = vec![of_a(1)];
            base.extend(self.of_x().map(|entry| version(StepNo(entry), 0)));
            let mut ops = vec![put(F, &base, 2), rename(F, ROOT, "x")];
            ops.extend(self.settled_by_b.iter().map(answer));
            return ops;
        }
        if !self.of_x().contains(&entry) || self.fates[entry - Self::FIRST] == Fate::Empty {
            return vec![];
        }
        match (entry - Self::FIRST) % 4 {
            0 => {
                let (node, version) = (F, earlier(0));
                vec![put(F, &[of_a(1)], 2), Op::Pin { node, version }]
            }
            1 => {
                let (node, pins) = (G, vec![of_a(4)]);
                vec![delete(G, &[of_a(3)]), Op::Unpin { node, pins }]
            }
            2 => vec![rename(F, ROOT, "x")],
            _ => vec![create(D, ROOT, "d")],
        }
    }

    /// The history with what has become of the entries, and those that are here.
    fn suffered(&self) -> (History, Set) {
        let mut history = self.history();
        let mut here = history.all();
        for (entry, fate) in self.of_x().zip(&self.fates) {
            here = suffer(&mut history, entry, *fate, here);
        }
        (history, here)
    }
}

/// How much [`check_losses`] has seen. It shows that the test is not empty.
#[derive(Debug, Default)]
struct Losses {
    cases: AtomicU64,
    /// With a message that a `Settle` ended.
    ended: AtomicU64,
    /// Where one message needed more than one `Settle`.
    in_parts: AtomicU64,
}

/// All losses of this many entries, with everything that can end the log of X, and with every
/// `Settle` of B.
fn check_losses(entries: usize, forks: bool) -> Losses {
    let before = lists(entries, |entry| {
        let last = entry.checked_sub(1).map(|last| last + Loss::FIRST);
        let any = std::iter::once(None).chain((0..entry).map(|entry| Some(entry + Loss::FIRST)));
        if forks { any.collect() } else { vec![last] }
    });
    let fates = lists(entries, |_| {
        vec![
            Fate::Read,
            Fate::Empty,
            Fate::Damaged,
            Fate::Unread,
            Fate::Missing,
        ]
    });
    let some = |entry: usize| Some(entry + Loss::FIRST);
    let mut losses = Vec::new();
    for before in &before {
        for fates in &fates {
            for named_by_c in std::iter::once(None).chain((0..entries).map(some)) {
                for settled_by_c in std::iter::once(None).chain((0..entries).map(some)) {
                    losses.push(Loss {
                        before: before.clone(),
                        fates: fates.clone(),
                        named_by_c,
                        settled_by_c: settled_by_c.map(|entry| (entry, 1)),
                        settled_by_b: vec![],
                    });
                }
            }
        }
    }
    let seen = Losses::default();
    in_parallel(&losses, |loss| check_loss(loss, &seen));
    seen
}

fn check_loss(loss: &Loss, seen: &Losses) {
    let (silent, here) = loss.suffered();
    let of_x = silent.of_log(2);
    let b1 = loss.b1();
    let entries = loss.fates.len() as u32;
    let answers = loss.of_x().flat_map(|last| {
        (1..=entries)
            .chain([u32::MAX])
            .map(move |count| (last, count))
    });
    let answered: Vec<(Answer, History)> = answers
        .map(|answer| {
            let settled_by_b = vec![answer];
            let loss = Loss {
                settled_by_b,
                ..loss.clone()
            };
            (answer, loss.suffered().0)
        })
        .collect();

    let mut cuts: Vec<Vec<SmallCut>> = silent
        .removals(X.0)
        .into_iter()
        .map(|cut| vec![cut])
        .collect();
    // If X was not removed, it makes no difference that C names its entry.
    if loss.named_by_c.is_none() {
        cuts.push(vec![]);
        cuts.extend(silent.closings(2).into_iter().map(|cut| vec![cut]));
    }
    for mut cuts in cuts {
        let messages = check_messages(&silent, here, &cuts);
        for ((_, count), history) in &answered {
            seen.cases.fetch_add(1, Ordering::Relaxed);
            let left = check_messages(history, here, &cuts);
            seen.ended
                .fetch_add(u64::from(left != messages), Ordering::Relaxed);
            if *count != u32::MAX {
                continue;
            }
            // B was removed, and its entry acts or does not. Or it waits.
            for ends in [one(b1), 0] {
                cuts.push(history.removal(B.0, ends));
                assert_eq!(check_messages(history, here, &cuts) & of_x, messages);
                cuts.pop();
            }
            assert_eq!(check_messages(history, here & !one(1), &cuts), messages);
        }
        check_honest_answer(loss, &silent, here, &cuts, seen);
    }
}

/// The user of B needs nothing of what the messages offer. B settles this and nothing else.
fn check_honest_answer(loss: &Loss, silent: &History, here: Set, cuts: &[SmallCut], seen: &Losses) {
    let acting = silent.state(here, cuts).acting;
    let asked = silent.asked_about(acting, here, cuts);
    if asked == 0 {
        return;
    }
    let settled = silent.settled(acting, here, cuts);
    let settled_by_b = silent.settle_only(asked, acting, here, settled);
    let chains = silent.ends_of_chains(asked, here).count_ones() as usize;
    let is_in_parts = settled_by_b.len() > chains;
    seen.in_parts
        .fetch_add(u64::from(is_in_parts), Ordering::Relaxed);
    let answered = Loss {
        settled_by_b,
        ..loss.clone()
    };
    let (mut history, _) = answered.suffered();
    assert_eq!(check_messages(&history, here, cuts), 0);

    // Another device can read all that has arrived. What B could not read is not settled.
    let hidden = here & !history.readable;
    let readable = answered.history();
    for entry in members(hidden) {
        history.set_content(entry, readable.entries[entry].content.clone());
    }
    let acting = history.state(here, cuts).acting;
    let now_lost = history.lost(acting, here, cuts) & hidden;
    if loss.settled_by_c.is_none() {
        assert_eq!(history.settled(acting, here, cuts) & now_lost, 0);
    }
    check_messages(&history, here, cuts);
    // The rest arrives.
    check_messages(&history, history.all(), cuts);
    // C was removed. What only C had settled is offered again.
    let mut cuts = cuts.to_vec();
    cuts.push(history.removal(C.0, one(loss.c1())));
    check_messages(&history, here, &cuts);
}

/// A message about lost changes stays, whoever writes the same contents again and whatever `base`
/// names. It ends once a `Settle` counts that names the entries, and nothing else changes.
#[test]
fn message_stays_until_it_is_settled() {
    let seen = check_losses(2, true);
    assert!(seen.ended.into_inner() > 100);

    // X:1 and X:3 are lost, with something in the middle that the user of B has not seen or that C
    // has settled. So B needs two parts. Only an empty entry can be counted with the others.
    for (middle, settled_by_c, parts) in [
        (Fate::Damaged, None, 1),
        (Fate::Unread, None, 1),
        (Fate::Empty, None, 0),
        (Fate::Read, Some((3, 1)), 1),
        (Fate::Empty, Some((3, 1)), 1),
        // Here they are two chains.
        (Fate::Missing, None, 0),
    ] {
        let loss = Loss {
            before: vec![None, Some(2), Some(3)],
            fates: vec![Fate::Read, middle, Fate::Read],
            named_by_c: None,
            settled_by_c,
            settled_by_b: vec![],
        };
        let seen = Losses::default();
        check_loss(&loss, &seen);
        assert_eq!(seen.in_parts.into_inner(), parts, "{middle:?}");
    }
}

/// Every kind of change is reported if it is lost, and only a `Settle` with the right name ends the
/// message. It ends only the message about its own log.
#[test]
fn settle_needs_the_right_name() {
    let one_of = version(StepNo(0), 0);
    let (node, pins) = (F, vec![one_of]);
    let empty = Op::Ack {
        group: Hash32([1; 32]),
    };
    for (op, is_reported) in [
        (create(F, ROOT, "f"), true),
        (put(F, &[], 1), true),
        (rename(F, ROOT, "f"), true),
        (delete(F, &[one_of]), true),
        (
            Op::Pin {
                node,
                version: one_of,
            },
            true,
        ),
        (Op::Unpin { node, pins }, true),
        (empty, false),
        (settle(StepNo(0), 1), false),
    ] {
        let list = items(&[(0, None, &[]), (1, None, &[])]);
        let history = History::new(&[A, X], &list, |entry| match entry {
            0 => vec![],
            _ => vec![op.clone()],
        });
        let cuts = [history.removal(X.0, 0)];
        let named = check_messages(&history, history.all(), &cuts);
        assert_eq!(named != 0, is_reported, "{op:?}");
    }

    // Two logs of X, and one of Y.
    let logs = [X, X_NEW, Y, B];
    let list = [0, 1, 2, 3].map(|log| Item {
        log,
        prev: None,
        deps: 0,
    });
    let with = |settles: Vec<Op>| {
        let history = History::new(&logs, &list, |entry| match entry {
            3 => settles.clone(),
            _ => own_files(entry),
        });
        let cuts = [history.removal(X.0, 0), history.removal(Y.0, 0)];
        let named = check_messages(&history, history.all(), &cuts);
        (named, history.head(0))
    };
    for settled in subsets(0b111) {
        let settles = members(settled).map(|entry| settle(StepNo(entry), u32::MAX));
        assert_eq!(with(settles.collect()).0, 0b111 & !settled);
    }
    let (_, right) = with(vec![]);
    let count = 1;
    assert_eq!(with(vec![Op::Settle { last: right, count }]).0, 0b110);
    let mut wrong = [right; 4];
    wrong[0].entry.seq = 2;
    wrong[1].entry.incarnation = 2;
    wrong[2].entry.device = Y.0;
    wrong[3].hash = Hash32([7; 32]);
    for last in wrong {
        assert_eq!(with(vec![Op::Settle { last, count }]).0, 0b111, "{last:?}");
    }
}

/// What X does to the files in one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Nothing,
    Write,
    Rename,
    Delete,
    Folder,
}

/// The files as the user sees them: place and contents, for all that is shown.
type Files = BTreeMap<NodeId, (Option<(NodeId, String)>, Vec<Manifest>)>;

fn files(state: &State) -> Files {
    let nodes = state.snapshot.nodes.iter().filter(|(_, node)| node.shown);
    nodes
        .map(|(id, node)| {
            let versions = node.versions.iter();
            let contents =
                versions.filter_map(|version| Some(version.file.as_ref()?.manifest.clone()));
            (*id, (node.place.clone(), contents.collect()))
        })
        .collect()
}

/// The log of X, in which something is broken or missing. X writes everything again in a new log.
struct Again {
    /// A:1, the entries of X, and the new entry of X.
    history: History,
    /// The entries of X that act without the others.
    good: Set,
    new: usize,
    /// The lost entries that change files.
    lost: Set,
    here: Set,
    /// What the user of X has on the disk.
    disk: Files,
}

impl Again {
    /// `None` if nothing is broken.
    fn new(changes: &[Change], fates: &[Fate]) -> Option<Self> {
        let first_bad = fates.iter().position(|fate| *fate != Fate::Read)? + 1;
        let new = changes.len() + 1;
        let mut list = items(&[(0, None, &[])]);
        list.extend((1..new).map(|entry| Item {
            log: 1,
            prev: (entry > 1).then(|| entry - 1),
            deps: if entry == 1 { one(0) } else { 0 },
        }));
        // Each `Put` of X names the version before it.
        let writes = |entry: &usize| *entry == 0 || changes[*entry - 1] == Change::Write;
        let current = |entry: usize| {
            let last = (0..entry)
                .rev()
                .find(writes)
                .expect("A:1 has the first version");
            version(StepNo(last), if last == 0 { 1 } else { 0 })
        };
        let folder = |entry: usize| node_id(entry as u8, 2);
        let name = |entry: usize| format!("name {entry}");
        let ops = |entry: usize| {
            if entry == 0 {
                return vec![
                    create(F, ROOT, "f"),
                    put(F, &[], 0),
                    create(G, ROOT, "g"),
                    put(G, &[], 0),
                ];
            }
            match changes[entry - 1] {
                Change::Nothing => vec![],
                Change::Write => vec![put(F, &[current(entry)], entry as u8)],
                Change::Rename => vec![rename(F, ROOT, &name(entry))],
                Change::Delete => vec![delete(G, &[version(StepNo(0), 3)])],
                Change::Folder => vec![create(folder(entry), ROOT, &name(entry))],
            }
        };

        // As if nothing had been broken. This is also what X has on its disk.
        let mut old = History::new(&[A, X], &list, ops);
        let disk = files(&old.state(old.all(), &[]));
        let good = members(old.all()).filter(|entry| *entry < first_bad);
        let good = good.fold(0, |set, entry| set | one(entry));
        let mut here = old.all();
        for (entry, fate) in (1..).zip(fates) {
            here = suffer(&mut old, entry, *fate, here);
        }
        let lost = members(here & old.readable & !good).filter(|entry| old.changes_files(*entry));
        let lost = lost.fold(0, |set, entry| set | one(entry));

        // X knows what it wrote, also in the entries that are broken now.
        let bad = || first_bad..new;
        let mut again = Vec::new();
        let last = |change| bad().rev().find(|entry| changes[*entry - 1] == change);
        for entry in bad().filter(|entry| changes[*entry - 1] == Change::Folder) {
            again.push(create(folder(entry), ROOT, &name(entry)));
        }
        if let Some(entry) = last(Change::Write) {
            let mut base = vec![current(first_bad)];
            base.extend(bad().filter(writes).map(|entry| version(StepNo(entry), 0)));
            again.push(put(F, &base, entry as u8));
        }
        if let Some(entry) = last(Change::Rename) {
            again.push(rename(F, ROOT, &name(entry)));
        }
        if last(Change::Delete).is_some() {
            again.push(delete(G, &[version(StepNo(0), 3)]));
        }
        for (last, count) in old.settle_only(lost, good, here, 0) {
            again.push(settle(StepNo(last), count));
        }

        list.push(Item {
            log: 2,
            prev: None,
            deps: one(0) | if first_bad > 1 { one(first_bad - 1) } else { 0 },
        });
        let mut history = History::new(&[A, X, X_NEW], &list, |entry| {
            if entry == new {
                again.clone()
            } else {
                ops(entry)
            }
        });
        let mut here = history.all();
        for (entry, fate) in (1..).zip(fates) {
            here = suffer(&mut history, entry, *fate, here);
        }
        Some(Self {
            history,
            good,
            new,
            lost,
            here,
            disk,
        })
    }

    /// X:n, the last entry of X that acts without the others.
    fn end(&self) -> Option<usize> {
        members(self.good).last().filter(|entry| *entry > 0)
    }

    /// The log is open, closed at its last good entry, or closed before the first one.
    fn closings(&self) -> [Vec<SmallCut>; 3] {
        let closing = |end| vec![self.history.closing(1, end)];
        [vec![], closing(self.end()), closing(None)]
    }

    /// X was removed. All that has acted is inside.
    fn removal(&self) -> Vec<SmallCut> {
        let ends = self.end().map_or(0, one) | one(self.new);
        vec![self.history.removal(X.0, ends)]
    }

    fn check(&self) {
        let what = |cuts: &[SmallCut]| self.history.describe(self.here, cuts);
        for cuts in self.closings() {
            let messages = check_messages(&self.history, self.here, &cuts);
            assert_eq!(messages, 0, "{}", what(&cuts));
            let state = self.history.state(self.here, &cuts);
            assert_eq!(state.acting, self.good | one(self.new), "{}", what(&cuts));
            assert_eq!(files(&state), self.disk, "{}", what(&cuts));

            // The missing entries arrive after all, and perhaps some of the lost ones act. The new
            // version stays the only one.
            let all = self.history.all();
            let messages = check_messages(&self.history, all, &cuts);
            let state = self.history.state(all, &cuts);
            assert_eq!(files(&state)[&F].1, self.disk[&F].1, "{}", what(&cuts));
            // X could not settle what it did not have. It does so now, in one more entry.
            assert_eq!(messages & self.here, 0, "{}", what(&cuts));
            let asked = self.history.asked_about(state.acting, all, &cuts);
            let settled = self.history.settled(state.acting, all, &cuts);
            let rest = self
                .history
                .settle_only(asked, state.acting, all, settled)
                .into_iter()
                .map(|(last, count)| settle(StepNo(last), count));
            let mut history = self.history.clone();
            let item = Item {
                log: 2,
                prev: Some(self.new),
                deps: 0,
            };
            history.write(item, rest.collect());
            history.build();
            assert_eq!(check_messages(&history, history.all(), &cuts), 0);
        }
        // Somebody removes X. What it has written again stays, but it settles nothing any more.
        let cuts = self.removal();
        let messages = check_messages(&self.history, self.here, &cuts);
        let expected = self.history.ends_of_chains(self.lost, self.here);
        assert_eq!(messages, expected, "{}", what(&cuts));
        let state = self.history.state(self.here, &cuts);
        assert_eq!(files(&state), self.disk, "{}", what(&cuts));
    }

    /// Another device cannot read one of the lost entries, or has not received everything yet.
    fn check_others(&mut self) {
        let mut cuts = self.closings().to_vec();
        cuts.push(self.removal());
        for cuts in &cuts {
            for here in subsets(self.history.all()) {
                check_messages(&self.history, here, cuts);
            }
        }
        for entry in members(self.lost) {
            for content in [Content::Locked, Content::NewerFormat] {
                let read = self.history.set_content(entry, content);
                for cuts in self.closings() {
                    assert_eq!(check_messages(&self.history, self.here, &cuts), 0);
                }
                self.history.set_content(entry, read);
            }
        }
    }
}

fn each_again(entries: usize, changes: &[Change], visit: impl Fn(Again) + Sync) {
    let changes = lists(entries, |_| changes.to_vec());
    let fates = lists(entries, |_| vec![Fate::Read, Fate::Damaged, Fate::Missing]);
    in_parallel(&changes, |changes| {
        for fates in &fates {
            if let Some(again) = Again::new(changes, fates) {
                visit(again);
            }
        }
    });
}

const CHANGES: [Change; 5] = [
    Change::Nothing,
    Change::Write,
    Change::Rename,
    Change::Delete,
    Change::Folder,
];

/// An entry of X is broken, so nobody can use those after it either. X writes all changes again in
/// a new log and settles the entries, without waiting for the end of the old log. Then everybody
/// has what X has on its disk, with one version of each file and without a message.
#[test]
fn author_publishes_again_after_a_broken_entry() {
    each_again(2, &CHANGES, |mut again| {
        again.check();
        again.check_others();
    });
    each_again(3, &CHANGES[..3], |again| again.check());

    // X:1, X:2 is damaged, and X:3 changes the file again.
    let fates = [Fate::Read, Fate::Damaged, Fate::Read];
    let again = Again::new(&[Change::Write; 3], &fates).expect("X:2 is damaged");
    assert_eq!(again.lost, one(3));
    let [_, cuts, _] = again.closings();
    let inputs = again.history.receive(again.here, &cuts);
    let state = again.history.state_of(&inputs);
    assert_eq!(state.snapshot.nodes[&F].versions.len(), 1);
    assert_eq!(state.snapshot.notices, BTreeSet::new());
    for order in permutations(&inputs) {
        assert_eq!(run(&order), state.snapshot);
    }
}

// `Create`

/// Everything that can happen to the places of two folders in three entries: each entry creates or
/// moves one of them, in the root or in the other one.
#[test]
fn create_rules_hold_in_any_order() {
    let menu = [
        create(D, ROOT, "d1"),
        create(D, E, "d2"),
        create(E, ROOT, "e1"),
        create(E, D, "e2"),
        rename(D, E, "d3"),
        rename(E, D, "e3"),
        rename(D, ROOT, "d4"),
    ];
    small(&[A, B, C], 3).each_in_parallel(|items| {
        for choice in 0..menu.len().pow(3) {
            let op = |entry: usize| &menu[choice / menu.len().pow(entry as u32) % menu.len()];
            let history = History::new(&[A, B, C], items, |entry| vec![op(entry).clone()]);
            let state = history.state(history.all(), &[]);
            let what = || {
                format!(
                    "{:?} {}",
                    [op(0), op(1), op(2)],
                    history.describe(history.all(), &[])
                )
            };

            let mut inputs = history.receive(history.all(), &[]);
            inputs.reverse();
            assert_eq!(run(&inputs), state.snapshot, "{}", what());

            let (times, _) = history.times(state.acting);
            let mut order: Vec<usize> = (0..3).collect();
            order.sort_by_key(|entry| {
                (
                    times[entry],
                    history.entries[*entry].at,
                    history.entries[*entry].hash,
                )
            });
            let expected = expected_places(&history, &order);
            let places = [D, E].map(|node| {
                let view = state.snapshot.nodes.get(&node);
                let place = view.and_then(|view| view.place.clone());
                assert_eq!(place.as_ref(), expected.get(&node), "{}", what());
                place
            });
            let parents = places.map(|place| place.map(|(parent, _)| parent));
            assert_ne!(parents, [Some(E), Some(D)], "{}", what());
        }
    });
}

/// The smallest `Create` gives a place, and no other does. A `Move` before it stays. What would put
/// a folder into itself has no effect.
fn expected_places(history: &History, order: &[usize]) -> BTreeMap<NodeId, (NodeId, String)> {
    let mut places: BTreeMap<NodeId, (NodeId, String)> = BTreeMap::new();
    let mut created = BTreeSet::new();
    for (_, op) in order.iter().flat_map(|entry| history.ops(*entry)) {
        let (node, parent, name, counts) = match op {
            Op::Create { node, parent, name } => {
                let is_smallest = created.insert(*node);
                (
                    node,
                    parent,
                    name,
                    is_smallest && !places.contains_key(node),
                )
            }
            Op::Move { node, parent, name } => (node, parent, name, true),
            _ => continue,
        };
        let mut above = Some(*parent);
        while let Some(folder) = above.filter(|folder| folder != node) {
            above = places.get(&folder).map(|(parent, _)| *parent);
        }
        if counts && above.is_none() {
            places.insert(*node, (*parent, name.clone()));
        }
    }
    places
}

/// A folder is there as long as one `Create` is left that no `Delete` names.
#[test]
fn every_create_keeps_the_folder() {
    small(&[A, B, C], 3).each_in_parallel(|items| {
        // The first two entries create the folder, the third one names some of them.
        for named in 0..4 {
            let base: Vec<VersionId> = members(named)
                .map(|entry| version(StepNo(entry), 0))
                .collect();
            let history = History::new(&[A, B, C], items, |entry| match entry {
                2 => vec![delete(D, &base)],
                _ => vec![create(D, ROOT, ["first", "second"][entry])],
            });
            for here in subsets(history.all()) {
                let state = history.state(here, &[]);
                check_what_acts(&history, here, &[], &state);
                let created = state.acting & 0b11;
                let deleted = if has(state.acting, 2) { named } else { 0 };
                let is_shown = state
                    .snapshot
                    .nodes
                    .get(&D)
                    .is_some_and(|folder| folder.shown);
                assert_eq!(
                    is_shown,
                    created & !deleted != 0,
                    "{}",
                    history.describe(here, &[])
                );
            }
        }
    });
}

/// The scenario `foreign_create_changes_only_the_place`, for a file and for a folder. A smaller
/// `Create` arrives last.
#[test]
fn smaller_create_changes_only_the_place() {
    for node in [F, D] {
        let mut story = Story::default();
        let b1 = story.write(B, None, &[], vec![]);
        let mut ops = vec![create(node, ROOT, "old")];
        if node == F {
            ops.push(put(F, &[], 1));
        }
        let made = ops.len() as u16 - 1;
        let b2 = story.write(B, Some(b1), &[], ops);
        let pin = Op::Pin {
            node,
            version: version(b2, made),
        };
        story.write(B, Some(b2), &[], vec![pin]);
        let before = state_of(&story);
        let smaller = story.write(X, None, &[], vec![create(node, ROOT, "new")]);
        let after = state_of(&story);

        assert_eq!(before.pins[&node].len(), 1);
        assert_eq!(after.pins, before.pins);
        assert_eq!(after.notices, BTreeSet::new());
        let [before, after] = [before, after].map(|state| state.nodes[&node].clone());
        assert_eq!(before.place, Some((ROOT, "old".to_owned())));
        assert_eq!(after.place, Some((ROOT, "new".to_owned())));
        let mut versions = after.versions;
        // For a folder, each `Create` is a version.
        versions.retain(|version| version.id.entry != hash(&story, smaller));
        assert_eq!(versions, before.versions);
        assert!(after.shown);
    }
}

/// D is created in E, and E in D. The smaller one of the two gets its place, the other one gets
/// none, although another `Create` offers one. This does not depend on who creates what.
#[test]
fn second_create_gives_no_place() {
    let logs = [A, B, C];
    for [one, two, three] in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let mut story = Story::default();
        let first = story.write(logs[one], None, &[], vec![create(E, D, "e")]);
        let second = story.write(logs[two], None, &[first], vec![create(D, E, "d")]);
        story.write(logs[three], None, &[second], vec![create(D, ROOT, "other")]);
        let state = state_of(&story);
        assert_eq!(state.nodes[&E].place, Some((D, "e".to_owned())));
        assert_eq!(state.nodes[&D].place, None);
        assert!(state.nodes[&D].shown);
        assert_eq!(state.notices, BTreeSet::from([Notice::NoParent(D)]));
    }
}

// `Ack`

/// An `Ack` in the place of an empty entry changes only the hashes. They are not compared, so there
/// are no forks here: between two branches, the hash decides.
#[test]
fn ack_changes_nothing_in_the_tree() {
    let compared = AtomicU64::new(0);
    for logs in LOGS {
        small(logs, 3).each_in_parallel(|items| {
            for quiet in 0..items.len() {
                let with = |op: Option<Op>| {
                    History::new(logs, items, |entry| {
                        if entry == quiet {
                            op.iter().cloned().collect()
                        } else {
                            edits(items, entry, DELETIONS)
                        }
                    })
                };
                let empty = with(None);
                if empty.has_fork() {
                    continue;
                }
                let ack = with(Some(Op::Ack {
                    group: Hash32([1; 32]),
                }));
                let cuts = [empty.clone(), ack.clone()].map(|history| {
                    let mut lists = vec![vec![]];
                    lists.extend(single_cuts(&history).into_iter().map(|cut| vec![cut]));
                    lists
                });
                for (cuts_empty, cuts_ack) in cuts[0].iter().zip(&cuts[1]) {
                    for here in subsets(empty.all()) {
                        compared.fetch_add(1, Ordering::Relaxed);
                        assert_eq!(
                            file(&empty, &empty.state(here, cuts_empty)),
                            file(&ack, &ack.state(here, cuts_ack)),
                            "{}",
                            empty.describe(here, cuts_empty)
                        );
                    }
                }
            }
        });
    }
    assert!(compared.into_inner() > 1000);
}

/// The file f without the hashes: its place, whether it is shown, and its versions by the number of
/// the entry.
type FileView = (Option<(NodeId, String)>, bool, Vec<(usize, u64)>);

fn file(history: &History, state: &State) -> Option<FileView> {
    let node = state.snapshot.nodes.get(&F)?;
    let versions = node.versions.iter();
    let versions = versions.map(|v| (history.find(v.id.entry), v.order.time));
    Some((node.place.clone(), node.shown, versions.collect()))
}

/// An entry confirms only what its author had seen, as far as it has arrived. A replacement is not
/// a part of this.
#[test]
fn ack_covers_only_what_its_author_saw() {
    small(&[X, B], 4).each_in_parallel(|items| {
        let history = History::new(&[X, B], items, own_files);
        check_covered(&history, &history.all_closed());
        check_covered(&history, &[]);
    });
    for logs in LOGS {
        small(logs, 3).each_in_parallel(|items| {
            let history = History::new(logs, items, own_files);
            for cut in single_cuts(&history) {
                check_covered(&history, &[cut]);
            }
        });
    }

    // X:1a, X:2a, B:1 names X:2a, X:1b. X:1a and X:2a are missing. B:1 is later than X:1b, because
    // this takes the place of X:2a. But B has never seen X:1b.
    let list = items(&[
        (0, None, &[]),
        (0, Some(0), &[]),
        (1, None, &[1]),
        (0, None, &[]),
    ]);
    let history = History::new(&[X, B], &list, own_files);
    let cuts = history.all_closed();
    let inputs = history.receive(one(2) | one(3), &cuts);
    assert_eq!(history.state_of(&inputs).time(2), 2);
    let confirmed = covered(&inputs, history.entries[2].hash);
    assert_eq!(confirmed, BTreeSet::from([history.entries[2].hash]));
}

fn check_covered(history: &History, cuts: &[SmallCut]) {
    for here in subsets(history.all()) {
        let inputs = history.receive(here, cuts);
        let state = history.state_of(&inputs);
        check_what_acts(history, here, cuts, &state);
        for entry in members(history.all()) {
            let confirmed = covered(&inputs, history.entries[entry].hash);
            let confirmed = confirmed
                .iter()
                .fold(0, |set, hash| set | one(history.find(*hash)));
            let own = history.branch(entry);
            let named = members(own).fold(0, |set, entry| set | history.items[entry].deps);
            let expected = if has(state.acting, entry) {
                own | history.branches(named & history.accepted(here))
            } else {
                0
            };
            assert_eq!(
                confirmed,
                expected,
                "#{entry} {}",
                history.describe(here, cuts)
            );
            assert_eq!(confirmed & !saw(&history.items, entry), 0);
        }
    }
}

/// After any raid, each device writes one more ordinary entry. It confirms everything that the
/// device has ever applied, also what it had to vouch for.
#[test]
fn ack_covers_everything_its_author_applied() {
    for (world, _) in RAIDS.iter() {
        let mut world = world.clone();
        for device in 0..world.devices.len() {
            let entry = world.publish(device);
            let confirmed = covered(
                &world.devices[device].got,
                world.history.entries[entry].hash,
            );
            let confirmed = confirmed
                .iter()
                .fold(0, |set, hash| set | one(world.history.find(*hash)));
            assert_eq!(
                world.devices[device].applied & !confirmed,
                0,
                "{}",
                world.describe()
            );
        }
    }
}

/// C:1 names B:1, and B:1 names A:1. C has not said that it has A:1.
#[test]
fn foreign_deps_do_not_extend_ack() {
    let list = items(&[(0, None, &[]), (1, None, &[0]), (2, None, &[1])]);
    let history = History::new(&[A, B, C], &list, |_| {
        vec![Op::Ack {
            group: Hash32([1; 32]),
        }]
    });
    let inputs = history.receive(history.all(), &[]);
    assert_eq!(history.state_of(&inputs).acting, history.all());
    let [_, b1, c1] = [0, 1, 2].map(|entry| history.entries[entry].hash);
    assert_eq!(covered(&inputs, c1), BTreeSet::from([b1, c1]));
}

// Long histories

/// Numbers that look random and are the same in every run.
struct Random(u64);

impl Random {
    /// SplitMix64.
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn one_of(&mut self, set: Set) -> Option<usize> {
        let count = set.count_ones() as usize;
        (count > 0).then(|| {
            members(set)
                .nth(self.below(count))
                .expect("the set has so many")
        })
    }
}

/// The logs of two stolen devices, those of three honest ones, and logs for restored devices.
const LONG: &[LogId] = &[X, X_NEW, Y, A, B, C, (B.0, 2), (C.0, 2)];

/// How often something happened in the long histories. It shows that they are not empty.
#[derive(Default)]
struct Seen {
    vouched: AtomicU64,
    brought_in: AtomicU64,
    through_a_thief: AtomicU64,
    circles: AtomicU64,
    /// Devices for which a `Settle` has ended a message.
    settled: AtomicU64,
}

/// Two stolen devices write on any branch and name anything. A, B and C write, receive entries and
/// removals in any order, and B or C is restored from a copy. A removes X and Y, perhaps C too, and
/// a bad administrator removes anybody but A and closes logs. Everybody settles anything. Then all
/// of this is checked at once.
#[test]
fn long_histories() {
    let seen = each_long_history(0..1000);
    assert!(seen.vouched.into_inner() > 100);
    assert!(seen.brought_in.into_inner() > 100);
    assert!(seen.through_a_thief.into_inner() > 10);
    assert!(seen.settled.into_inner() > 100);
}

fn each_long_history(seeds: std::ops::Range<u64>) -> Seen {
    let seen = Seen::default();
    std::thread::scope(|scope| {
        for thread in 0..THREADS {
            let seeds = seeds.clone().filter(move |seed| seed % THREADS == thread);
            scope.spawn(|| seeds.for_each(|seed| play_long_history(seed, &seen)));
        }
    });
    seen
}

fn play_long_history(seed: u64, seen: &Seen) {
    let mut random = Random(seed);
    // On its own, so that the histories are the same as without any `Settle`.
    let mut random_settle = Random(!seed);
    let mut world = World::new(LONG, &[], &[3, 4, 5]);
    let steps = 15 + random.below(15);
    let mut restored = [false; 3];
    world.cuts_first = random.below(2) == 0;
    for _ in 0..steps {
        let count = world.history.items.len();
        let device = random.below(3);
        let last = random_settle.one_of(world.history.all());
        let last = last.filter(|_| random_settle.below(3) == 0);
        world.settle = last.map(|last| settle(StepNo(last), 1 + random_settle.below(4) as u32));
        match random.below(12) {
            // The thief.
            0..=2 if count < 20 => {
                let log = random.below(3);
                let own = world.history.of_log(log);
                let prev = random.one_of(own).filter(|_| random.below(4) != 0);
                let mut deps = 0;
                for _ in 0..random.below(3) {
                    let other = world.history.all() & !own;
                    deps |= random.one_of(other).map_or(0, one);
                }
                let mut ops = own_files(count);
                ops.extend(world.settle.take());
                let entry = world.history.write(Item { log, prev, deps }, ops);
                world.history.build();
                if random.below(8) == 0 {
                    let unreadable = [Content::Damaged, Content::NewerFormat, Content::Locked];
                    let content = unreadable[random.below(3)].clone();
                    world.history.set_content(entry, content);
                }
            }
            3..=6 => {
                let missing = world.history.all() & !world.devices[device].here;
                // What honest devices write can be missing too.
                if let Some(entry) = random.one_of(missing) {
                    world.give(device, one(entry));
                }
            }
            // A removed device goes on until it learns of it.
            7 if count < 20 => {
                let Device { log, cuts, .. } = &world.devices[device];
                if !world.history.is_removed(*log, cuts) {
                    world.publish(device);
                }
            }
            8 if !world.cuts.is_empty() => {
                let cut = world.cuts[random.below(world.cuts.len())].clone();
                world.give_cut(device, &cut);
            }
            9 => {
                let stolen = [X.0, Y.0, C.0][random.below(3)];
                if stolen != C.0 || random.below(3) == 0 {
                    world.remove(0, stolen);
                }
            }
            10 if world.cuts.len() < 5 => {
                let cut = if random.below(3) == 0 {
                    let log = random.below(6);
                    let end = random.one_of(world.history.of_log(log));
                    world
                        .history
                        .closing(log, end.filter(|_| random.below(3) != 0))
                } else {
                    let device = [X.0, X.0, Y.0, Y.0, B.0, C.0][random.below(6)];
                    let of_device = world.history.of_device(device);
                    let ends = random.one_of(of_device).map_or(0, one)
                        | random.one_of(of_device).map_or(0, one);
                    world
                        .history
                        .removal(device, world.history.last_of_branches(ends))
                };
                if world.cuts.iter().all(|other| other.input != cut.input) {
                    world.cuts.push(cut);
                }
            }
            11 if device > 0 && !restored[device] => {
                restored[device] = true;
                let deliveries = random.below(world.devices[device].got.len() + 1);
                world.restore(device, deliveries, device + 5);
                world.vouch(device);
            }
            _ => {}
        }
    }
    for stolen in [X.0, Y.0] {
        world.remove(0, stolen);
    }
    world.hidden =
        random.next() as Set & (0..3).fold(0, |set, log| set | world.history.of_log(log));
    world.exchange();

    world.check_nothing_applied_is_lost();
    world.check_vouching_has_ended();
    let unaware = world.applied(|honest| honest.applied_unaware);
    for device in world.honest() {
        let what = || format!("seed {seed} {}", world.describe());
        let Device {
            here,
            got,
            cuts,
            is_unsettled,
            ..
        } = &world.devices[device];
        assert!(!is_unsettled, "{}", what());
        let brought_in = world.brought_in(device);
        assert_eq!(world.imposed(device), 0, "{}", what());
        seen.through_a_thief
            .fetch_add(u64::from(brought_in & !unaware != 0), Ordering::Relaxed);
        seen.brought_in
            .fetch_add(u64::from(brought_in != 0), Ordering::Relaxed);
        seen.vouched
            .fetch_add(world.devices[device].vouched as u64, Ordering::Relaxed);
        let state = world.history.state_of(got);
        check_messages(&world.history, *here, cuts);
        let lost = world.history.lost(state.acting, *here, cuts);
        let settled = world.history.settled(state.acting, *here, cuts);
        seen.settled
            .fetch_add(u64::from(lost & settled != 0), Ordering::Relaxed);
        for log in [X, X_NEW, Y] {
            assert!(!state.waits_for(log), "{}", what());
        }
        let (times, reached) = world.history.times(state.acting);
        let has_circle = reached.iter().any(|(entry, reached)| has(*reached, *entry));
        seen.circles
            .fetch_add(u64::from(has_circle), Ordering::Relaxed);
        for (entry, time) in times {
            assert_eq!(state.time(entry), time, "#{entry} {}", what());
        }
    }
}

// Larger sizes

/// All histories with 3 logs and 4 entries and every pair of cuts.
#[test]
#[ignore = "takes minutes"]
fn large_histories_with_two_cuts() {
    for logs in LOGS {
        check_histories(small(logs, 4), 2);
    }
}

/// All histories with 3 logs and 5 entries and every cut.
#[test]
#[ignore = "takes minutes"]
fn large_histories_with_one_cut() {
    for logs in LOGS {
        check_histories(small(logs, 5), 1);
    }
}

/// All histories with 3 logs and 6 entries and every cut. Only here, each log has one first entry,
/// but it can fork after that.
#[test]
#[ignore = "takes minutes"]
fn large_histories_with_six_entries() {
    for logs in LOGS {
        let roots = false;
        let space = Space {
            roots,
            ..small(logs, 6)
        };
        check_histories(space, 1);
    }
}

fn check_histories(space: Space, most: usize) {
    let shapes = AtomicU64::new(0);
    let lists = AtomicU64::new(0);
    let start = RUNS.load(Ordering::Relaxed);
    space.each_in_parallel(|items| {
        shapes.fetch_add(1, Ordering::Relaxed);
        let history = History::new(space.logs, items, own_files);
        for cuts in cut_lists(&history, most) {
            lists.fetch_add(1, Ordering::Relaxed);
            let table = Table::new(&history, &cuts);
            check_times(&table);
            check_arrivals(&table);
        }
    });
    let runs = RUNS.load(Ordering::Relaxed) - start;
    println!("{shapes:?} histories with repetitions, {lists:?} with cuts, {runs} states");
}

/// A `Delete` that was allowed by its number alone loses its effect when the end that the removal
/// names arrives. This is rare, and smaller histories do not show it.
#[test]
#[ignore = "takes long in a debug build"]
fn large_deletions_by_number() {
    let lost_effect = AtomicU64::new(0);
    small(&[X, B], 5).each_in_parallel(|items| {
        let history = History::new(&[X, B], items, |entry| edits(items, entry, DELETIONS));
        for removal in history.removals(X.0) {
            let cuts = [removal];
            let table = Table::new(&history, &cuts);
            table.check_what_acts();
            lost_effect.fetch_add(check_arrivals(&table), Ordering::Relaxed);
        }
    });
    println!("{lost_effect:?} lost their effect, {RUNS:?} states");
    assert!(lost_effect.into_inner() > 0);
}

/// All losses of 3 entries, and those of 4 entries without a fork.
#[test]
#[ignore = "takes minutes"]
fn large_losses() {
    for (entries, forks) in [(3, true), (4, false)] {
        println!("{entries} entries: {:?}", check_losses(entries, forks));
    }
    println!("{RUNS:?} states");
}

/// X writes everything again after a loss, and other devices have received any part of it.
#[test]
#[ignore = "takes minutes"]
fn large_losses_of_the_author() {
    for (entries, changes) in [(3, &CHANGES[..]), (4, &CHANGES[..3])] {
        let count = AtomicU64::new(0);
        each_again(entries, changes, |mut again| {
            count.fetch_add(1, Ordering::Relaxed);
            again.check();
            again.check_others();
        });
        println!("{entries} entries: {count:?} histories");
    }
    println!("{RUNS:?} states");
}

/// Every log is closed. So all sets of 6 entries that have arrived act, and all circles are here.
#[test]
#[ignore = "takes minutes"]
fn large_circles() {
    let shapes = AtomicU64::new(0);
    small(&[X, B, C], 6).each_in_parallel(|items| {
        shapes.fetch_add(1, Ordering::Relaxed);
        let history = History::new(&[X, B, C], items, own_files);
        check_times(&Table::new(&history, &history.all_closed()));
    });
    println!("{shapes:?} histories with repetitions, {RUNS:?} states");
}

#[test]
#[ignore = "takes minutes"]
fn large_raids() {
    for (entries, devices) in [(3, 2), (2, 3), (3, 3)] {
        let count = AtomicU64::new(0);
        each_raid(entries, devices, |world, _| {
            count.fetch_add(1, Ordering::Relaxed);
            world.check_one_thief();
            world.check_nothing_applied_is_lost();
            world.check_vouching_has_ended();
            for device in 0..devices {
                let Device {
                    vouched,
                    is_unsettled,
                    got,
                    ..
                } = &world.devices[device];
                assert!(!is_unsettled && *vouched <= world.cuts.len());
                assert!(
                    !world.history.state_of(got).is_waiting(),
                    "{}",
                    world.describe()
                );
            }
        });
        println!("{entries} entries, {devices} devices: {count:?} raids");
    }
}

#[test]
#[ignore = "takes minutes"]
fn large_double_raids() {
    const LOGS: &[LogId] = &[X, Y, A, B];
    let count = AtomicU64::new(0);
    each_double_raid(LOGS, 3, |world| {
        count.fetch_add(1, Ordering::Relaxed);
        world.check_nothing_is_imposed();
        world.check_nothing_applied_is_lost();
        world.check_vouching_has_ended();
    });
    println!("{count:?} raids");
}

#[test]
#[ignore = "takes minutes"]
fn large_number_of_long_histories() {
    let Seen {
        vouched,
        brought_in,
        through_a_thief,
        circles,
        settled,
    } = each_long_history(0..1_000_000);
    println!(
        "{vouched:?} vouched, {brought_in:?} with entries after a removal, {through_a_thief:?} of \
         them through a second stolen device, {circles:?} circles, {settled:?} with settled losses"
    );
}
