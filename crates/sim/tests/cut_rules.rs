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

use hikae_sim::reference::{covered, rejected, run, to_vouch, to_vouch_after};
use hikae_sim::story::{StepNo, Story, settle, version};
use model::input::{Content, Cut, End, Entry, Input, LogId};
use model::snapshot::{LogEnd, NodeView, Notice, OpId, Snapshot, Stop};
use wire::{
    ChunkRef, DeviceId, EntryRef, EpochId, Hash32, LogHead, Manifest, Mtime, NodeId, NodeKind, Op,
    VersionId,
};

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

/// For each entry, all that any number of links lead to.
fn follow(links: &[Set]) -> Vec<Set> {
    let mut reached = links.to_vec();
    for middle in 0..links.len() {
        let further = reached[middle];
        for reached in reached.iter_mut().filter(|reached| has(**reached, middle)) {
            *reached |= further;
        }
    }
    reached
}

fn reached(real: &[Set], replaced: &[Set]) -> Vec<Set> {
    let links = real.iter().zip(replaced);
    let links: Vec<Set> = links.map(|(real, replaced)| real | replaced).collect();
    follow(&links)
}

/// There is an entry from which links lead back to it.
fn has_circle(reached: &[Set]) -> bool {
    (0..)
        .zip(reached)
        .any(|(entry, reached)| has(*reached, entry))
}

/// All histories of one size.
#[derive(Clone, Copy)]
struct Space {
    logs: &'static [LogId],
    entries: usize,
    /// A log can have several first entries.
    roots: bool,
    /// Also the histories that differ only in the order of two independent entries.
    every_order: bool,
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
                if is_independent && item < *last && !self.every_order {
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

    /// The entry and those before it, as far as a device with these entries can follow the hashes. It
    /// knows the hash before a missing entry only if the next one is here.
    fn known_branch(&self, entry: usize, here: Set) -> Set {
        let mut known = one(entry);
        let mut last = entry;
        while let Some(prev) = self.items[last].prev.filter(|_| has(here, last)) {
            known |= one(prev);
            last = prev;
        }
        known
    }

    /// The entries that somebody vouches for already, whether they can act or not, or are here at
    /// all: an entry of a device that was not removed names them, or one after them. This entry and
    /// all before it are here and can be read.
    fn named_by_vouchers(&self, here: Set, cuts: &[SmallCut]) -> Set {
        let vouchers = members(self.accepted(here)).filter(|entry| {
            !self.is_removed(self.items[*entry].log, cuts)
                && self.branch(*entry) & !self.readable == 0
        });
        let named = vouchers.flat_map(|entry| members(self.items[entry].deps));
        named.fold(0, |set, entry| set | self.known_branch(entry, here))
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
    /// back along the branch. This can be 0. It does not matter what is in them, but a missing one
    /// ends the branch.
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

    /// The names that the entry has in its `Settle` operations.
    fn settle_names(&self, entry: usize) -> impl Iterator<Item = LogHead> {
        self.ops(entry).filter_map(|(_, op)| match op {
            Op::Settle { last, .. } => Some(*last),
            _ => None,
        })
    }

    /// The entry with exactly this log, number and hash. A made-up name has none.
    fn named(&self, head: LogHead) -> Option<usize> {
        (0..self.entries.len()).find(|entry| self.head(*entry) == head)
    }

    /// Like `deps`, for the names in `Settle`. Made-up ones are left out.
    fn named_by_settle(&self, entry: usize) -> Set {
        let named = self.settle_names(entry).filter_map(|head| self.named(head));
        named.fold(0, |set, named| set | one(named))
    }

    /// Like [`saw`], but the author had also seen what it settles.
    fn saw(&self, entry: usize) -> Set {
        let own = self.branch(entry);
        let named = members(own).fold(0, |set, entry| set | self.named_by_settle(entry));
        saw(&self.items, entry) | self.branches(named)
    }

    /// The real links of each of these entries: to the one before it, and to those of them that it
    /// names in `deps` or in a `Settle`.
    fn real_links(&self, acting: Set) -> Vec<Set> {
        let links = |(entry, item): (usize, &Item)| {
            if !has(acting, entry) {
                return 0;
            }
            let named = item.deps | self.named_by_settle(entry);
            item.prev.map_or(0, one) | named & acting
        };
        self.items.iter().enumerate().map(links).collect()
    }

    /// The replacements for the names of each acting entry, as far as the names count for this.
    ///
    /// A name in `deps` and one in `Settle` are the same. If an acting entry has exactly this name,
    /// it needs no replacement. If not, all acting entries of the log with smaller numbers replace
    /// it, except the entry itself and those that come after it by real links alone.
    fn replacements(&self, acting: Set, counts: impl Fn(usize, LogHead) -> bool) -> Vec<Set> {
        let after = follow(&self.real_links(acting));
        let mut replacements = vec![0; self.items.len()];
        for entry in members(acting) {
            let deps = members(self.items[entry].deps).map(|named| self.head(named));
            for name in deps.chain(self.settle_names(entry)) {
                let acts = self.named(name).is_some_and(|named| has(acting, named));
                if acts || !counts(entry, name) {
                    continue;
                }
                for other in members(acting) {
                    let at = self.entries[other].at;
                    let is_smaller = at.log() == name.entry.log() && at.seq < name.entry.seq;
                    if is_smaller && other != entry && !has(after[other], entry) {
                        replacements[entry] |= one(other);
                    }
                }
            }
        }
        replacements
    }

    /// The logical time of each acting entry. And for each entry, all that these links lead to,
    /// before those in a circle are left out. So this shows the circles.
    fn times(&self, acting: Set) -> (BTreeMap<usize, u64>, Vec<Set>) {
        let real = self.real_links(acting);
        let replaced = self.replacements(acting, |_, _| true);
        let reached = reached(&real, &replaced);
        let mut times = BTreeMap::new();
        while times.len() < acting.count_ones() as usize {
            for entry in members(acting) {
                let kept = members(replaced[entry]).filter(|other| !has(reached[*other], entry));
                let links = members(real[entry]).chain(kept);
                let known: Option<Vec<u64>> = links.map(|link| times.get(&link).copied()).collect();
                if let Some(known) = known {
                    times.insert(entry, 1 + known.into_iter().max().unwrap_or(0));
                }
            }
        }
        (times, reached)
    }

    /// What each entry does, in short. A version is the number of its entry and its operation.
    fn describe_ops(&self) -> String {
        let node = |id: &NodeId| format!("{:x}", id.0[0]);
        let names = |ids: &[VersionId]| {
            let ids = ids.iter().map(|id| match id {
                VersionId::OtherEntry { hash, op } => format!("#{}.{op}", self.find(*hash)),
                VersionId::SameEntry { op } => format!("same.{op}"),
            });
            ids.collect::<Vec<_>>().join(", ")
        };
        let mut text = String::new();
        for (entry, op) in (0..self.items.len()).flat_map(|entry| self.ops(entry)) {
            let op = match op {
                Op::Create {
                    node: id,
                    parent,
                    name,
                } => format!("Create {} in {} as {name}", node(id), node(parent)),
                Op::Move {
                    node: id,
                    parent,
                    name,
                } => format!("Move {} to {} as {name}", node(id), node(parent)),
                Op::Put { node: id, base, .. } => format!("Put {} [{}]", node(id), names(base)),
                Op::Delete { node: id, base } => format!("Delete {} [{}]", node(id), names(base)),
                Op::Pin { node: id, version } => {
                    format!("Pin {} [{}]", node(id), names(&[*version]))
                }
                Op::Unpin { node: id, pins } => format!("Unpin {} [{}]", node(id), names(pins)),
                _ => continue,
            };
            text += &format!("#{entry}: {op}\n");
        }
        text
    }

    /// What this operation has written.
    fn written(&self, id: OpId) -> Manifest {
        let (_, op) = self
            .ops(self.find(id.entry))
            .nth(id.op.into())
            .expect("the version is there");
        match op {
            Op::Put { manifest, .. } => manifest.clone(),
            _ => panic!("not a version of a file: {op:?}"),
        }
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
            let settled = self.ops(entry).filter_map(|(_, op)| match op {
                Op::Settle { last, count } => Some((*last, *count)),
                _ => None,
            });
            let settled = settled.map(|(last, count)| {
                let last = self.named(last).map_or_else(
                    || {
                        let at = last.entry;
                        let device = at.device.0[0];
                        format!("made-up {device:x}/{}:{}", at.incarnation, at.seq)
                    },
                    name,
                );
                format!(", settles {count} up to {last}")
            });
            text += &format!(
                "{} after {prev}, names [{}]{}{missing}{unreadable}\n",
                name(entry),
                names(item.deps),
                settled.collect::<String>(),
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
        every_order: false,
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
/// The only exception is a circle, see [`check_order`] and [`circle_can_hide_who_was_later`].
/// Without a fork and without made-up names, there are no circles at all.
#[test]
fn later_entry_has_a_later_time() {
    let turned = Turned::default();
    small(&[X, B], 5).each_in_parallel(|items| {
        let history = History::new(&[X, B], items, own_files);
        check_times(&Table::new(&history, &history.all_closed()), &turned);
    });
    small(&[X, B, C], 4).each_in_parallel(|items| {
        let history = History::new(&[X, B, C], items, own_files);
        check_times(&Table::new(&history, &history.all_closed()), &turned);
    });

    for list in [
        two_renames_after_a_missing_entry(),
        circle_with_one_replacement(),
    ] {
        let history = History::new(&[C, X, B], &list, own_files);
        check_times(&Table::new(&history, &history.all_closed()), &turned);
    }
}

/// The same with a `Settle` in one of the entries, which names anything. Its log does not have to
/// be closed, and nothing waits for the named entry. The name vouches for nothing, and an `Ack`
/// does not confirm the entry.
#[test]
fn settle_makes_an_entry_later() {
    let turned = Turned::default();
    each_settle(&[X, B, C], 3, 1, |history| {
        for cuts in few_cuts(history) {
            check_times(&Table::new(history, &cuts), &turned);
        }
    });
    each_settle(&[X, B], 3, 1, |history| {
        check_covered(history, &history.all_closed());
        check_covered(history, &[]);
    });
    assert!(turned.without_fork.into_inner() > 0);

    // Y:1 settles a made-up entry of C, then come Y:2, X:1 after Y:1, X:2 and X:3. C:1 names Y:2
    // and X:3. As C:1 comes after Y:1, it does not replace the made-up entry. Otherwise there
    // would be a circle without X:3, and C:1 would not be later than X:2.
    let list = items(&[
        (0, None, &[]),
        (0, Some(0), &[]),
        (1, None, &[0]),
        (1, Some(2), &[]),
        (1, Some(3), &[]),
        (2, None, &[1, 4]),
    ]);
    let history = History::new(&[Y, X, C], &list, |entry| {
        let mut ops = own_files(entry);
        ops.extend((entry == 0).then(|| settle_made_up(C, 9, 1)));
        ops
    });
    let cuts = history.all_closed();
    let turned = Turned::default();
    check_times(&Table::new(&history, &cuts), &turned);
    let state = history.state(history.all() & !one(4), &cuts);
    assert_eq!(
        [0, 1, 2, 3, 5].map(|entry| state.time(entry)),
        [1, 2, 2, 3, 4]
    );
}

/// No cut, all logs closed before their first entries, and a removal of X that takes nothing away.
fn few_cuts(history: &History) -> [Vec<SmallCut>; 3] {
    let ends = history.last_of_branches(history.of_device(X.0));
    [
        vec![],
        history.all_closed(),
        vec![history.removal(X.0, ends)],
    ]
}

/// How often an entry was not later than one that its author had seen.
#[derive(Debug, Default)]
struct Turned {
    with_fork: AtomicU64,
    without_fork: AtomicU64,
}

/// Calls `visit` for every history of this size with this many `Settle`s in its entries.
///
/// Each names any earlier entry, of its own log too, or a made-up one of any log. The number of a
/// made-up one is up to the first that is not used, and the hash belongs to no entry.
fn each_settle(
    logs: &'static [LogId],
    entries: usize,
    settles: usize,
    visit: impl Fn(&History) + Sync,
) {
    let space = Space {
        every_order: true,
        ..small(logs, entries)
    };
    space.each_in_parallel(|items| {
        let number = |entry: usize| branch(items, entry).count_ones() as u64;
        let mut names: Vec<(usize, Op)> = Vec::new();
        for by in 0..items.len() {
            names.extend((0..by).map(|named| (by, settle(StepNo(named), 1))));
            for (log, id) in logs.iter().enumerate() {
                let of_log = (0..items.len()).filter(|entry| items[*entry].log == log);
                // Nothing can replace number 1.
                let numbers = 2..=of_log.map(number).max().unwrap_or(0) + 1;
                names.extend(numbers.map(|seq| (by, settle_made_up(*id, seq, 1))));
            }
        }
        for chosen in lists_of(&names, settles) {
            let history = History::new(logs, items, |entry| {
                let mut ops = own_files(entry);
                let of_entry = chosen.iter().filter(|(by, _)| *by == entry);
                ops.extend(of_entry.map(|(_, settle)| settle.clone()));
                ops
            });
            visit(&history);
        }
    });
}

/// All ways to take this many different ones.
fn lists_of<T: Clone>(all: &[T], count: usize) -> Vec<Vec<T>> {
    if count == 0 {
        return vec![vec![]];
    }
    let mut lists = Vec::new();
    for (number, first) in all.iter().enumerate() {
        for mut list in lists_of(&all[number + 1..], count - 1) {
            list.push(first.clone());
            lists.push(list);
        }
    }
    lists
}

/// A `Settle` for an entry that nobody has written.
fn settle_made_up((device, incarnation): LogId, seq: u64, count: u32) -> Op {
    let entry = EntryRef {
        device,
        incarnation,
        seq,
    };
    let hash = Hash32([7; 32]);
    Op::Settle {
        last: LogHead { entry, hash },
        count,
    }
}

fn check_times(table: &Table, turned: &Turned) {
    let history = table.history;
    table.check_what_acts();
    for (here, state) in table.each() {
        let what = || table.describe(here);
        let times = check_order(history, state, turned, &what);
        for (entry, time) in times {
            assert_eq!(state.time(entry), time, "#{entry} {}", what());
        }
    }
}

/// An acting entry is later than every acting one that its author had seen, also if a `Settle`
/// tells so.
///
/// There is one exception. None of the entries acts through whose names the author had seen it, and
/// all entries that have these names are in a circle: links and replacements lead there from the
/// seen entry. Without a fork, every circle needs a replacement for a made-up name, and it belongs
/// to an entry that does not come after the entry with this number by real links.
///
/// Returns the times. They come from the rule, not from the reference.
fn check_order(
    history: &History,
    state: &State,
    turned: &Turned,
    what: &dyn Fn() -> String,
) -> BTreeMap<usize, u64> {
    let (times, reached) = history.times(state.acting);
    let has_fork = history.has_fork();
    if !has_fork && has_circle(&reached) {
        let before = follow(&history.real_links(history.all()));
        let replaced = history.replacements(state.acting, |entry, name| {
            members(before[entry]).any(|other| history.entries[other].at == name.entry)
        });
        let real = history.real_links(state.acting);
        assert!(!has_circle(&self::reached(&real, &replaced)), "{}", what());
    }
    for entry in members(state.acting) {
        let branch = history.branch(entry);
        for seen in members(history.saw(entry) & state.acting & !one(entry)) {
            if times[&entry] > times[&seen] {
                continue;
            }
            let counter = if has_fork {
                &turned.with_fork
            } else {
                &turned.without_fork
            };
            counter.fetch_add(1, Ordering::Relaxed);
            let what = || format!("#{entry} is not later than #{seen} {}", what());
            assert!(!has(branch, seen), "{}", what());
            for by in members(branch) {
                let named = history.items[by].deps | history.named_by_settle(by);
                for named in members(named).filter(|named| has(history.branch(*named), seen)) {
                    assert!(!has(state.acting, named), "{}", what());
                    assert!(has(reached[seen], by), "{}", what());
                }
            }
        }
    }
    times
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

/// Names of missing entries can lead from one branch of a fork to the other and back, and made-up
/// names from one log to another. The times are still found, and the order of arrival does not
/// matter.
#[test]
fn time_has_no_loops() {
    let circles = AtomicU64::new(0);
    let turned = Turned::default();
    small(&[X, B], 5).each_in_parallel(|items| {
        check_circles(&History::new(&[X, B], items, own_files), &circles, &turned);
    });
    assert!(circles.load(Ordering::Relaxed) > 0);
    each_settle(&[X, B], 4, 1, |history| {
        check_circles(history, &circles, &turned)
    });
    assert!(circles.into_inner() > 100);
    assert!(turned.with_fork.into_inner() > 0);
    assert!(turned.without_fork.into_inner() > 0);
}

fn check_circles(history: &History, circles: &AtomicU64, turned: &Turned) {
    let cuts = history.all_closed();
    for here in subsets(history.all()) {
        let (_, reached) = history.times(history.accepted(here));
        if !has_circle(&reached) {
            continue;
        }
        circles.fetch_add(1, Ordering::Relaxed);
        let what = || history.describe(here, &cuts);
        let state = history.state(here, &cuts);
        for (entry, time) in check_order(history, &state, turned, &what) {
            assert_eq!(state.time(entry), time, "#{entry} {}", what());
        }
        let mut inputs = history.receive(here, &cuts);
        inputs.reverse();
        for _ in 0..inputs.len() {
            inputs.rotate_left(1);
            assert_eq!(run(&inputs), state.snapshot, "{}", what());
        }
    }
}

/// No device has continued one branch of its log after it had seen another one, directly or through
/// what others have named. A device that sees two branches starts a new log.
fn is_careful(history: &History) -> bool {
    let seen = follow(&history.real_links(history.all()));
    (0..history.items.len()).all(|entry| {
        let log = history.of_log(history.items[entry].log);
        seen[entry] & log & !history.branch(entry) == 0
    })
}

fn forked_logs(history: &History) -> usize {
    let branches = |log| history.last_of_branches(history.of_log(log)).count_ones();
    let logs = 0..history.logs.len();
    logs.filter(|log| branches(*log) > 1).count()
}

/// A fork in one log is not enough for a circle, if its device starts a new log once it sees the
/// fork. If it goes on, there are circles.
#[test]
fn one_fork_makes_no_circle() {
    let careless = AtomicU64::new(0);
    for (logs, entries) in [(&[X, B][..], 5), (&[X, B, C], 4)] {
        small(logs, entries).each_in_parallel(|items| {
            check_forks(&History::new(logs, items, |_| vec![]), &careless);
        });
    }
    assert!(careless.into_inner() > 0);
}

fn check_forks(history: &History, careless: &AtomicU64) {
    let is_allowed = !is_careful(history) || forked_logs(history) > 1;
    for here in subsets(history.all()) {
        let (_, reached) = history.times(history.accepted(here));
        if has_circle(&reached) {
            assert!(is_allowed, "{}", history.describe(here, &[]));
            careless.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// X starts a new log, whose first entry has a `Settle` for the end of each branch of the old one.
/// Whatever has arrived, this entry is later than everything that acts on any of the branches.
///
/// The exception needs somebody else whose log has a fork too, and who goes on with one of its
/// branches after the new entry of X. See [`other_forks_can_bring_an_old_name_back`].
#[test]
fn new_log_is_later_than_every_branch() {
    let (forked, turned) = (AtomicU64::new(0), AtomicU64::new(0));
    each_new_log(4, |history, new| {
        check_new_log(history, new, &turned);
        let branches = history.last_of_branches(history.of_log(0)).count_ones();
        forked.fetch_add(u64::from(branches > 1), Ordering::Relaxed);
    });
    assert!(forked.into_inner() > 100);
    assert!(turned.into_inner() > 0);
}

/// Calls `visit` for every history of X and B with so many entries, then the first entry of the new
/// log of X, and then one more entry of B or none. The second argument is the entry in the new log.
/// It names what the old log has seen, or nothing: an entry in between can have been broken.
fn each_new_log(entries: usize, visit: impl Fn(&History, usize) + Sync) {
    small(&[X, B], entries).each_in_parallel(|items| {
        let old = History::new(&[X, B, X_NEW], items, own_files);
        let (of_x, new) = (old.of_log(0), items.len());
        if of_x == 0 {
            return;
        }
        let ends = members(old.last_of_branches(of_x)).map(|end| settle(StepNo(end), 0));
        let ops: Vec<Op> = own_files(new).into_iter().chain(ends).collect();
        let links = follow(&old.real_links(old.all()));
        let seen = members(of_x).fold(0, |set, entry| set | links[entry]) & old.of_log(1);
        for deps in BTreeSet::from([0, old.last_of_branches(seen)]) {
            let first = Item {
                log: 2,
                prev: None,
                deps,
            };
            let history = with(&old, first, ops.clone());
            visit(&history, new);
            for prev in std::iter::once(None).chain(members(old.of_log(1)).map(Some)) {
                let next = Item {
                    log: 1,
                    prev,
                    deps: one(new),
                };
                visit(&with(&history, next, own_files(new + 1)), new);
            }
        }
    });
}

fn check_new_log(history: &History, new: usize, turned: &AtomicU64) {
    let cuts = history.all_closed();
    for here in subsets(history.all()).filter(|here| has(*here, new)) {
        let what = || history.describe(here, &cuts);
        let state = history.state(here, &cuts);
        let mut of_x = members(state.acting & history.of_log(0));
        if of_x.any(|old| state.time(old) >= state.time(new)) {
            assert!(!is_careful(history), "{}", what());
            turned.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// X:1 names B:2 and gives f a name. X:2 is damaged, and X:1 was missing for a while. So X has
/// written everything again in a new log, with a `Settle` for X:2. Then X:1 is found. B:2, C:2 and
/// X:2 are not there.
///
/// In the short history, B goes on with another branch after the new entry of X. In the long one,
/// B and C have gone back to old copies, and neither has seen its other branch: C names the new
/// entry of X, and B names C:2. In both, the replacements make a circle, so nothing says any more
/// that the new entry of X is later than X:1, and the old name wins. The contents are right. The
/// name is right too as soon as any of the missing entries is there.
#[test]
fn other_forks_can_bring_an_old_name_back() {
    let logs = [A, B, C, X_NEW, X];
    let short = items(&[
        (0, None, &[]),
        (1, None, &[]),
        (1, Some(1), &[]),
        (3, None, &[0, 2]),
        (3, Some(3), &[]),
        (4, None, &[0, 2]),
        (1, None, &[5]),
    ]);
    let long = items(&[
        (0, None, &[]),
        (1, None, &[]),
        (1, Some(1), &[]),
        (3, None, &[0, 2]),
        (3, Some(3), &[]),
        (4, None, &[0, 2]),
        (2, None, &[]),
        (2, Some(6), &[]),
        (2, None, &[5]),
        (1, None, &[7]),
    ]);
    let [b2, x1, x2, new, c2] = [2, 3, 4, 5, 7];
    for (list, missing, careful) in [
        (short, one(b2) | one(x2), false),
        (long, one(b2) | one(x2) | one(c2), true),
    ] {
        let history = History::new(&logs, &list, |entry| match entry {
            0 => vec![create(F, ROOT, "f"), put(F, &[], 0)],
            3 => vec![put(F, &[version(StepNo(0), 1)], 1), rename(F, ROOT, "old")],
            5 => vec![
                put(F, &[version(StepNo(0), 1), version(StepNo(x1), 0)], 1),
                rename(F, ROOT, "new"),
                settle(StepNo(x2), 1),
            ],
            _ => vec![],
        });
        assert_eq!(is_careful(&history), careful);
        let cuts = history.all_closed();
        for arrived in subsets(missing) {
            let here = history.all() & !missing | arrived;
            let state = history.state(here, &cuts);
            assert_eq!(state.acting, here);
            let node = &state.snapshot.nodes[&F];
            let name = if arrived == 0 { "old" } else { "new" };
            assert_eq!(node.place, Some((ROOT, name.to_owned())), "{arrived:b}");
            let written: Vec<usize> = node
                .versions
                .iter()
                .map(|version| history.find(version.id.entry))
                .collect();
            assert_eq!(written, [new]);
        }
    }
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
    /// Entries are not here any more, although they have acted. The device still knows which ones.
    has_lost: bool,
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
            has_lost: false,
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
    /// more, without those that somebody vouches for already. Nobody can vouch for an entry that is
    /// not here itself. A removed device vouches for nothing.
    fn to_vouch(&self, device: usize) -> Set {
        let own = self.device_id(device);
        let history = &self.history;
        let Device {
            log,
            got,
            here,
            cuts,
            applied,
            has_lost,
            ..
        } = &self.devices[device];
        let ends = history.find_all(&to_vouch_after(&history.heads(*applied), got, own));
        if !has_lost {
            let same = history.find_all(&to_vouch(got, own));
            assert_eq!(ends, same, "{}", self.describe());
        }

        let of_removed = (0..history.logs.len())
            .filter(|log| history.is_removed(*log, cuts))
            .fold(0, |set, log| set | history.of_log(log));
        let mut lost = applied & of_removed & here & !self.acting(device);
        lost &= !history.named_by_vouchers(*here, cuts);
        if history.is_removed(*log, cuts) {
            lost = 0;
        }
        let before = members(lost).fold(0, |set, entry| {
            set | history.known_branch(entry, *here) & !one(entry)
        });
        let text = || history.describe(*here, cuts) + &format!("applied: {applied:b}");
        assert_eq!(ends, lost & !before, "{}", text());
        ends
    }

    /// A device does this after each delivery. It writes until there is nothing left to vouch for. As
    /// long as it knows no removal, there is nothing.
    fn vouch(&mut self, device: usize) {
        if !self.devices[device].cuts.iter().any(|cut| cut.is_removal) {
            return;
        }
        let mut ends = self.to_vouch(device);
        let mut count = 0;
        while ends != 0 {
            assert!(count < 3, "vouching does not end: {}", self.describe());
            self.write(device, ends);
            ends = self.to_vouch(device);
            count += 1;
            self.devices[device].vouched += 1;
            self.devices[device].is_unsettled |= ends != 0;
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

    /// The device cannot read these entries from its disk any more. It still knows what it has
    /// applied.
    fn lose(&mut self, device: usize, entries: Set) {
        let hashes: Vec<Hash32> = members(entries)
            .map(|entry| self.history.entries[entry].hash)
            .collect();
        let device = &mut self.devices[device];
        device.here &= !entries;
        device
            .got
            .retain(|input| !matches!(input, Input::Entry(entry) if hashes.contains(&entry.hash)));
        device.has_lost = true;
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
        every_order: false,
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
        every_order: false,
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

/// A and C have applied everything. Then some entries are lost everywhere, and X is removed. An
/// entry of X can need a lost one: it comes after it, or it waits for it. So it does not act,
/// whoever vouches for it, and a device must not go on trying. It writes one entry for each removal
/// at most, also if C is removed after it has vouched, and A has to do it again. What the devices
/// leave out does not act with one more entry that vouches either.
///
/// Then the lost entries are found, one after the other, and everything acts again. A device writes
/// one more entry at most for each one of X that it did not have.
#[test]
fn vouching_ends_although_entries_are_lost() {
    each_loss_of_vouched_entries(3);
}

fn each_loss_of_vouched_entries(entries: usize) {
    const LOGS: &[LogId] = &[X, B, A, C];
    // Entries that are here and do not act: after a lost one, or only because they wait.
    let [after_a_gap, waits] = [AtomicU64::new(0), AtomicU64::new(0)];
    // How often A has vouched again after C, which was first, was removed.
    let replaced = AtomicU64::new(0);
    small(&LOGS[..2], entries).each_in_parallel(|items| {
        let all = one(items.len()) - 1;
        let mut before = World::new(LOGS, items, &[2, 3]);
        for device in [0, 1] {
            before.give(device, all);
        }
        for (lost, removal) in subsets(all).filter(|lost| *lost != 0).flat_map(|lost| {
            let removals = before.history.removals(X.0).into_iter();
            removals.map(move |removal| (lost, removal))
        }) {
            // Whether the log of B is closed, whether both write before they hear of each other,
            // whether C is removed later, and whether C is the first one that learns of the
            // removal of X.
            for choice in 0..16 {
                let [is_closed, at_once, removes_c, c_first] =
                    [1, 2, 4, 8].map(|bit| choice & bit != 0);
                let mut world = before.clone();
                world.lose(0, lost);
                world.lose(1, lost);
                if is_closed {
                    world.cuts.push(world.history.closing(1, None));
                }
                world.cuts.push(removal.clone());
                let cuts = world.cuts.clone();
                for device in if c_first { [1, 0] } else { [0, 1] } {
                    for cut in &cuts {
                        world.give_cut(device, cut);
                    }
                    if !at_once {
                        world.exchange();
                    }
                }
                world.exchange();
                if removes_c {
                    let was_first = world.devices[0].vouched == 0 && world.devices[1].vouched > 0;
                    world.remove(0, C.0);
                    world.exchange();
                    let is_replaced = was_first && world.devices[0].vouched > 0;
                    replaced.fetch_add(u64::from(is_replaced), Ordering::Relaxed);
                }

                let what = || format!("lost: {lost:b} {}", world.describe());
                let of_x = world.history.of_device(X.0);
                for device in &world.devices {
                    let removals = device.cuts.iter().filter(|cut| cut.is_removal).count();
                    assert!(!device.is_unsettled, "{}", what());
                    assert!(device.vouched <= removals, "{}", what());
                }
                world.check_vouching_has_ended();
                for device in world.honest() {
                    let Device { here, applied, .. } = world.devices[device];
                    let waiting = applied & of_x & here & !world.acting(device);
                    if waiting == 0 {
                        continue;
                    }
                    let is_after_a_gap = |entry: &usize| world.history.branch(*entry) & !here != 0;
                    let gaps = members(waiting).filter(is_after_a_gap).count() as u64;
                    after_a_gap.fetch_add(gaps, Ordering::Relaxed);
                    waits.fetch_add(u64::from(waiting.count_ones()) - gaps, Ordering::Relaxed);
                    let once_more = Item {
                        log: world.devices[device].log,
                        prev: world.devices[device].last,
                        deps: waiting,
                    };
                    let history = with(&world.history, once_more, vec![]);
                    let here = here | one(history.items.len() - 1);
                    let state = history.state(here, &world.cuts);
                    assert_eq!(state.acting & waiting, 0, "{}", what());
                }

                let before: Vec<usize> = world.devices.iter().map(|other| other.vouched).collect();
                world.hidden = lost;
                world.exchange();
                world.check_nothing_applied_is_lost();
                world.check_vouching_has_ended();
                for (device, before) in world.devices.iter().zip(before) {
                    let more = device.vouched - before;
                    assert!(
                        more <= (lost & of_x).count_ones() as usize,
                        "{}",
                        world.describe()
                    );
                }
            }
        }
    });
    assert!(after_a_gap.into_inner() > 100);
    assert!(waits.into_inner() > 100);
    assert!(replaced.into_inner() > 100);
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

/// Compares the messages about lost entries with the rules. Then takes every `Settle` away. Apart
/// from these messages and what depends on the logical time, nothing may change. The entries keep
/// their hashes for this, so everything else can be compared.
///
/// Returns the entries that the messages name.
fn check_messages(history: &History, here: Set, cuts: &[SmallCut]) -> Set {
    let mut inputs = history.receive(here, cuts);
    let state = history.state_of(&inputs);
    check_what_acts(history, here, cuts, &state);
    let what = || history.describe(here, cuts);
    check_what_depends_on_time(history, &state, &what);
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
    let states = [state.snapshot, history.state_of(&inputs).snapshot];
    // A `Move` that is left out does not count as a new name for a deleted file. Which one that is
    // depends on the times.
    let mut notices = states.iter().flat_map(|state| &state.notices);
    let is_skipped = notices.any(|notice| matches!(notice, Notice::MoveSkipped(_)));
    let [with, without] = states.map(|state| {
        let mut state = without_time(without_offers(state));
        let is_kept = |notice: &Notice| !matches!(notice, Notice::RenamedAndDeleted(_));
        state
            .notices
            .retain(|notice| !is_skipped || is_kept(notice));
        state
    });
    assert_eq!(with, without, "{}", what());
    named
}

/// Compares the times, the places and the order of the versions with the rules.
fn check_what_depends_on_time(history: &History, state: &State, what: &dyn Fn() -> String) {
    let (times, _) = history.times(state.acting);
    for (head, time) in state.snapshot.logs.values().flat_map(|log| &log.tips) {
        assert_eq!(*time, times[&history.find(head.hash)], "{}", what());
    }
    let mut order: Vec<usize> = members(state.acting).collect();
    order.sort_by_key(|entry| {
        let Entry { at, hash, .. } = history.entries[*entry];
        (times[entry], at, hash)
    });
    let mut places = expected_places(history, &order);
    let mut created = BTreeMap::new();
    for (entry, op) in order.iter().flat_map(|entry| history.ops(*entry)) {
        if let Op::Create { node, .. } = op {
            created.entry(*node).or_insert(history.entries[entry].hash);
        }
    }
    for (id, node) in &state.snapshot.nodes {
        assert_eq!(node.place, places.remove(id), "{}", what());
        let smallest = node.created.map(|created| created.entry);
        assert_eq!(smallest, created.remove(id), "{}", what());
        for version in &node.versions {
            let time = times[&history.find(version.id.entry)];
            assert_eq!(version.order.time, time, "{}", what());
        }
        let is_sorted = node.versions.is_sorted_by(|one, two| one.order > two.order);
        assert!(is_sorted, "{}", what());
    }
    assert!(places.is_empty() && created.is_empty(), "{}", what());
}

/// Without the times and the places, and without what follows from them.
fn without_time(mut snapshot: Snapshot) -> Snapshot {
    for time in snapshot
        .logs
        .values_mut()
        .flat_map(|log| log.tips.values_mut())
    {
        *time = 0;
    }
    for node in snapshot.nodes.values_mut() {
        node.place = None;
        for version in &mut node.versions {
            version.order.time = 0;
        }
        node.versions.sort_by_key(|version| version.order);
        // A folder without a version is shown for what is in it.
        node.shown = !node.versions.is_empty();
        // Which `Create` is the smallest one depends on the times.
        node.created = None;
    }
    snapshot
        .notices
        .retain(|notice| !matches!(notice, Notice::MoveSkipped(_) | Notice::NoParent(_)));
    snapshot
}

/// What has become of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    Read,
    /// It can be read, but it changes no files.
    Empty,
    Damaged,
    Locked,
    NewerFormat,
    Missing,
}

/// Takes the entry away or makes it unreadable. Returns those that are still here.
fn suffer(history: &mut History, entry: usize, fate: Fate, here: Set) -> Set {
    let content = match fate {
        Fate::Read | Fate::Empty => return here,
        Fate::Missing => return here & !one(entry),
        Fate::Damaged => Content::Damaged,
        Fate::Locked => Content::Locked,
        Fate::NewerFormat => Content::NewerFormat,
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
    let fates = lists(entries, |entry| {
        let unread = [Fate::Locked, Fate::NewerFormat][entry % 2];
        vec![
            Fate::Read,
            Fate::Empty,
            Fate::Damaged,
            unread,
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
        (0..=entries)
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
            assert!(*count > 0 || left == messages);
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
    let settled_by_c = loss.settled_by_c.map_or(0, |(last, count)| {
        assert_eq!(count, 1);
        one(last)
    });
    let settled = history.settled(acting, here, cuts);
    assert_eq!(settled & now_lost & !settled_by_c, 0);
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
    let middle = |fate| [Fate::Read, fate, Fate::Read];
    for (fates, settled_by_c, parts) in [
        (middle(Fate::Damaged), None, 1),
        (middle(Fate::Locked), None, 1),
        (middle(Fate::NewerFormat), None, 1),
        (middle(Fate::Empty), None, 0),
        (middle(Fate::Read), Some((3, 1)), 1),
        (middle(Fate::Empty), Some((3, 1)), 1),
        // Here they are two chains.
        (middle(Fate::Missing), None, 0),
        // Only X:3 is lost. An entry that somebody can read later does not hide this.
        ([Fate::Damaged, Fate::Locked, Fate::Read], None, 0),
        ([Fate::Damaged, Fate::NewerFormat, Fate::Read], None, 0),
        ([Fate::Locked, Fate::Damaged, Fate::Read], None, 0),
        ([Fate::NewerFormat, Fate::Damaged, Fate::Read], None, 0),
    ] {
        let loss = Loss {
            before: vec![None, Some(2), Some(3)],
            fates: fates.to_vec(),
            named_by_c: None,
            settled_by_c,
            settled_by_b: vec![],
        };
        let seen = Losses::default();
        check_loss(&loss, &seen);
        assert_eq!(seen.in_parts.into_inner(), parts, "{fates:?}");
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
    let of = |count| Op::Settle { last: right, count };
    assert_eq!(with(vec![of(0)]).0, 0b111);
    assert_eq!(with(vec![of(1)]).0, 0b110);
    let count = 1;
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
    /// New contents of f. Those of X:2 are the same as the ones from A:1.
    Write,
    /// A new name for f, in the last new folder if there is one.
    Rename,
    /// A new folder.
    Folder,
    /// Puts the last folder into the one before it. If it is there already, they change places.
    Nest,
    /// Deletes the last folder with nothing in it.
    DeleteFolder,
    /// A new file.
    File,
    /// Deletes the last file that was created, in the end also f.
    DeleteFile,
    /// Pins the version of f that is there.
    Pin,
    /// Cancels all pins of f.
    Unpin,
    /// The user does not need the names that Y has given to f.
    Answer,
}

/// The logs of [`Again`]. X writes everything again in a log with a smaller number. So if nothing
/// says that this is later, the old log wins.
const AGAIN: &[LogId] = &[A, Y, X_NEW, X, B];

/// The first entry of X. Before it, there are A:1, Y:1 and Y:2. Y was removed, and its entries are
/// lost.
const FIRST_OF_X: usize = 3;
const Y2: usize = 2;

/// What A:1, Y:1 and Y:2 do.
fn before_x(of_a: Vec<Op>) -> Vec<Vec<Op>> {
    let of_y = ["y1", "y2"].map(|name| vec![rename(F, ROOT, name)]);
    std::iter::once(of_a).chain(of_y).collect()
}

/// For each entry of a log, the place of the one before it in the list. So this has the branches.
type Shape = [Option<usize>];

/// A log without a fork.
fn in_a_row(entries: usize) -> Vec<Option<usize>> {
    (0..entries).map(|entry| entry.checked_sub(1)).collect()
}

/// A:1, Y:1, Y:2 and the old log of X. Entry `i` is step `i`.
fn old_log(ops: &[Vec<Op>], shape: &Shape) -> History {
    let mut list = items(&[(0, None, &[]), (1, None, &[0]), (1, Some(1), &[])]);
    list.extend(shape.iter().map(|prev| Item {
        log: 2,
        prev: prev.map(|prev| prev + FIRST_OF_X),
        deps: if prev.is_none() { one(0) } else { 0 },
    }));
    History::new(AGAIN, &list, |entry| ops[entry].clone())
}

/// What X has on its disk when it writes an entry.
#[derive(Clone)]
struct Sight {
    /// The version of f, as long as it is there.
    f: Option<VersionId>,
    above_f: NodeId,
    pins: Vec<VersionId>,
    files: Vec<(NodeId, VersionId)>,
    /// Each with its version and its parent.
    folders: Vec<(NodeId, VersionId, NodeId)>,
}

/// The history in which each entry of X makes one of these changes. On one branch, X does not know
/// what it has done on another one.
fn ops_of(changes: &[Change], shape: &Shape) -> History {
    let first = vec![
        create(F, ROOT, "f"),
        put(F, &[], 0),
        create(D, ROOT, "d"),
        Op::Pin {
            node: F,
            version: earlier(1),
        },
    ];
    let of_a = |op| version(StepNo(0), op);
    let after_a = Sight {
        f: Some(of_a(1)),
        above_f: ROOT,
        pins: vec![of_a(3)],
        files: Vec::new(),
        folders: vec![(D, of_a(2), ROOT)],
    };
    let mut entries = before_x(first);
    let mut seen: Vec<Sight> = Vec::new();
    for (change, prev) in changes.iter().zip(shape) {
        let mut sight = prev.map_or(&after_a, |prev| &seen[prev]).clone();
        entries.push(sight.change(*change, entries.len()));
        seen.push(sight);
    }
    old_log(&entries, shape)
}

impl Sight {
    /// The operations of this entry.
    fn change(&mut self, change: Change, entry: usize) -> Vec<Op> {
        let made = |op| version(StepNo(entry), op);
        let name = format!("name {entry}");
        match (change, self.f) {
            (Change::Write, Some(old)) => {
                self.f = Some(made(0));
                let content = if entry == FIRST_OF_X + 1 {
                    0
                } else {
                    entry as u8
                };
                vec![put(F, &[old], content)]
            }
            (Change::Rename, Some(_)) => {
                let last = self.folders.last().filter(|(folder, ..)| *folder != D);
                self.above_f = last.map_or(ROOT, |(folder, ..)| *folder);
                vec![rename(F, self.above_f, &name)]
            }
            (Change::Folder, _) => {
                let folder = node_id(entry as u8, 2);
                self.folders.push((folder, made(0), ROOT));
                vec![create(folder, ROOT, &name)]
            }
            (Change::Nest, _) => match &mut self.folders[..] {
                [.., (above, _, parent), (last, _, last_parent)] if last_parent == above => {
                    (*last_parent, *parent) = (*parent, *last);
                    vec![
                        rename(*last, *last_parent, &name),
                        rename(*above, *last, &name),
                    ]
                }
                [.., (above, ..), (last, _, parent)] => {
                    *parent = *above;
                    vec![rename(*last, *above, &name)]
                }
                _ => vec![],
            },
            (Change::DeleteFolder, _) => {
                let is_empty = |folder: NodeId| {
                    (self.f.is_none() || self.above_f != folder)
                        && self.folders.iter().all(|(.., above)| *above != folder)
                };
                let last = self
                    .folders
                    .iter()
                    .rposition(|(folder, ..)| is_empty(*folder));
                let last = last.map(|last| self.folders.remove(last));
                last.iter()
                    .map(|(folder, version, _)| delete(*folder, &[*version]))
                    .collect()
            }
            (Change::File, _) => {
                let file = node_id(entry as u8, 1);
                self.files.push((file, made(1)));
                vec![create(file, ROOT, &name), put(file, &[], entry as u8)]
            }
            (Change::DeleteFile, _) => {
                let last = self.files.pop().or_else(|| Some((F, self.f.take()?)));
                last.iter()
                    .map(|(file, version)| delete(*file, &[*version]))
                    .collect()
            }
            (Change::Pin, Some(version)) => {
                self.pins.push(made(0));
                vec![Op::Pin { node: F, version }]
            }
            (Change::Answer, _) => vec![settle(StepNo(Y2), 2)],
            (Change::Unpin, _) if !self.pins.is_empty() => {
                let pins = std::mem::take(&mut self.pins);
                vec![Op::Unpin { node: F, pins }]
            }
            _ => vec![],
        }
    }
}

/// The files as the user sees them: place and contents of all that is shown, and the contents that
/// a pin keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Files {
    shown: BTreeMap<NodeId, (Place, Vec<Manifest>)>,
    pinned: BTreeMap<NodeId, Vec<Manifest>>,
}

/// The parent and the name.
type Place = Option<(NodeId, String)>;

fn files(history: &History, snapshot: &Snapshot) -> Files {
    let nodes = snapshot.nodes.iter().filter(|(_, node)| node.shown);
    let shown = nodes.map(|(id, node)| {
        let files = node
            .versions
            .iter()
            .filter_map(|version| version.file.as_ref());
        let contents = files.map(|file| file.manifest.clone());
        (*id, (node.place.clone(), contents.collect()))
    });
    let pinned = snapshot.pins.iter().map(|(node, pins)| {
        let contents = pins.iter().map(|(_, version)| history.written(*version));
        (*node, each_once(contents))
    });
    Files {
        shown: shown.collect(),
        pinned: pinned.collect(),
    }
}

fn each_once(contents: impl Iterator<Item = Manifest>) -> Vec<Manifest> {
    let mut found: Vec<Manifest> = contents.collect();
    found.sort_by_key(|manifest| format!("{manifest:?}"));
    found.dedup();
    found
}

/// How X publishes its changes again.
#[derive(Debug, Clone, Copy)]
struct Author {
    /// X knows what was in all of its entries. If not, it knows only those that it can still read,
    /// and what is on its disk.
    remembers: bool,
    /// As if there was space for only one `Move` in an entry, and for the `Settle`s only in the
    /// entry after that.
    has_little_space: bool,
    /// X went back to an old copy of its data after it had written the first branch. If this
    /// branch is broken, X knows only how it ends.
    forgets_a_branch: bool,
}

/// The operations with which X publishes all changes of its lost entries again, as they are on its
/// disk: those of the first new entry without any `Move`, and every `Move`, from the top of the
/// tree down.
///
/// Each one closes what it replaces: a `Put` and a `Delete` name the lost versions too, and an
/// `Unpin` the lost pins. A `Move` is there for everything that the lost entries created or moved,
/// because their names could win otherwise. All of this has an effect only if they act later.
///
/// Two branches can have changed a file at the same time. Then every version that is on the disk is
/// published again, and none of them closes another one.
///
/// `common` is what everybody sees without the lost entries.
///
/// Two rules are not checked here. X also has to close versions that begin to act because of its
/// new entry, when this entry vouches for others. And it must not settle an entry whose pin keeps a
/// version that X has no contents for any more.
fn publish_again(
    old: &History,
    known: Set,
    common: &Snapshot,
    disk: &Snapshot,
) -> (Vec<Op>, Vec<Op>) {
    let known: Vec<(OpId, &Op)> = members(known)
        .flat_map(|entry| {
            let entry_hash = old.entries[entry].hash;
            let id = move |op| OpId {
                entry: entry_hash,
                op,
            };
            (0..).map(id).zip(old.ops(entry).map(|(_, op)| op))
        })
        .collect();
    let add = |to: &mut Vec<VersionId>, ids: &[VersionId]| {
        let new = ids.iter().filter(|id| !to.contains(id)).copied();
        to.extend(new.collect::<Vec<_>>());
    };

    let mut nodes: Vec<_> = disk.nodes.iter().collect();
    nodes.sort_by_key(|(id, _)| depth(disk, **id));
    let (mut again, mut moves) = (Vec::new(), Vec::new());
    for (node, view) in nodes {
        let node = *node;
        let before = common.nodes.get(&node);
        let is_shown = view.shown;
        let mut is_created = is_shown && before.is_none_or(|before| before.kind.is_none());
        let mut is_moved = is_shown && before.is_none_or(|before| before.place != view.place);
        // What the lost entries have closed, and what they have made. Then the same for the pins.
        // X knows what is not there any more, whether it can read the entry that closed it or not.
        let open = |view: &NodeView| -> Vec<VersionId> {
            let versions = view.versions.iter();
            versions.map(|version| version.id.into()).collect()
        };
        let mut versions = before.map_or(vec![], open);
        versions.retain(|version| !open(view).contains(version));
        let mut pins = Vec::new();
        let is_folder = view.kind == Some(NodeKind::Dir);
        for (id, op) in &known {
            let id = VersionId::from(*id);
            match op {
                Op::Create { node: of, .. } if *of == node => {
                    is_created = true;
                    if is_folder {
                        add(&mut versions, &[id]);
                    }
                }
                Op::Move { node: of, .. } if *of == node => is_moved = true,
                Op::Put { node: of, base, .. } if *of == node => {
                    add(&mut versions, base);
                    add(&mut versions, &[id]);
                }
                Op::Delete { node: of, base } if *of == node => add(&mut versions, base),
                Op::Pin { node: of, .. } if *of == node => add(&mut pins, &[id]),
                Op::Unpin {
                    node: of,
                    pins: old,
                } if *of == node => add(&mut pins, old),
                _ => {}
            }
        }

        // A lost pin that is in force keeps this version.
        let kept: Vec<VersionId> = known
            .iter()
            .filter(|(id, _)| {
                let mut in_force = disk.pins.get(&node).into_iter().flatten();
                in_force.any(|(pin, _)| pin == id)
            })
            .filter_map(|(_, op)| match op {
                Op::Pin { version, .. } => Some(*version),
                _ => None,
            })
            .collect();
        if let Some((parent, name)) = &view.place
            && is_created
            && (is_shown || !kept.is_empty())
        {
            again.push(create(node, *parent, name));
        }
        // The oldest first, so the order stays.
        let current = view.versions.iter().rev();
        let current = current.filter_map(|version| {
            let file = version.file.as_ref()?;
            Some((VersionId::from(version.id), file.manifest.clone()))
        });
        let current: Vec<(VersionId, Manifest)> = current.collect();
        let is_current = |version: VersionId| current.iter().any(|(id, _)| *id == version);
        let publish = |again: &mut Vec<Op>, base: &mut Vec<VersionId>, manifest: Manifest| {
            let op = put_manifest(node, base, manifest);
            again.push(op);
            base.push(earlier(again.len() as u16 - 1));
            earlier(again.len() as u16 - 1)
        };
        // What a pin keeps and what is not on the disk any more comes first, the oldest first.
        let mut base = versions.clone();
        let mut new_pins = Vec::new();
        for (id, op) in &known {
            let id = VersionId::from(*id);
            if let Op::Put { manifest, .. } = op
                && kept.contains(&id)
                && !is_current(id)
            {
                let version = publish(&mut again, &mut base, manifest.clone());
                again.push(Op::Pin { node, version });
                new_pins.push(id);
            }
        }
        // Some of what is on the disk can act without the lost entries.
        let acting: Vec<VersionId> = before.map_or(vec![], open);
        let is_new = current.iter().any(|(id, _)| !acting.contains(id));
        let mut renewed = BTreeMap::new();
        if current.is_empty() && !base.is_empty() {
            again.push(delete(node, &base));
        } else if is_new || !base.is_empty() {
            let acting = acting.into_iter().filter(|id| is_current(*id));
            add(&mut base, &acting.collect::<Vec<_>>());
            for (id, manifest) in &current {
                let version = publish(&mut again, &mut base.clone(), manifest.clone());
                renewed.insert(*id, version);
            }
        }
        for version in kept.iter().filter(|kept| !new_pins.contains(kept)) {
            let version = *renewed.get(version).unwrap_or(version);
            again.push(Op::Pin { node, version });
        }
        if !pins.is_empty() {
            again.push(Op::Unpin { node, pins });
        }
        if let Some((parent, name)) = &view.place
            && is_shown
            && (is_created || is_moved)
        {
            moves.push(rename(node, *parent, name));
        }
    }
    (again, moves)
}

/// The entries of X in its new log: these operations, every `Move` in this order, and the
/// `Settle`s.
///
/// X settles those of its lost entries that it can read, and repeats what they settle. With a count
/// of 0, a `Settle` gives only the order. It is there for the end of each broken branch of the old
/// log, whether X can read that or not, and for what the others settle that X remembers. The first
/// entry has it also for everything that a later one settles.
fn write_again(
    old: &History,
    [read, known, here, ends]: [Set; 4],
    author: Author,
    mut again: Vec<Op>,
    moves: Vec<Op>,
) -> Vec<Vec<Op>> {
    let of_entry = |entry: usize| {
        old.ops(entry).filter_map(|(_, op)| match op {
            Op::Settle { last, count } => Some((*last, *count)),
            _ => None,
        })
    };
    let mut settled: Vec<(LogHead, u32)> = members(read).flat_map(of_entry).collect();
    let own = old.settle_only(read, 0, here, 0).into_iter();
    settled.extend(own.map(|(last, count)| (old.head(last), count)));

    let is_here = |last: LogHead| old.named(last).is_some_and(|named| has(here, named));
    let mut ordered: Vec<LogHead> = members(known & !read)
        .flat_map(of_entry)
        .map(|(last, _)| last)
        .filter(|last| is_here(*last))
        .collect();
    ordered.extend(old.heads(ends));

    let settles = settled.iter().map(|(last, count)| Op::Settle {
        last: *last,
        count: *count,
    });
    let settles: Vec<Op> = settles.collect();
    let is_settled_at_once = |last: &LogHead| {
        !author.has_little_space && settled.iter().any(|(settled, _)| settled == last)
    };
    ordered.extend(settled.iter().map(|(last, _)| *last));
    ordered.retain(|last| !is_settled_at_once(last));
    ordered.sort();
    ordered.dedup();
    let order = ordered
        .into_iter()
        .map(|last| Op::Settle { last, count: 0 });

    let mut moves = moves.into_iter();
    if author.has_little_space {
        again.extend(moves.next());
        again.extend(order);
        let mut entries = vec![again];
        entries.extend(moves.map(|op| vec![op]));
        entries.push(settles);
        entries
    } else {
        again.extend(moves);
        again.extend(order);
        again.extend(settles);
        vec![again]
    }
}

fn put_manifest(node: NodeId, base: &[VersionId], content: Manifest) -> Op {
    let mut op = put(node, base, 0);
    if let Op::Put { manifest, .. } = &mut op {
        *manifest = content;
    }
    op
}

fn parent(snapshot: &Snapshot, node: NodeId) -> Option<NodeId> {
    let place = snapshot.nodes.get(&node)?.place.as_ref();
    place.map(|(parent, _)| *parent)
}

/// How many folders the node is in.
fn depth(snapshot: &Snapshot, node: NodeId) -> usize {
    std::iter::successors(Some(node), |node| parent(snapshot, *node)).count()
}

/// An ordinary entry of a device that sees this: f gets new contents and a new name, all pins are
/// cancelled, and all other files and folders are deleted.
fn change_everything(seen: &Snapshot) -> Vec<Op> {
    let mut ops = Vec::new();
    for (id, node) in seen.nodes.iter().filter(|(_, node)| node.shown) {
        let versions: Vec<VersionId> = node.versions.iter().map(|v| v.id.into()).collect();
        if *id == F {
            ops.extend([put(F, &versions, 99), rename(F, ROOT, "last name")]);
        } else {
            ops.push(delete(*id, &versions));
        }
    }
    for (node, pins) in &seen.pins {
        let pins = pins.iter().map(|(pin, _)| VersionId::from(*pin));
        ops.push(Op::Unpin {
            node: *node,
            pins: pins.collect(),
        });
    }
    ops
}

/// The log of X, in which something is broken or missing. X writes everything again in a new log.
struct Again {
    /// A:1, the entries of Y, those of X, and the new ones of X. As X has them.
    history: History,
    /// The same, but everything can be read. Other devices can get this later.
    whole: History,
    author: Author,
    /// All entries before X, and those of X that act without the others.
    good: Set,
    /// All others of the old log.
    chain: Set,
    /// Those of them that X can read and has not forgotten.
    read: Set,
    forgotten: Set,
    new: Set,
    here: Set,
    /// What the user of X has on the disk.
    disk: Files,
    /// The same after the next entry of X, see [`change_everything`].
    changed: Files,
    /// The same if somebody has vouched for the entries of Y. `None` if X has not said anything
    /// about them, or does not know it any more.
    vouched: Option<Files>,
}

impl Again {
    /// `old` ends with the old log. `None` if nothing is broken.
    fn new(old: &History, fates: &[Fate], author: Author) -> Option<Self> {
        let of_x = old.of_log(2);
        let bad = (FIRST_OF_X..).zip(fates);
        let bad = bad.filter(|(_, fate)| **fate != Fate::Read);
        let bad = bad.fold(0, |set, (entry, _)| set | one(entry));
        let chain = members(of_x).filter(|entry| old.branch(*entry) & bad != 0);
        let chain = chain.fold(0, |set, entry| set | one(entry));
        if chain == 0 {
            return None;
        }
        let good = old.all() & !chain;
        let mut ends = members(old.last_of_branches(of_x));
        let forgotten = match (ends.next(), ends.next()) {
            (Some(first), Some(_)) if author.forgets_a_branch => {
                let others = old.last_of_branches(of_x) & !one(first);
                old.branch(first) & !old.branches(others) & chain
            }
            _ => 0,
        };

        // As if nothing had been broken. This is also what X has on its disk.
        let seen = old.all() & !forgotten;
        let cuts = [old.removal(Y.0, 0)];
        let common = old.state(good, &cuts).snapshot;
        let healthy = old.state(seen, &cuts).snapshot;
        let disk = files(old, &healthy);
        let after = |item: Item, ops: Vec<Op>| {
            let after = with(old, item, ops);
            let state = after.state(after.all() & !forgotten, &cuts);
            files(&after, &state.snapshot)
        };
        let next = Item {
            log: 3,
            prev: None,
            deps: old.last_of_branches(seen & of_x),
        };
        let changed = after(next, change_everything(&healthy));
        let vouched = after(VOUCHED, vec![]);

        let mut damaged = old.clone();
        let mut here = old.all();
        for (entry, fate) in (FIRST_OF_X..).zip(fates) {
            here = suffer(&mut damaged, entry, *fate, here);
        }
        let read = here & damaged.readable & chain & !forgotten;
        let known = if author.remembers {
            chain & !forgotten
        } else {
            read
        };
        let (again, moves) = publish_again(old, known, &common, &healthy);
        let moves_f = moves
            .iter()
            .any(|op| matches!(op, Op::Move { node: F, .. }));
        let answers = |entry: usize| old.settle_names(entry).next().is_some();
        let has_answered = members(known).any(answers);
        let ends = old.last_of_branches(of_x) & chain;
        let entries = write_again(old, [read, known, here, ends], author, again, moves);

        let mut whole = old.clone();
        let mut last = None;
        for ops in entries {
            let deps = match last {
                None => one(0) | old.last_of_branches(good & of_x),
                Some(_) => 0,
            };
            let next = Item {
                log: 3,
                prev: last,
                deps,
            };
            last = Some(whole.write(next, ops));
        }
        whole.build();
        let mut history = whole.clone();
        let mut here = history.all();
        for (entry, fate) in (FIRST_OF_X..).zip(fates) {
            here = suffer(&mut history, entry, *fate, here);
        }
        // If X has moved f again, this is later than what Y did. Otherwise it is as before.
        let is_ours = moves_f || !disk.shown.contains_key(&F);
        let vouched = if is_ours { disk.clone() } else { vouched };
        Some(Self {
            new: whole.all() & !good & !chain,
            history,
            whole,
            author,
            good,
            chain,
            read,
            forgotten,
            here,
            disk,
            changed,
            vouched: has_answered.then_some(vouched),
        })
    }

    /// The last entry of each branch of X, as far as it acts without the others.
    fn ends(&self) -> Set {
        let good = self.good & self.history.of_log(2);
        self.history.last_of_branches(good)
    }

    /// The old log is open, closed before the first entry, or closed at the last good entry of any
    /// branch. Y was removed.
    fn closings(&self) -> Vec<Vec<SmallCut>> {
        let y = self.history.removal(Y.0, 0);
        let ends = std::iter::once(None).chain(members(self.ends()).map(Some));
        let closed = ends.map(|end| vec![y.clone(), self.history.closing(2, end)]);
        std::iter::once(vec![y.clone()]).chain(closed).collect()
    }

    /// X was removed too, with these ends.
    fn removal(&self, history: &History, ends: Set) -> Vec<SmallCut> {
        vec![history.removal(Y.0, 0), history.removal(X.0, ends)]
    }

    /// The history with one more entry in the new log of X.
    fn with_next(&self, history: &History, ops: Vec<Op>) -> History {
        let next = Item {
            log: 3,
            prev: members(self.new).last(),
            deps: 0,
        };
        with(history, next, ops)
    }

    /// There is a message about these entries of the old log if nobody settles them.
    fn lost(&self) -> Set {
        let lost = members(self.chain & self.here & self.history.readable);
        let lost = lost.filter(|entry| self.history.changes_files(*entry));
        lost.fold(0, |set, entry| set | one(entry))
    }

    fn check(&self) {
        let what = |cuts: &[SmallCut]| {
            let text = self.history.describe(self.here, cuts);
            format!("{:?} {text}{}", self.author, self.whole.describe_ops())
        };
        let of_x = self.history.of_log(2);
        // What X has settled for Y, in an entry that acts or that it can read.
        let answers = |entry: usize| self.whole.settle_names(entry).next().is_some();
        let has_answered = members((self.good | self.read) & of_x).any(answers);
        let of_y = if has_answered { 0 } else { one(Y2) };
        for cuts in self.closings() {
            let messages = check_messages(&self.history, self.here, &cuts);
            let left = if self.history.is_closed(2, self.here, &cuts) {
                self.lost() & self.forgotten
            } else {
                0
            };
            let left = self.history.ends_of_chains(left, self.here);
            assert_eq!(messages, of_y | left, "{}", what(&cuts));
            let state = self.history.state(self.here, &cuts);
            let expected = one(0) | self.good & of_x | self.new;
            assert_eq!(state.acting, expected, "{}", what(&cuts));
            let files = files(&self.whole, &state.snapshot);
            assert_eq!(files.shown, self.disk.shown, "{}", what(&cuts));
            // A pin from an entry that X cannot read is lost if X does not remember it.
            if self.author.remembers {
                assert_eq!(files.pinned, self.disk.pinned, "{}", what(&cuts));
            }

            // The missing entries arrive after all. X could not settle what it did not have. It
            // does so now, in one more entry. For what it has forgotten, its user decides.
            let all = self.history.all();
            let messages = check_messages(&self.history, all, &cuts);
            assert_eq!(messages & self.read, 0, "{}", what(&cuts));
            let acting = self.history.state(all, &cuts).acting;
            let asked = self.history.asked_about(acting, all, &cuts) & of_x;
            let settled = self.history.settled(acting, all, &cuts);
            let rest = self.history.settle_only(asked, acting, all, settled);
            let rest = rest.into_iter();
            let rest = rest.map(|(last, count)| settle(StepNo(last), count));
            let history = self.with_next(&self.history, rest.collect());
            let messages = check_messages(&history, history.all(), &cuts);
            assert_eq!(messages & of_x, 0, "{}", what(&cuts));
        }
        // Somebody removes X. What it has written again stays, but it settles nothing any more.
        let ends = self.ends() | self.history.last_of_branches(self.new);
        let cuts = self.removal(&self.history, ends);
        let messages = check_messages(&self.history, self.here, &cuts);
        let expected = self.history.ends_of_chains(self.lost(), self.here) | one(Y2);
        assert_eq!(messages, expected, "{}", what(&cuts));
        let files = files(&self.whole, &self.history.state(self.here, &cuts).snapshot);
        assert_eq!(files.shown, self.disk.shown, "{}", what(&cuts));
    }

    /// Everything arrives after all and can be read, or any part of it. Whatever acts now, the
    /// files stay as X has them, also after its next ordinary entry, and also if somebody vouches
    /// for the entries of Y. Nobody has settled what X could not read. For entries that X has
    /// forgotten, see [`check_forgotten`](Self::check_forgotten).
    fn check_arrivals(&self) {
        let mut histories = vec![(self.whole.clone(), &self.disk)];
        // If X does not know the versions in its unreadable entries, its next entry cannot close
        // them. Once they act, they are there beside what X has written since.
        if self.author.remembers {
            let seen = self.history.state(self.here, &self.closings()[0]).snapshot;
            let after = self.with_next(&self.whole, change_everything(&seen));
            histories.push((after, &self.changed));
        }
        if let Some(vouched) = &self.vouched {
            histories.push((with(&self.whole, VOUCHED, vec![]), vouched));
        }
        for (history, expected) in &histories {
            let mut cuts = self.closings();
            // Somebody has removed X, but after all of this had arrived there.
            let ends = history.last_of_branches(history.of_device(X.0));
            cuts.push(self.removal(history, ends));
            for (cuts, arrived) in cuts
                .iter()
                .flat_map(|cuts| subsets(self.chain).map(move |arrived| (cuts, arrived)))
            {
                // If X does not remember what was in its unreadable entries and only some of them
                // act, a file can have two versions for a while, or something deleted is there
                // again. The specification has this as a limit.
                if !self.author.remembers && arrived != self.chain {
                    continue;
                }
                // The end of the old log that the removal of X names is not here yet.
                let is_removed = history.is_removed(2, cuts);
                if is_removed && arrived != self.chain {
                    continue;
                }
                let text = || {
                    let author = format!("{:?} ", self.author);
                    author + &history.describe(history.all(), cuts) + &history.describe_ops()
                };
                let here = history.all() & !self.chain | arrived;
                let state = history.state(here, cuts);
                let settled = history.settled(state.acting, here, cuts) & self.chain;
                assert_eq!(settled & !self.read, 0, "{}", text());
                if arrived == self.chain && !is_removed {
                    assert_eq!(settled, self.read, "{}", text());
                }
                if state.acting & self.forgotten != 0 {
                    self.check_forgotten(history, &state, &text);
                    continue;
                }

                let mut files = files(history, &state.snapshot);
                let mut expected = (*expected).clone();
                if !self.author.remembers {
                    // The entry that X could not read acts too now, beside its copy. So a file can
                    // have two versions with the same contents. This is a limit of the rules.
                    let shown = files.shown.values_mut().chain(expected.shown.values_mut());
                    for (_, contents) in shown {
                        *contents = each_once(contents.drain(..));
                    }
                }
                // See [`part_of_a_chain_can_undo_a_move_of_somebody_else`]. What X has moved again
                // has to be where X has put it, so this is only for the other nodes.
                let acting = state.acting & self.chain;
                if acting != 0 && acting != self.chain {
                    let left_out = self.left_out(history, &state, false);
                    for node in &left_out - &self.moved_again(history) {
                        if let Some((place, _)) = files.shown.get_mut(&node) {
                            place.clone_from(&expected.shown[&node].0);
                        }
                    }
                }
                assert_eq!(files, expected, "arrived: {arrived:b}, {}", text());
            }
        }
    }

    /// The nodes with a `Move` in the entries after the old log.
    fn moved_again(&self, history: &History) -> BTreeSet<NodeId> {
        let new = members(history.all() & !(self.good | self.chain));
        let ops = new.flat_map(|entry| history.ops(entry));
        let nodes = ops.filter_map(|(_, op)| match op {
            Op::Move { node, .. } => Some(*node),
            _ => None,
        });
        nodes.collect()
    }

    /// The nodes for which a `Move` was left out because of a circle, with a message. Either only
    /// what the old entries have moved, or only the new ones.
    fn left_out(&self, history: &History, state: &State, by_new: bool) -> BTreeSet<NodeId> {
        let notices = state.snapshot.notices.iter();
        let moves = notices.filter_map(|notice| match notice {
            Notice::MoveSkipped(id) => Some((history.find(id.entry), id.op)),
            _ => None,
        });
        let moves = moves.filter(|(entry, _)| has(self.good | self.chain, *entry) != by_new);
        let nodes = moves.filter_map(|(entry, op)| match history.ops(entry).nth(op.into())? {
            (_, Op::Move { node, .. }) => Some(*node),
            _ => None,
        });
        nodes.collect()
    }

    /// Entries that X has forgotten act after all. X could not say anything about their contents, so
    /// the files can change. But both sides are there: what X has published again, and what these
    /// entries have written. What X has moved again stays there, because this is later. A `Move`
    /// can only be left out, with a message, if it would make a circle with a forgotten one.
    fn check_forgotten(&self, history: &History, state: &State, what: &dyn Fn() -> String) {
        let old = self.good | self.chain;
        let is_new = |id: OpId| !has(old, history.find(id.entry));
        // Nobody has removed X yet.
        let before = history.state(history.all() & !self.chain, &self.closings()[0]);
        let open = state.open_versions();
        for version in before.open_versions() {
            assert!(!is_new(version) || open.contains(&version), "{}", what());
        }
        let forgotten = members(state.acting & self.forgotten);
        let closed: Vec<OpId> = forgotten
            .clone()
            .flat_map(|entry| history.ops(entry).flat_map(|(_, op)| base(op)))
            .collect();
        for entry in forgotten {
            for (number, (_, op)) in (0..).zip(history.ops(entry)) {
                let id = OpId {
                    entry: history.entries[entry].hash,
                    op: number,
                };
                if matches!(op, Op::Put { .. }) && !closed.contains(&id) {
                    assert!(open.contains(&id), "{}", what());
                }
            }
        }

        let pins = |snapshot: &Snapshot| -> BTreeSet<OpId> {
            let pins = snapshot.pins.values().flatten();
            pins.map(|(pin, _)| *pin)
                .filter(|pin| is_new(*pin))
                .collect()
        };
        assert_eq!(pins(&before.snapshot), pins(&state.snapshot), "{}", what());

        let skipped = self.left_out(history, state, true);
        for node in self.moved_again(history) {
            let place = |state: &State| state.snapshot.nodes[&node].place.clone();
            let is_same = place(&before) == place(state);
            assert!(is_same || skipped.contains(&node), "{}", what());
        }
    }

    /// Another device cannot read one of the lost entries, or has not received everything yet.
    fn check_others(&mut self) {
        let mut cuts = self.closings();
        let ends = self.ends() | self.history.last_of_branches(self.new);
        cuts.push(self.removal(&self.history, ends));
        let before_x = one(FIRST_OF_X) - 1;
        for cuts in &cuts {
            for here in subsets(self.chain | self.new | self.ends()) {
                check_messages(&self.history, here | before_x, cuts);
            }
        }
        for entry in members(self.lost()) {
            for content in [Content::Locked, Content::NewerFormat] {
                let read = self.history.set_content(entry, content);
                for cuts in self.closings() {
                    let messages = check_messages(&self.history, self.here, &cuts);
                    assert_eq!(messages & self.read, 0);
                }
                self.history.set_content(entry, read);
            }
        }
    }
}

/// B:1 vouches for the entries of Y.
const VOUCHED: Item = Item {
    log: 4,
    prev: None,
    deps: 1 | 1 << Y2,
};

/// The history with one more entry.
fn with(history: &History, item: Item, ops: Vec<Op>) -> History {
    let mut history = history.clone();
    history.write(item, ops);
    history.build();
    history
}

/// Goes through these histories of X, with all of these fates of its entries.
fn each_again(
    histories: &[History],
    fates: &[Vec<Fate>],
    authors: &[Author],
    visit: impl Fn(Again) + Sync,
) {
    in_parallel(histories, |old| {
        for (fates, author) in fates
            .iter()
            .flat_map(|fates| authors.iter().map(move |author| (fates, author)))
        {
            if let Some(again) = Again::new(old, fates, *author) {
                visit(again);
            }
        }
    });
}

/// Everything that can happen to so many entries.
fn all_fates(entries: usize) -> Vec<Vec<Fate>> {
    lists(entries, |_| vec![Fate::Read, Fate::Damaged, Fate::Missing])
}

const CHANGES: [Change; 11] = [
    Change::Nothing,
    Change::Write,
    Change::Rename,
    Change::Folder,
    Change::Nest,
    Change::DeleteFolder,
    Change::File,
    Change::DeleteFile,
    Change::Pin,
    Change::Unpin,
    Change::Answer,
];

/// Every list of changes, one for each entry.
fn each_change(shape: &Shape) -> Vec<History> {
    each_change_of(shape, |_| CHANGES.to_vec())
}

/// The same with fewer changes for some entries.
fn each_change_of(shape: &Shape, choices: impl Fn(usize) -> Vec<Change>) -> Vec<History> {
    let changes = lists(shape.len(), choices);
    changes.iter().map(|list| ops_of(list, shape)).collect()
}

/// A:1 creates three folders, one in another or not. X:1 does nothing, and each later entry of X
/// moves one folder to any place where it can be. This can be the place from which it came.
fn each_tree(shape: &Shape) -> Vec<History> {
    let folders = [D, E, node_id(0xd3, 2)];
    // For each folder, the one that it is in.
    let start = [
        [None, None, None],
        [None, Some(0), None],
        [None, Some(0), Some(0)],
        [None, Some(0), Some(1)],
    ];
    let id = |folder: Option<usize>| folder.map_or(ROOT, |folder| folders[folder]);
    let first = start.map(|parents| {
        let created = parents.into_iter().enumerate();
        let created = created.map(|(folder, parent)| create(folders[folder], id(parent), "a"));
        let mut ops = before_x(created.collect());
        ops.push(vec![]);
        // This is after each entry of X.
        (vec![parents], ops)
    });
    let mut trees = first.to_vec();
    for prev in &shape[1..] {
        let mut longer = Vec::new();
        for (seen, ops) in &trees {
            let parents = seen[prev.unwrap_or(0)];
            for (folder, parent) in (0..3)
                .flat_map(|folder| [None, Some(0), Some(1), Some(2)].map(|parent| (folder, parent)))
            {
                let mut above = std::iter::successors(parent, |above| parents[*above]);
                if parents[folder] == parent || above.any(|above| above == folder) {
                    continue;
                }
                let (mut parents, mut seen, mut ops) = (parents, seen.clone(), ops.clone());
                parents[folder] = parent;
                seen.push(parents);
                ops.push(vec![rename(folders[folder], id(parent), "a")]);
                longer.push((seen, ops));
            }
        }
        trees = longer;
    }
    trees.iter().map(|(_, ops)| old_log(ops, shape)).collect()
}

const AUTHORS: [Author; 3] = [
    Author {
        remembers: true,
        has_little_space: false,
        forgets_a_branch: false,
    },
    Author {
        remembers: true,
        has_little_space: true,
        forgets_a_branch: false,
    },
    Author {
        remembers: false,
        has_little_space: false,
        forgets_a_branch: false,
    },
];

/// An entry of X is broken, so nobody can use those after it either. X writes all changes again in
/// a new log and settles the entries, without waiting for the end of the old log. Then everybody
/// has what X has on its disk, with one version of each file and without a message. This stays so
/// if the entries act after all.
///
/// Less holds if X does not remember what was in the entries that it cannot read. Its pins from
/// them are lost. If the entries act after all, a file can have a second version with the same
/// contents.
#[test]
fn author_publishes_again_after_a_broken_entry() {
    each_again(
        &each_change(&in_a_row(2)),
        &all_fates(2),
        &AUTHORS,
        |again| {
            again.check();
            again.check_arrivals();
        },
    );
    // A pin keeps a lost version that X has replaced or deleted later. Then two of them.
    let pinned = [Change::Write, Change::Pin, Change::Write, Change::Pin];
    for last in [Change::Write, Change::DeleteFile] {
        for kept in [2, 4] {
            let mut changes = pinned[..kept].to_vec();
            changes.push(last);
            let mut fates = vec![Fate::Read; changes.len()];
            fates[0] = Fate::Damaged;
            let old = ops_of(&changes, &in_a_row(changes.len()));
            each_again(&[old], &[fates], &AUTHORS, |again| {
                again.check();
                again.check_arrivals();
            });
        }
    }
    let changes = lists(2, |_| CHANGES[..4].to_vec());
    let shape = in_a_row(2);
    let histories: Vec<_> = changes.iter().map(|list| ops_of(list, &shape)).collect();
    each_again(&histories, &all_fates(2), &AUTHORS[..1], |mut again| {
        again.check_others();
    });
}

/// Like [`AUTHORS`], and one that has forgotten the first branch.
const FORKED: [Author; 4] = [
    AUTHORS[0],
    AUTHORS[1],
    AUTHORS[2],
    Author {
        forgets_a_branch: true,
        ..AUTHORS[0]
    },
];

/// Two branches of one entry, after a common one.
const TWO_BRANCHES: &Shape = &[None, Some(0), Some(0)];

const CHANGES_OF_BRANCHES: [Change; 4] = [
    Change::Write,
    Change::Rename,
    Change::Nest,
    Change::DeleteFile,
];

/// The common entry of [`TWO_BRANCHES`] is broken or not, and so is the end of each branch.
fn fates_of_branches() -> Vec<Vec<Fate>> {
    lists(3, |entry| match entry {
        0 => vec![Fate::Read, Fate::Damaged, Fate::Missing],
        _ => vec![Fate::Read, Fate::Damaged],
    })
}

/// The log of X has a fork. X publishes the changes of all broken branches again, settles each part
/// and names the end of each branch. The branches can act later, one at a time or together. If X
/// remembers all of them, the files stay as X has them, also if both branches have changed the same
/// file or moved the same folder. For what X has forgotten, see [`Again::check_forgotten`].
#[test]
fn author_publishes_two_branches_again() {
    let histories = each_change_of(TWO_BRANCHES, |entry| match entry {
        0 => vec![Change::Folder],
        _ => CHANGES_OF_BRANCHES.to_vec(),
    });
    each_again(&histories, &fates_of_branches(), &FORKED, |again| {
        again.check();
        again.check_arrivals();
    });

    // Two branches rename f, and only one of them is damaged. The new entry has to name both that
    // are left: with the short one alone, it would not be later than the other name.
    let changes = [
        Change::Nothing,
        Change::Folder,
        Change::Rename,
        Change::Rename,
    ];
    let history = ops_of(&changes, &[None, None, Some(0), Some(0)]);
    let fates = [2, 3].map(|damaged| {
        let mut fates = vec![Fate::Read; 4];
        fates[damaged] = Fate::Damaged;
        fates
    });
    each_again(&[history], &fates, &FORKED, |again| {
        again.check();
        again.check_arrivals();
    });
}

/// Each branch moves one of three folders. This can be the same one, or the two moves would put two
/// folders into each other.
#[test]
fn author_moves_folders_of_two_branches_again() {
    let fates = [
        [Fate::Read, Fate::Damaged, Fate::Damaged],
        [Fate::Damaged, Fate::Read, Fate::Read],
        [Fate::Missing, Fate::Read, Fate::Damaged],
    ];
    let fates = fates.map(|fates| fates.to_vec());
    let authors = [FORKED[1], FORKED[3]];
    each_again(&each_tree(TWO_BRANCHES), &fates, &authors, |again| {
        again.check();
        again.check_arrivals();
    });
}

/// X:1 moves d into e, and X:2 moves it out again. Without having seen this, Y:2 moves e into d. X:1
/// is missing and X:2 is damaged, so X moves d again, to where it is. It does not move e, because
/// everybody has e where X has it, and X has not moved it.
///
/// Then X:1 is found, but nobody can read X:2. Now the `Move` of e would make a circle, so it is
/// left out with a message, although d moves out again after that. So e goes back to its old place.
/// This needs no fork, but Y:2 can also be an entry on another branch of X.
#[test]
fn part_of_a_chain_can_undo_a_move_of_somebody_else() {
    let list = items(&[
        (0, None, &[]),
        (2, None, &[0]),
        (2, Some(1), &[]),
        (1, None, &[0]),
        (1, Some(3), &[]),
        (3, None, &[0, 4]),
    ]);
    let [x1, x2, y2, again] = [1, 2, 4, 5];
    let history = History::new(&[A, Y, X, X_NEW], &list, |entry| match entry {
        0 => vec![create(D, ROOT, "d"), create(E, ROOT, "e")],
        1 => vec![rename(D, E, "d")],
        2 => vec![rename(D, ROOT, "d")],
        4 => vec![rename(E, D, "e")],
        5 => vec![rename(D, ROOT, "d"), settle(StepNo(x2), 1)],
        _ => vec![],
    });
    let cuts = [history.closing(2, None)];
    let skipped = Notice::MoveSkipped(OpId {
        entry: history.entries[y2].hash,
        op: 0,
    });
    for (missing, above_e, notices) in [
        // This is what X has on its disk.
        (one(again), D, vec![]),
        (one(x1) | one(x2), D, vec![]),
        (one(x2), ROOT, vec![skipped]),
        (0, D, vec![]),
    ] {
        let state = history.state(history.all() & !missing, &cuts).snapshot;
        assert_eq!(parent(&state, D), Some(ROOT));
        assert_eq!(parent(&state, E), Some(above_e), "missing: {missing:b}");
        assert_eq!(state.notices, BTreeSet::from_iter(notices));
    }
}

/// The exception for [`part_of_a_chain_can_undo_a_move_of_somebody_else`] is not for what X has
/// moved again. X:1 moves d into e. After it, one branch moves e into g and then into d, which would
/// make a circle. The other branch moves e to the root, so X does this again in its new log.
///
/// With only the first branch, this new `Move` has to win. Without the `Settle` it would not, and
/// the check has to find this, although there is also an old `Move` of e that was left out.
#[test]
fn new_move_that_loses_is_found() {
    let g = node_id(0xd3, 2);
    let folders = [(D, "d"), (E, "e"), (g, "g")];
    let mut ops = before_x(folders.map(|(id, name)| create(id, ROOT, name)).to_vec());
    ops.extend([
        vec![rename(D, E, "d")],
        vec![rename(E, g, "e"), rename(E, D, "e")],
        vec![],
        vec![rename(E, ROOT, "e")],
    ]);
    let old = old_log(&ops, &[None, Some(0), Some(0), Some(2)]);
    let fates = [Fate::Read, Fate::Damaged, Fate::Damaged, Fate::Damaged];
    let mut again = Again::new(&old, &fates, AUTHORS[0]).expect("it is broken");
    again.check_arrivals();

    let right = again.whole;
    again.whole = History::new(AGAIN, &right.items, |entry| {
        let ops = right.ops(entry).map(|(_, op)| op.clone());
        ops.filter(|op| !matches!(op, Op::Settle { .. })).collect()
    });
    let check = std::panic::AssertUnwindSafe(|| again.check_arrivals());
    let found = std::panic::catch_unwind(check).expect_err("the new `Move` has lost");
    let found = found.downcast::<String>().expect("it has a text");
    assert!(found.contains("arrived: 10000,"), "{found}");
}

/// X has gone back to an old copy and does not know yet that there was another branch. So its new
/// entry cannot name the end of this branch. The two are like the work of two devices that have not
/// seen each other: the name from the old branch can win, but the contents of both are there. That
/// X names the end in its next entry does not change this.
#[test]
fn branch_that_the_author_does_not_know_is_concurrent() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![create(F, ROOT, "f"), put(F, &[], 0)]);
    let old = X_NEW;
    let x1 = story.write(old, None, &[a1], vec![]);
    let x2 = story.write(old, Some(x1), &[], vec![put(F, &[version(a1, 1)], 1)]);
    let x3 = story.write(old, Some(x2), &[], vec![rename(F, ROOT, "first branch")]);
    let change = |base: &[VersionId]| vec![put(F, base, 2), rename(F, ROOT, "second branch")];
    let other = story.write(old, Some(x1), &[], change(&[version(a1, 1)]));
    let mut again = change(&[version(a1, 1), version(other, 0)]);
    again.push(settle(other, 1));
    let again = story.write(X, None, &[a1], again);
    story.write(X, Some(again), &[], vec![settle(x3, 0)]);

    let state = state_of(&story);
    let place = state.nodes[&F].place.clone();
    assert_eq!(place, Some((ROOT, "first branch".to_owned())));
    let written = [hash(&story, again), hash(&story, x2)];
    assert_eq!(versions(&state, F), written);
}

/// X creates f and a folder, and moves f into the folder with a new name. All of this is damaged,
/// so X can settle nothing. It publishes the files again, and then it moves f out and deletes the
/// folder. Somebody else still has the old entries. Neither the old name nor the folder comes back,
/// because the first new entry says that it is later than the end of the old log.
#[test]
fn name_from_a_damaged_end_does_not_come_back() {
    for (old, new) in [(X, X_NEW), (X_NEW, X)] {
        let mut story = Story::default();
        let first = vec![create(F, ROOT, "first"), put(F, &[], 1)];
        let x1 = story.write(old, None, &[], first);
        let x2 = story.write(old, Some(x1), &[], vec![create(D, ROOT, "d")]);
        let x3 = story.write(old, Some(x2), &[], vec![rename(F, D, "old")]);
        let again = vec![
            create(D, ROOT, "d"),
            delete(D, &[version(x2, 0)]),
            create(F, D, "old"),
            put(F, &[version(x1, 1)], 1),
            rename(D, ROOT, "d"),
            rename(F, D, "old"),
            settle(x3, 0),
        ];
        let again = story.write(new, None, &[], again);
        let next = vec![rename(F, ROOT, "new"), delete(D, &[version(again, 0)])];
        story.write(new, Some(again), &[], next);

        let without = run(&story.build()[3..]);
        for state in [without, state_of(&story)] {
            assert_eq!(state.nodes[&F].place, Some((ROOT, "new".to_owned())));
            assert_eq!(state.nodes[&F].versions.len(), 1);
            assert!(!state.nodes[&D].shown);
            assert_eq!(state.notices, BTreeSet::new());
        }
    }
}

/// The `Settle`s of a device whose user restores these lost entries of X with a button. It settles
/// only them. If they have settled others, it repeats the order, but leaves the decision to the
/// user. It does this only for entries that are here, because a thief can have made up a name.
fn settle_restored(history: &History, restored: Set, here: Set) -> Vec<Op> {
    let ordered = members(restored).flat_map(|entry| history.settle_names(entry));
    let ordered = ordered.filter(|last| {
        let named = history.named(*last);
        named.is_some_and(|named| has(here, named))
    });
    let mut ops: Vec<Op> = ordered.map(|last| Op::Settle { last, count: 0 }).collect();
    let own = history.settle_only(restored, 0, here, 0).into_iter();
    ops.extend(own.map(|(last, count)| settle(StepNo(last), count)));
    ops
}

/// Y was removed, and its names for f are lost. X:2 renames f and settles them, and it also settles
/// an entry of B that nobody has written. X:1 before it is broken. The user of C restores the name
/// from X:2. This does not answer for the entries of Y. But if they act later, their names do not
/// win. And C:1 is not later than what B does after it, although X:2 says so.
#[test]
fn restoring_repeats_only_the_order() {
    let [y2, x1, x2, c1, c2] = [2, 3, 4, 5, 6];
    let list = items(&[
        (0, None, &[]),
        (1, None, &[0]),
        (1, Some(1), &[]),
        (2, None, &[0]),
        (2, Some(x1), &[]),
    ]);
    let after_a = |log: usize, named: Set| Item {
        log,
        prev: None,
        deps: one(0) | named,
    };
    for (count, fate) in [1, 2, u32::MAX]
        .into_iter()
        .flat_map(|count| [Fate::Damaged, Fate::Missing].map(|fate| (count, fate)))
    {
        let mut history = History::new(LOSS, &list, |entry| match entry {
            0 => vec![create(F, ROOT, "f")],
            1 => vec![rename(F, ROOT, "y1")],
            2 => vec![rename(F, ROOT, "y2")],
            4 => vec![
                rename(F, ROOT, "x"),
                settle(StepNo(y2), count),
                settle_made_up(B, 9, count),
            ],
            _ => vec![],
        });
        let all = history.all();
        let here = suffer(&mut history, x1, fate, all);
        let mut ops = vec![rename(F, ROOT, "x")];
        ops.extend(settle_restored(&history, one(x2), here));
        let history = with(&history, after_a(3, 0), ops);
        let here = here | one(c1);

        for cut in [history.closing(2, None), history.removal(X.0, 0)] {
            let mut cuts = vec![history.removal(Y.0, 0), cut];
            let check = |history: &History, here: Set, cuts: &[SmallCut], messages, name: &str| {
                let what = || history.describe(here, cuts) + &history.describe_ops();
                assert_eq!(check_messages(history, here, cuts), messages, "{}", what());
                let state = history.state(here, cuts);
                let place = state.snapshot.nodes[&F].place.clone();
                assert_eq!(place, Some((ROOT, name.to_owned())), "{}", what());
            };
            check(&history, here, &cuts, one(y2), "x");
            // B:1 vouches for Y:2.
            let vouched = with(&history, after_a(4, one(y2)), vec![]);
            check(&vouched, here | one(c2), &cuts, 0, "x");
            // B:1 names C:2, which is missing, and gives f another name.
            let next = Item {
                log: 3,
                prev: Some(c1),
                deps: 0,
            };
            let later = with(&history, next, vec![]);
            let later = with(&later, after_a(4, one(c2)), vec![rename(F, ROOT, "b")]);
            cuts.push(later.closing(3, Some(c1)));
            check(&later, here | one(c2 + 1), &cuts, one(y2), "b");
        }
    }
}

/// The folders that X has moved are where it has put them, although they can be in one another
/// before.
#[test]
fn author_moves_folders_again() {
    let fates = [vec![Fate::Damaged, Fate::Read, Fate::Read]];
    each_again(&each_tree(&in_a_row(3)), &fates, &AUTHORS[..2], |again| {
        again.check();
        again.check_arrivals();
    });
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
#[derive(Debug, Default)]
struct Seen {
    vouched: AtomicU64,
    brought_in: AtomicU64,
    through_a_thief: AtomicU64,
    circles: AtomicU64,
    /// Circles without a fork. They need a made-up name.
    made_up_circles: AtomicU64,
    turned: Turned,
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
    assert!(seen.made_up_circles.into_inner() > 3);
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
    let has_forks = random_settle.below(3) != 0;
    for _ in 0..steps {
        let count = world.history.items.len();
        let device = random.below(3);
        let settled = random_settle.below(5) as u32;
        world.settle = match (
            random_settle.below(6),
            random_settle.one_of(world.history.all()),
        ) {
            (0 | 1, Some(last)) => Some(settle(StepNo(last), settled)),
            (2, _) => {
                let log = random_settle.below(LONG.len());
                let longest = members(world.history.of_log(log))
                    .map(|entry| world.history.entries[entry].at.seq)
                    .max();
                let seq = 1 + random_settle.below(longest.unwrap_or(0) as usize + 3) as u64;
                Some(settle_made_up(LONG[log], seq, settled))
            }
            _ => None,
        };
        match random.below(12) {
            // The thief.
            0..=2 if count < 20 => {
                let log = random.below(3);
                let own = world.history.of_log(log);
                let mut prev = random.one_of(own).filter(|_| random.below(4) != 0);
                if !has_forks {
                    prev = members(own).last();
                }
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
        check_long_times(&world.history, &state, seen, &what);
    }

    // Any part of the entries, with all logs closed. So much more is replaced.
    let cuts = world.history.all_closed();
    for _ in 0..4 {
        let here = (random_settle.next() | random_settle.next()) as Set & world.history.all();
        let state = world.history.state(here, &cuts);
        let what = || format!("seed {seed} {}", world.history.describe(here, &cuts));
        check_what_acts(&world.history, here, &cuts, &state);
        check_long_times(&world.history, &state, seen, &what);
    }
}

fn check_long_times(history: &History, state: &State, seen: &Seen, what: &dyn Fn() -> String) {
    for (entry, time) in check_order(history, state, &seen.turned, what) {
        assert_eq!(state.time(entry), time, "#{entry} {}", what());
    }
    let (_, reached) = history.times(state.acting);
    let circles = u64::from(has_circle(&reached));
    seen.circles.fetch_add(circles, Ordering::Relaxed);
    if !history.has_fork() {
        seen.made_up_circles.fetch_add(circles, Ordering::Relaxed);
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
    let turned = Turned::default();
    let start = RUNS.load(Ordering::Relaxed);
    space.each_in_parallel(|items| {
        shapes.fetch_add(1, Ordering::Relaxed);
        let history = History::new(space.logs, items, own_files);
        for cuts in cut_lists(&history, most) {
            lists.fetch_add(1, Ordering::Relaxed);
            let table = Table::new(&history, &cuts);
            check_times(&table, &turned);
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
    for (histories, entries) in [(each_change(&in_a_row(3)), 3), (each_tree(&in_a_row(4)), 4)] {
        let count = AtomicU64::new(0);
        each_again(&histories, &all_fates(entries), &AUTHORS, |mut again| {
            count.fetch_add(1, Ordering::Relaxed);
            again.check();
            again.check_arrivals();
            if entries == 3 {
                again.check_others();
            }
        });
        println!("{count:?} histories, {RUNS:?} states");
    }
}

// Shapes with four entries of X.
const LONGER_BRANCH: &Shape = &[None, Some(0), Some(1), Some(0)];
const TWO_COMMON: &Shape = &[None, Some(0), Some(1), Some(1)];
const THREE_BRANCHES: &Shape = &[None, Some(0), Some(0), Some(0)];

/// The old log of X has two branches, or three. They start with a common entry or without one, or
/// with two common ones. Any entry can be broken.
#[test]
#[ignore = "takes minutes"]
fn large_losses_of_two_branches() {
    let few = |shape: &Shape| each_change_of(shape, |_| CHANGES_OF_BRANCHES.to_vec());
    check_branches("no common entry", &each_change(&[None, None]), 2);
    check_branches("a common entry", &each_change(TWO_BRANCHES), 3);
    check_branches("a longer branch", &few(LONGER_BRANCH), 4);
    check_branches("two common entries", &few(TWO_COMMON), 4);
    check_branches("three branches", &few(THREE_BRANCHES), 4);
}

/// The same for folders that the branches move.
#[test]
#[ignore = "takes minutes"]
fn large_folders_of_two_branches() {
    check_branches("a common entry", &each_tree(TWO_BRANCHES), 3);
    check_branches("a longer branch", &each_tree(LONGER_BRANCH), 4);
    check_branches("three branches", &each_tree(THREE_BRANCHES), 4);
}

/// Everything that can happen to the entries of X in these histories, with every kind of author.
fn check_branches(name: &str, histories: &[History], entries: usize) {
    let authors = subsets(0b111).map(|choice| Author {
        remembers: has(choice, 0),
        has_little_space: has(choice, 1),
        forgets_a_branch: has(choice, 2),
    });
    let authors: Vec<Author> = authors.collect();
    let count = AtomicU64::new(0);
    each_again(histories, &all_fates(entries), &authors, |mut again| {
        count.fetch_add(1, Ordering::Relaxed);
        again.check();
        again.check_arrivals();
        if entries < 4 && again.new.count_ones() < 3 {
            again.check_others();
        }
    });
    println!("{name}: {count:?} histories, {RUNS:?} states");
}

/// The new log of X in histories with 5 entries before it, and circles in larger ones.
#[test]
#[ignore = "takes minutes"]
fn large_forks() {
    let (histories, turned) = (AtomicU64::new(0), AtomicU64::new(0));
    each_new_log(5, |history, new| {
        histories.fetch_add(1, Ordering::Relaxed);
        check_new_log(history, new, &turned);
    });
    println!("{histories:?} histories, {turned:?} with an exception, {RUNS:?} states");
    for (logs, entries) in [(&[X, B][..], 6), (&[X, B, C], 5)] {
        let (histories, circles) = (AtomicU64::new(0), AtomicU64::new(0));
        small(logs, entries).each_in_parallel(|items| {
            histories.fetch_add(1, Ordering::Relaxed);
            check_forks(&History::new(logs, items, |_| vec![]), &circles);
        });
        println!("{histories:?} histories, {circles:?} circles");
    }
}

/// Every log is closed. So all sets of 6 entries that have arrived act, and all circles are here.
#[test]
#[ignore = "takes minutes"]
fn large_circles() {
    let turned = Turned::default();
    let shapes = AtomicU64::new(0);
    small(&[X, B, C], 6).each_in_parallel(|items| {
        shapes.fetch_add(1, Ordering::Relaxed);
        let history = History::new(&[X, B, C], items, own_files);
        check_times(&Table::new(&history, &history.all_closed()), &turned);
    });
    println!("{shapes:?} histories with repetitions, {RUNS:?} states, {turned:?}");
}

/// Two `Settle`s in histories of 4 entries, and one in histories of 5.
#[test]
#[ignore = "takes minutes"]
fn large_settled_names() {
    let turned = Turned::default();
    let histories = AtomicU64::new(0);
    for (logs, entries, settles) in [
        (LOGS[0], 3, 1),
        (LOGS[1], 3, 1),
        (LOGS[2], 4, 1),
        (&[X, B], 4, 2),
        (&[X, B, C], 3, 2),
        (&[X, B], 5, 1),
    ] {
        each_settle(logs, entries, settles, |history| {
            histories.fetch_add(1, Ordering::Relaxed);
            let lists = match entries {
                3 => cut_lists(history, 1),
                4 => few_cuts(history).to_vec(),
                _ => vec![history.all_closed()],
            };
            for cuts in lists {
                check_times(&Table::new(history, &cuts), &turned);
            }
        });
        println!("{histories:?} histories, {RUNS:?} states, {turned:?}");
    }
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
fn large_losses_of_vouched_entries() {
    each_loss_of_vouched_entries(4);
}

#[test]
#[ignore = "takes minutes"]
fn large_number_of_long_histories() {
    println!("{:#?}", each_long_history(0..1_000_000));
}
