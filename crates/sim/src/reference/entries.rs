//! Which entries are accepted, and how they name each other.

use std::collections::{BTreeMap, BTreeSet};

use model::input::{Content, Entry, Input};
use model::snapshot::Misplaced;
use wire::{Hash32, LogHead, Op};

/// The previous hash of the first entry of a log.
pub(crate) const NO_ENTRY: Hash32 = Hash32([0; 32]);

pub(crate) struct Entries<'a> {
    /// Everything that has arrived, each entry once. Entries in a wrong place are not here: for
    /// all other rules they do not exist.
    pub(crate) known: BTreeMap<Hash32, &'a Entry>,
    pub(crate) accepted: BTreeSet<Hash32>,
    pub(crate) refused: BTreeMap<LogHead, Misplaced>,
}

enum Place {
    Right,
    Wrong(Misplaced),
    /// The entry before this one is not accepted, so nobody knows yet.
    Unknown,
}

impl<'a> Entries<'a> {
    pub(crate) fn new(inputs: &'a [Input]) -> Self {
        let mut known: BTreeMap<Hash32, &Entry> = BTreeMap::new();
        for input in inputs {
            let Input::Entry(entry) = input else { continue };
            let kept = known.entry(entry.hash).or_insert(entry);
            // If an entry arrives several times, the best that is known about it stays.
            if rank(&entry.content) > rank(&kept.content) {
                *kept = entry;
            }
        }

        let mut accepted = BTreeSet::new();
        let mut refused = BTreeMap::new();
        // Each round accepts or refuses the entries whose previous entry was accepted before.
        loop {
            let done = accepted.len() + refused.len();
            for (hash, entry) in &known {
                match place(entry, &known, &accepted) {
                    Place::Right => {
                        accepted.insert(*hash);
                    }
                    Place::Wrong(why) => {
                        refused.insert(entry.head(), why);
                    }
                    Place::Unknown => {}
                }
            }
            if accepted.len() + refused.len() == done {
                break;
            }
        }
        known.retain(|_, entry| !refused.contains_key(&entry.head()));
        Self {
            known,
            accepted,
            refused,
        }
    }

    /// The entry with this name. The log, the number and the hash all have to fit, otherwise
    /// there is no such entry.
    pub(crate) fn named(&self, name: &LogHead) -> Option<&'a Entry> {
        let entry = self.known.get(&name.hash).copied()?;
        (entry.at == name.entry).then_some(entry)
    }

    /// The entry with this name, if it is accepted.
    pub(crate) fn named_accepted(&self, name: &LogHead) -> Option<&'a Entry> {
        self.named(name)
            .filter(|entry| self.accepted.contains(&entry.hash))
    }

    /// The entry before this one, if it has arrived. A branch belongs to one log, so an entry of
    /// another log is not on it. That such a place is wrong is known only later, once the other
    /// entry is accepted.
    pub(crate) fn previous(&self, entry: &Entry) -> Option<&'a Entry> {
        let previous = self.known.get(&entry.prev_hash).copied()?;
        (previous.at.log() == entry.at.log()).then_some(previous)
    }

    /// The entry and those before it, the last one first. Ends at a missing entry.
    ///
    /// The hashes in the inputs have to be real, so entries cannot follow each other in a circle.
    pub(crate) fn branch(&self, hash: Hash32) -> Vec<&'a Entry> {
        let last = self.known.get(&hash).copied();
        std::iter::successors(last, |entry| self.previous(entry)).collect()
    }

    /// Whether an entry before this one is missing.
    pub(crate) fn follows_a_missing_one(&self, hash: Hash32) -> bool {
        let first = self.branch(hash).last().copied();
        first.is_some_and(|first| first.prev_hash != NO_ENTRY)
    }

    /// Those of `some` that have no other of `some` after them on their branch.
    pub(crate) fn last_of_branches(&self, some: &BTreeSet<Hash32>) -> BTreeSet<LogHead> {
        let is_before_another = |hash: &Hash32| {
            some.iter().any(|other| {
                other != hash && self.branch(*other).iter().any(|entry| entry.hash == *hash)
            })
        };
        some.iter()
            .filter(|hash| !is_before_another(hash))
            .map(|hash| self.known[hash].head())
            .collect()
    }
}

/// No secret < newer format < damaged < readable.
fn rank(content: &Content) -> u8 {
    match content {
        Content::Locked => 0,
        Content::NewerFormat => 1,
        Content::Damaged => 2,
        Content::Opened(_) => 3,
    }
}

/// Compares an entry with the one that its `prev_hash` names.
fn place(entry: &Entry, known: &BTreeMap<Hash32, &Entry>, accepted: &BTreeSet<Hash32>) -> Place {
    // The number 1 and a previous hash of zeros go only together. This is checked at once.
    let is_first = entry.at.seq == 1;
    if is_first != (entry.prev_hash == NO_ENTRY) {
        return Place::Wrong(Misplaced::FirstEntry);
    }
    if is_first {
        return Place::Right;
    }
    // Everything else waits until the previous entry is accepted.
    if !accepted.contains(&entry.prev_hash) {
        return Place::Unknown;
    }
    let previous = known[&entry.prev_hash];
    if previous.at.log() != entry.at.log() {
        Place::Wrong(Misplaced::OtherLog)
    } else if previous.at.seq.checked_add(1) != Some(entry.at.seq) {
        Place::Wrong(Misplaced::Number)
    } else if entry.epoch < previous.epoch {
        Place::Wrong(Misplaced::OlderEpoch)
    } else {
        Place::Right
    }
}

pub(crate) fn is_readable(entry: &Entry) -> bool {
    matches!(entry.content, Content::Opened(_))
}

/// Nothing if the entry cannot be read.
pub(crate) fn deps(entry: &Entry) -> &[LogHead] {
    match &entry.content {
        Content::Opened(body) => &body.deps,
        Content::Locked | Content::Damaged | Content::NewerFormat => &[],
    }
}

/// Nothing if the entry cannot be read.
pub(crate) fn ops(entry: &Entry) -> &[Op] {
    match &entry.content {
        Content::Opened(body) => &body.ops,
        Content::Locked | Content::Damaged | Content::NewerFormat => &[],
    }
}
