//! The logical time of the acting entries.

use std::collections::{BTreeMap, BTreeSet};

use model::input::Entry;
use wire::{Hash32, LogHead, Op};

use super::entries::{deps, ops};
use super::logs::Logs;

/// For each acting entry, the entries that it follows.
type Links = BTreeMap<Hash32, BTreeSet<Hash32>>;

/// One more than the largest time among the entries that an entry follows, and 1 if there are
/// none. It follows the entry before it, those in its `deps` and those that it settles. If a named
/// entry does not act, its replacements are used, except those that would close a circle.
pub(crate) fn times(logs: &Logs) -> BTreeMap<Hash32, u64> {
    let mut real = Links::new();
    let mut replaced = Links::new();
    for hash in &logs.acting {
        let entry = logs.entries.known[hash];
        let real = real.entry(*hash).or_default();
        let replaced = replaced.entry(*hash).or_default();
        // Nothing has the hash of the entry before the first one.
        real.extend(logs.acting.get(&entry.prev_hash));
        for name in deps(entry).iter().chain(settled(entry)) {
            if logs.acts(name) {
                real.insert(name.hash);
            } else {
                replaced.extend(logs.replacements(name));
            }
        }
    }

    // First, an entry is no replacement for a name in an entry that it follows, nor for one in
    // itself. This looks only at the real links. Otherwise a made-up name could close a circle with
    // everything that comes after it.
    for (hash, targets) in &mut replaced {
        targets.retain(|target| !leads_to(&real, *target, *hash));
    }

    // Then a replacement is left out if it leads back to the entry itself through any links, those of
    // other replacements too. All such replacements are found first and left out together.
    let all = union(&real, &replaced);
    let mut kept = replaced;
    for (hash, targets) in &mut kept {
        targets.retain(|target| !leads_to(&all, *target, *hash));
    }
    let links = union(&real, &kept);

    let mut times = BTreeMap::new();
    while times.len() < links.len() {
        let done = times.len();
        for (hash, targets) in &links {
            // Nothing if one of them has no time yet.
            let known: Option<Vec<u64>> = targets
                .iter()
                .map(|target| times.get(target).copied())
                .collect();
            if let Some(known) = known {
                times.insert(*hash, 1 + known.into_iter().max().unwrap_or(0));
            }
        }
        // Real links cannot make a circle, because an entry names others by their hashes.
        assert!(
            times.len() > done,
            "the entries follow each other in a circle"
        );
    }
    times
}

/// The `last` of each `Settle` in this entry. For the time, such a name is the same as one in `deps`.
/// It does not matter whether there is such an entry, nor whether the device of this one was removed.
fn settled(entry: &Entry) -> impl Iterator<Item = &LogHead> {
    ops(entry).iter().filter_map(|op| match op {
        Op::Settle { last, .. } => Some(last),
        _ => None,
    })
}

fn union(one: &Links, two: &Links) -> Links {
    let mut all = one.clone();
    for (hash, targets) in two {
        all.entry(*hash).or_default().extend(targets);
    }
    all
}

fn leads_to(links: &Links, from: Hash32, to: Hash32) -> bool {
    let mut reached = BTreeSet::from([from]);
    let mut left = vec![from];
    while let Some(hash) = left.pop() {
        for next in &links[&hash] {
            if reached.insert(*next) {
                left.push(*next);
            }
        }
    }
    reached.contains(&to)
}
