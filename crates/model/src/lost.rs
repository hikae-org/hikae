//! Entries that do not act, and which of them are lost.
//!
//! The words *lost* and *settled* are explained in [`snapshot`](crate::snapshot), and what a chain is
//! in [`Notice::Recoverable`](crate::snapshot::Notice::Recoverable).

use std::collections::BTreeMap;

use wire::{LogHead, Op};

use crate::input::{Content, Entry, LogId};
use crate::log::{EntryNo, Logs};

/// An entry that is here, accepted or not, but does not act.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Inactive<'a> {
    pub(crate) entry: &'a Entry,
    /// The place in the list of the entry before it. `None` if that one acts or is missing, or if
    /// there is none.
    pub(crate) before: Option<usize>,
    is_lost: bool,
    is_settled: bool,
}

impl Inactive<'_> {
    /// Whether the user is told that this entry is lost, maybe with a message about a later one.
    pub(crate) fn is_reported(&self) -> bool {
        self.is_lost && !self.is_settled && has_changes(self.entry)
    }

    fn is_readable(&self) -> bool {
        matches!(self.entry.content, Content::Opened(_))
    }

    /// Whether the entry can be read, does nothing with files, and nobody has settled it.
    pub(crate) fn is_without_changes(&self) -> bool {
        self.is_readable() && !self.is_settled && !has_changes(self.entry)
    }
}

/// Whether the entry can be read and does anything with files. What these operations are is the same
/// for every reader: an entry with an unknown one cannot be read.
fn has_changes(entry: &Entry) -> bool {
    let Content::Opened(body) = &entry.content else {
        return false;
    };
    body.ops.iter().any(|op| match op {
        Op::Create { .. }
        | Op::Put { .. }
        | Op::Move { .. }
        | Op::Delete { .. }
        | Op::Pin { .. }
        | Op::Unpin { .. } => true,
        Op::PackAdded { .. } | Op::PackRetired { .. } | Op::Ack { .. } | Op::Settle { .. } => false,
    })
}

/// The entries that a `Settle` in this entry names, each with the count.
pub(crate) fn settled_by(entry: &Entry) -> impl Iterator<Item = (&LogHead, u32)> {
    let ops: &[Op] = match &entry.content {
        Content::Opened(body) => &body.ops,
        Content::Locked | Content::Damaged | Content::NewerFormat => &[],
    };
    ops.iter().filter_map(|op| match op {
        Op::Settle { last, count } => Some((last, *count)),
        _ => None,
    })
}

/// The largest count of every name that settles something now.
#[derive(Debug, Default)]
pub(crate) struct Settled(BTreeMap<LogHead, u32>);

impl Settled {
    /// This goes through all acting entries.
    pub(crate) fn new(logs: &Logs) -> Self {
        let mut counts: BTreeMap<LogHead, u32> = BTreeMap::new();
        for no in logs.acting_entries() {
            let entry = logs.entry(no);
            if !logs.is_removed(entry.at.device) {
                for (last, count) in settled_by(entry) {
                    let largest = counts.entry(*last).or_default();
                    *largest = count.max(*largest);
                }
            }
        }
        Self(counts)
    }
}

/// The entries of a log that do not act, each after the one before it.
pub(crate) fn inactive<'a>(logs: &'a Logs, log: LogId, settled: &Settled) -> Vec<Inactive<'a>> {
    let is_removed = logs.is_removed(log.0);
    let is_closed = logs.is_closed(log);
    let mut found: Vec<Inactive<'a>> = Vec::new();
    let accepted = logs
        .stopped(log)
        .map(|no| (Held::Accepted(no), None, false));
    let early = logs.first_early(log);
    let early = early.map(|entry| (Held::Early(entry), None, true));
    let mut queue: Vec<(Held<'a>, Option<usize>, bool)> = accepted.chain(early).collect();
    while let Some((held, before, is_cut_off)) = queue.pop() {
        let (entry, counts) = match held {
            Held::Accepted(no) => (logs.entry(no), logs.counts(no)),
            Held::Early(entry) => (entry, !is_removed),
        };
        let place = found.len();
        let is_readable = matches!(entry.content, Content::Opened(_));
        found.push(Inactive {
            entry,
            before,
            is_lost: is_readable && (!counts || is_closed && is_cut_off),
            is_settled: false,
        });
        let is_cut_off = is_cut_off || matches!(entry.content, Content::Damaged);
        let mut add = |held| queue.push((held, Some(place), is_cut_off));
        match held {
            Held::Accepted(no) => logs
                .next(no)
                .iter()
                .copied()
                .map(Held::Accepted)
                .for_each(&mut add),
            Held::Early(entry) => logs.next_early(entry).map(Held::Early).for_each(&mut add),
        }
    }
    // How many entries are settled: this one and those before it.
    let mut left = vec![0; found.len()];
    for place in (0..found.len()).rev() {
        let entry = &mut found[place];
        let named = settled.0.get(&entry.entry.head()).copied();
        let count = named.unwrap_or(0).max(left[place]);
        entry.is_settled = count > 0;
        if let Some(before) = entry.before {
            left[before] = count.saturating_sub(1).max(left[before]);
        }
    }
    found
}

#[derive(Clone, Copy)]
enum Held<'a> {
    Accepted(EntryNo),
    /// The one before it is missing, or waits for another one itself.
    Early(&'a Entry),
}

/// The last entry of every chain in all logs.
pub(crate) fn chains(logs: &Logs) -> Vec<LogHead> {
    let can_lose = |log: &LogId| {
        (logs.is_removed(log.0) || logs.is_closed(*log))
            && (logs.stopped(*log).next().is_some() || logs.first_early(*log).next().is_some())
    };
    let losing: Vec<LogId> = logs.ids().filter(can_lose).collect();
    if losing.is_empty() {
        return vec![];
    }
    let settled = Settled::new(logs);
    let mut ends = Vec::new();
    for log in losing {
        let entries = inactive(logs, log, &settled);
        // Whether another entry of a chain comes after this one.
        let mut is_followed = vec![false; entries.len()];
        for (place, entry) in entries.iter().enumerate().rev() {
            if entry.is_reported() && !is_followed[place] {
                ends.push(entry.entry.head());
            }
            if let Some(before) = entry.before {
                is_followed[before] |= is_followed[place] || entry.is_reported();
            }
        }
    }
    ends
}
