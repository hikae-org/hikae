//! Entries of removed devices: for which ones somebody vouches, and for which ones this device has
//! to.

use std::collections::BTreeSet;

use wire::{Hash32, LogHead};

use crate::input::LogId;
use crate::log::{Arrival, EntryNo, Logs};

/// What the entries of all devices that were not removed say about those of removed ones.
#[derive(Debug, Clone, Default)]
pub(crate) struct Vouched {
    /// The entries that one of them names in `deps`, and all before these.
    entries: BTreeSet<EntryNo>,
    /// The names of entries that are not accepted.
    missing: BTreeSet<LogHead>,
    /// The logs and the hashes of the entries before these, as far as they are known. Some of them may
    /// be accepted now. An entry in a wrong place can give the hash of another log for one of its own.
    before_missing: BTreeSet<(LogId, Hash32)>,
}

impl Vouched {
    pub(crate) fn contains(&self, no: EntryNo) -> bool {
        self.entries.contains(&no)
    }

    /// `branch` is an entry that is named and those before it, the last one first. `false` if all of
    /// them are here already.
    pub(crate) fn add(&mut self, branch: impl Iterator<Item = EntryNo>) -> bool {
        let mut is_new = false;
        for no in branch {
            // Then the entries before it are here too.
            if !self.entries.insert(no) {
                break;
            }
            is_new = true;
        }
        is_new
    }

    /// `before` are the entries before this one, as far as they are known.
    pub(crate) fn add_missing(&mut self, name: LogHead, before: impl Iterator<Item = LogHead>) {
        self.missing.insert(name);
        self.add_before(before);
    }

    /// Has to be called when an entry arrives that is not accepted yet.
    pub(crate) fn hold(&mut self, name: &LogHead, before: impl Iterator<Item = LogHead>) {
        if self.contains_missing(name) {
            self.add_before(before);
        }
    }

    fn add_before(&mut self, before: impl Iterator<Item = LogHead>) {
        for name in before {
            // Then the entries before it are here too.
            if !self.before_missing.insert((name.entry.log(), name.hash)) {
                break;
            }
        }
    }

    /// Whether somebody vouches for this entry, which is not accepted. One of those after it can still
    /// turn out to be in a wrong place. Then this one may be left when it is accepted.
    pub(crate) fn contains_missing(&self, name: &LogHead) -> bool {
        let before = (name.entry.log(), name.hash);
        self.missing.contains(name) || self.before_missing.contains(&before)
    }

    /// Whether this name was missing. Has to be called when its entry is accepted.
    pub(crate) fn accept(&mut self, name: &LogHead) -> bool {
        self.missing.remove(name)
    }

    pub(crate) fn missing(&self) -> impl Iterator<Item = LogHead> {
        self.missing.iter().copied()
    }
}

/// The entries that this device has ever applied. If one is here, so are all before it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Applied {
    /// The last ones of all branches.
    ends: BTreeSet<LogHead>,
    /// Those that were applied before the program was started again and are not accepted yet, also
    /// those before them as far as they are known.
    expected: BTreeSet<LogHead>,
    /// How many of the accepted entries were compared with `expected`.
    compared: EntryNo,
    /// The accepted ones that do not act now.
    inactive: BTreeSet<EntryNo>,
}

impl Applied {
    pub(crate) fn new(ends: BTreeSet<LogHead>) -> Self {
        Self {
            expected: ends.clone(),
            ends,
            ..Self::default()
        }
    }

    pub(crate) fn ends(&self) -> &BTreeSet<LogHead> {
        &self.ends
    }

    /// Has to be called after every change.
    pub(crate) fn update(&mut self, logs: &Logs, arrival: &Arrival) {
        for name in &arrival.held {
            if self.expected.contains(name) {
                for before in logs.before_early(*name) {
                    self.ends.remove(&before);
                    // Then those before it are here too.
                    if !self.expected.insert(before) {
                        break;
                    }
                }
            }
        }
        for no in &arrival.applied {
            self.inactive.remove(no);
        }
        self.inactive
            .extend(arrival.dropped.iter().map(|(no, _)| no));
        for no in self.compared..logs.len() {
            if self.expected.is_empty() {
                break;
            }
            if self.expected.remove(&logs.head(no)) && !logs.acts(no) {
                self.expect(logs, no);
            }
        }
        self.compared = logs.len();
        for no in &arrival.applied {
            self.go_on(logs, *no);
            let is_applied = |no: &EntryNo| logs.acts(*no) || self.inactive.contains(no);
            if !logs.next(*no).iter().any(is_applied) {
                self.ends.insert(logs.head(*no));
            }
        }
    }

    /// An entry that was applied before the program was started again does not act yet, or not any
    /// more.
    fn expect(&mut self, logs: &Logs, no: EntryNo) {
        for no in logs.branch(no) {
            if logs.acts(no) || !self.inactive.insert(no) {
                break;
            }
            self.go_on(logs, no);
        }
    }

    /// This entry was applied, so the one before it is not the end of a branch.
    fn go_on(&mut self, logs: &Logs, no: EntryNo) {
        if let Some(before) = logs.before(no) {
            self.ends.remove(&logs.head(before));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use wire::{DeviceId, EntryRef, Hash32};

    use super::*;

    /// Thousands of entries can vouch for one long branch that waits. None of them goes through the
    /// names again that another one has passed.
    #[test]
    fn waiting_entries_are_passed_only_once() {
        const LEN: u8 = 200;
        let name = |seq: u8| LogHead {
            entry: EntryRef {
                device: DeviceId([1; 32]),
                incarnation: 1,
                seq: seq.into(),
            },
            hash: Hash32([seq; 32]),
        };
        let forwards: Vec<u8> = (1..=LEN).collect();
        let backwards: Vec<u8> = (1..=LEN).rev().collect();
        for order in [forwards, backwards] {
            let looked = Cell::new(0);
            let before = |seq: u8| {
                let names = (1..seq).rev().map(name);
                names.inspect(|_| looked.set(looked.get() + 1))
            };
            let mut vouched = Vouched::default();
            for seq in &order {
                vouched.add_missing(name(*seq), before(*seq));
            }
            for seq in &order {
                vouched.hold(&name(*seq), before(*seq));
            }
            assert_eq!(vouched.before_missing.len(), usize::from(LEN) - 1);
            assert!(looked.get() <= 3 * u32::from(LEN), "{}", looked.get());
        }
    }
}
