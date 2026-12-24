//! Entries of removed devices: for which ones somebody vouches, and for which ones this device has
//! to.

use std::collections::BTreeSet;

use wire::LogHead;

use crate::log::{Arrival, EntryNo, Logs};

/// What the entries of all devices that were not removed say about those of removed ones.
#[derive(Debug, Clone, Default)]
pub(crate) struct Vouched {
    /// The entries that one of them names in `deps`, and all before these.
    entries: BTreeSet<EntryNo>,
    /// The names of entries that are not accepted.
    missing: BTreeSet<LogHead>,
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

    pub(crate) fn add_missing(&mut self, name: LogHead) {
        self.missing.insert(name);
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
    /// Those that were applied before the program was started again and are not accepted yet.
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
