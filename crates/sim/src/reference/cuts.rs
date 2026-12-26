//! Where logs end.

use std::collections::BTreeSet;

use model::input::{Cut, End, Input, LogId};
use model::snapshot::LogEnd;
use wire::{DeviceId, EntryRef, Hash32, LogHead};

use super::entries::Entries;

pub(crate) struct Cuts<'a> {
    all: Vec<&'a Cut>,
}

/// The entries of one log that one cut names. None of them: the log ends before its first entry.
pub(crate) type Ends = BTreeSet<LogHead>;

impl<'a> Cuts<'a> {
    pub(crate) fn new(inputs: &'a [Input]) -> Self {
        let cuts = inputs.iter().filter_map(|input| match input {
            Input::Cut(cut) => Some(cut),
            Input::Entry(_) => None,
        });
        Self {
            all: cuts.collect(),
        }
    }

    pub(crate) fn is_removed(&self, device: DeviceId) -> bool {
        self.all
            .iter()
            .any(|cut| matches!(cut, Cut::Device { device: removed, .. } if *removed == device))
    }

    /// What each removal of the device says about this log of it. A log that a removal does not
    /// name ends before its first entry.
    pub(crate) fn removals(&self, log: LogId) -> Vec<Ends> {
        let removals = self.all.iter().filter_map(|cut| match cut {
            Cut::Device { device, list } if *device == log.0 => {
                let ends = list.iter().filter(|end| end.entry.log() == log);
                Some(ends.copied().collect())
            }
            _ => None,
        });
        removals.collect()
    }

    /// What each record that closes only this log says.
    fn closings(&self, log: LogId) -> Vec<Ends> {
        let closings = self.all.iter().filter_map(|cut| match cut {
            Cut::Log { log: closed, end } if *closed == log => {
                Some(end.iter().map(|end| name(log, end)).collect())
            }
            _ => None,
        });
        closings.collect()
    }

    /// All cuts of this log. A removal of the device is one, whether it names the log or not.
    pub(crate) fn of_log(&self, log: LogId) -> Vec<Ends> {
        [self.removals(log), self.closings(log)].concat()
    }

    /// A log is closed once one of its cuts is here, no matter which. What a removal says about
    /// other logs of the device does not matter.
    pub(crate) fn end(&self, log: LogId, entries: &Entries) -> LogEnd {
        let cuts = self.of_log(log);
        if cuts.is_empty() {
            LogEnd::Open
        } else if cuts.iter().any(|ends| is_here(ends, entries)) {
            LogEnd::Closed
        } else {
            LogEnd::Waiting
        }
    }

    /// All logs that a cut names an entry of.
    pub(crate) fn named_logs(&self) -> BTreeSet<LogId> {
        let mut logs = BTreeSet::new();
        for cut in &self.all {
            match cut {
                Cut::Device { device, list } => {
                    let named = list.iter().map(|end| end.entry.log());
                    logs.extend(named.filter(|log| log.0 == *device));
                }
                Cut::Log { log, .. } => {
                    logs.insert(*log);
                }
            }
        }
        logs
    }
}

fn name(log: LogId, end: &End) -> LogHead {
    LogHead {
        entry: EntryRef {
            device: log.0,
            incarnation: log.1,
            seq: end.seq,
        },
        hash: end.hash,
    }
}

/// A cut is here if all entries that it names in this log are accepted. It does not matter
/// whether they can be read. A cut before the first entry is always here.
pub(crate) fn is_here(ends: &Ends, entries: &Entries) -> bool {
    ends.iter().all(|end| entries.named_accepted(end).is_some())
}

/// A cut covers the entries that it names and those before them. A named entry that is not
/// accepted covers nothing yet.
pub(crate) fn covers(ends: &Ends, hash: Hash32, entries: &Entries) -> bool {
    ends.iter()
        .filter_map(|end| entries.named_accepted(end))
        .flat_map(|end| entries.branch(end.hash))
        .any(|entry| entry.hash == hash)
}
