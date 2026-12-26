//! Where logs end.
//!
//! The words *cut*, *covers* and *counts* are explained in [`snapshot`](crate::snapshot).

use std::collections::{BTreeMap, BTreeSet};

use wire::{DeviceId, EntryRef, LogHead};

use crate::input::{Cut, End, LogId};
use crate::log::EntryNo;
use crate::snapshot::LogEnd;

/// All cuts that have arrived. Their order does not matter, and one that arrives twice is here only
/// once.
#[derive(Debug, Clone, Default)]
pub(crate) struct Cuts {
    /// The removals of a device, each with the logs that it names, by incarnation.
    removals: BTreeMap<DeviceId, Vec<BTreeMap<u64, LogCut>>>,
    closings: BTreeMap<LogId, Vec<LogCut>>,
}

/// What one cut says about one log.
#[derive(Debug, Clone, Default)]
struct LogCut {
    ends: BTreeSet<End>,
    /// The ends that are not accepted.
    missing: BTreeSet<End>,
    /// The entries that this cut covers.
    covered: BTreeSet<EntryNo>,
}

impl LogCut {
    fn new(ends: BTreeSet<End>) -> Self {
        Self {
            missing: ends.clone(),
            ends,
            covered: BTreeSet::new(),
        }
    }

    fn is_here(&self) -> bool {
        self.missing.is_empty()
    }
}

impl Cuts {
    /// `false` if this cut is known already. The ends are missing until they come to
    /// [`accept`](Self::accept).
    pub(crate) fn add(&mut self, cut: Cut) -> bool {
        match cut {
            Cut::Device { device, list } => {
                // Nothing looks at the logs of other devices yet.
                let own = list.into_iter().filter(|((of, _), _)| *of == device);
                // Without ends, it is the same as a log that is not named.
                let own = own.filter(|(_, ends)| !ends.is_empty());
                let logs: BTreeMap<u64, BTreeSet<End>> = own
                    .map(|((_, incarnation), ends)| (incarnation, ends))
                    .collect();
                let known = self.removals.entry(device).or_default();
                let is_same = |old: &BTreeMap<u64, LogCut>| {
                    let old = old.iter().map(|(log, cut)| (log, &cut.ends));
                    old.eq(logs.iter())
                };
                if known.iter().any(is_same) {
                    return false;
                }
                let logs = logs.into_iter();
                known.push(logs.map(|(log, ends)| (log, LogCut::new(ends))).collect());
            }
            Cut::Log { log, end } => {
                let ends = BTreeSet::from_iter(end);
                let known = self.closings.entry(log).or_default();
                if known.iter().any(|old| old.ends == ends) {
                    return false;
                }
                known.push(LogCut::new(ends));
            }
        }
        true
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.removals.is_empty() && self.closings.is_empty()
    }

    pub(crate) fn has_removals(&self) -> bool {
        !self.removals.is_empty()
    }

    pub(crate) fn is_removed(&self, device: DeviceId) -> bool {
        self.removals.contains_key(&device)
    }

    /// Has to be called for every accepted entry that a cut names. `branch` is this entry and those
    /// before it, the last one first. Returns `false` if no cut names it.
    pub(crate) fn accept(
        &mut self,
        name: LogHead,
        branch: impl Iterator<Item = EntryNo> + Clone,
    ) -> bool {
        let (device, incarnation) = name.entry.log();
        let removals = self.removals.get_mut(&device).into_iter().flatten();
        let removals = removals.filter_map(|logs| logs.get_mut(&incarnation));
        let closings = self.closings.get_mut(&name.entry.log());
        let mut is_named = false;
        for cut in removals.chain(closings.into_iter().flatten()) {
            if cut.missing.remove(&end(&name)) {
                is_named = true;
                for no in branch.clone() {
                    // Then the entries before it are there too.
                    if !cut.covered.insert(no) {
                        break;
                    }
                }
            }
        }
        is_named
    }

    /// Every removal of the device of this log. `None` if it does not name the log, so that the log
    /// ends before its first entry.
    fn removals(&self, (device, incarnation): LogId) -> impl Iterator<Item = Option<&LogCut>> {
        let removals = self.removals.get(&device).into_iter().flatten();
        removals.map(move |logs| logs.get(&incarnation))
    }

    /// The same for all cuts of the log.
    fn of_log(&self, log: LogId) -> impl Iterator<Item = Option<&LogCut>> {
        let closings = self.closings.get(&log).into_iter().flatten();
        self.removals(log).chain(closings.map(Some))
    }

    /// Whether one of the cuts is here. Only this decides about it.
    pub(crate) fn end(&self, log: LogId) -> LogEnd {
        let mut end = LogEnd::Open;
        for cut in self.of_log(log) {
            if cut.is_none_or(LogCut::is_here) {
                return LogEnd::Closed;
            }
            end = LogEnd::Waiting;
        }
        end
    }

    /// Whether all removals of the device cover this entry of the log.
    pub(crate) fn is_kept(&self, log: LogId, no: EntryNo) -> bool {
        self.removals(log).all(|cut| covers(cut, no))
    }

    /// Whether a `Delete` or an `Unpin` in this entry has an effect. Only this decides about it.
    pub(crate) fn can_delete(&self, log: LogId, no: EntryNo, seq: u64) -> bool {
        let is_here = |cut: Option<&LogCut>| cut.is_none_or(LogCut::is_here);
        let missing = || {
            let cuts = self.removals(log).flatten();
            cuts.flat_map(|cut| &cut.missing)
        };
        !self.is_removed(log.0)
            || self.removals(log).any(|cut| covers(cut, no))
            || (!self.removals(log).any(is_here) && missing().any(|end| seq < end.seq))
    }

    /// Whether any cut of the log covers this entry.
    pub(crate) fn is_covered(&self, log: LogId, no: EntryNo) -> bool {
        self.of_log(log).any(|cut| covers(cut, no))
    }

    /// The ends of this log that are not accepted.
    pub(crate) fn missing_ends(&self, log: LogId) -> BTreeSet<LogHead> {
        let missing = self.of_log(log).flatten().flat_map(|cut| &cut.missing);
        missing.map(|end| head(log, end)).collect()
    }

    /// The same for all logs.
    pub(crate) fn missing(&self) -> impl Iterator<Item = LogHead> {
        let removals = self.removals.iter().flat_map(|(device, removals)| {
            let logs = removals.iter().flatten();
            logs.map(|(incarnation, cut)| ((*device, *incarnation), cut))
        });
        let closings = self.closings.iter();
        let closings = closings.flat_map(|(log, cuts)| cuts.iter().map(|cut| (*log, cut)));
        let cuts = removals.chain(closings);
        cuts.flat_map(|(log, cut)| cut.missing.iter().map(move |end| head(log, end)))
    }
}

/// `None` is a cut before the first entry, which covers nothing.
fn covers(cut: Option<&LogCut>, no: EntryNo) -> bool {
    cut.is_some_and(|cut| cut.covered.contains(&no))
}

fn end(name: &LogHead) -> End {
    End {
        seq: name.entry.seq,
        hash: name.hash,
    }
}

fn head((device, incarnation): LogId, end: &End) -> LogHead {
    LogHead {
        entry: EntryRef {
            device,
            incarnation,
            seq: end.seq,
        },
        hash: end.hash,
    }
}
