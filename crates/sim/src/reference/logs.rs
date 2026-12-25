//! Which entries count, and which of them act.

use std::collections::BTreeSet;

use model::input::{Entry, Input, LogId};
use model::snapshot::LogEnd;
use wire::{Hash32, LogHead};

use super::cuts::{Cuts, covers, is_here};
use super::entries::{Entries, NO_ENTRY, deps, is_readable};

pub(crate) struct Logs<'a> {
    pub(crate) entries: Entries<'a>,
    pub(crate) cuts: Cuts<'a>,
    pub(crate) counted: BTreeSet<Hash32>,
    pub(crate) acting: BTreeSet<Hash32>,
}

impl<'a> Logs<'a> {
    pub(crate) fn new(inputs: &'a [Input]) -> Self {
        let mut logs = Self {
            entries: Entries::new(inputs),
            cuts: Cuts::new(inputs),
            counted: BTreeSet::new(),
            acting: BTreeSet::new(),
        };
        logs.counted = logs.find_counted();
        // An entry can act only after others do, so this goes on until nothing is added.
        loop {
            let acting = logs.find_acting();
            if acting == logs.acting {
                return logs;
            }
            logs.acting = acting;
        }
    }

    /// Only accepted entries count.
    ///
    /// - If the device was not removed, all of them do. Closing its log does not change this.
    /// - If it was removed, those that all of its removals cover.
    /// - Of the others, those that an entry of another device vouches for.
    fn find_counted(&self) -> BTreeSet<Hash32> {
        let vouched_for = self.find_vouched_for();
        let mut counted = self.entries.accepted.clone();
        counted.retain(|hash| {
            let entry = self.entries.known[hash];
            let removals = self.cuts.removals(entry.at.log());
            let is_covered = |removal| covers(removal, *hash, &self.entries);
            !self.cuts.is_removed(entry.at.device)
                || removals.iter().all(is_covered)
                || vouched_for.contains(hash)
        });
        counted
    }

    /// An entry vouches for all entries in its `deps` and for those before them if
    ///
    /// - its device was not removed: even entries of a removed device that count never vouch;
    /// - it is accepted, and it can be read together with all entries before it.
    ///
    /// It may wait for something. If an entry before a named one is missing, the named one is not
    /// accepted and does not count yet, but it will once the other one arrives.
    pub(crate) fn find_vouched_for(&self) -> BTreeSet<Hash32> {
        let mut vouched_for = BTreeSet::new();
        for hash in &self.entries.accepted {
            let entry = self.entries.known[hash];
            let branch = self.entries.branch(*hash);
            let vouches = !self.cuts.is_removed(entry.at.device)
                && branch.iter().all(|entry| is_readable(entry));
            if !vouches {
                continue;
            }
            for name in deps(entry) {
                if let Some(named) = self.entries.named(name) {
                    let branch = self.entries.branch(named.hash);
                    vouched_for.extend(branch.iter().map(|entry| entry.hash));
                }
            }
        }
        vouched_for
    }

    /// The entries that can act, given those that are known to act so far.
    ///
    /// An entry acts if it counts, it can be read, the entry before it acts, and it waits for
    /// nothing in its `deps`. A bad entry stops only its own branch.
    fn find_acting(&self) -> BTreeSet<Hash32> {
        let mut acting = self.counted.clone();
        acting.retain(|hash| {
            let entry = self.entries.known[hash];
            is_readable(entry) && self.previous_acts(entry) && self.waits_for(entry).is_empty()
        });
        acting
    }

    /// Also true for the first entry of a log.
    pub(crate) fn previous_acts(&self, entry: &Entry) -> bool {
        entry.prev_hash == NO_ENTRY || self.acting.contains(&entry.prev_hash)
    }

    /// The names in `deps` that make the entry wait: those of entries that do not act. But
    /// nothing waits for an entry of a closed log, whatever is the matter with it.
    pub(crate) fn waits_for(&self, entry: &Entry) -> BTreeSet<LogHead> {
        let names = deps(entry).iter().copied();
        names
            .filter(|name| !self.acts(name) && self.end(name.entry.log()) != LogEnd::Closed)
            .collect()
    }

    pub(crate) fn acts(&self, name: &LogHead) -> bool {
        let named = self.entries.named(name);
        named.is_some_and(|entry| self.acting.contains(&entry.hash))
    }

    pub(crate) fn end(&self, log: LogId) -> LogEnd {
        self.cuts.end(log, &self.entries)
    }

    /// Whether some acting entry of the log is not covered by any of its cuts. Then the cuts do not
    /// explain why the log stops where it does. All cuts count, those that are not here too.
    pub(crate) fn goes_past_its_cuts(&self, log: LogId) -> bool {
        let cuts = self.cuts.of_log(log);
        self.acting.iter().any(|hash| {
            self.entries.known[hash].at.log() == log
                && !cuts.iter().any(|ends| covers(ends, *hash, &self.entries))
        })
    }

    /// What takes the place of a named entry that does not act: all acting entries of the same
    /// log with a smaller number, on any branch. Only the logical time uses this.
    pub(crate) fn replacements(&self, name: &LogHead) -> BTreeSet<Hash32> {
        let mut replacements = self.acting.clone();
        replacements.retain(|hash| {
            let entry = self.entries.known[hash];
            entry.at.log() == name.entry.log() && entry.at.seq < name.entry.seq
        });
        replacements
    }

    /// Whether a `Delete` or an `Unpin` in this entry has an effect. This matters only for a
    /// removed device: being vouched for is not enough.
    ///
    /// - At least one removal has to cover the entry.
    /// - As long as no removal is here for this log, it is enough that the number of the entry
    ///   is smaller than the one of a named entry that is not accepted. The numbers of named
    ///   entries that are accepted do not matter.
    ///
    /// A record that only closes the log changes nothing.
    pub(crate) fn may_delete(&self, entry: &Entry) -> bool {
        if !self.cuts.is_removed(entry.at.device) {
            return true;
        }
        let removals = self.cuts.removals(entry.at.log());
        if removals
            .iter()
            .any(|ends| covers(ends, entry.hash, &self.entries))
        {
            return true;
        }
        if removals.iter().any(|ends| is_here(ends, &self.entries)) {
            return false;
        }
        removals
            .iter()
            .flatten()
            .any(|end| self.entries.named_accepted(end).is_none() && entry.at.seq < end.entry.seq)
    }
}
