//! Received entries: which of them are accepted, which act, and what they wait for.
//!
//! The words *accepted*, *counts* and *acts* are explained in [`snapshot`](crate::snapshot).

use std::collections::{BTreeMap, BTreeSet};

use wire::{DeviceId, EntryBody, EntryRef, Hash32, LogHead, MAX_BODY_BYTES, Op};

use crate::cuts::Cuts;
use crate::input::{Content, Cut, Entry, LogId};
use crate::lost::settled_by;
use crate::seen::{LogNo, Seen, SeenNumbers};
use crate::snapshot::{LogEnd, LogView, Misplaced, OpId, Order, Stop};
use crate::time::{Name, Owners, Times, times};
use crate::vouch::Vouched;

/// The `prev_hash` of the first entry of a log.
const NO_ENTRY: Hash32 = Hash32([0; 32]);
const LAST_HASH: Hash32 = Hash32([0xff; 32]);

/// An encoded name in `deps` with the largest number, and an encoded `wall_time_ms`.
const MAX_DEP_BYTES: usize = 92;
const MAX_WALL_TIME_BYTES: usize = 11;
const MAX_DEPS: usize = (MAX_BODY_BYTES - MAX_WALL_TIME_BYTES) / MAX_DEP_BYTES;

/// The place of an accepted entry in [`Logs::entries`]. It never changes, but it depends on the
/// order of arrival, so it must not decide anything that others can see.
pub(crate) type EntryNo = u32;

/// An operation of an accepted entry. Much smaller than an [`OpId`] or an [`Order`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct OpNo {
    pub(crate) entry: EntryNo,
    pub(crate) op: u16,
}

impl OpNo {
    pub(crate) const FIRST: Self = Self { entry: 0, op: 0 };
    pub(crate) const LAST: Self = Self {
        entry: EntryNo::MAX,
        op: u16::MAX,
    };
}

/// All logs of a folder.
#[derive(Debug, Clone, Default)]
pub(crate) struct Logs {
    /// The accepted entries.
    entries: Vec<Accepted>,
    numbers: BTreeMap<Hash32, EntryNo>,
    /// Entries that wait for the one before them to be accepted.
    early: BTreeMap<Hash32, Entry>,
    /// The same entries, each after the hash of the entry before it.
    followers: BTreeSet<(Hash32, Hash32)>,
    logs: BTreeMap<LogId, Log>,
    rejected: BTreeMap<LogHead, Misplaced>,
    /// The hashes of the same entries.
    refused: BTreeSet<Hash32>,
    /// The readable accepted entries, each after a name in its `deps` that does not act. An entry
    /// with another log or number than the name does not end this. If the log of the name is closed,
    /// nothing waits for it, but the name still stays here.
    waiting: BTreeSet<(LogHead, EntryNo)>,
    /// The names in `deps` and in `Settle` of acting entries that do not act, each with the entry that
    /// has it. Other entries replace them in the order.
    replaced: BTreeSet<(LogHead, EntryNo)>,
    cuts: Cuts,
    vouched: Vouched,
    /// The acting entries of removed devices with a `Delete` or an `Unpin` that has no effect.
    powerless: BTreeSet<EntryNo>,
    /// What [`Accepted::seen`] stands for.
    seen: SeenNumbers,
    /// The log and the number of each entry that acting entries name, and the log of these.
    names: BTreeSet<(LogNo, u64, LogNo)>,
    /// How often something was looked up in `seen` or `names`, or in a branch by
    /// [`last_before`](Self::last_before).
    #[cfg(test)]
    pub(crate) steps: std::cell::Cell<usize>,
    /// How often the times of all entries were computed.
    #[cfg(test)]
    pub(crate) recounts: usize,
}

#[derive(Debug, Clone)]
struct Accepted {
    entry: Entry,
    log: LogNo,
    before: Option<EntryNo>,
    /// Another entry before this one, often far away, so that a search can take large steps. The first
    /// entry has itself here.
    far_before: EntryNo,
    /// The accepted entries right after this one. More than one is a fork.
    next: Vec<EntryNo>,
    /// How many names in `deps` do not act and belong to a log that is not closed. 0 while the entry
    /// cannot be read.
    waits_for: usize,
    /// This entry and all before it can be read.
    is_readable: bool,
    /// The logical time. `None` until the entry acts.
    time: Option<u64>,
    /// The largest number of every log in `deps` of this entry and of those before it. `None` until
    /// the entry acts for the first time.
    seen: Option<Seen>,
}

#[derive(Debug, Clone, Default)]
struct Log {
    no: LogNo,
    /// How many entries are accepted, and the largest number among them.
    accepted: u64,
    last_seq: u64,
    /// The accepted entries with the number 1. More than one is a fork.
    first: Vec<EntryNo>,
    /// Entries that wait for the one before them to be accepted.
    early: BTreeSet<Hash32>,
    /// The last acting entry of every branch.
    tips: BTreeSet<EntryNo>,
    /// Those of them that follow every entry with a name in `replaced` of this log and a larger
    /// number. So an entry after one of them does not change the times of others.
    quiet: BTreeSet<EntryNo>,
    /// Accepted entries that do not act, although nothing before them is in the way. Some of them
    /// may not count.
    stopped: BTreeSet<EntryNo>,
    /// All acting entries that acting entries of this log have in `deps`.
    named: BTreeSet<EntryNo>,
}

/// What new entries or a cut have changed.
#[derive(Debug, Default)]
pub(crate) struct Arrival {
    /// In the order in which they began to act.
    pub(crate) applied: Vec<EntryNo>,
    /// Entries that do not act any more, each with its logical time until now.
    pub(crate) dropped: Vec<(EntryNo, u64)>,
    /// Entries that acted before and still do, but have another logical time now. Each has the old
    /// one here.
    pub(crate) retimed: Vec<(EntryNo, u64)>,
    /// Entries that acted before and still do, but their `Delete` and `Unpin` have an effect only now
    /// or do not have one any more.
    pub(crate) switched: BTreeSet<EntryNo>,
    /// The logs of removed devices where that can have changed.
    cut: BTreeSet<LogId>,
    /// The logical times of entries that acted before can be wrong now.
    needs_times: bool,
    /// At how many entries and names the call has looked to find out whether that can be avoided.
    pub(crate) looked: usize,
    pub(crate) rejected: Vec<LogHead>,
    /// Entries that had to wait for the one before them to be accepted. Some of them may be accepted
    /// now.
    pub(crate) held: Vec<LogHead>,
    /// Accepted entries that can be read now, whether they act or not.
    pub(crate) opened: Vec<EntryNo>,
    /// The logs that may look different now.
    pub(crate) logs: BTreeSet<LogId>,
}

impl Arrival {
    /// Has to be asked for each entry or name that is looked at only to avoid computing all times.
    /// That would look at all of them. A thief can make this more work, and then it is not done any
    /// more in this call.
    fn can_look(&mut self, logs: &Logs) -> bool {
        self.looked += 1;
        self.needs_times |= self.looked > logs.entries.len() + logs.replaced.len();
        !self.needs_times
    }
}

impl Logs {
    pub(crate) fn insert(&mut self, entry: Entry, arrival: &mut Arrival) {
        let head = entry.head();
        if self.rejected.contains_key(&head) {
            return;
        }
        if let Some(known) = self.early.get_mut(&head.hash) {
            if learn(known, entry.content) {
                arrival.logs.insert(head.entry.log());
            }
            return;
        }
        if let Some(&no) = self.numbers.get(&head.hash) {
            if learn(&mut self.accepted_mut(no).entry, entry.content) {
                arrival.logs.insert(head.entry.log());
                self.wait(no);
                self.open(no, arrival);
            }
            return;
        }
        if (head.entry.seq == 1) != (entry.prev_hash == NO_ENTRY) {
            self.reject(head, Misplaced::FirstEntry, arrival);
            return;
        }
        self.settle(entry, arrival);
    }

    fn reject(&mut self, head: LogHead, reason: Misplaced, arrival: &mut Arrival) {
        self.rejected.insert(head, reason);
        self.refused.insert(head.hash);
        arrival.rejected.push(head);
    }

    /// Accepts or rejects an entry, and then those that were waiting for it to be accepted.
    fn settle(&mut self, entry: Entry, arrival: &mut Arrival) {
        let mut queue = vec![entry];
        while let Some(entry) = queue.pop() {
            let head = entry.head();
            let mut before = None;
            if entry.prev_hash != NO_ENTRY {
                let Some(&no) = self.numbers.get(&entry.prev_hash) else {
                    self.hold(entry, arrival);
                    continue;
                };
                if let Err(reason) = check_place(&entry, &self.accepted(no).entry) {
                    self.reject(head, reason, arrival);
                    continue;
                }
                before = Some(no);
            }
            let no = self.accept(entry, before, arrival);
            self.wait(no);
            if !self.cuts.is_empty() {
                self.reach_ends(no, arrival);
            }
            if self.vouched.accept(&head) {
                self.vouch(no, arrival);
            }
            self.open(no, arrival);

            let followers = (head.hash, NO_ENTRY)..=(head.hash, LAST_HASH);
            let followers: Vec<_> = self.followers.range(followers).copied().collect();
            for follower in followers {
                self.followers.remove(&follower);
                if let Some(entry) = self.early.remove(&follower.1) {
                    let log = entry.at.log();
                    self.log_mut(log).early.remove(&entry.hash);
                    arrival.logs.insert(log);
                    queue.push(entry);
                }
            }
        }
    }

    /// Keeps an entry until the one before it is accepted.
    fn hold(&mut self, entry: Entry, arrival: &mut Arrival) {
        let log = entry.at.log();
        self.log_mut(log).early.insert(entry.hash);
        arrival.logs.insert(log);
        self.followers.insert((entry.prev_hash, entry.hash));
        let head = entry.head();
        self.early.insert(entry.hash, entry);
        self.vouched.hold(&head, before_early(&self.early, head));
        arrival.held.push(head);
    }

    fn accept(&mut self, entry: Entry, before: Option<EntryNo>, arrival: &mut Arrival) -> EntryNo {
        let no = self.len();
        let mut is_free = true;
        let far_before = before.map_or(no, |before| self.far_before(before));
        if let Some(before) = before {
            let before = self.accepted_mut(before);
            before.next.push(no);
            is_free = before.time.is_some();
        }
        let log = self.log_mut(entry.at.log());
        let log_no = log.no;
        log.accepted += 1;
        log.last_seq = log.last_seq.max(entry.at.seq);
        if before.is_none() {
            log.first.push(no);
        }
        if is_free {
            log.stopped.insert(no);
        }
        arrival.logs.insert(entry.at.log());
        self.numbers.insert(entry.hash, no);
        self.entries.push(Accepted {
            entry,
            log: log_no,
            before,
            far_before,
            next: vec![],
            waits_for: 0,
            is_readable: false,
            time: None,
            seen: None,
        });
        no
    }

    /// Finds out what an accepted entry waits for, if it can be read now.
    fn wait(&mut self, no: EntryNo) {
        let names = deps(&self.accepted(no).entry).iter();
        let names = names.filter(|name| self.acting(name).is_none());
        let names: Vec<LogHead> = names.copied().collect();
        for name in names {
            if self.waiting.insert((name, no)) && !self.is_closed(name.entry.log()) {
                self.accepted_mut(no).waits_for += 1;
            }
        }
    }

    /// Goes on with an accepted entry, if it can be read now.
    fn open(&mut self, no: EntryNo, arrival: &mut Arrival) {
        if self.body(no).is_some() {
            arrival.opened.push(no);
            self.read(no, arrival);
            self.start(no, arrival);
        }
    }

    /// If all entries before this one can be read too, it vouches for those that it names. Then goes
    /// on with the entries after it.
    fn read(&mut self, no: EntryNo, arrival: &mut Arrival) {
        let mut next = Some(no);
        let mut queue = Vec::new();
        while let Some(no) = next.take().or_else(|| queue.pop()) {
            let before = self.accepted(no).before;
            if self.body(no).is_none() || before.is_some_and(|no| !self.accepted(no).is_readable) {
                continue;
            }
            let accepted = self.accepted_mut(no);
            accepted.is_readable = true;
            queue.extend(&accepted.next);
            if self.cuts.has_removals() {
                for no in self.vouch_for_named(no) {
                    self.vouch(no, arrival);
                }
            }
        }
    }

    /// The entries of removed devices that this one names, if it can vouch for them.
    fn vouch_for_named(&mut self, no: EntryNo) -> Vec<EntryNo> {
        let entry = &self.accepted(no).entry;
        if self.cuts.is_removed(entry.at.device) {
            return vec![];
        }
        let names = deps(entry).iter();
        let names = names.filter(|name| self.cuts.is_removed(name.entry.device));
        let names: Vec<LogHead> = names.copied().collect();
        let mut found = Vec::new();
        for name in names {
            match self.named(&name) {
                Some(no) => found.push(no),
                None => {
                    let before = before_early(&self.early, name);
                    self.vouched.add_missing(name, before);
                }
            }
        }
        found
    }

    /// Now this entry and those before it count.
    fn vouch(&mut self, no: EntryNo, arrival: &mut Arrival) {
        if self.add_vouched(no) {
            arrival.logs.insert(self.accepted(no).entry.at.log());
            self.start_branch(no, arrival);
        }
    }

    fn add_vouched(&mut self, no: EntryNo) -> bool {
        let entries = &self.entries;
        let before = |no: &EntryNo| entries[*no as usize].before;
        self.vouched.add(std::iter::successors(Some(no), before))
    }

    /// Finds out once more who vouches for what. Has to be called when a device is removed: now this
    /// matters for its entries, and they vouch for nothing any more.
    fn vouch_again(&mut self) {
        self.vouched = Vouched::default();
        for no in 0..self.len() {
            if self.accepted(no).is_readable {
                for no in self.vouch_for_named(no) {
                    self.add_vouched(no);
                }
            }
        }
    }

    /// Takes cuts. Then some entries may not count any more, and others may not have to wait. This is
    /// found out once all of them are here, so nothing acts only until the next one comes.
    pub(crate) fn cut(&mut self, cuts: impl IntoIterator<Item = Cut>, arrival: &mut Arrival) {
        // The logs that they may close.
        let mut open = BTreeSet::new();
        let mut removed = BTreeSet::new();
        let mut is_first = false;
        for cut in cuts {
            let named: BTreeSet<LogId> = match &cut {
                Cut::Device { device, list } => {
                    let logs = list.iter().map(|name| name.entry.log());
                    logs.filter(|(of, _)| of == device).collect()
                }
                Cut::Log { log, .. } => [*log].into(),
            };
            // A removal also closes logs that it does not name, even if none of their entries is here.
            let mut closing = match &cut {
                Cut::Device { device, .. } => self.logs_waited_for(*device),
                Cut::Log { .. } => named.clone(),
            };
            closing.retain(|log| !self.is_closed(*log));
            let device = match &cut {
                Cut::Device { device, .. } => Some(*device),
                Cut::Log { .. } => None,
            };
            is_first |= device.is_some_and(|device| !self.cuts.is_removed(device));
            if !self.cuts.add(cut) {
                continue;
            }
            open.extend(closing);
            removed.extend(device);
            for log in named {
                arrival.logs.insert(log);
                self.log_mut(log);
                for name in self.cuts.missing_ends(log) {
                    if let Some(no) = self.named(&name) {
                        self.cover(name, no);
                    }
                }
            }
        }
        for device in &removed {
            let logs = self.logs.range((*device, 0)..=(*device, u64::MAX));
            arrival.cut.extend(logs.map(|(log, _)| *log));
        }
        arrival.logs.extend(&arrival.cut);
        if is_first {
            // Entries of all removed devices can stop to count, also those that do not act.
            let logs = self.logs.keys();
            let of_removed = logs.filter(|log| self.cuts.is_removed(log.0));
            arrival.logs.extend(of_removed);
            // They settle nothing any more either.
            for no in self.acting_entries() {
                if removed.contains(&self.entry(no).at.device) {
                    self.add_settled_logs(no, &mut arrival.logs);
                }
            }
            self.vouch_again();
        }
        if !removed.is_empty() {
            // If the end of a branch counts, so does all before it.
            let mut tips = self.logs.values().flat_map(|log| &log.tips);
            if tips.any(|tip| !self.counts(*tip)) {
                self.start_again(arrival);
                return;
            }
        }
        self.release(open, arrival);
    }

    /// The logs of a device with an entry that another one waits for.
    fn logs_waited_for(&self, device: DeviceId) -> BTreeSet<LogId> {
        let names = self.waiting.range((first_name((device, 0)), 0)..);
        let names = names.map(|(name, _)| name.entry);
        let names = names.take_while(|entry| entry.device == device);
        names.map(|entry| entry.log()).collect()
    }

    /// Tells the cuts that this entry is accepted. `false` if none names it.
    fn cover(&mut self, name: LogHead, no: EntryNo) -> bool {
        let entries = &self.entries;
        let before = |no: &EntryNo| entries[*no as usize].before;
        self.cuts
            .accept(name, std::iter::successors(Some(no), before))
    }

    /// If a cut names this entry, which was just accepted, more entries can count now, and the log
    /// can be closed now.
    fn reach_ends(&mut self, no: EntryNo, arrival: &mut Arrival) {
        let head = self.head(no);
        let was_closed = self.is_closed(head.entry.log());
        if self.cover(head, no) {
            arrival.logs.insert(head.entry.log());
            if self.cuts.is_removed(head.entry.device) {
                arrival.cut.insert(head.entry.log());
            }
            if !was_closed {
                self.release([head.entry.log()], arrival);
            }
            self.start_branch(no, arrival);
        }
    }

    /// Nothing waits for entries of closed logs. Has to be called once with all logs that a cut may
    /// have closed just now.
    fn release(&mut self, logs: impl IntoIterator<Item = LogId>, arrival: &mut Arrival) {
        let mut waiting: Vec<EntryNo> = Vec::new();
        for log in logs {
            if self.is_closed(log) {
                let names = self.waiting.range((first_name(log), 0)..);
                let names = names.take_while(|(name, _)| name.entry.log() == log);
                waiting.extend(names.map(|(_, by)| *by));
            }
        }
        // `start` relies on it that nobody waits for a closed log.
        for by in &waiting {
            let accepted = self.accepted_mut(*by);
            accepted.waits_for -= 1;
            arrival.logs.insert(accepted.entry.at.log());
        }
        for by in waiting {
            self.start(by, arrival);
        }
    }

    /// Goes on with the first entry that does not act on the branch up to this one.
    fn start_branch(&mut self, no: EntryNo, arrival: &mut Arrival) {
        if let Some(first) = self.first_late(no, |no| !self.acts(no)) {
            self.start(first, arrival);
        }
    }

    /// Finds out once more which entries act. This takes about as long as it took when they
    /// arrived.
    fn start_again(&mut self, arrival: &mut Arrival) {
        let mut acted = Vec::with_capacity(self.entries.len());
        for accepted in &mut self.entries {
            accepted.waits_for = 0;
            acted.push(accepted.time.take());
        }
        self.waiting.clear();
        self.replaced.clear();
        for (id, log) in &mut self.logs {
            // Those that wait can wait for more now.
            if !log.stopped.is_empty() {
                arrival.logs.insert(*id);
            }
            log.tips.clear();
            log.quiet.clear();
            log.stopped = log.first.iter().copied().collect();
            log.named.clear();
        }
        for (no, _) in (0..).zip(&acted) {
            self.wait(no);
        }
        arrival.needs_times = true;
        let mut again = Arrival {
            needs_times: true,
            ..Arrival::default()
        };
        for (no, _) in (0..).zip(&acted) {
            self.start(no, &mut again);
        }
        for no in again.applied {
            if acted[no as usize].is_none() {
                arrival.logs.insert(self.accepted(no).entry.at.log());
                arrival.applied.push(no);
            }
        }
        for (no, old) in (0..).zip(acted) {
            let Some(old) = old else {
                continue;
            };
            let accepted = self.accepted_mut(no);
            if accepted.time.is_some() {
                accepted.time = Some(old);
            } else {
                arrival.logs.insert(accepted.entry.at.log());
                arrival.dropped.push((no, old));
            }
        }
    }

    /// Lets an accepted entry act if it can, and then those that were waiting for it.
    fn start(&mut self, no: EntryNo, arrival: &mut Arrival) {
        let mut queue = vec![no];
        while let Some(no) = queue.pop() {
            if !self.can_start(no) {
                continue;
            }
            let entry = &self.accepted(no).entry;
            let names = followed(entry).map(|name| (*name, self.acting(name)));
            let names: Vec<(LogHead, Option<EntryNo>)> = names.collect();
            let deps = &names[..deps(entry).len()];
            // If the times are wrong anyway, all of them are computed in the end.
            let time = if arrival.needs_times {
                0
            } else {
                self.time_of_last(no, &names, arrival)
            };
            let accepted = self.accepted_mut(no);
            accepted.time = Some(time);
            let head = accepted.entry.head();
            let before = accepted.before;
            let next = accepted.next.clone();
            if accepted.seen.is_none() {
                self.see(no, deps);
            }
            self.replace(no, &names, arrival);

            let named = deps.iter().filter_map(|(_, no)| *no);
            let log = self.log_mut(head.entry.log());
            log.stopped.remove(&no);
            log.stopped.extend(&next);
            if let Some(before) = before {
                log.tips.remove(&before);
            }
            log.tips.insert(no);
            log.named.extend(named);
            arrival.logs.insert(head.entry.log());
            arrival.applied.push(no);

            queue.extend(next);
            let waiting = self.waiting.range((head, 0)..=(head, EntryNo::MAX));
            let waiting: Vec<EntryNo> = waiting.map(|(_, no)| *no).collect();
            let is_closed = self.is_closed(head.entry.log());
            for by in waiting {
                self.waiting.remove(&(head, by));
                let accepted = self.accepted_mut(by);
                let log = accepted.entry.at.log();
                if !is_closed {
                    accepted.waits_for -= 1;
                    arrival.logs.insert(log);
                    queue.push(by);
                } else if self.acts(by) {
                    self.log_mut(log).named.insert(no);
                }
            }
        }
    }

    /// Notes the numbers that this entry names, and those that are known from the one before it.
    /// They stay the same if the entry does not act any more.
    fn see(&mut self, no: EntryNo, deps: &[(LogHead, Option<EntryNo>)]) {
        let Accepted {
            before, log: own, ..
        } = *self.accepted(no);
        let before = before.and_then(|before| self.accepted(before).seen);
        let mut seen = before.unwrap_or_default();
        for (name, _) in deps {
            let log = self.log_mut(name.entry.log()).no;
            self.names.insert((log, name.entry.seq, own));
            seen = self.seen.raise(seen, log, name.entry.seq);
        }
        self.accepted_mut(no).seen = Some(seen);
    }

    /// Whether the entry does not act yet and nothing is missing.
    fn can_start(&self, no: EntryNo) -> bool {
        let Accepted {
            before,
            waits_for,
            time,
            ..
        } = self.accepted(no);
        time.is_none()
            && *waits_for == 0
            && before.is_none_or(|before| self.acts(before))
            && self.body(no).is_some()
            && self.counts(no)
    }

    /// The logical time of an entry that is about to act, if no other entry follows it or is replaced
    /// by it. `names` are all that it follows besides the one before it, each with its entry if that
    /// acts.
    fn time_of_last(
        &self,
        no: EntryNo,
        names: &[(LogHead, Option<EntryNo>)],
        arrival: &mut Arrival,
    ) -> u64 {
        let time = |no: EntryNo| self.accepted(no).time;
        let mut last = self.before(no).and_then(time);
        let mut replaced: BTreeMap<LogId, u64> = BTreeMap::new();
        for (name, named) in names {
            if let Some(no) = named {
                last = last.max(time(*no));
            } else {
                let seq = replaced.entry(name.entry.log()).or_default();
                *seq = name.entry.seq.max(*seq);
            }
        }
        for (log, seq) in replaced {
            let is_late = |no| self.seq(no) >= seq;
            for tip in self.tips(log) {
                if !arrival.can_look(self) {
                    return 0;
                }
                last = last.max(self.last_before(tip, is_late).and_then(time));
            }
        }
        last.unwrap_or(0) + 1
    }

    /// The acting entries that this one follows, if it acts.
    pub(crate) fn follows(&self, no: EntryNo) -> impl Iterator<Item = EntryNo> {
        let entry = Some(self.accepted(no)).filter(|accepted| accepted.time.is_some());
        let before = entry.and_then(|accepted| accepted.before);
        let names = entry
            .into_iter()
            .flat_map(|accepted| followed(&accepted.entry));
        let named = names.filter_map(|name| self.acting(name));
        before
            .into_iter()
            .chain(named.filter(move |other| *other != no))
    }

    /// Brings `replaced` up to date for an entry that has just begun to act, and finds out whether it
    /// changes the times of others.
    fn replace(
        &mut self,
        no: EntryNo,
        names: &[(LogHead, Option<EntryNo>)],
        arrival: &mut Arrival,
    ) {
        for (name, _) in names.iter().filter(|(_, named)| named.is_none()) {
            self.replaced.insert((*name, no));
            if let Some(log) = self.logs.get_mut(&name.entry.log()) {
                log.quiet.clear();
            }
        }
        if self.replaced.is_empty() {
            return;
        }
        let head = self.head(no);
        let owners = self.replaced.range((head, 0)..=(head, EntryNo::MAX));
        let owners: Vec<(LogHead, EntryNo)> = owners.copied().collect();
        for owner in &owners {
            self.replaced.remove(owner);
        }
        arrival.needs_times |= !owners.is_empty();
        if !arrival.needs_times && !self.replaces_nothing(no, arrival) {
            arrival.needs_times = true;
        }
    }

    /// Whether an entry that has just begun to act changes no times as a replacement. `false` if this
    /// is hard to find out.
    fn replaces_nothing(&mut self, no: EntryNo, arrival: &mut Arrival) -> bool {
        let at = self.accepted(no).entry.at;
        let later = LogHead {
            entry: EntryRef {
                seq: at.seq.saturating_add(1),
                ..at
            },
            hash: NO_ENTRY,
        };
        let owners = self.replaced.range((later, 0)..);
        let mut owners = owners.take_while(|(name, _)| name.entry.log() == at.log());
        if owners.clone().next().is_none() {
            return true;
        }
        let before = self.before(no);
        let quiet = &self.logs[&at.log()].quiet;
        let is_quiet = before.is_some_and(|before| quiet.contains(&before))
            || owners.all(|(_, by)| arrival.can_look(self) && self.surely_follows(no, *by));
        if is_quiet {
            let log = self.log_mut(at.log());
            if let Some(before) = before {
                log.quiet.remove(&before);
            }
            log.quiet.insert(no);
        }
        is_quiet
    }

    /// Whether the entry is this other one, or follows it because of a name in `deps` on its branch.
    fn surely_follows(&self, no: EntryNo, other: EntryNo) -> bool {
        let id = self.accepted(other).entry.at.log();
        let (log, seq) = self.number(other);
        // In a closed log, the entry with the name does not have to act. And if there is a fork, it
        // can be on another branch.
        no == other || (!self.is_closed(id) && !self.has_fork(id) && self.last_seen(no, log) >= seq)
    }

    /// The entries whose names are replaced.
    pub(crate) fn owners(&self) -> Owners {
        let mut owners = Owners::default();
        // For each entry, the last log here that it names.
        let mut last = vec![None; self.entries.len()];
        let mut current: Option<(LogId, Option<u32>)> = None;
        // The largest log and the largest number in it come first.
        for (name, by) in self.replaced.iter().rev() {
            let id = name.entry.log();
            if current.is_none_or(|(current, _)| current != id) {
                let is_here = self.tips(id).next().is_some();
                current = Some((id, is_here.then_some(owners.logs.len() as u32)));
                owners.logs.extend(is_here.then_some(id));
            }
            let Some((_, Some(log))) = current else {
                continue;
            };
            // If any entry of a log acts, then its first one does. No number is smaller than 1.
            let has_candidates = name.entry.seq > 1;
            if has_candidates && last[*by as usize].replace(log) != Some(log) {
                owners.names.push(Name {
                    by: *by,
                    log,
                    seq: name.entry.seq,
                });
            }
        }
        owners.logs.reverse();
        owners.names.reverse();
        for name in &mut owners.names {
            name.log = owners.logs.len() as u32 - 1 - name.log;
        }
        owners
    }

    /// Computes the logical times of all acting entries.
    fn set_times(&mut self, arrival: &mut Arrival) {
        #[cfg(test)]
        {
            self.recounts += 1;
        }
        let owners = self.owners();
        let Times { times, restless } = times(self, &owners);
        let mut is_new = vec![false; times.len()];
        for no in &arrival.applied {
            is_new[*no as usize] = true;
        }
        for ((no, time), is_new) in (0..).zip(times).zip(is_new) {
            let accepted = self.accepted_mut(no);
            let Some(old) = accepted.time.filter(|old| *old != time) else {
                continue;
            };
            accepted.time = Some(time);
            if !is_new {
                arrival.logs.insert(accepted.entry.at.log());
                arrival.retimed.push((no, old));
            }
        }
        for log in owners.logs {
            if let Some(log) = self.logs.get_mut(&log) {
                log.quiet = log.tips.difference(&restless).copied().collect();
            }
        }
    }

    /// Whether the entry counts. Only this decides about it.
    pub(crate) fn counts(&self, no: EntryNo) -> bool {
        let log = self.accepted(no).entry.at.log();
        !self.cuts.is_removed(log.0) || self.cuts.is_kept(log, no) || self.vouched.contains(no)
    }

    /// Has to be called after all entries or the cut of a call.
    pub(crate) fn finish(&mut self, arrival: &mut Arrival) {
        if arrival.needs_times {
            self.set_times(arrival);
        }
        if self.cuts.is_empty() {
            return;
        }
        for no in &arrival.applied {
            self.add_settled_logs(*no, &mut arrival.logs);
        }
        for (no, _) in &arrival.dropped {
            self.add_settled_logs(*no, &mut arrival.logs);
        }
        if !self.cuts.has_removals() {
            return;
        }
        for (no, _) in &arrival.dropped {
            self.powerless.remove(no);
        }
        // These did not act before, so nothing switches.
        for no in &arrival.applied {
            if !self.can_delete(*no) {
                self.powerless.insert(*no);
            }
        }
        for log in &arrival.cut {
            let mut queue: Vec<EntryNo> = self.logs[log].first.clone();
            while let Some(no) = queue.pop() {
                if !self.acts(no) {
                    continue;
                }
                queue.extend(&self.accepted(no).next);
                if self.can_delete(no) == self.powerless.contains(&no) {
                    if !self.powerless.remove(&no) {
                        self.powerless.insert(no);
                    }
                    arrival.switched.insert(no);
                }
            }
        }
    }

    /// If a `Settle` begins or stops to act, there can be other messages about the logs that it names.
    fn add_settled_logs(&self, no: EntryNo, logs: &mut BTreeSet<LogId>) {
        let named = settled_by(self.entry(no)).map(|name| name.entry.log());
        logs.extend(named.filter(|log| self.logs.contains_key(log)));
    }

    /// `false` if the entry has a `Delete` or an `Unpin` without an effect.
    fn can_delete(&self, no: EntryNo) -> bool {
        let at = self.accepted(no).entry.at;
        self.cuts.can_delete(at.log(), no, at.seq) || !self.ops(no).any(|(_, op)| deletes(op))
    }

    /// The acting entries of removed devices with a `Delete` or an `Unpin` that has no effect.
    pub(crate) fn powerless(&self) -> impl Iterator<Item = EntryNo> {
        self.powerless.iter().copied()
    }

    /// `false` if this is a `Delete` or an `Unpin` without an effect in an acting entry.
    pub(crate) fn has_effect(&self, no: OpNo, op: &Op) -> bool {
        !(deletes(op) && self.powerless.contains(&no.entry))
    }

    pub(crate) fn is_removed(&self, device: DeviceId) -> bool {
        self.cuts.is_removed(device)
    }

    pub(crate) fn is_closed(&self, log: LogId) -> bool {
        self.cuts.end(log) == LogEnd::Closed
    }

    /// The entry with this name, if it acts. All three parts of the name have to fit.
    fn acting(&self, name: &LogHead) -> Option<EntryNo> {
        let no = self.named(name)?;
        self.acts(no).then_some(no)
    }

    fn named(&self, name: &LogHead) -> Option<EntryNo> {
        let no = *self.numbers.get(&name.hash)?;
        (self.accepted(no).entry.at == name.entry).then_some(no)
    }

    fn accepted(&self, no: EntryNo) -> &Accepted {
        &self.entries[no as usize]
    }

    fn accepted_mut(&mut self, no: EntryNo) -> &mut Accepted {
        &mut self.entries[no as usize]
    }

    fn log_mut(&mut self, id: LogId) -> &mut Log {
        let next = self.logs.len();
        self.logs.entry(id).or_insert_with(|| Log {
            no: LogNo::try_from(next).expect("fewer logs than fit into memory"),
            ..Log::default()
        })
    }

    pub(crate) fn rejected(&self) -> &BTreeMap<LogHead, Misplaced> {
        &self.rejected
    }

    /// Whether the entry with this hash was in a wrong place.
    pub(crate) fn is_refused(&self, hash: Hash32) -> bool {
        self.refused.contains(&hash)
    }

    pub(crate) fn ids(&self) -> impl Iterator<Item = LogId> {
        self.logs.keys().copied()
    }

    /// `None` if there is nothing to show.
    pub(crate) fn view(&self, id: LogId) -> Option<LogView> {
        let log = self.logs.get(&id)?;
        let stops = self.stops(id, log);
        let missing_ends = self.cuts.missing_ends(id);
        // The first of the entries that count either acts or has stopped.
        let has_entries = !log.tips.is_empty() || log.stopped.iter().any(|no| self.counts(*no));
        if !has_entries && stops.is_empty() && missing_ends.is_empty() {
            return None;
        }
        let tips = log.tips.iter().map(|no| self.accepted(*no));
        Some(LogView {
            tips: tips
                .filter_map(|tip| Some((tip.entry.head(), tip.time?)))
                .collect(),
            stops,
            end: self.cuts.end(id),
            missing_ends,
        })
    }

    fn stops(&self, id: LogId, log: &Log) -> BTreeMap<LogHead, Stop> {
        // What comes after a stop in a closed log is lost, and there is another message about it.
        // A cut that covers the end of a branch covers the whole branch.
        let is_past_cuts = || log.tips.iter().any(|tip| !self.cuts.is_covered(id, *tip));
        let is_over = self.is_closed(id) && !is_past_cuts();
        let hides_previous = is_over || self.cuts.is_removed(id.0);
        let first = self.first_early(id).filter(|_| !hides_previous);
        let without_previous =
            first.map(|entry| (entry.head(), Stop::Previous(name_of_previous(entry))));
        let stopped = log.stopped.iter().filter(|no| self.counts(**no));
        let stopped = stopped.filter_map(|no| {
            let entry = &self.accepted(*no).entry;
            let stop = match &entry.content {
                Content::Locked => Stop::Locked,
                Content::Damaged if is_over => return None,
                Content::Damaged => Stop::Damaged,
                Content::NewerFormat => Stop::NewerFormat,
                Content::Opened(body) => {
                    let names = body.deps.iter().filter(|name| self.is_waited_for(name));
                    Stop::Dependencies(names.copied().collect())
                }
            };
            Some((entry.head(), stop))
        });
        without_previous.chain(stopped).collect()
    }

    /// The entries that wait for the one before them to be accepted, although that one is not here. If
    /// it is here and waits too, that one is named instead. A branch does not leave its log.
    pub(crate) fn first_early(&self, log: LogId) -> impl Iterator<Item = &Entry> {
        let early = self.logs.get(&log).into_iter().flat_map(|log| &log.early);
        let early = early.filter_map(|hash| self.early.get(hash));
        early.filter(move |entry| {
            let before = self.early.get(&entry.prev_hash);
            before.is_none_or(|before| before.at.log() != log)
        })
    }

    /// The entries right after this one, which waits for the one before it to be accepted.
    pub(crate) fn next_early(&self, before: &Entry) -> impl Iterator<Item = &Entry> {
        let log = before.at.log();
        let followers = (before.hash, NO_ENTRY)..=(before.hash, LAST_HASH);
        let followers = self.followers.range(followers);
        let early = followers.filter_map(|(_, hash)| self.early.get(hash));
        early.filter(move |entry| entry.at.log() == log)
    }

    /// The accepted entries that do not act, although nothing before them is in the way.
    pub(crate) fn stopped(&self, log: LogId) -> impl Iterator<Item = EntryNo> {
        let log = self.logs.get(&log).into_iter();
        log.flat_map(|log| log.stopped.iter().copied())
    }

    /// Whether an entry with this name in `deps` has to wait.
    fn is_waited_for(&self, name: &LogHead) -> bool {
        self.acting(name).is_none() && !self.is_closed(name.entry.log())
    }

    /// The numbers of the accepted entries have no gaps. So if there are more entries than
    /// numbers, two of them have the same one.
    pub(crate) fn has_fork(&self, id: LogId) -> bool {
        let log = self.logs.get(&id);
        log.is_some_and(|log| log.accepted > log.last_seq)
    }

    /// Whether the user has to know that there are two entries with the same number.
    pub(crate) fn is_forked(&self, id: LogId) -> bool {
        if !self.has_fork(id) || self.is_closed(id) {
            return false;
        }
        if !self.cuts.is_removed(id.0) {
            return true;
        }
        // Only the entries that count matter.
        let first = self.logs.get(&id).into_iter().flat_map(|log| &log.first);
        let mut queue: Vec<EntryNo> = first.copied().collect();
        let mut numbers = BTreeSet::new();
        while let Some(no) = queue.pop() {
            if self.counts(no) {
                if !numbers.insert(self.accepted(no).entry.at.seq) {
                    return true;
                }
                queue.extend(&self.accepted(no).next);
            }
        }
        false
    }

    /// `applied` are the ends of the branches that this device has applied.
    pub(crate) fn can_continue(&self, id: LogId, applied: &BTreeSet<LogHead>) -> bool {
        let is_stopped = |log| !self.stops(id, log).is_empty();
        let ends = applied.range(first_name(id)..);
        let mut ends = ends.take_while(|name| name.entry.log() == id);
        self.cuts.end(id) == LogEnd::Open
            && !self.has_fork(id)
            && !self.logs.get(&id).is_some_and(is_stopped)
            && ends.all(|name| self.named(name).is_some())
    }

    /// Entries that others or cuts name, or that this device has applied, but that are not here.
    /// `applied` are the ends of the branches that it has applied. What an entry names that does not
    /// count is left out: a thief can make up names.
    pub(crate) fn missing(&self, applied: &BTreeSet<LogHead>) -> Vec<LogHead> {
        let names = self.waiting.iter().filter(|(_, by)| self.counts(*by));
        let mut names: BTreeSet<LogHead> = names.map(|(name, _)| *name).collect();
        for entry in self.early.values() {
            if !self.cuts.is_removed(entry.at.device) {
                names.insert(name_of_previous(entry));
                names.extend(deps(entry));
            }
        }
        let mut passed = BTreeSet::new();
        let lost = applied
            .iter()
            .filter(|name| !self.numbers.contains_key(&name.hash));
        let named = self.cuts.missing().chain(self.vouched.missing());
        for name in named.chain(lost.copied()) {
            names.extend(self.first_missing(name, &mut passed));
        }
        // A hash belongs to one entry. If that one is here, there is no other one to ask for.
        names.retain(|LogHead { hash, .. }| {
            !self.numbers.contains_key(hash)
                && !self.early.contains_key(hash)
                && !self.is_refused(*hash)
        });
        names.into_iter().collect()
    }

    /// The entry with this name. If it is here, but not accepted, the one that is missing before it.
    /// The entries in `passed` are not looked at again.
    fn first_missing(&self, mut name: LogHead, passed: &mut BTreeSet<Hash32>) -> Option<LogHead> {
        while let Some(entry) = self.early.get(&name.hash) {
            if entry.at != name.entry || !passed.insert(name.hash) {
                return None;
            }
            name = name_of_previous(entry);
        }
        Some(name)
    }

    /// The names of the entries before one that is not accepted, as far as they are known, the last one
    /// first. A branch does not leave its log. Whether all of them are in the right place is not known
    /// yet.
    pub(crate) fn before_early(&self, name: LogHead) -> impl Iterator<Item = LogHead> {
        before_early(&self.early, name)
    }

    /// The entries that this device has to vouch for. `applied` are the ends of the branches that it
    /// has applied.
    pub(crate) fn to_vouch(&self, own: DeviceId, applied: &BTreeSet<LogHead>) -> Vec<LogHead> {
        if !self.cuts.has_removals() || self.cuts.is_removed(own) {
            return vec![];
        }
        let removed = applied
            .iter()
            .filter(|name| self.cuts.is_removed(name.entry.device));
        let left = removed.filter(|name| match self.named(name) {
            Some(no) => !self.acts(no) && !self.vouched.contains(no),
            None => {
                let is_here = self.early.contains_key(&name.hash);
                is_here && !self.vouched.contains_missing(name)
            }
        });
        left.copied().collect()
    }

    /// First the entries in `deps`: those that this device has to [vouch](Self::to_vouch) for.
    ///
    /// Then the ends of all branches of other logs that this log does not cover yet. An end is covered
    /// only if it is named itself: nothing after an end acts. If this log has several ends, it cannot
    /// go on, and nothing is left out.
    pub(crate) fn deps_for(&self, id: LogId, mut deps: Vec<LogHead>) -> Vec<LogHead> {
        deps.truncate(MAX_DEPS);
        let own = self.logs.get(&id).filter(|log| log.tips.len() == 1);
        let is_named = |tip: &EntryNo| own.is_some_and(|log| log.named.contains(tip));
        let others = self.logs.iter().filter(|(other, _)| **other != id);
        let tips = others.flat_map(|(_, log)| &log.tips);
        let tips = tips.filter(|tip| !is_named(tip));
        let mut tips: Vec<LogHead> = tips.map(|tip| self.head(*tip)).collect();
        tips.sort_unstable();
        tips.truncate(MAX_DEPS - deps.len());
        deps.extend(tips);
        deps.sort_unstable();
        deps
    }

    /// All accepted entries that an acting entry covers.
    pub(crate) fn covered(&self, hash: Hash32) -> BTreeSet<Hash32> {
        let mut covered = BTreeSet::new();
        let Some(&no) = self.numbers.get(&hash).filter(|no| self.acts(**no)) else {
            return covered;
        };
        let mut names = Vec::new();
        for no in self.branch(no) {
            let entry = &self.accepted(no).entry;
            covered.insert(entry.hash);
            names.extend(deps(entry));
        }
        for no in names.into_iter().filter_map(|name| self.named(name)) {
            for no in self.branch(no) {
                // Then the entries before it are there too.
                if !covered.insert(self.accepted(no).entry.hash) {
                    break;
                }
            }
        }
        covered
    }

    /// An entry and those before it, the last one first.
    pub(crate) fn branch(&self, no: EntryNo) -> impl Iterator<Item = EntryNo> {
        std::iter::successors(Some(no), |no| {
            self.count_step();
            self.before(*no)
        })
    }

    /// The last entry on the branch up to this one that is not late. If an entry is late, so are all
    /// after it.
    fn last_before(&self, no: EntryNo, is_late: impl Fn(EntryNo) -> bool) -> Option<EntryNo> {
        match self.first_late(no, is_late) {
            Some(first) => self.before(first),
            None => Some(no),
        }
    }

    /// The first late entry on the branch up to this one. If an entry is late, so are all after it.
    ///
    /// This is the way to find an ancestor from the paper "An applicative random-access stack" by
    /// Eugene Myers. A search takes at most three steps for each bit of the length of the branch.
    fn first_late(&self, no: EntryNo, is_late: impl Fn(EntryNo) -> bool) -> Option<EntryNo> {
        let mut first = None;
        let mut next = Some(no).filter(|no| is_late(*no));
        while let Some(no) = next {
            self.count_step();
            first = next;
            let Accepted {
                before, far_before, ..
            } = *self.accepted(no);
            next = if is_late(far_before) && far_before != no {
                Some(far_before)
            } else {
                before.filter(|no| is_late(*no))
            };
        }
        first
    }

    /// `far_before` of an entry after this one.
    fn far_before(&self, no: EntryNo) -> EntryNo {
        let far = self.accepted(no).far_before;
        let farther = self.accepted(far).far_before;
        let is_same = self.seq(no) - self.seq(far) == self.seq(far) - self.seq(farther);
        if is_same { farther } else { no }
    }

    /// The last acting entry of every branch.
    pub(crate) fn tips(&self, log: LogId) -> impl Iterator<Item = EntryNo> {
        let log = self.logs.get(&log).into_iter();
        log.flat_map(|log| log.tips.iter().copied())
    }

    pub(crate) fn seq(&self, no: EntryNo) -> u64 {
        self.accepted(no).entry.at.seq
    }

    pub(crate) fn before(&self, no: EntryNo) -> Option<EntryNo> {
        self.accepted(no).before
    }

    /// The accepted entries right after this one.
    pub(crate) fn next(&self, no: EntryNo) -> &[EntryNo] {
        &self.accepted(no).next
    }

    /// How many entries are accepted. They are numbered in this order.
    pub(crate) fn len(&self) -> EntryNo {
        EntryNo::try_from(self.entries.len()).expect("fewer entries than fit into memory")
    }

    /// The largest number of this log that an acting entry has seen: its own one or that of an
    /// entry before it, if they are in this log, or one that they name in `deps`. 0 if there is
    /// none.
    ///
    /// Only numbers count here, so the branches of the log are not told apart.
    pub(crate) fn last_seen(&self, by: EntryNo, log: LogNo) -> u64 {
        self.count_step();
        match self.number(by) {
            // An entry never names its own log.
            (own, seq) if own == log => seq,
            _ => self
                .seen
                .get(self.accepted(by).seen.unwrap_or_default(), log),
        }
    }

    /// The logs with an acting entry that names this number of a log or a larger one. A log can be
    /// there several times.
    pub(crate) fn naming(&self, log: LogNo, seq: u64) -> impl Iterator<Item = LogNo> {
        let names = (log, seq, LogNo::MIN)..=(log, u64::MAX, LogNo::MAX);
        self.names.range(names).map(|(.., by)| {
            self.count_step();
            *by
        })
    }

    fn count_step(&self) {
        #[cfg(test)]
        self.steps.update(|steps| steps + 1);
    }

    /// The log and the number of an entry.
    pub(crate) fn number(&self, no: EntryNo) -> (LogNo, u64) {
        let Accepted { entry, log, .. } = self.accepted(no);
        (*log, entry.at.seq)
    }

    pub(crate) fn acts(&self, no: EntryNo) -> bool {
        self.accepted(no).time.is_some()
    }

    /// The entry with this hash, if it is accepted and can be read. It does not have to act.
    pub(crate) fn readable(&self, hash: Hash32) -> Option<EntryNo> {
        let no = *self.numbers.get(&hash)?;
        self.body(no).map(|_| no)
    }

    pub(crate) fn entry(&self, no: EntryNo) -> &Entry {
        &self.accepted(no).entry
    }

    pub(crate) fn head(&self, no: EntryNo) -> LogHead {
        self.accepted(no).entry.head()
    }

    pub(crate) fn body(&self, no: EntryNo) -> Option<&EntryBody> {
        match &self.accepted(no).entry.content {
            Content::Opened(body) => Some(body),
            Content::Locked | Content::Damaged | Content::NewerFormat => None,
        }
    }

    /// The operations of an entry, whether it acts or not.
    pub(crate) fn ops(&self, entry: EntryNo) -> impl Iterator<Item = (OpNo, &Op)> {
        let ops = self.body(entry).map_or(&[][..], |body| &body.ops);
        let ops = (0..).zip(ops);
        ops.map(move |(op_no, op)| (OpNo { entry, op: op_no }, op))
    }

    /// All acting entries, in the order of arrival.
    pub(crate) fn acting_entries(&self) -> impl Iterator<Item = EntryNo> {
        let entries = (0..).zip(&self.entries);
        entries.filter_map(|(no, accepted)| accepted.time.map(|_| no))
    }

    pub(crate) fn op(&self, id: OpNo) -> Option<&Op> {
        self.body(id.entry)?.ops.get(usize::from(id.op))
    }

    pub(crate) fn id(&self, id: OpNo) -> OpId {
        OpId {
            entry: self.accepted(id.entry).entry.hash,
            op: id.op,
        }
    }

    /// The place of an operation of an acting entry.
    pub(crate) fn order(&self, id: OpNo) -> Order {
        let time = self.accepted(id.entry).time;
        self.order_at(id, time.unwrap_or_default())
    }

    /// The same for the time that the entry had before.
    pub(crate) fn order_at(&self, id: OpNo, time: u64) -> Order {
        let entry = &self.accepted(id.entry).entry;
        Order {
            time,
            at: entry.at,
            entry: entry.hash,
            op: id.op,
        }
    }
}

/// Keeps what is known best. `false` if nothing is new.
fn learn(entry: &mut Entry, content: Content) -> bool {
    let is_better = knowledge(&content) > knowledge(&entry.content);
    if is_better {
        entry.content = content;
    }
    is_better
}

/// How much is known about an entry. The largest value stays.
fn knowledge(content: &Content) -> u8 {
    match content {
        Content::Locked => 0,
        Content::NewerFormat => 1,
        Content::Damaged => 2,
        Content::Opened(_) => 3,
    }
}

fn check_place(entry: &Entry, before: &Entry) -> Result<(), Misplaced> {
    if entry.at.log() != before.at.log() {
        Err(Misplaced::OtherLog)
    } else if before.at.seq.checked_add(1) != Some(entry.at.seq) {
        Err(Misplaced::Number)
    } else if entry.epoch < before.epoch {
        Err(Misplaced::OlderEpoch)
    } else {
        Ok(())
    }
}

pub(crate) fn deletes(op: &Op) -> bool {
    matches!(op, Op::Delete { .. } | Op::Unpin { .. })
}

fn deps(entry: &Entry) -> &[LogHead] {
    match &entry.content {
        Content::Opened(body) => &body.deps,
        Content::Locked | Content::Damaged | Content::NewerFormat => &[],
    }
}

/// All names in an entry that its logical time depends on.
fn followed(entry: &Entry) -> impl Iterator<Item = &LogHead> {
    let settled = settled_by(entry);
    deps(entry).iter().chain(settled)
}

/// Not larger than any name of an entry in this log.
fn first_name((device, incarnation): LogId) -> LogHead {
    LogHead {
        entry: EntryRef {
            device,
            incarnation,
            seq: 0,
        },
        hash: NO_ENTRY,
    }
}

/// See [`Logs::before_early`].
fn before_early(early: &BTreeMap<Hash32, Entry>, name: LogHead) -> impl Iterator<Item = LogHead> {
    let last = early.get(&name.hash).filter(|last| last.at == name.entry);
    let entries = std::iter::successors(last, move |entry| {
        let before = early.get(&entry.prev_hash);
        before.filter(|before| before.at.log() == name.entry.log())
    });
    entries.map(name_of_previous)
}

fn name_of_previous(entry: &Entry) -> LogHead {
    LogHead {
        entry: EntryRef {
            seq: entry.at.seq.saturating_sub(1),
            ..entry.at
        },
        hash: entry.prev_hash,
    }
}
