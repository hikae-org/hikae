//! Received entries: which of them are accepted, which act, and what they wait for.
//!
//! The words *accepted* and *acts* are explained in [`snapshot`](crate::snapshot).

use std::collections::{BTreeMap, BTreeSet};

use wire::{EntryBody, EntryRef, Hash32, LogHead, MAX_BODY_BYTES, Op};

use crate::input::{Content, Entry, LogId};
use crate::seen::{LogNo, Seen, SeenNumbers};
use crate::snapshot::{LogEnd, LogView, Misplaced, OpId, Order, Stop};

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
    /// Accepted entries, each after a name in its `deps` that does not act. An entry with
    /// another log or number than the name does not end the waiting.
    waiting: BTreeSet<(LogHead, EntryNo)>,
    /// What [`Accepted::seen`] stands for.
    seen: SeenNumbers,
    /// The log and the number of each entry that acting entries name, and the log of these.
    names: BTreeSet<(LogNo, u64, LogNo)>,
    /// How often something was looked up in `seen` or `names`.
    #[cfg(test)]
    pub(crate) steps: std::cell::Cell<usize>,
}

#[derive(Debug, Clone)]
struct Accepted {
    entry: Entry,
    log: LogNo,
    before: Option<EntryNo>,
    /// The accepted entries right after this one. More than one is a fork.
    next: Vec<EntryNo>,
    /// How many names in `deps` do not act. 0 while the entry cannot be read.
    waits_for: usize,
    /// The logical time. `None` until the entry acts.
    time: Option<u64>,
    /// The largest number of every log in `deps` of this entry and of those before it. Nothing
    /// until the entry acts.
    seen: Seen,
}

#[derive(Debug, Clone, Default)]
struct Log {
    no: LogNo,
    /// How many entries are accepted, and the largest number among them.
    accepted: u64,
    last_seq: u64,
    /// Entries that wait for the one before them to be accepted.
    early: BTreeSet<Hash32>,
    /// The last acting entry of every branch.
    tips: BTreeSet<EntryNo>,
    /// Accepted entries that do not act, although nothing before them is in the way.
    stopped: BTreeSet<EntryNo>,
    /// Everything that acting entries of this log have in `deps`.
    named: BTreeSet<EntryNo>,
}

/// What new entries have changed.
#[derive(Debug, Default)]
pub(crate) struct Arrival {
    /// Every entry comes after those that it follows.
    pub(crate) applied: Vec<EntryNo>,
    pub(crate) rejected: Vec<LogHead>,
    /// Accepted entries that can be read now, whether they act or not.
    pub(crate) opened: Vec<EntryNo>,
    /// The logs that may look different now.
    pub(crate) logs: BTreeSet<LogId>,
}

impl Logs {
    pub(crate) fn insert(&mut self, entry: Entry, arrival: &mut Arrival) {
        let head = entry.head();
        if self.rejected.contains_key(&head) {
            return;
        }
        if let Some(known) = self.early.get_mut(&head.hash) {
            learn(known, entry.content);
            return;
        }
        if let Some(&no) = self.numbers.get(&head.hash) {
            if learn(&mut self.accepted_mut(no).entry, entry.content) {
                arrival.logs.insert(head.entry.log());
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
        self.early.insert(entry.hash, entry);
    }

    fn accept(&mut self, entry: Entry, before: Option<EntryNo>, arrival: &mut Arrival) -> EntryNo {
        let no = EntryNo::try_from(self.entries.len()).expect("fewer entries than fit into memory");
        let mut is_free = true;
        if let Some(before) = before {
            let before = self.accepted_mut(before);
            before.next.push(no);
            is_free = before.time.is_some();
        }
        let log = self.log_mut(entry.at.log());
        let log_no = log.no;
        log.accepted += 1;
        log.last_seq = log.last_seq.max(entry.at.seq);
        if is_free {
            log.stopped.insert(no);
        }
        arrival.logs.insert(entry.at.log());
        self.numbers.insert(entry.hash, no);
        self.entries.push(Accepted {
            entry,
            log: log_no,
            before,
            next: vec![],
            waits_for: 0,
            time: None,
            seen: Seen::default(),
        });
        no
    }

    /// Goes on with an accepted entry, if it can be read now.
    fn open(&mut self, no: EntryNo, arrival: &mut Arrival) {
        let Some(body) = self.body(no) else {
            return;
        };
        arrival.opened.push(no);
        let names = body.deps.iter().filter(|name| self.acting(name).is_none());
        let names: Vec<LogHead> = names.copied().collect();
        for name in names {
            if self.waiting.insert((name, no)) {
                self.accepted_mut(no).waits_for += 1;
            }
        }
        self.start(no, arrival);
    }

    /// Lets an accepted entry act if it can, and then those that were waiting for it.
    fn start(&mut self, no: EntryNo, arrival: &mut Arrival) {
        let mut queue = vec![no];
        while let Some(no) = queue.pop() {
            let Some(time) = self.time_to_act(no) else {
                continue;
            };
            let accepted = self.accepted_mut(no);
            accepted.time = Some(time);
            let head = accepted.entry.head();
            let before = accepted.before;
            let next = accepted.next.clone();
            let deps = deps(&self.accepted(no).entry).to_vec();
            let named: Vec<EntryNo> = deps.iter().filter_map(|name| self.acting(name)).collect();
            self.see(no, &deps);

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
            for no in waiting {
                self.waiting.remove(&(head, no));
                let accepted = self.accepted_mut(no);
                accepted.waits_for -= 1;
                arrival.logs.insert(accepted.entry.at.log());
                queue.push(no);
            }
        }
    }

    /// Notes the numbers that this entry names, and those that are known from the one before it.
    fn see(&mut self, no: EntryNo, deps: &[LogHead]) {
        let Accepted {
            before, log: own, ..
        } = *self.accepted(no);
        let mut seen = before.map_or_else(Seen::default, |before| self.accepted(before).seen);
        for name in deps {
            let log = self.log_mut(name.entry.log()).no;
            self.names.insert((log, name.entry.seq, own));
            seen = self.seen.raise(seen, log, name.entry.seq);
        }
        self.accepted_mut(no).seen = seen;
    }

    /// The logical time of an entry that is about to act. `None` if something is still missing,
    /// or if the entry acts already.
    fn time_to_act(&self, no: EntryNo) -> Option<u64> {
        let Accepted {
            before,
            waits_for: 0,
            time: None,
            ..
        } = self.accepted(no)
        else {
            return None;
        };
        let mut last = match before {
            Some(before) => self.accepted(*before).time?,
            None => 0,
        };
        for name in &self.body(no)?.deps {
            last = last.max(self.accepted(self.acting(name)?).time?);
        }
        Some(last + 1)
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
        let stops = self.stops(log);
        if log.accepted == 0 && stops.is_empty() {
            return None;
        }
        let tips = log.tips.iter().map(|no| self.accepted(*no));
        Some(LogView {
            tips: tips
                .filter_map(|tip| Some((tip.entry.head(), tip.time?)))
                .collect(),
            stops,
            end: LogEnd::Open,
            missing_ends: BTreeSet::new(),
        })
    }

    fn stops(&self, log: &Log) -> BTreeMap<LogHead, Stop> {
        let early = log.early.iter().filter_map(|hash| self.early.get(hash));
        let without_previous = early.filter_map(|entry| {
            // If the one before it is on the same branch and waits too, that one is shown. A
            // branch does not leave its log.
            let before = self.early.get(&entry.prev_hash);
            let is_first = before.is_none_or(|before| before.at.log() != entry.at.log());
            is_first.then(|| (entry.head(), Stop::Previous(name_of_previous(entry))))
        });
        let stopped = log.stopped.iter().map(|no| {
            let entry = &self.accepted(*no).entry;
            let stop = match &entry.content {
                Content::Locked => Stop::Locked,
                Content::Damaged => Stop::Damaged,
                Content::NewerFormat => Stop::NewerFormat,
                Content::Opened(body) => {
                    let names = body.deps.iter().filter(|name| self.acting(name).is_none());
                    Stop::Dependencies(names.copied().collect())
                }
            };
            (entry.head(), stop)
        });
        without_previous.chain(stopped).collect()
    }

    /// The numbers of the accepted entries have no gaps. So if there are more entries than
    /// numbers, two of them have the same one.
    pub(crate) fn is_forked(&self, id: LogId) -> bool {
        let log = self.logs.get(&id);
        log.is_some_and(|log| log.accepted > log.last_seq)
    }

    pub(crate) fn can_continue(&self, id: LogId) -> bool {
        let is_stopped = |log| !self.stops(log).is_empty();
        !self.is_forked(id) && !self.logs.get(&id).is_some_and(is_stopped)
    }

    /// Entries that others name, but that have not arrived.
    pub(crate) fn missing(&self) -> Vec<LogHead> {
        let mut names: BTreeSet<LogHead> = self.waiting.iter().map(|(name, _)| *name).collect();
        for entry in self.early.values() {
            names.insert(name_of_previous(entry));
            names.extend(deps(entry));
        }
        // A hash belongs to one entry. If that one is here, there is no other one to ask for.
        names.retain(|LogHead { hash, .. }| {
            !self.numbers.contains_key(hash)
                && !self.early.contains_key(hash)
                && !self.is_refused(*hash)
        });
        names.into_iter().collect()
    }

    /// The ends of all branches of other logs that this log does not cover yet. An end is covered
    /// only if it is named itself: every named entry acts, so nothing after an end is named.
    ///
    /// If this log has several ends, it cannot go on, and nothing is left out.
    pub(crate) fn deps_for(&self, id: LogId) -> Vec<LogHead> {
        let own = self.logs.get(&id).filter(|log| log.tips.len() == 1);
        let is_named = |tip: &EntryNo| own.is_some_and(|log| log.named.contains(tip));
        let others = self.logs.iter().filter(|(other, _)| **other != id);
        let tips = others.flat_map(|(_, log)| &log.tips);
        let tips = tips.filter(|tip| !is_named(tip));
        let mut deps: Vec<LogHead> = tips.map(|tip| self.accepted(*tip).entry.head()).collect();
        deps.sort_unstable();
        deps.truncate(MAX_DEPS);
        deps
    }

    /// All accepted entries that an acting entry covers.
    pub(crate) fn covered(&self, hash: Hash32) -> BTreeSet<Hash32> {
        let mut covered = BTreeSet::new();
        let Some(&no) = self.numbers.get(&hash).filter(|no| self.acts(**no)) else {
            return covered;
        };
        let mut names = Vec::new();
        for entry in self.branch(no) {
            covered.insert(entry.hash);
            names.extend(deps(entry));
        }
        for no in names.into_iter().filter_map(|name| self.named(name)) {
            for entry in self.branch(no) {
                // Then the entries before it are there too.
                if !covered.insert(entry.hash) {
                    break;
                }
            }
        }
        covered
    }

    /// An entry and those before it, the last one first.
    fn branch(&self, no: EntryNo) -> impl Iterator<Item = &Entry> {
        let branch = std::iter::successors(Some(no), |no| self.accepted(*no).before);
        branch.map(|no| &self.accepted(no).entry)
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
            _ => self.seen.get(self.accepted(by).seen, log),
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

    pub(crate) fn head(&self, no: EntryNo) -> LogHead {
        self.accepted(no).entry.head()
    }

    pub(crate) fn body(&self, no: EntryNo) -> Option<&EntryBody> {
        match &self.accepted(no).entry.content {
            Content::Opened(body) => Some(body),
            Content::Locked | Content::Damaged | Content::NewerFormat => None,
        }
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
        let Accepted { entry, time, .. } = self.accepted(id.entry);
        Order {
            time: time.unwrap_or_default(),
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

fn deps(entry: &Entry) -> &[LogHead] {
    match &entry.content {
        Content::Opened(body) => &body.deps,
        Content::Locked | Content::Damaged | Content::NewerFormat => &[],
    }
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
