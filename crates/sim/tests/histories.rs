//! Checks the model with the random histories of a few devices, and the check itself with models that
//! make a mistake on purpose.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use hikae_sim::cases::{Vouching, vouching};
use hikae_sim::compare::{
    Answer, End, Failure, Rules, check, check_ends, check_with, describe, look, replay, shorten,
};
use hikae_sim::generate::{Knobs, Run, generate};
use hikae_sim::shrink::as_code;
use model::input::{Content, Cut, End as LastEntry, Entry, Input, LogId};
use model::snapshot::{LogEnd, Misplaced, Notice, OpId, Snapshot, Stop};
use model::{Changed, FolderState};
use wire::{DeviceId, Hash32, LogHead, NodeId, Op, VersionId};

/// About a minute on the slowest machine that runs the tests. `hikae-sim` checks many more.
const HISTORIES: u64 = 3000;

/// Calls `check` with the seeds from 0 on, until one of them gives something. Returns that and how
/// many seeds had to be tried.
fn first<T: Send>(count: u64, check: impl Fn(u64) -> Option<T> + Sync) -> Option<(u64, T)> {
    let next = AtomicU64::new(0);
    let end = AtomicU64::new(count);
    let work = || {
        loop {
            let seed = next.fetch_add(1, Ordering::Relaxed);
            if seed >= end.load(Ordering::Relaxed) {
                return None;
            }
            if let Some(found) = check(seed) {
                end.fetch_min(seed, Ordering::Relaxed);
                return Some((seed + 1, found));
            }
        }
    };
    let threads = thread::available_parallelism().map_or(1, usize::from);
    thread::scope(|scope| {
        let threads: Vec<_> = (0..threads.min(4)).map(|_| scope.spawn(work)).collect();
        let found = threads.into_iter().map(|thread| thread.join());
        let found = found.filter_map(|found| found.expect("the check does not panic"));
        found.min_by_key(|(tries, _)| *tries)
    })
}

fn random_run(seed: u64) -> Run {
    generate(seed, &Knobs::ALL, &look)
}

/// They run in the process of the test, so nothing ends one that takes all memory or never ends.
/// `hikae-sim` has limits for that, and tells the seed.
#[test]
fn fixed_histories() {
    let found = first(HISTORIES, |seed| {
        let run = random_run(seed);
        check(&run).err().map(|failure| (run, failure))
    });
    if let Some((tries, (run, _))) = found {
        let (run, failure) = shorten(run, &start(Mistake::None));
        let seed = tries - 1;
        panic!(
            "the history of seed {seed} fails\n{}",
            describe(&run, &failure)
        );
    }
}

#[test]
fn every_vouching_case_is_reached() {
    const COUNT: u64 = 1000;
    let counts: BTreeMap<Vouching, AtomicU64> =
        Vouching::ALL.map(|case| (case, AtomicU64::new(0))).into();
    first(COUNT, |seed| {
        for case in vouching(&random_run(seed), &look) {
            counts[&case].fetch_add(1, Ordering::Relaxed);
        }
        None::<()>
    });
    println!("of {COUNT}: {counts:#?}");
    for (case, count) in counts {
        assert!(count.into_inner() >= COUNT / 100, "{case:?} is rare");
    }
}

/// What a model does wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mistake {
    None,
    // In the rules.
    /// A `Put` closes all versions of the node that are here, whether it names them or not.
    ClosesWhatNobodyNamed,
    /// An entry of a removed device vouches for others.
    RemovedCanVouch,
    /// Of several removals, only the one with the smallest number counts.
    SmallestRemoval,
    /// If the end that a removal names is missing, the entries with smaller numbers count.
    MissingEndByNumber,

    // In what the model says about them.
    HidesLoss,
    HidesRefused,
    CoversNothing,
    NamesNothing,
    ForgetsApplied,
    /// The program does not tell the model at the start what it had applied, or tells the cuts only
    /// after the entries.
    StartsWithoutApplied,
    LearnsOfCutsTooLate,
    LeavesOutApplied,
    /// The same only after a start, when all entries come at once.
    LeavesOutAppliedAtStart,
    /// By their places in the logs, not in the order that decides which operation wins.
    AppliedInWrongOrder,
    RepeatsApplied,
    LeavesOutDropped,
    LeavesOutRejected,
    LeavesOutNodes,
    LeavesOutLogs,
    ClosingDropsEntries,
    /// An entry of this device that only vouches changes nothing.
    VouchesForNothing,
    MissesNothing,
    /// Asks for what an entry names that does not count. A thief can make up such names.
    MissesUncounted,
    /// Does not ask for what it had applied and lost.
    ForgetsWhatIsLost,
    /// Asks only for the last entry of such a branch, and not for those before it once that is here.
    MissesOnlyLastLost,
    GoesOnAfterFork,
    /// Does not notice that an entry of the log is gone that it had applied.
    GoesOnAfterLoss,
    Panics,
}

/// The model with a mistake. A mistake in the rules changes what the model gets.
#[derive(Clone)]
struct Taught {
    mistake: Mistake,
    own: DeviceId,
    received: Vec<Input>,
    late: Vec<Cut>,
    state: FolderState,
}

fn start(mistake: Mistake) -> impl Fn(DeviceId, BTreeSet<LogHead>, Vec<Cut>) -> Taught + Copy {
    move |own, mut applied, mut cuts| {
        if mistake == Mistake::StartsWithoutApplied {
            applied.clear();
        }
        let mut late = vec![];
        if mistake == Mistake::LearnsOfCutsTooLate {
            late.append(&mut cuts);
        }
        let mut taught = Taught {
            mistake,
            own,
            received: cuts.into_iter().map(Input::Cut).collect(),
            late,
            state: FolderState::new(own, applied, []),
        };
        taught.build_again();
        taught
    }
}

fn entry_of(input: &Input) -> Option<&Entry> {
    match input {
        Input::Entry(entry) => Some(entry),
        Input::Cut(_) => None,
    }
}

fn deps(entry: &Entry) -> &[LogHead] {
    match &entry.content {
        Content::Opened(body) => &body.deps,
        _ => &[],
    }
}

fn ops(entry: &Entry) -> &[Op] {
    match &entry.content {
        Content::Opened(body) => &body.ops,
        _ => &[],
    }
}

impl Taught {
    fn has_wrong_rules(&self) -> bool {
        matches!(
            self.mistake,
            Mistake::ClosesWhatNobodyNamed
                | Mistake::RemovedCanVouch
                | Mistake::SmallestRemoval
                | Mistake::MissingEndByNumber
        )
    }

    fn take(&mut self, inputs: Vec<Input>) -> Changed {
        let before = self.state.clone();
        self.received.extend(inputs.iter().cloned());
        if self.has_wrong_rules() {
            let applied = self.build_again();
            return self.changed_since(&before, &applied);
        }
        let mut entries = vec![];
        let mut changed = Changed::default();
        for input in inputs {
            match input {
                Input::Entry(entry) => entries.push(entry),
                Input::Cut(cut) => changed = self.state.cut(cut),
            }
        }
        if !entries.is_empty() {
            changed = self.state.insert(entries);
        }
        if self.late.is_empty() {
            return changed;
        }
        for cut in std::mem::take(&mut self.late) {
            self.state.cut(cut.clone());
            self.received.push(Input::Cut(cut));
        }
        let applied = self.clone().build_again();
        self.changed_since(&before, &applied)
    }

    /// Returns all entries that act now, in their order.
    fn build_again(&mut self) -> Vec<LogHead> {
        let mut inputs = self.received.clone();
        match self.mistake {
            Mistake::ClosesWhatNobodyNamed => close_everything(&mut inputs),
            Mistake::RemovedCanVouch => let_removed_vouch(&mut inputs),
            Mistake::SmallestRemoval => keep_smallest_removal(&mut inputs),
            Mistake::MissingEndByNumber => take_ends_by_number(&mut inputs),
            _ => {}
        }
        let cuts = inputs.iter().filter_map(|input| match input {
            Input::Cut(cut) => Some(cut.clone()),
            Input::Entry(_) => None,
        });
        let applied = self.state.applied().clone();
        self.state = FolderState::new(self.own, applied, cuts);
        let entries = inputs.iter().filter_map(entry_of);
        self.state.insert(entries.cloned()).applied
    }

    fn missing_without_applied(&self) -> Vec<LogHead> {
        self.without_applied().missing()
    }

    /// The model of a device that has the same, but had applied nothing before.
    fn without_applied(&self) -> FolderState {
        let cuts = self.received.iter().filter_map(|input| match input {
            Input::Cut(cut) => Some(cut.clone()),
            Input::Entry(_) => None,
        });
        let mut state = FolderState::new(self.own, BTreeSet::new(), cuts);
        state.insert(self.received.iter().filter_map(entry_of).cloned());
        state
    }

    /// Names too much, which is allowed.
    fn changed_since(&self, before: &FolderState, acting_now: &[LogHead]) -> Changed {
        let [old, new] = [before, &self.state].map(|state| state.snapshot());
        let entries = self.received.iter().filter_map(entry_of);
        let entries: BTreeMap<Hash32, &Entry> = entries.map(|entry| (entry.hash, entry)).collect();
        let acting = |snapshot: &Snapshot| {
            let tips = snapshot.logs.values().flat_map(|log| log.tips.keys());
            let mut acting = BTreeSet::new();
            for tip in tips {
                let mut next = entries.get(&tip.hash);
                while let Some(entry) = next
                    && acting.insert(entry.head())
                {
                    next = entries.get(&entry.prev_hash);
                }
            }
            acting
        };
        let (was, is) = (acting(&old), acting(&new));
        let refused = self.state.rejected().keys();
        let known = before.rejected();
        let nodes = [&old, &new].map(|snapshot| snapshot.nodes.keys().chain(snapshot.pins.keys()));
        let nodes = nodes.into_iter().flatten().copied();
        let all_ops = entries.values().flat_map(|entry| ops(entry));
        let named = all_ops.filter_map(|op| match op {
            Op::Move { node, .. } | Op::Delete { node, .. } | Op::Unpin { node, .. } => Some(*node),
            _ => None,
        });
        let logs = [&old, &new].map(|snapshot| snapshot.logs.keys());
        let logs = logs.into_iter().flatten().copied();
        Changed {
            applied: acting_now
                .iter()
                .filter(|name| !was.contains(name))
                .copied()
                .collect(),
            dropped: was.difference(&is).copied().collect(),
            rejected: refused
                .filter(|e| !known.contains_key(e))
                .copied()
                .collect(),
            nodes: nodes.chain(named).collect(),
            logs: logs
                .chain(entries.values().map(|entry| entry.at.log()))
                .collect(),
        }
    }
}

fn close_everything(inputs: &mut [Input]) {
    let mut versions: BTreeMap<NodeId, BTreeSet<OpId>> = BTreeMap::new();
    for input in inputs {
        let Input::Entry(Entry {
            hash,
            content: Content::Opened(body),
            ..
        }) = input
        else {
            continue;
        };
        for (op, change) in body.ops.iter_mut().enumerate() {
            if let Op::Put { node, base, .. } = change {
                let known = versions.entry(*node).or_default();
                base.extend(known.iter().map(|id| VersionId::from(*id)));
                known.insert(OpId {
                    entry: *hash,
                    op: op as u16,
                });
            }
        }
    }
}

type Removal<'a> = (DeviceId, &'a mut BTreeMap<u64, BTreeSet<LastEntry>>);

fn removals(inputs: &mut [Input]) -> impl Iterator<Item = Removal<'_>> {
    inputs.iter_mut().filter_map(|input| match input {
        Input::Cut(Cut::Device { device, logs }) => Some((*device, logs)),
        _ => None,
    })
}

fn let_removed_vouch(inputs: &mut [Input]) {
    let removed: BTreeSet<DeviceId> = removals(inputs).map(|(device, _)| device).collect();
    let entries: Vec<Entry> = inputs.iter().filter_map(entry_of).cloned().collect();
    let heads: BTreeSet<LogHead> = entries.iter().map(Entry::head).collect();
    let named = entries
        .iter()
        .filter(|entry| removed.contains(&entry.at.device));
    let named = named.flat_map(|entry| match &entry.content {
        Content::Opened(body) => &body.deps[..],
        _ => &[],
    });
    let named: Vec<&LogHead> = named.filter(|name| heads.contains(name)).collect();
    for (device, logs) in removals(inputs) {
        for name in named.iter().filter(|name| name.entry.device == device) {
            logs.entry(name.entry.incarnation)
                .or_default()
                .insert(LastEntry {
                    seq: name.entry.seq,
                    hash: name.hash,
                });
        }
    }
}

fn keep_smallest_removal(inputs: &mut [Input]) {
    let number = |ends: Option<&BTreeSet<LastEntry>>| {
        let ends = ends.into_iter().flatten();
        ends.map(|end| end.seq).max().unwrap_or(0)
    };
    let mut smallest: BTreeMap<DeviceId, BTreeMap<u64, BTreeSet<LastEntry>>> = BTreeMap::new();
    for (device, logs) in removals(inputs) {
        let kept = smallest.entry(device).or_insert_with(|| logs.clone());
        kept.retain(|log, ends| {
            if number(logs.get(log)) < number(Some(ends)) {
                *ends = logs.get(log).cloned().unwrap_or_default();
            }
            !ends.is_empty()
        });
    }
    for (device, logs) in removals(inputs) {
        logs.clone_from(&smallest[&device]);
    }
}

fn take_ends_by_number(inputs: &mut [Input]) {
    let entries: Vec<Entry> = inputs.iter().filter_map(entry_of).cloned().collect();
    for (device, logs) in removals(inputs) {
        for (incarnation, ends) in logs {
            let of_log = |entry: &&Entry| entry.at.log() == (device, *incarnation);
            for end in ends.clone() {
                if entries.iter().any(|entry| entry.hash == end.hash) {
                    continue;
                }
                let before = entries.iter().filter(of_log);
                let before = before.filter(|entry| entry.at.seq < end.seq);
                let last = before.max_by_key(|entry| entry.at.seq);
                ends.extend(last.map(|entry| LastEntry {
                    seq: entry.at.seq,
                    hash: entry.hash,
                }));
            }
        }
    }
}

impl Rules for Taught {
    fn insert(&mut self, entries: Vec<Entry>) -> Changed {
        let unpins = |entry: &Entry| ops(entry).iter().any(|op| matches!(op, Op::Unpin { .. }));
        if self.mistake == Mistake::Panics && entries.iter().any(unpins) {
            panic!("nobody has thought of an `Unpin`");
        }
        let mut entries = entries;
        if self.mistake == Mistake::VouchesForNothing && !self.state.to_vouch().is_empty() {
            let own = entries.iter_mut().filter(|e| e.at.device == self.own);
            for entry in own.filter(|entry| ops(entry).is_empty()) {
                if let Content::Opened(body) = &mut entry.content {
                    body.deps.clear();
                }
            }
        }
        let is_start = entries.len() > 1;
        let mut changed = self.take(entries.into_iter().map(Input::Entry).collect());
        match self.mistake {
            Mistake::LeavesOutApplied => changed.applied.clear(),
            Mistake::LeavesOutAppliedAtStart if is_start => changed.applied.clear(),
            Mistake::AppliedInWrongOrder => changed.applied.sort(),
            Mistake::RepeatsApplied => changed.applied.extend(changed.applied.first().copied()),
            Mistake::LeavesOutRejected => changed.rejected.clear(),
            Mistake::LeavesOutNodes => changed.nodes.clear(),
            Mistake::LeavesOutLogs => changed.logs.clear(),
            _ => {}
        }
        changed
    }

    fn cut(&mut self, cut: Cut) -> Changed {
        let cut = match (self.mistake, cut) {
            (Mistake::ClosingDropsEntries, Cut::Log { log, .. }) => Cut::Device {
                device: log.0,
                logs: BTreeMap::new(),
            },
            (_, cut) => cut,
        };
        let mut changed = self.take(vec![Input::Cut(cut)]);
        if self.mistake == Mistake::LeavesOutDropped {
            changed.dropped.clear();
        }
        changed
    }

    fn snapshot(&self) -> Snapshot {
        let mut snapshot = self.state.snapshot();
        if self.mistake == Mistake::HidesLoss {
            let is_loss = |notice: &Notice| matches!(notice, Notice::Recoverable(_));
            snapshot.notices.retain(|notice| !is_loss(notice));
        }
        snapshot
    }

    fn rejected(&self) -> BTreeMap<LogHead, Misplaced> {
        match self.mistake {
            Mistake::HidesRefused => BTreeMap::new(),
            _ => self.state.rejected().clone(),
        }
    }

    fn to_vouch(&self) -> BTreeSet<LogHead> {
        self.state.to_vouch()
    }

    fn applied(&self) -> BTreeSet<LogHead> {
        match self.mistake {
            Mistake::ForgetsApplied => BTreeSet::new(),
            _ => self.state.applied().clone(),
        }
    }

    fn covered(&self, entry: Hash32) -> BTreeSet<Hash32> {
        match self.mistake {
            Mistake::CoversNothing => BTreeSet::new(),
            _ => self.state.covered(entry),
        }
    }

    fn deps_for(&self, log: LogId) -> Vec<LogHead> {
        match self.mistake {
            Mistake::NamesNothing => vec![],
            _ => self.state.deps_for(log),
        }
    }

    fn missing(&self) -> Vec<LogHead> {
        let mut missing = self.state.missing();
        match self.mistake {
            Mistake::MissesNothing => missing.clear(),
            Mistake::MissesUncounted => {
                let entries: Vec<&Entry> = self.received.iter().filter_map(entry_of).collect();
                let named = entries.iter().flat_map(|entry| deps(entry));
                let is_here = |name: &LogHead| entries.iter().any(|e| e.hash == name.hash);
                missing.extend(named.filter(|name| !is_here(name)));
                missing.sort_unstable();
                missing.dedup();
            }
            Mistake::ForgetsWhatIsLost => missing = self.missing_without_applied(),
            Mistake::MissesOnlyLastLost => {
                let others = self.missing_without_applied();
                let applied = self.state.applied();
                missing.retain(|name| others.contains(name) || applied.contains(name));
            }
            _ => {}
        }
        missing
    }

    fn can_continue(&self, log: LogId) -> bool {
        let is_forked = || self.state.snapshot().notices.contains(&Notice::Forked(log));
        self.state.can_continue(log)
            || self.mistake == Mistake::GoesOnAfterFork
                && is_forked()
                && self.state.log(log).is_some_and(|log| log.stops.is_empty())
            || self.mistake == Mistake::GoesOnAfterLoss && self.without_applied().can_continue(log)
    }
}

/// The first history that shows the mistake.
fn find(mistake: Mistake) -> (Run, Failure) {
    let found = first(HISTORIES, |seed| {
        let run = random_run(seed);
        let failure = check_with(&run, &start(mistake)).err()?;
        Some((run, failure))
    });
    let (tries, found) = found.unwrap_or_else(|| panic!("nobody finds {mistake:?}"));
    println!("{mistake:?} is found in history {tries}");
    found
}

fn count_ops(run: &Run) -> usize {
    let inputs = run.story.numbered();
    let entries = inputs.values().filter_map(entry_of);
    entries.map(|entry| ops(entry).len()).sum()
}

/// Without a mistake, the models of these tests are right. Otherwise something else could be found.
#[test]
fn right_model_passes() {
    let found = first(200, |seed| {
        check_with(&random_run(seed), &start(Mistake::None)).err()
    });
    assert_eq!(found, None);
}

fn assert_found_and_shrunk(mistake: Mistake) {
    let (run, _) = find(mistake);
    let (short, failure) = shorten(run, &start(mistake));
    let text = describe(&short, &failure);
    let is_difference = matches!(
        failure,
        Failure::DiffersFromReference {
            answer: Answer::Snapshot,
            ..
        }
    );
    assert!(is_difference, "{text}");
    assert!(count_ops(&short) <= 10, "{text}");
    assert_eq!(check(&short), Ok(()), "{text}");
}

#[test]
fn taught_mistake_is_found_and_shrunk() {
    assert_found_and_shrunk(Mistake::ClosesWhatNobodyNamed);
}

#[test]
fn taught_cut_mistakes_are_found() {
    for mistake in [
        Mistake::RemovedCanVouch,
        Mistake::SmallestRemoval,
        Mistake::MissingEndByNumber,
    ] {
        assert_found_and_shrunk(mistake);
    }
}

#[test]
fn every_wrong_answer_is_found() {
    type Expected = fn(&Failure) -> bool;
    fn is_about(failure: &Failure, expected: Answer) -> bool {
        matches!(failure, Failure::DiffersFromReference { answer, .. } if *answer == expected)
    }
    let after_start = |failure: &Failure| {
        matches!(
            failure,
            Failure::DiffersFromReference {
                restarted: true,
                answer: Answer::ToVouch | Answer::Applied,
                ..
            }
        )
    };
    let mistakes: [(Mistake, Expected); 24] = [
        (Mistake::HidesLoss, |f| is_about(f, Answer::Snapshot)),
        (Mistake::HidesRefused, |f| is_about(f, Answer::Rejected)),
        (Mistake::CoversNothing, |f| {
            matches!(
                f,
                Failure::DiffersFromReference {
                    answer: Answer::Covered(_),
                    ..
                }
            )
        }),
        (Mistake::NamesNothing, |f| is_about(f, Answer::Deps)),
        (Mistake::ForgetsApplied, |f| is_about(f, Answer::Applied)),
        (Mistake::StartsWithoutApplied, after_start),
        (Mistake::LearnsOfCutsTooLate, after_start),
        (Mistake::LeavesOutApplied, |f| {
            is_about(f, Answer::NewlyApplied)
        }),
        (Mistake::LeavesOutAppliedAtStart, |f| {
            matches!(
                f,
                Failure::DiffersFromReference {
                    restarted: true,
                    answer: Answer::NewlyApplied,
                    ..
                }
            )
        }),
        (Mistake::AppliedInWrongOrder, |f| {
            is_about(f, Answer::NewlyApplied)
        }),
        (Mistake::RepeatsApplied, |f| {
            is_about(f, Answer::NewlyApplied)
        }),
        (Mistake::LeavesOutDropped, |f| is_about(f, Answer::Dropped)),
        (Mistake::LeavesOutRejected, |f| {
            is_about(f, Answer::NewlyRejected)
        }),
        (
            Mistake::LeavesOutNodes,
            |f| matches!(f, Failure::ChangeNotNamed { nodes, .. } if !nodes.is_empty()),
        ),
        (
            Mistake::LeavesOutLogs,
            |f| matches!(f, Failure::ChangeNotNamed { logs, .. } if !logs.is_empty()),
        ),
        (Mistake::ClosingDropsEntries, |f| {
            matches!(f, Failure::Cancelled { .. })
        }),
        (Mistake::VouchesForNothing, |f| {
            matches!(f, Failure::VouchingIsNotEnough { .. })
        }),
        (Mistake::MissesNothing, |f| is_about(f, Answer::Missing)),
        (Mistake::MissesUncounted, |f| is_about(f, Answer::Missing)),
        (Mistake::ForgetsWhatIsLost, |f| is_about(f, Answer::Missing)),
        (Mistake::MissesOnlyLastLost, |f| {
            is_about(f, Answer::Missing)
        }),
        (Mistake::GoesOnAfterFork, |f| {
            is_about(f, Answer::CanContinue)
        }),
        (Mistake::GoesOnAfterLoss, |f| {
            is_about(f, Answer::CanContinue)
        }),
        (Mistake::Panics, |f| {
            matches!(f, Failure::Panicked { place, message }
                if place.contains("histories.rs") && message.contains("nobody has thought"))
        }),
    ];
    for (mistake, is_expected) in mistakes {
        let (_, failure) = find(mistake);
        assert!(is_expected(&failure), "{mistake:?}: {failure:?}");
    }
}

/// The state of every device at the end of a history.
fn ends(run: &Run) -> BTreeMap<DeviceId, End> {
    let ends = run.devices().into_iter().map(|device| {
        let state = replay(run, device, &start(Mistake::None)).expect("the model is right");
        let end = End {
            snapshot: state.snapshot(),
            to_vouch: state.to_vouch(),
        };
        (device, end)
    });
    ends.collect()
}

/// If both implementations make the same mistake, only these checks are left. So both are wrong
/// here: the state that `change` makes is what all devices end with.
#[test]
fn every_wrong_end_is_found() {
    fn of_all(ends: &mut BTreeMap<DeviceId, End>, mut change: impl FnMut(&mut End)) {
        ends.values_mut().for_each(&mut change);
    }
    type Change = fn(&Run, &mut BTreeMap<DeviceId, End>);
    type Expected = fn(&Failure) -> bool;
    let changes: [(&str, Change, Expected); 7] = [
        (
            "one device has another state",
            |run, ends| {
                let removed = run.story.removed();
                let mut left = ends.iter_mut().filter(|(id, _)| !removed.contains(id));
                if let Some((_, end)) = left.next_back() {
                    end.snapshot.notices.insert(Notice::NoCreate(NodeId::ROOT));
                }
            },
            |failure| matches!(failure, Failure::Diverged { .. }),
        ),
        (
            "something is left to vouch for",
            |_, ends| {
                of_all(ends, |end| {
                    let mut logs = end.snapshot.logs.values();
                    let tip = logs.find_map(|log| log.tips.keys().next().copied());
                    end.to_vouch.extend(tip);
                });
            },
            |failure| matches!(failure, Failure::NotVouched { .. }),
        ),
        (
            "an entry waits for a closed log",
            |_, ends| {
                of_all(ends, |end| {
                    let logs = &mut end.snapshot.logs;
                    let mut closed = logs.values().filter(|log| log.end == LogEnd::Closed);
                    let name = closed.find_map(|log| log.tips.keys().next().copied());
                    let mut open = logs.values_mut().filter(|log| log.end == LogEnd::Open);
                    if let Some((name, log)) = name.zip(open.next())
                        && let Some(tip) = log.tips.keys().next()
                    {
                        let wait = Stop::Dependencies(BTreeSet::from([name]));
                        log.stops.insert(*tip, wait);
                    }
                });
            },
            |failure| matches!(failure, Failure::WaitsForever { .. }),
        ),
        (
            "a cut that is here does not close its log",
            |_, ends| {
                of_all(ends, |end| {
                    for log in end.snapshot.logs.values_mut() {
                        if log.end == LogEnd::Closed {
                            log.end = LogEnd::Waiting;
                        }
                    }
                });
            },
            |failure| matches!(failure, Failure::NotClosed { .. }),
        ),
        (
            "nobody hears of a loss",
            |_, ends| {
                of_all(ends, |end| {
                    let is_loss = |notice: &Notice| matches!(notice, Notice::Recoverable(_));
                    end.snapshot.notices.retain(|notice| !is_loss(notice));
                });
            },
            |failure| matches!(failure, Failure::Lost(_)),
        ),
        (
            "a version is gone",
            |_, ends| {
                of_all(ends, |end| {
                    for node in end.snapshot.nodes.values_mut() {
                        node.versions.clear();
                    }
                });
            },
            |failure| matches!(failure, Failure::Lost(_)),
        ),
        (
            "entries of a thief act that nobody has applied",
            |run, ends| {
                let inputs = run.story.build();
                let entries = inputs.iter().filter_map(entry_of);
                let stolen = entries.filter(|entry| run.stolen.contains(&entry.at.device));
                let stolen: Vec<&Entry> = stolen.collect();
                of_all(ends, |end| {
                    for entry in &stolen {
                        if let Some(log) = end.snapshot.logs.get_mut(&entry.at.log()) {
                            log.tips.insert(entry.head(), 1);
                        }
                    }
                });
            },
            |failure| matches!(failure, Failure::Imposed(_)),
        ),
    ];
    for (name, change, is_expected) in changes {
        let found = first(300, |seed| {
            let run = random_run(seed);
            let mut ends = ends(&run);
            assert_eq!(check_ends(&run, &ends), Ok(()), "seed {seed}");
            change(&run, &mut ends);
            // Another check can find it first.
            check_ends(&run, &ends).err().filter(is_expected)
        });
        let (tries, _) = found.unwrap_or_else(|| panic!("nobody finds that {name}"));
        println!("history {tries} shows that {name}");
    }
}

/// Whoever reads this has neither the hashes of the entries nor the seed.
#[test]
fn failure_is_printed_with_the_names_of_the_history() {
    let (run, _) = find(Mistake::HidesLoss);
    let (short, failure) = shorten(run, &start(Mistake::HidesLoss));
    let text = describe(&short, &failure);
    assert!(text.contains(&as_code(&short)), "{text}");
    let difference: Vec<&str> = text.lines().filter(|line| line.starts_with('-')).collect();
    let [line] = difference[..] else {
        panic!("only one line is missing in the model:\n{text}");
    };
    assert!(line.contains("Recoverable(s"), "{line}");
    for input in short.story.numbered().values() {
        if let Input::Entry(entry) = input {
            assert!(!text.contains(&format!("{:?}", entry.hash)), "{text}");
        }
    }
}
