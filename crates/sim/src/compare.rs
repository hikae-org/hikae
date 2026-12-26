//! Checks the model on whole histories.
//!
//! Every device of a history gets its events one by one, as in the history. After each of them, the
//! answers of the model are compared with the [`reference`](mod@reference). Only what entries cover
//! is compared once for each device, at its end, because that takes long. After that, there are
//! checks that need none of the two implementations, so they also find what both of them do wrong.
//!
//! To add a check, add its [`Failure`], and return it from [`check_ends`] or from [`replay`].
//! Nothing else has to change: [`shorten`] and [`describe`] take every failure.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Write as _};
use std::panic::{AssertUnwindSafe, catch_unwind, set_hook, take_hook};
use std::sync::Once;

use model::input::{Content, Cut, Entry, Input, LogId};
use model::snapshot::{LogEnd, LogView, Misplaced, Notice, OpId, Snapshot, Stop};
use model::{Changed, FolderState};
use wire::{DeviceId, EntryBody, EntryRef, EpochId, Hash32, LogHead, NodeId, Op};

use crate::deliver::{ends_by_log, input_of, last_of, received};
use crate::generate::{Event, Run, Seen};
use crate::oracle::{Known, imposed, lost_versions};
use crate::reference;
use crate::shrink::{as_code, print_node, shrink};
use crate::story::{Action, StepNo, Story};

/// What the simulator needs of an implementation of the rules. Tests also use this for models that
/// make a mistake on purpose.
pub trait Rules: Clone {
    fn insert(&mut self, entries: Vec<Entry>) -> Changed;
    /// Takes all of these at once.
    fn cut(&mut self, cuts: Vec<Cut>) -> Changed;
    fn snapshot(&self) -> Snapshot;
    fn rejected(&self) -> BTreeMap<LogHead, Misplaced>;
    fn to_vouch(&self) -> BTreeSet<LogHead>;
    fn applied(&self) -> BTreeSet<LogHead>;
    fn covered(&self, entry: Hash32) -> BTreeSet<Hash32>;
    fn deps_for(&self, log: LogId) -> Vec<LogHead>;
    fn missing(&self) -> Vec<LogHead>;
    fn can_continue(&self, log: LogId) -> bool;
}

impl Rules for FolderState {
    fn insert(&mut self, entries: Vec<Entry>) -> Changed {
        self.insert(entries)
    }

    fn cut(&mut self, cuts: Vec<Cut>) -> Changed {
        self.cut(cuts)
    }

    fn snapshot(&self) -> Snapshot {
        self.snapshot()
    }

    fn rejected(&self) -> BTreeMap<LogHead, Misplaced> {
        self.rejected().clone()
    }

    fn to_vouch(&self) -> BTreeSet<LogHead> {
        self.to_vouch()
    }

    fn applied(&self) -> BTreeSet<LogHead> {
        self.applied().clone()
    }

    fn covered(&self, entry: Hash32) -> BTreeSet<Hash32> {
        self.covered(entry)
    }

    fn deps_for(&self, log: LogId) -> Vec<LogHead> {
        self.deps_for(log)
    }

    fn missing(&self) -> Vec<LogHead> {
        self.missing()
    }

    fn can_continue(&self, log: LogId) -> bool {
        self.can_continue(log)
    }
}

/// Starts the program of a device: from the entries that it has applied before, and the cuts that
/// it knows.
pub type Start<'a, R> = &'a dyn Fn(DeviceId, BTreeSet<LogHead>, Vec<Cut>) -> R;

/// Something that the model can be asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Snapshot,
    Rejected,
    ToVouch,
    Applied,
    /// The `deps` for the first entry of a new log.
    Deps,
    Covered(Hash32),
    Missing,
    CanContinue,
    /// In [`Changed`].
    NewlyApplied,
    Dropped,
    NewlyRejected,
}

/// What is wrong with the model in a history. `step` counts the events of the device from 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The model and the reference give different answers to the same question.
    DiffersFromReference {
        device: DeviceId,
        step: usize,
        /// The device has just been started with everything that it had.
        restarted: bool,
        answer: Answer,
        model: String,
        reference: String,
    },
    /// Something looks different, but [`Changed`] does not name it.
    ChangeNotNamed {
        device: DeviceId,
        step: usize,
        restarted: bool,
        nodes: BTreeSet<NodeId>,
        logs: BTreeSet<LogId>,
    },
    /// These entries do not act any more, although no device was removed.
    Cancelled {
        device: DeviceId,
        step: usize,
        entries: BTreeSet<Hash32>,
    },
    /// A device has written an entry with the `deps` that the model gives, and still has to vouch.
    VouchingIsNotEnough {
        device: DeviceId,
        step: usize,
        left: BTreeSet<LogHead>,
    },
    /// Two devices have got the same, but not the same state.
    Diverged {
        devices: [DeviceId; 2],
        states: [String; 2],
    },
    /// A device still has to vouch in the end.
    NotVouched {
        device: DeviceId,
        ends: BTreeSet<LogHead>,
    },
    /// Something waits for these entries of closed logs.
    WaitsForever {
        device: DeviceId,
        entries: BTreeSet<LogHead>,
    },
    /// All entries that a cut names are here, but it does not close these logs.
    NotClosed {
        device: DeviceId,
        logs: BTreeSet<LogId>,
    },
    /// See [`imposed`].
    Imposed(Vec<LogHead>),
    /// See [`lost_versions`].
    Lost(Vec<OpId>),
    Panicked {
        place: String,
        message: String,
    },
}

/// Checks the model.
pub fn check(run: &Run) -> Result<(), Failure> {
    check_with(run, &|own, applied, cuts| {
        FolderState::new(own, applied, cuts)
    })
}

/// The same for any implementation. It can also panic, which is a failure like others.
pub fn check_with<R: Rules>(run: &Run, start: Start<'_, R>) -> Result<(), Failure> {
    let check = || {
        let mut ends = BTreeMap::new();
        for device in run.devices() {
            let state = replay(run, device, start)?;
            let end = End {
                snapshot: state.snapshot(),
                to_vouch: state.to_vouch(),
            };
            ends.insert(device, end);
        }
        check_ends(run, &ends)
    };
    catch_panic(check).unwrap_or_else(|(place, message)| Err(Failure::Panicked { place, message }))
}

impl Failure {
    /// Stays the same when other devices, steps and entries lead to this failure. So a shorter
    /// history has to have the same kind.
    fn kind(&self) -> String {
        match self {
            Self::DiffersFromReference { answer, .. } => variant(answer),
            Self::Panicked { place, .. } => place.clone(),
            other => variant(other),
        }
    }
}

/// The name of a variant without what is in it.
fn variant(value: &impl Debug) -> String {
    let text = format!("{value:?}");
    let name = text.split(|c: char| !c.is_alphanumeric()).next();
    name.unwrap_or_default().to_owned()
}

/// A device after one of its events.
#[derive(Clone)]
struct Save<R> {
    state: R,
    snapshot: Snapshot,
    acting: BTreeSet<Hash32>,
    /// The last ones of the entries that have ever acted here. Some can be lost.
    applied: BTreeSet<LogHead>,
    /// The same at the time of the last loss. Empty if nothing was lost.
    remembered: BTreeSet<LogHead>,
}

/// What a device had before it got something new.
struct Before<'a> {
    snapshot: &'a Snapshot,
    acting: &'a BTreeSet<Hash32>,
    rejected: &'a BTreeMap<LogHead, Misplaced>,
}

/// Gives a device its events one by one, and asks the model everything after each of them. Returns
/// what the device has in the end.
///
/// A device that is restored from a backup is started again with what it had at that time, and one that
/// loses an entry with everything else. In the end, every device is started again.
pub fn replay<R: Rules>(run: &Run, own: DeviceId, start: Start<'_, R>) -> Result<R, Failure> {
    let inputs = run.story.numbered();
    let entries = inputs.values().filter_map(entry_of);
    let entries: BTreeMap<Hash32, &Entry> = entries.map(|entry| (entry.hash, entry)).collect();
    let events = run.events_of(own);
    let backups = events.iter().filter_map(|event| match event {
        Event::Restored(count) => Some(*count),
        _ => None,
    });
    let backups: BTreeSet<usize> = backups.collect();
    let mut now = Save {
        state: start(own, BTreeSet::new(), vec![]),
        snapshot: Snapshot::default(),
        acting: BTreeSet::new(),
        applied: BTreeSet::new(),
        remembered: BTreeSet::new(),
    };
    let mut saves: BTreeMap<usize, Save<R>> = BTreeMap::new();
    for (step, event) in events.iter().enumerate() {
        if backups.contains(&step) {
            saves.insert(step, now.clone());
        }
        let received = received(&inputs, &events[..=step]);
        let remembered = match event {
            Event::Lost(_) => &now.applied,
            Event::Restored(count) => &saves[count].remembered,
            _ => &now.remembered,
        };
        let step = Step {
            own,
            step,
            entries: &entries,
            received: &received,
            remembered: &remembered.clone(),
        };
        now = match *event {
            Event::Lost(_) => step.restart(&now, start, run)?,
            Event::Restored(count) => step.restart(&saves[&count], start, run)?,
            _ => {
                let arrival = event.arrival().expect("something has arrived");
                step.take(now, input_of(&inputs, arrival), run)?
            }
        };
    }
    let received = received(&inputs, &events);
    let step = Step {
        own,
        step: events.len().saturating_sub(1),
        entries: &entries,
        received: &received,
        remembered: &now.remembered,
    };
    step.check_covered(&now.state, false)?;
    let again = step.restart(&now, start, run)?;
    step.check_covered(&again.state, true)?;
    Ok(now.state)
}

fn entry_of(input: &Input) -> Option<&Entry> {
    match input {
        Input::Entry(entry) => Some(entry),
        Input::Cut(_) => None,
    }
}

/// One event of a device, and everything that the device has after it.
struct Step<'a> {
    own: DeviceId,
    step: usize,
    entries: &'a BTreeMap<Hash32, &'a Entry>,
    received: &'a [Input],
    /// See [`Save`].
    remembered: &'a BTreeSet<LogHead>,
}

impl Step<'_> {
    fn take<R: Rules>(
        &self,
        mut old: Save<R>,
        input: Input,
        run: &Run,
    ) -> Result<Save<R>, Failure> {
        let rejected = old.state.rejected();
        let is_removal = matches!(input, Input::Cut(Cut::Device { .. }));
        let changed = match input {
            Input::Entry(entry) => old.state.insert(vec![entry]),
            Input::Cut(cut) => old.state.cut(vec![cut]),
        };
        let acting = self.acting(&old.state.snapshot());
        let dropped = old.acting.difference(&acting).copied();
        let dropped: BTreeSet<Hash32> = dropped.collect();
        if !is_removal && !dropped.is_empty() {
            return Err(Failure::Cancelled {
                device: self.own,
                step: self.step,
                entries: dropped,
            });
        }
        let new = self.compare(old.state, old.applied, false)?;
        let before = Before {
            snapshot: &old.snapshot,
            acting: &old.acting,
            rejected: &rejected,
        };
        self.check_changed(&changed, &before, &new, false, run)?;
        Ok(new)
    }

    /// Starts the program again with what it has stored. The entries come all at once.
    fn restart<R: Rules>(
        &self,
        old: &Save<R>,
        start: Start<'_, R>,
        run: &Run,
    ) -> Result<Save<R>, Failure> {
        let cuts = self.received.iter().filter_map(|input| match input {
            Input::Cut(cut) => Some(cut.clone()),
            Input::Entry(_) => None,
        });
        let cuts: Vec<Cut> = cuts.collect();
        let mut state = start(self.own, old.state.applied(), cuts.clone());
        let entries = self.received.iter().filter_map(entry_of);
        let changed = state.insert(entries.cloned().collect());
        let new = self.compare(state, old.applied.clone(), true)?;
        // Until the entries came, only the cuts were there.
        let cuts: Vec<Input> = cuts.into_iter().map(Input::Cut).collect();
        let before = Before {
            snapshot: &reference::run(&cuts),
            acting: &BTreeSet::new(),
            rejected: &BTreeMap::new(),
        };
        self.check_changed(&changed, &before, &new, true, run)?;
        Ok(new)
    }

    /// Whether the model has said everything that is different now.
    fn check_changed<R: Rules>(
        &self,
        changed: &Changed,
        before: &Before<'_>,
        new: &Save<R>,
        restarted: bool,
        run: &Run,
    ) -> Result<(), Failure> {
        let sorted = |list: &[LogHead]| {
            let mut list = list.to_vec();
            list.sort_unstable();
            list
        };
        let dropped = before.acting.difference(&new.acting);
        let dropped: Vec<LogHead> = dropped.map(|hash| self.entries[hash].head()).collect();
        let rejected = new.state.rejected().into_keys();
        let rejected = rejected.filter(|name| !before.rejected.contains_key(name));
        for (answer, model, reference) in [
            // Only here the order means something. In none of them, an entry comes twice.
            (
                Answer::NewlyApplied,
                changed.applied.clone(),
                self.in_order(new.acting.difference(before.acting)),
            ),
            (Answer::Dropped, sorted(&changed.dropped), sorted(&dropped)),
            (
                Answer::NewlyRejected,
                sorted(&changed.rejected),
                rejected.collect(),
            ),
        ] {
            if model != reference {
                return Err(self.differs(answer, restarted, &model, &reference));
            }
        }

        let (mut nodes, mut logs) = differences(before.snapshot, &new.snapshot, run);
        nodes.retain(|id| !changed.nodes.contains(id));
        logs.retain(|id| !changed.logs.contains(id));
        if nodes.is_empty() && logs.is_empty() {
            return Ok(());
        }
        Err(Failure::ChangeNotNamed {
            device: self.own,
            step: self.step,
            restarted,
            nodes,
            logs,
        })
    }

    /// The order of these acting entries that decides which operation wins.
    ///
    /// The reference tells the logical time only for the last entry of a branch. So a device that does
    /// not exist names each entry in a log of its own. Nothing depends on these logs, and each has the
    /// time after the one of the entry that it names.
    fn in_order<'b>(&self, entries: impl Iterator<Item = &'b Hash32>) -> Vec<LogHead> {
        let entries: Vec<LogHead> = entries.map(|hash| self.entries[hash].head()).collect();
        if entries.len() < 2 {
            return entries;
        }
        let nobody = DeviceId([0xff; 32]);
        let named = (1..).zip(&entries);
        let named = named.map(|(log, name)| first_entry((nobody, log), vec![*name]));
        let inputs = self.received.iter().cloned();
        let inputs: Vec<Input> = inputs.chain(named.map(Input::Entry)).collect();
        let logs = reference::run(&inputs).logs;
        let times = logs.range((nobody, 0)..).map(|(_, log)| {
            let mut times = log.tips.values();
            times.next().expect("nothing is missing for this entry")
        });
        let mut places: Vec<(u64, LogHead)> = times.copied().zip(entries).collect();
        places.sort_unstable_by_key(|(time, name)| (*time, name.entry, name.hash));
        places.into_iter().map(|(_, name)| name).collect()
    }

    /// Asks everything that depends only on what the device has got. `applied` is what has acted
    /// before this event.
    fn compare<R: Rules>(
        &self,
        state: R,
        mut applied: BTreeSet<LogHead>,
        restarted: bool,
    ) -> Result<Save<R>, Failure> {
        let differs = |answer, model: &dyn Debug, reference: &dyn Debug| {
            self.differs(answer, restarted, model, reference)
        };
        let snapshot = reference::run(self.received);
        let found = state.snapshot();
        if found != snapshot {
            return Err(self.differs_in(
                Answer::Snapshot,
                restarted,
                print(&found),
                print(&snapshot),
            ));
        }
        let (found, refused) = (state.rejected(), reference::rejected(self.received));
        if found != refused {
            return Err(differs(Answer::Rejected, &found, &refused));
        }
        let to_vouch = to_vouch(self.remembered, self.received, self.own);
        let found = state.to_vouch();
        if found != to_vouch {
            return Err(differs(Answer::ToVouch, &found, &to_vouch));
        }

        let acting = self.acting(&snapshot);
        applied.extend(acting.iter().map(|hash| self.entries[hash].head()));
        let applied = last_of(applied, self.received);
        let found = state.applied();
        if found != applied {
            return Err(differs(Answer::Applied, &found, &applied));
        }

        // A new log has named nothing yet. There are far too few entries here for the limit.
        let log = (self.own, u64::MAX);
        let found = state.deps_for(log);
        let names: BTreeSet<LogHead> = found.iter().copied().collect();
        let known = Known::new(self.received);
        let tips = snapshot.logs.values().flat_map(|log| log.tips.keys());
        let mut deps: BTreeSet<LogHead> = tips.copied().collect();
        deps.extend(&to_vouch);
        if names != deps {
            return Err(differs(Answer::Deps, &names, &deps));
        }
        let (mut asked, missing) = (state.missing(), known.missing(&applied));
        asked.sort_unstable();
        if !asked.iter().eq(&missing) {
            return Err(differs(Answer::Missing, &asked, &missing));
        }
        // Behind an entry that it had and lost, the device would make a second branch.
        let lost = applied.iter().filter(|name| !known.has_accepted(name));
        let lost: BTreeSet<LogId> = lost.map(|name| name.entry.log()).collect();
        for log in self.logs().into_iter().chain([log]).chain(lost.clone()) {
            let expected = !lost.contains(&log) && self.can_continue(log, &snapshot);
            let can = state.can_continue(log);
            if can != expected {
                return Err(differs(Answer::CanContinue, &(log, can), &(log, expected)));
            }
        }
        if !to_vouch.is_empty() {
            let mut state = state.clone();
            state.insert(vec![first_entry(log, found)]);
            let left = state.to_vouch();
            if !left.is_empty() {
                return Err(Failure::VouchingIsNotEnough {
                    device: self.own,
                    step: self.step,
                    left,
                });
            }
        }
        Ok(Save {
            state,
            snapshot,
            acting,
            applied,
            remembered: self.remembered.clone(),
        })
    }

    /// This takes long, so it is only done once for a device.
    fn check_covered<R: Rules>(&self, state: &R, restarted: bool) -> Result<(), Failure> {
        for entry in self.received.iter().filter_map(entry_of) {
            let found = state.covered(entry.hash);
            let covered = reference::covered(self.received, entry.hash);
            if found != covered {
                let answer = Answer::Covered(entry.hash);
                return Err(self.differs(answer, restarted, &found, &covered));
            }
        }
        Ok(())
    }

    /// The last acting entries of all branches and those before them.
    fn acting(&self, snapshot: &Snapshot) -> BTreeSet<Hash32> {
        let mut acting = BTreeSet::new();
        for tip in snapshot.logs.values().flat_map(|log| log.tips.keys()) {
            let mut next = self.entries.get(&tip.hash);
            while let Some(entry) = next
                && acting.insert(entry.hash)
            {
                next = self.entries.get(&entry.prev_hash);
            }
        }
        acting
    }

    /// All logs that have entries or cuts here.
    fn logs(&self) -> BTreeSet<LogId> {
        let logs = self.received.iter().flat_map(|input| match input {
            Input::Entry(entry) => vec![entry.at.log()],
            Input::Cut(cut) => ends_by_log(cut).into_keys().collect(),
        });
        logs.collect()
    }

    /// Whether the device of this log can write into it if nothing of it was lost. `snapshot` is the one
    /// of the reference.
    fn can_continue(&self, log: LogId, snapshot: &Snapshot) -> bool {
        let is_cut = self.received.iter().any(|input| match input {
            Input::Entry(_) => false,
            Input::Cut(Cut::Log { log: cut, .. }) => *cut == log,
            Input::Cut(Cut::Device { device, .. }) => *device == log.0,
        });
        let has_stopped = |log: &LogView| !log.stops.is_empty();
        !is_cut
            && !snapshot.notices.contains(&Notice::Forked(log))
            && !snapshot.logs.get(&log).is_some_and(has_stopped)
    }

    fn differs(
        &self,
        answer: Answer,
        restarted: bool,
        model: &dyn Debug,
        reference: &dyn Debug,
    ) -> Failure {
        let [model, reference] = [model, reference].map(|value| format!("{value:?}\n"));
        self.differs_in(answer, restarted, model, reference)
    }

    fn differs_in(
        &self,
        answer: Answer,
        restarted: bool,
        model: String,
        reference: String,
    ) -> Failure {
        Failure::DiffersFromReference {
            device: self.own,
            step: self.step,
            restarted,
            answer,
            model,
            reference,
        }
    }
}

/// The first entry of a log that nobody else has. It only has `deps`.
fn first_entry((device, incarnation): LogId, deps: Vec<LogHead>) -> Entry {
    let seq = 1;
    // No other entry has it.
    let mut hash = [0xff; 32];
    hash[..8].copy_from_slice(&incarnation.to_be_bytes());
    Entry {
        at: EntryRef {
            device,
            incarnation,
            seq,
        },
        hash: Hash32(hash),
        prev_hash: Hash32([0; 32]),
        epoch: EpochId {
            number: 1,
            hash: Hash32([1; 32]),
        },
        content: Content::Opened(EntryBody {
            deps,
            wall_time_ms: 0,
            ops: vec![],
        }),
    }
}

/// The nodes and logs that look different, or have other messages, questions or declined entries.
fn differences(old: &Snapshot, new: &Snapshot, run: &Run) -> (BTreeSet<NodeId>, BTreeSet<LogId>) {
    let logs = old.logs.keys().chain(new.logs.keys());
    let logs = logs.filter(|id| old.logs.get(id) != new.logs.get(id));
    let mut logs: BTreeSet<LogId> = logs.copied().collect();
    let nodes = old.nodes.keys().chain(new.nodes.keys());
    let nodes = nodes.chain(old.pins.keys()).chain(new.pins.keys());
    let nodes = nodes.chain(old.idle_pins.keys().chain(new.idle_pins.keys()));
    let nodes = nodes.filter(|id| {
        old.nodes.get(id) != new.nodes.get(id)
            || old.pins.get(id) != new.pins.get(id)
            || old.idle_pins.get(id) != new.idle_pins.get(id)
    });
    let mut nodes: BTreeSet<NodeId> = nodes.copied().collect();
    for notice in old.notices.symmetric_difference(&new.notices) {
        match notice {
            Notice::NoCreate(id)
            | Notice::NoParent(id)
            | Notice::RenamedAndDeleted(id)
            | Notice::ExecDiffers(id) => {
                nodes.insert(*id);
            }
            Notice::MoveSkipped(id)
            | Notice::UnconfirmedDelete { delete: id, .. }
            | Notice::UnconfirmedUnpin { unpin: id, .. } => nodes.extend(node_of(run, *id)),
            Notice::Forked(id) => {
                logs.insert(*id);
            }
            Notice::Recoverable(end) => {
                logs.insert(end.entry.log());
            }
        }
    }
    let questions = old.postponed.keys().chain(new.postponed.keys());
    let questions = questions.filter(|id| old.postponed.get(id) != new.postponed.get(id));
    // Both operations are about the same node.
    let ids = questions.flat_map(|(one, other)| [*one, *other]);
    nodes.extend(ids.filter_map(|id| node_of(run, id)));
    let declined = old.declined.symmetric_difference(&new.declined);
    logs.extend(declined.map(|name| name.entry.log()));
    (nodes, logs)
}

fn node_of(run: &Run, id: OpId) -> Option<NodeId> {
    let inputs = run.story.numbered();
    let mut entries = inputs.values().filter_map(entry_of);
    let entry = entries.find(|entry| entry.hash == id.entry)?;
    let Content::Opened(body) = &entry.content else {
        return None;
    };
    match body.ops.get(usize::from(id.op))? {
        Op::Move { node, .. } | Op::Delete { node, .. } | Op::Unpin { node, .. } => Some(*node),
        _ => None,
    }
}

/// What a device has at the end of a history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct End {
    pub snapshot: Snapshot,
    pub to_vouch: BTreeSet<LogHead>,
}

/// Looks at the state that all devices have at the end.
type CheckEnd = fn(&Run, DeviceId, &Snapshot) -> Option<Failure>;

/// What has to be true at the end of a history, whatever the reference says. Devices that were
/// removed do not count: they need not have everything.
pub fn check_ends(run: &Run, ends: &BTreeMap<DeviceId, End>) -> Result<(), Failure> {
    let removed = run.story.removed();
    let mut ends = ends.iter().filter(|(device, _)| !removed.contains(device));
    let Some((first, end)) = ends.next() else {
        return Ok(());
    };
    if let Some((other, different)) = ends.clone().find(|(_, e)| e.snapshot != end.snapshot) {
        return Err(Failure::Diverged {
            devices: [*first, *other],
            states: [end, different].map(|end| print(&end.snapshot)),
        });
    }
    for (device, end) in [(first, end)].into_iter().chain(ends) {
        if !end.to_vouch.is_empty() {
            return Err(Failure::NotVouched {
                device: *device,
                ends: end.to_vouch.clone(),
            });
        }
    }
    // All of them have the same state from here on.
    let (device, end) = (*first, &end.snapshot);
    let checks: [CheckEnd; 4] = [
        nothing_waits_forever,
        honest_cuts_close,
        no_thief_gets_in,
        nothing_is_lost,
    ];
    checks
        .iter()
        .find_map(|check| check(run, device, end))
        .map_or(Ok(()), Err)
}

/// Nothing waits for an entry of a closed log.
fn nothing_waits_forever(run: &Run, device: DeviceId, end: &Snapshot) -> Option<Failure> {
    let received = received(&run.story.numbered(), &run.events_of(device));
    let known = Known::new(&received);
    let stops = end.logs.values().flat_map(|log| log.stops.values());
    let names = stops.filter_map(|stop| match stop {
        Stop::Dependencies(names) => Some(names),
        _ => None,
    });
    let entries = names.flatten().filter(|name| {
        let log = end.logs.get(&name.entry.log());
        log.is_some_and(|log| log.end == LogEnd::Closed) || known.has_an_end(&name.entry)
    });
    let entries: BTreeSet<LogHead> = entries.copied().collect();
    (!entries.is_empty()).then_some(Failure::WaitsForever { device, entries })
}

/// If the author of a cut is no thief and somebody still has what it names, the cut closes all of its
/// logs. So nobody has to wait for them any more.
fn honest_cuts_close(run: &Run, device: DeviceId, end: &Snapshot) -> Option<Failure> {
    let mut open = BTreeSet::new();
    for step in run.story.numbers() {
        let mut events = run.events.iter();
        // Whoever has it first has written it.
        let writer = events.find(|(_, event)| *event == Event::Got(step));
        if writer.is_none_or(|(writer, _)| run.stolen.contains(writer)) {
            continue;
        }
        let (author, only, ends) = match &run.story.step(step).action {
            Action::CutLog { log, at } => (log.0, Some(*log), at.iter().copied().collect()),
            Action::CutDevice { device, at, .. } => {
                (*device, None, run.story.own_ends(*device, at))
            }
            Action::Write(_) => continue,
        };
        if !ends
            .iter()
            .all(|(named, seq)| seq.is_none() && is_whole(&run.story, *named))
        {
            continue;
        }
        let of_cut = |id: &LogId| id.0 == author && only.is_none_or(|only| *id == only);
        let logs = end.logs.iter().filter(|(id, _)| of_cut(id));
        let logs = logs.filter(|(_, log)| log.end != LogEnd::Closed);
        open.extend(logs.map(|(id, _)| *id));
    }
    let logs = open;
    (!logs.is_empty()).then_some(Failure::NotClosed { device, logs })
}

/// Whether the entry and all before it have arrived.
fn is_whole(story: &Story, last: StepNo) -> bool {
    let mut next = Some(last);
    while let Some(step) = next {
        if story.step(step).lost {
            return false;
        }
        next = story.entry(step).prev;
    }
    true
}

fn no_thief_gets_in(run: &Run, _: DeviceId, end: &Snapshot) -> Option<Failure> {
    let entries = imposed(run, end);
    (!entries.is_empty()).then_some(Failure::Imposed(entries))
}

fn nothing_is_lost(run: &Run, _: DeviceId, end: &Snapshot) -> Option<Failure> {
    let changes = lost_versions(run, end);
    (!changes.is_empty()).then_some(Failure::Lost(changes))
}

/// What the reference says that a device sees. This makes the histories, so a seed stands for the
/// same one whatever the model does.
pub fn look(applied: &BTreeSet<LogHead>, inputs: &[Input], device: DeviceId) -> Seen {
    let state = reference::run(inputs);
    let tips = state.logs.values().flat_map(|log| log.tips.keys());
    let lost = state.notices.iter().filter_map(|notice| match notice {
        Notice::Recoverable(last) => Some(*last),
        _ => None,
    });
    Seen {
        tips: tips.copied().collect(),
        vouch: to_vouch(applied, inputs, device),
        lost: lost.collect(),
    }
}

/// Without a removal, there is nothing to vouch for. The reference needs half of the whole time to
/// find that out.
fn to_vouch(applied: &BTreeSet<LogHead>, inputs: &[Input], own: DeviceId) -> BTreeSet<LogHead> {
    let is_removal = |input: &Input| matches!(input, Input::Cut(Cut::Device { .. }));
    match inputs.iter().any(is_removal) {
        true => reference::to_vouch_after(applied, inputs, own),
        false => BTreeSet::new(),
    }
}

/// Makes a history shorter that fails, and returns it with its failure, which is of the same kind as
/// before. The history has to come from [`look`]. Panics if it does not fail.
pub fn shorten<R: Rules>(run: Run, start: Start<'_, R>) -> (Run, Failure) {
    let short = shrink(run, &look, |run| {
        check_with(run, start).err().map(|failure| failure.kind())
    });
    let failure = check_with(&short, start).expect_err("the failure stays");
    (short, failure)
}

thread_local! {
    /// `None` if a panic is printed as usual. Otherwise the place of the last one.
    static PANIC: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Returns where the panic was, and what it says. Nothing is printed: while a history gets shorter,
/// the same panic can happen thousands of times.
fn catch_panic<T>(work: impl FnOnce() -> T) -> Result<T, (String, String)> {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let print = take_hook();
        set_hook(Box::new(move |info| {
            let is_caught = PANIC.with_borrow_mut(|place| {
                if let (Some(place), Some(at)) = (place.as_mut(), info.location()) {
                    *place = format!("{}:{}", at.file(), at.line());
                }
                place.is_some()
            });
            if !is_caught {
                print(info);
            }
        }));
    });
    let outer = PANIC.replace(Some(String::new()));
    let result = catch_unwind(AssertUnwindSafe(work));
    let place = PANIC.replace(outer).unwrap_or_default();
    result.map_err(|panic| {
        let message = match panic.downcast::<String>() {
            Ok(text) => *text,
            Err(panic) => panic
                .downcast::<&str>()
                .map_or_else(|_| "no message".to_owned(), |text| (*text).to_owned()),
        };
        (place, message)
    })
}

/// One line for each log, node, group of pins, idle or not, message, question and declined entry.
fn print(snapshot: &Snapshot) -> String {
    // Names every field, so that none can be forgotten here.
    let Snapshot {
        logs,
        nodes,
        pins,
        notices,
        idle_pins,
        postponed,
        declined,
    } = snapshot;
    let mut text = String::new();
    for (id, log) in logs {
        let _ = writeln!(text, "log {id:?}: {log:?}");
    }
    for node in nodes.values() {
        let _ = writeln!(text, "{node:?}");
    }
    for (node, pins) in pins {
        let _ = writeln!(text, "pins of {node:?}: {pins:?}");
    }
    for (node, pins) in idle_pins {
        let _ = writeln!(text, "idle pins of {node:?}: {pins:?}");
    }
    for notice in notices {
        let _ = writeln!(text, "{notice:?}");
    }
    for (ids, waits_for) in postponed {
        let _ = writeln!(text, "postponed {ids:?}: {waits_for:?}");
    }
    for name in declined {
        let _ = writeln!(text, "declined {name:?}");
    }
    text
}

/// The history as code for a test, and what is wrong in it. Entries have the names of the steps in
/// this code.
pub fn describe(run: &Run, failure: &Failure) -> String {
    let what = match failure {
        Failure::DiffersFromReference {
            device,
            step,
            restarted,
            answer,
            model,
            reference,
        } => {
            let when = if *restarted { ", started again" } else { "" };
            let event = match run.events_of(*device).get(*step) {
                Some(event) => format!("{event:?}"),
                None => "nothing".to_owned(),
            };
            format!(
                "{answer:?} of {device:?} after its event {step}, {event}{when}.\n\
                 Only the reference has the lines with -, and only the model those with +.\n{}",
                diff(reference, model)
            )
        }
        Failure::Diverged { devices, states } => format!(
            "Different states at the end.\n\
             Only {:?} has the lines with -, and only {:?} those with +.\n{}",
            devices[0],
            devices[1],
            diff(&states[0], &states[1])
        ),
        other => format!("{other:?}\n"),
    };
    format!("{}\n{}", as_code(run), with_names(run, what))
}

/// The lines of both texts. Those that only one of them has are marked.
fn diff(old: &str, new: &str) -> String {
    let [has_old, has_new] = [old, new].map(|text| text.lines().collect::<BTreeSet<_>>());
    let mut text = String::new();
    for line in old.lines() {
        let mark = if has_new.contains(line) { ' ' } else { '-' };
        let _ = writeln!(text, "{mark} {line}");
    }
    for line in new.lines().filter(|line| !has_old.contains(line)) {
        let _ = writeln!(text, "+ {line}");
    }
    text
}

/// Replaces hashes and IDs, which nobody can read.
fn with_names(run: &Run, mut text: String) -> String {
    let inputs = run.story.numbered();
    let mut nodes = BTreeSet::from([NodeId::ROOT]);
    let mut devices = run.devices();
    for (step, input) in &inputs {
        let name = format!("s{}", step.0);
        text = text.replace(&format!("{step:?}"), &name);
        let Input::Entry(entry) = input else {
            continue;
        };
        text = text.replace(&format!("{:?}", entry.head()), &name);
        text = text.replace(&format!("{:?}", entry.hash), &name);
        devices.insert(entry.at.device);
        if let Content::Opened(body) = &entry.content {
            for op in &body.ops {
                match op {
                    Op::Create { node, parent, .. } | Op::Move { node, parent, .. } => {
                        nodes.extend([*node, *parent]);
                    }
                    Op::Put { node, .. }
                    | Op::Delete { node, .. }
                    | Op::Pin { node, .. }
                    | Op::Unpin { node, .. } => {
                        nodes.insert(*node);
                    }
                    _ => {}
                }
            }
        }
    }
    for node in nodes {
        text = text.replace(&format!("{node:?}"), &print_node(node));
    }
    for device in devices {
        let short = format!("device {}", device.0[0]);
        text = text.replace(&format!("{device:?}"), &short);
    }
    text
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use model::input::{Input, LogId};
    use model::snapshot::{OpId, Snapshot};
    use wire::{DeviceId, LogHead, NodeId, NodeKind, Op, VersionId};

    use super::{differences, print};
    use crate::generate::Run;
    use crate::story::{StepNo, Story, node_id, version};

    const A: LogId = (DeviceId([1; 32]), 1);
    const X: LogId = (DeviceId([2; 32]), 1);
    const FILE: NodeId = node_id(1, NodeKind::File);
    const FOLDER: NodeId = node_id(2, NodeKind::Dir);

    /// No implementation fills these yet, so no history can show that they are looked at.
    #[test]
    fn everything_that_is_still_empty_makes_a_difference() {
        let mut story = Story::default();
        let create = Op::Create {
            node: FOLDER,
            parent: NodeId::ROOT,
            name: "a".to_owned(),
        };
        let pin = Op::Pin {
            node: FILE,
            version: VersionId::SameEntry { op: 0 },
        };
        let a1 = story.write(A, None, &[], vec![create, pin]);
        let delete = Op::Delete {
            node: FOLDER,
            base: vec![version(a1, 0)],
        };
        let unpin = Op::Unpin {
            node: FILE,
            pins: vec![version(a1, 1)],
        };
        let x1 = story.write(X, None, &[a1], vec![delete, unpin]);
        let inputs = story.numbered();
        let head = |step: StepNo| match &inputs[&step] {
            Input::Entry(entry) => entry.head(),
            Input::Cut(_) => unreachable!(),
        };
        let id = |step: StepNo, op: u16| OpId {
            entry: head(step).hash,
            op,
        };
        let run = Run {
            story: story.clone(),
            events: vec![],
            stolen: BTreeSet::new(),
            wanted: BTreeMap::new(),
        };
        let check = |old: &Snapshot, new: &Snapshot, nodes: &[NodeId], logs: &[LogId]| {
            let expected = (
                nodes.iter().copied().collect(),
                logs.iter().copied().collect(),
            );
            assert_eq!(differences(old, new, &run), expected);
            assert_eq!(differences(new, old, &run), expected);
            assert_ne!(print(old), print(new));
        };
        let nothing = Snapshot::default();
        let waits = |key: (OpId, OpId), names: &[(LogHead, LogId)]| Snapshot {
            postponed: BTreeMap::from([(key, names.iter().copied().collect())]),
            ..Snapshot::default()
        };
        for (op, node) in [(0, FOLDER), (1, FILE)] {
            let key = (id(x1, op), id(a1, op));
            let first = waits(key, &[(head(a1), A)]);
            check(&nothing, &first, &[node], &[]);
            // It waits for something else now, or another log ends this.
            check(&first, &waits(key, &[(head(x1), A)]), &[node], &[]);
            check(&first, &waits(key, &[(head(a1), X)]), &[node], &[]);
        }
        let idle = |version: OpId| Snapshot {
            idle_pins: BTreeMap::from([(FILE, BTreeSet::from([(id(a1, 1), version)]))]),
            ..Snapshot::default()
        };
        check(&nothing, &idle(id(a1, 0)), &[FILE], &[]);
        check(&idle(id(a1, 0)), &idle(id(x1, 0)), &[FILE], &[]);
        let declines = |name: LogHead| Snapshot {
            declined: BTreeSet::from([name]),
            ..Snapshot::default()
        };
        check(&nothing, &declines(head(x1)), &[], &[X]);
        // Nobody has this entry.
        let mut unknown = head(x1);
        unknown.entry.incarnation = 7;
        check(&declines(head(x1)), &declines(unknown), &[], &[X, (X.0, 7)]);
    }
}
