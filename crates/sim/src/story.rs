//! Histories in which entries are named by step, not by hash.
//!
//! The hashes are computed when a history is built. So a step can be changed or taken out,
//! and everything that names it follows.

use std::collections::{BTreeMap, BTreeSet};

use crypto::{SUITE_V1, entry_hash};
use model::input::{Content, Cut, End, Entry, Input, LastEntries, LogId};
use wire::{
    DeviceId, EntryBody, EntryHeader, EntryRef, EpochId, FolderId, Hash32, LogHead, NodeId,
    NodeKind, Op, RawEntry, VersionId, decode_body, encode_body, encode_header,
};

const FOLDER: FolderId = FolderId([0xf0; 16]);
const NO_ENTRY: Hash32 = Hash32([0; 32]);
/// The epoch of an entry, unless [`Story::set_epoch`] says something else.
const FIRST_EPOCH: EpochId = EpochId {
    number: 1,
    hash: Hash32([1; 32]),
};
/// Until a history is built, a hash that begins like this stands for the entry of a step. The
/// number of the step comes after it.
const STEP_TAG: [u8; 24] = *b"entry written in step no";

/// Counted from 0, in the order in which the steps were added. It stays the same when another
/// step is taken out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StepNo(pub usize);

/// Entries and cuts in the order in which they were written.
///
/// A step can name only earlier ones. A mistake in the use of this type is a panic.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Story {
    /// `None` for a step that was taken out.
    pub(crate) steps: Vec<Option<Step>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Step {
    pub(crate) action: Action,
    pub(crate) lost: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Action {
    Write(Write),
    CutLog {
        log: LogId,
        at: Option<Named>,
    },
    CutDevice {
        device: DeviceId,
        at: Vec<Named>,
        /// Whether `at` is the whole list of the removal. Otherwise it has only entries of `device`,
        /// and what comes before this step says what the list has of the other devices.
        is_whole: bool,
    },
}

/// An entry, and the number that it is named with if that is not its own.
pub(crate) type Named = (StepNo, Option<u64>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Write {
    pub(crate) log: LogId,
    pub(crate) prev: Option<StepNo>,
    /// `None`: one more than the number of the entry before it.
    pub(crate) seq: Option<u64>,
    /// `None`: the same as in the entry before it.
    pub(crate) epoch: Option<EpochId>,
    pub(crate) body: Body,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Body {
    Readable {
        deps: Vec<Named>,
        wall_time_ms: i64,
        ops: Vec<Op>,
    },
    Unreadable(Content),
}

impl Story {
    /// Adds an entry after `prev`, or the first entry of a log. Two entries with one `prev` are
    /// a fork. If `prev` belongs to another log, the entry is in a wrong place.
    ///
    /// To name an operation of another entry in `ops`, use [`version`]. To name an entry, use
    /// [`settle`], [`restate`] and [`restate_against`].
    pub fn write(
        &mut self,
        log: LogId,
        prev: Option<StepNo>,
        deps: &[StepNo],
        ops: Vec<Op>,
    ) -> StepNo {
        for dep in deps {
            // Such an entry breaks the format, so it could only arrive as `Damaged`.
            assert_ne!(
                self.entry(*dep).log,
                log,
                "`deps` name the log of the entry"
            );
        }
        let body = Body::Readable {
            deps: deps.iter().map(|dep| (*dep, None)).collect(),
            wall_time_ms: 0,
            ops,
        };
        self.add_entry(log, prev, body)
    }

    /// Adds an entry that this device cannot read, for the reason given as `content`.
    pub fn unreadable(&mut self, log: LogId, prev: Option<StepNo>, content: Content) -> StepNo {
        assert!(
            !matches!(content, Content::Opened(_)),
            "use `write` for a readable entry"
        );
        self.add_entry(log, prev, Body::Unreadable(content))
    }

    fn add_entry(&mut self, log: LogId, prev: Option<StepNo>, body: Body) -> StepNo {
        if let Some(prev) = prev {
            self.entry(prev);
        }
        self.add(Action::Write(Write {
            log,
            prev,
            seq: None,
            epoch: None,
            body,
        }))
    }

    /// Closes a log after the entry `at`, or before its first entry.
    pub fn cut_log(&mut self, log: LogId, at: Option<StepNo>) -> StepNo {
        if let Some(at) = at {
            assert_eq!(self.entry(at).log, log, "the entry is in another log");
        }
        let at = at.map(|at| (at, None));
        self.add(Action::CutLog { log, at })
    }

    /// Removes a device. `at` has the last entry of every branch that is kept. A log of which it
    /// has no entry ends before the first one.
    ///
    /// The list of the removal also has the logs of all other devices. It is what an administrator
    /// would have that knows everything written before this step: the last entry of every branch, up to
    /// where the branch goes on in the right places and can be read. Of a device that was removed
    /// before, only what is kept.
    ///
    /// This list is not exact: it does not look at `deps`. An entry that names a missing one is in
    /// it, although it waits and does not act for the administrator, and so are those after it. If
    /// this matters, or the administrator has not seen everything, use
    /// [`cut_device_with_list`](Self::cut_device_with_list).
    pub fn cut_device(&mut self, device: DeviceId, at: &[StepNo]) -> StepNo {
        for step in at {
            assert_eq!(
                self.entry(*step).log.0,
                device,
                "the entry is from another device"
            );
        }
        self.add_removal(device, at, false)
    }

    /// Removes a device, with exactly this list. It has the last entry of every branch that the
    /// administrator has, of all devices. Those of `device` say where its logs end.
    pub fn cut_device_with_list(&mut self, device: DeviceId, list: &[StepNo]) -> StepNo {
        for step in list {
            self.entry(*step);
        }
        self.add_removal(device, list, true)
    }

    fn add_removal(&mut self, device: DeviceId, at: &[StepNo], is_whole: bool) -> StepNo {
        self.add(Action::CutDevice {
            device,
            at: at.iter().map(|at| (*at, None)).collect(),
            is_whole,
        })
    }

    pub(crate) fn add(&mut self, action: Action) -> StepNo {
        self.steps.push(Some(Step {
            action,
            lost: false,
        }));
        StepNo(self.steps.len() - 1)
    }

    /// Later entries of the branch stay in this epoch until another one is set for them.
    pub fn set_epoch(&mut self, step: StepNo, epoch: EpochId) {
        self.entry_mut(step).epoch = Some(epoch);
    }

    /// The entry gets this number instead of the next one. Later entries of the branch count
    /// on from it.
    pub fn set_number(&mut self, step: StepNo, seq: u64) {
        self.entry_mut(step).seq = Some(seq);
    }

    /// Sets the clock of the author, which is 0 otherwise.
    pub fn set_wall_time(&mut self, step: StepNo, ms: i64) {
        match &mut self.entry_mut(step).body {
            Body::Readable { wall_time_ms, .. } => *wall_time_ms = ms,
            Body::Unreadable(_) => panic!("{step:?} is not readable"),
        }
    }

    /// The entry or cut of `step` names `target` with the right hash, but with this number. If the
    /// entry has it more than once, the name in `deps` changes, or else the first one in `ops`: of a
    /// `Restate`, first the last entry and then the rows of `against`.
    pub fn misnumber(&mut self, step: StepNo, target: StepNo, seq: u64) {
        assert_ne!(seq, RIGHT, "no entry has this number");
        let names = match self.steps[step.0].as_mut().map(|step| &mut step.action) {
            Some(Action::Write(Write {
                body: Body::Readable { deps: names, .. },
                ..
            })) => &mut names[..],
            Some(Action::CutDevice { at, .. }) => &mut at[..],
            Some(Action::CutLog { at, .. }) => at.as_mut_slice(),
            _ => &mut [],
        };
        if let Some(name) = names.iter_mut().find(|(name, _)| *name == target) {
            name.1 = Some(seq);
            return;
        }
        let ops = match self.steps[step.0].as_mut().map(|step| &mut step.action) {
            Some(Action::Write(Write {
                body: Body::Readable { ops, .. },
                ..
            })) => &mut ops[..],
            _ => &mut [],
        };
        let mut heads = ops.iter_mut().flat_map(heads);
        let head = heads.find(|head| head.hash == hash_of(target));
        head.unwrap_or_else(|| panic!("{step:?} does not name {target:?}"))
            .entry
            .seq = seq;
    }

    /// The step has not arrived: [`build`](Self::build) leaves it out, but everything that names
    /// it still does.
    pub fn lose(&mut self, step: StepNo) {
        self.steps[step.0].as_mut().expect("the step exists").lost = true;
    }

    /// Takes a step out, as if it had never been written.
    ///
    /// Entries after it follow the one before it, and stay in its epoch unless they have one of
    /// their own. So their epoch can change. Nothing names it any more: it is gone from
    /// `deps`, `base`, `pins` and cuts. A `Pin` of its version goes too, and so does an `Unpin`
    /// that has nothing left to cancel. A cut that named only this entry of a log now ends the
    /// log before its first entry. A `Settle` of it goes. A `Restate` keeps the other entries that
    /// it names, and goes if there are none.
    pub fn without(&self, step: StepNo) -> Self {
        let mut story = self.clone();
        if let Some(removed) = story.steps[step.0].take() {
            let before = match removed.action {
                Action::Write(entry) => entry.prev,
                Action::CutLog { .. } | Action::CutDevice { .. } => None,
            };
            story.forget(self, step, None, before);
        }
        story
    }

    /// Takes one operation out of an entry. What names it goes too, as in
    /// [`without`](Self::without). `Settle` and `Restate` name entries, so they stay.
    pub(crate) fn without_op(&self, step: StepNo, op: u16) -> Self {
        let mut story = self.clone();
        story.forget(self, step, Some(op), None);
        story
    }

    /// Adds a step that was taken out. So the steps after it keep their numbers, and with them
    /// their hashes.
    pub fn skip(&mut self) {
        self.steps.push(None);
    }

    /// Forgets a step that is gone, whose place `before` takes, or only one operation of it. `old`
    /// is the history that still has it.
    fn forget(&mut self, old: &Self, step: StepNo, gone: Option<u16>, before: Option<StepNo>) {
        // For every step, the new places of its operations.
        let mut places: Vec<Vec<Option<u16>>> = vec![vec![]; self.steps.len()];
        for no in 0..self.steps.len() {
            let Some(Step { action, .. }) = &mut self.steps[no] else {
                continue;
            };
            if gone.is_none() {
                match action {
                    Action::CutLog { at, .. } => *at = at.filter(|(at, _)| *at != step),
                    Action::CutDevice { at, .. } => at.retain(|(at, _)| *at != step),
                    Action::Write(entry) => {
                        if entry.prev == Some(step) {
                            entry.prev = before;
                        }
                        if let Body::Readable { deps, .. } = &mut entry.body {
                            deps.retain(|(dep, _)| *dep != step);
                        }
                    }
                }
            }
            let Action::Write(Write {
                body: Body::Readable { ops, .. },
                ..
            }) = action
            else {
                continue;
            };
            for mut op in std::mem::take(ops) {
                let is_gone = no == step.0 && gone == Some(places[no].len() as u16);
                let stays = !is_gone
                    && (gone.is_some() || old.names_without(&mut op, step))
                    && retain_versions(&mut op, |version| match version {
                        VersionId::SameEntry { op } => {
                            new_place(&places[no], op).map(|op| VersionId::SameEntry { op })
                        }
                        VersionId::OtherEntry { hash, op } => match step_of(hash) {
                            None => Some(version),
                            Some(target) if target == step && gone.is_none() => None,
                            Some(target) => new_place(&places[target.0], op)
                                .map(|op| VersionId::OtherEntry { hash, op }),
                        },
                    });
                places[no].push(stays.then_some(ops.len() as u16));
                if stays {
                    ops.push(op);
                }
            }
        }
    }

    /// The same steps without gaps between their numbers. The hashes change with the numbers.
    pub(crate) fn renumbered(&self) -> Self {
        let numbers = self.numbers();
        let new = |step: &StepNo| StepNo(numbers.binary_search(step).expect("the step is there"));
        let mut steps: Vec<Option<Step>> =
            self.steps.iter().filter(|s| s.is_some()).cloned().collect();
        for step in steps.iter_mut().flatten() {
            match &mut step.action {
                Action::CutLog { at, .. } => at.iter_mut().for_each(|(at, _)| *at = new(at)),
                Action::CutDevice { at, .. } => at.iter_mut().for_each(|(at, _)| *at = new(at)),
                Action::Write(entry) => {
                    entry.prev = entry.prev.as_ref().map(new);
                    let Body::Readable { deps, ops, .. } = &mut entry.body else {
                        continue;
                    };
                    deps.iter_mut().for_each(|(dep, _)| *dep = new(dep));
                    for op in ops {
                        for head in heads(op) {
                            if let Some(step) = step_of(head.hash) {
                                head.hash = hash_of(new(&step));
                            }
                        }
                        retain_versions(op, |old| match old {
                            VersionId::OtherEntry { hash, op } => {
                                Some(step_of(hash).map_or(old, |step| version(new(&step), op)))
                            }
                            VersionId::SameEntry { .. } => Some(old),
                        });
                    }
                }
            }
        }
        Self { steps }
    }

    /// All steps that were not taken out.
    pub fn numbers(&self) -> Vec<StepNo> {
        let numbers = 0..self.steps.len();
        numbers
            .filter(|no| self.steps[*no].is_some())
            .map(StepNo)
            .collect()
    }

    /// Every device about which there is a removal.
    pub fn removed(&self) -> BTreeSet<DeviceId> {
        let steps = self.steps.iter().flatten();
        steps
            .filter_map(|step| match step.action {
                Action::CutDevice { device, .. } => Some(device),
                _ => None,
            })
            .collect()
    }

    /// Takes `removed` out of the entries that `op` names, if it is a `Settle` or a `Restate`. Returns
    /// `false` if the operation is nothing without it.
    fn names_without(&self, op: &mut Op, removed: StepNo) -> bool {
        let (last, count) = match op {
            Op::Settle { entry } => return step_of(entry.hash) != Some(removed),
            Op::Restate {
                last,
                count,
                against,
            } => {
                against.retain(|row| step_of(row.hash) != Some(removed));
                (last, count)
            }
            _ => return true,
        };
        let Some(end) = step_of(last.hash) else {
            return true;
        };
        let mut named =
            std::iter::successors(Some(end), |step| self.entry(*step).prev).take(*count as usize);
        if !named.any(|step| step == removed) {
            return true;
        }
        *count -= 1;
        if end == removed {
            match self.entry(end).prev {
                Some(before) => last.hash = hash_of(before),
                None => return false,
            }
        }
        *count > 0
    }

    /// Everything that has arrived, in the order in which it was written.
    pub fn build(&self) -> Vec<Input> {
        self.numbered()
            .into_iter()
            .filter(|(step, _)| !self.step(*step).lost)
            .map(|(_, input)| input)
            .collect()
    }

    /// The input that each step stands for. Lost steps are here too.
    pub fn numbered(&self) -> BTreeMap<StepNo, Input> {
        let mut inputs = BTreeMap::new();
        for step in self.numbers() {
            inputs.insert(step, self.input(step, &inputs));
        }
        inputs
    }

    /// The input of one step. `earlier` has those of all steps before it.
    pub(crate) fn input(&self, step: StepNo, earlier: &BTreeMap<StepNo, Input>) -> Input {
        match &self.step(step).action {
            Action::Write(entry) => Input::Entry(build_entry(step.0, entry, earlier)),
            Action::CutLog { log, at } => Input::Cut(Cut::Log {
                log: *log,
                end: at.map(|at| {
                    let name = name_at(earlier, at);
                    End {
                        seq: name.entry.seq,
                        hash: name.hash,
                    }
                }),
            }),
            Action::CutDevice {
                device,
                at,
                is_whole,
            } => {
                let others = match is_whole {
                    true => vec![],
                    false => self.last_of_others(step, *device, earlier),
                };
                let others = others.into_iter().map(|step| (step, None));
                let mut list = LastEntries::new();
                for at in at.iter().copied().chain(others) {
                    list.insert(name_at(earlier, at));
                }
                Input::Cut(Cut::Device {
                    device: *device,
                    list,
                })
            }
        }
    }

    /// What the list of a removal has of the other devices, see [`cut_device`](Self::cut_device).
    fn last_of_others(
        &self,
        removal: StepNo,
        removed: DeviceId,
        earlier: &BTreeMap<StepNo, Input>,
    ) -> Vec<StepNo> {
        // Of every removal before this one, the device and what it keeps.
        let mut kept: Vec<(DeviceId, BTreeSet<StepNo>)> = vec![];
        for step in self.numbers().into_iter().filter(|step| *step < removal) {
            if let Action::CutDevice { device, at, .. } = &self.step(step).action {
                let ends = self.own_ends(*device, at).into_iter();
                let ends = ends.filter(|(_, number)| number.is_none());
                let branches = ends.flat_map(|(end, _)| {
                    std::iter::successors(Some(end), |step| self.entry(*step).prev)
                });
                kept.push((*device, branches.collect()));
            }
        }
        let mut there: BTreeSet<StepNo> = BTreeSet::new();
        let mut last: BTreeSet<StepNo> = BTreeSet::new();
        for step in self.numbers().into_iter().filter(|step| *step < removal) {
            let Action::Write(write) = &self.step(step).action else {
                continue;
            };
            let entry = built(earlier, step);
            let is_next = match write.prev {
                None => entry.at.seq == 1,
                Some(prev) => {
                    let before = built(earlier, prev);
                    there.contains(&prev)
                        && before.at.log() == entry.at.log()
                        && before.at.seq + 1 == entry.at.seq
                        && before.epoch <= entry.epoch
                }
            };
            let mut removals = kept.iter().filter(|(device, _)| *device == write.log.0);
            if write.log.0 != removed
                && is_next
                && matches!(write.body, Body::Readable { .. })
                && removals.all(|(_, kept)| kept.contains(&step))
            {
                there.insert(step);
                last.insert(step);
                write.prev.map(|prev| last.remove(&prev));
            }
        }
        last.into_iter().collect()
    }

    /// The ends that a removal of `device` names of its own logs, without the rest of the list.
    pub(crate) fn own_ends(&self, device: DeviceId, at: &[Named]) -> Vec<Named> {
        let own = at
            .iter()
            .filter(|(end, _)| self.entry(*end).log.0 == device);
        own.copied().collect()
    }

    pub(crate) fn step(&self, step: StepNo) -> &Step {
        self.steps
            .get(step.0)
            .and_then(Option::as_ref)
            .unwrap_or_else(|| panic!("{step:?} does not exist"))
    }

    pub(crate) fn entry(&self, step: StepNo) -> &Write {
        match &self.step(step).action {
            Action::Write(entry) => entry,
            other => panic!("{step:?} is not an entry: {other:?}"),
        }
    }

    pub(crate) fn entry_mut(&mut self, step: StepNo) -> &mut Write {
        match self.steps.get_mut(step.0) {
            Some(Some(Step {
                action: Action::Write(entry),
                ..
            })) => entry,
            other => panic!("{step:?} is not an entry: {other:?}"),
        }
    }
}

/// Names an operation of an entry that is not built yet, as a version or as a pin.
///
/// Not for an earlier operation of the same entry: that is [`VersionId::SameEntry`].
pub fn version(step: StepNo, op: u16) -> VersionId {
    VersionId::OtherEntry {
        hash: hash_of(step),
        op,
    }
}

fn hash_of(step: StepNo) -> Hash32 {
    let mut hash = [0; 32];
    hash[..STEP_TAG.len()].copy_from_slice(&STEP_TAG);
    hash[STEP_TAG.len()..].copy_from_slice(&(step.0 as u64).to_be_bytes());
    Hash32(hash)
}

/// The answer that the entry of a step is not needed.
pub fn settle(entry: StepNo) -> Op {
    Op::Settle {
        entry: head_of(entry),
    }
}

/// An earlier `Settle` named a whole row of entries. This stands in the tests that still need it,
/// which are all [switched off](crate::switched_off). Panics unless the row is a single entry.
pub fn settle_row(last: StepNo, count: u32) -> Op {
    assert_eq!(count, 1, "a Settle names one entry, not a row of them");
    settle(last)
}

/// Names the entry of a step and those before it, `count` in total.
pub fn restate(last: StepNo, count: u32) -> Op {
    restate_against(last, count, &[])
}

/// The same, and lifts the answers about these entries in the entries `against`.
pub fn restate_against(last: StepNo, count: u32, against: &[StepNo]) -> Op {
    Op::Restate {
        last: head_of(last),
        count,
        against: against.iter().map(|step| head_of(*step)).collect(),
    }
}

/// In a name that stands for a step: the number is the one of the entry.
pub(crate) const RIGHT: u64 = 0;

/// Stands for the entry of a step until the history is built. Only the hash means something, and
/// the number if [`Story::misnumber`] has changed it.
fn head_of(step: StepNo) -> LogHead {
    LogHead {
        entry: EntryRef {
            device: DeviceId([0; 32]),
            incarnation: 1,
            seq: RIGHT,
        },
        hash: hash_of(step),
    }
}

/// The ID of a node, for histories that are made up. A real one is random except for the kind.
pub const fn node_id(number: u8, kind: NodeKind) -> NodeId {
    let mut id = [number; 16];
    id[15] = match kind {
        NodeKind::File => 1,
        NodeKind::Dir => 2,
        NodeKind::Symlink => 3,
    };
    NodeId(id)
}

/// `None` if this is a real hash.
pub(crate) fn step_of(hash: Hash32) -> Option<StepNo> {
    let number = hash.0.strip_prefix(&STEP_TAG)?;
    let number = u64::from_be_bytes(number.try_into().expect("8 bytes are left"));
    Some(StepNo(number as usize))
}

/// An operation that the entry does not have keeps its number.
fn new_place(places: &[Option<u16>], op: u16) -> Option<u16> {
    places.get(usize::from(op)).copied().unwrap_or(Some(op))
}

/// The entries that `op` names as a whole.
fn heads(op: &mut Op) -> Vec<&mut LogHead> {
    match op {
        Op::Settle { entry } => vec![entry],
        Op::Restate { last, against, .. } => [last].into_iter().chain(against).collect(),
        _ => vec![],
    }
}

/// Replaces the versions and pins that `op` names. `None` takes one away. Returns `false` if
/// the operation is nothing without it.
fn retain_versions(op: &mut Op, mut change: impl FnMut(VersionId) -> Option<VersionId>) -> bool {
    let mut change_all = |versions: &mut Vec<VersionId>| {
        *versions = versions.iter().copied().filter_map(&mut change).collect();
        !versions.is_empty()
    };
    match op {
        Op::Put { base, .. } | Op::Delete { base, .. } => {
            change_all(base);
            true
        }
        Op::Unpin { pins, .. } => change_all(pins),
        Op::Pin { version, .. } => match change(*version) {
            Some(new) => {
                *version = new;
                true
            }
            None => false,
        },
        Op::Create { .. }
        | Op::Move { .. }
        | Op::PackAdded { .. }
        | Op::PackRetired { .. }
        | Op::Ack { .. }
        | Op::Settle { .. }
        | Op::Restate { .. } => true,
    }
}

/// `inputs` holds all steps before this one.
fn build_entry(no: usize, entry: &Write, inputs: &BTreeMap<StepNo, Input>) -> Entry {
    let prev = entry.prev.map(|prev| built(inputs, prev));
    let (content, bytes) = match &entry.body {
        Body::Unreadable(content) => (content.clone(), (no as u64).to_be_bytes().to_vec()),
        Body::Readable {
            deps,
            wall_time_ms,
            ops,
        } => {
            let mut body = EntryBody {
                deps: deps
                    .iter()
                    .map(|(dep, seq)| {
                        let mut head: LogHead = built(inputs, *dep).head();
                        head.entry.seq = seq.unwrap_or(head.entry.seq);
                        head
                    })
                    .collect(),
                wall_time_ms: *wall_time_ms,
                ops: ops.clone(),
            };
            for op in &mut body.ops {
                for name in heads(op) {
                    if let Some(step) = step_of(name.hash) {
                        let mut head = built(inputs, step).head();
                        if name.entry.seq != RIGHT {
                            head.entry.seq = name.entry.seq;
                        }
                        *name = head;
                    }
                }
                retain_versions(op, |version| {
                    let VersionId::OtherEntry { hash, op } = version else {
                        return Some(version);
                    };
                    let hash = step_of(hash).map_or(hash, |step| built(inputs, step).hash);
                    Some(VersionId::OtherEntry { hash, op })
                });
            }
            let bytes = encode_body(&body);
            assert_eq!(
                decode_body(&bytes).as_ref(),
                Ok(&body),
                "the format does not allow the entry of step {no}"
            );
            (Content::Opened(body), bytes)
        }
    };
    let (device, incarnation) = entry.log;
    let at = EntryRef {
        device,
        incarnation,
        seq: entry
            .seq
            .unwrap_or_else(|| prev.map_or(1, |prev| prev.at.seq + 1)),
    };
    let prev_hash = prev.map_or(NO_ENTRY, |prev| prev.hash);
    let epoch = entry
        .epoch
        .unwrap_or_else(|| prev.map_or(FIRST_EPOCH, |prev| prev.epoch));
    // As in real entries, no two have the same nonce, so equal contents get different hashes.
    let mut nonce = [0; 24];
    nonce[..8].copy_from_slice(&(no as u64).to_be_bytes());
    let raw = RawEntry {
        header_bytes: encode_header(&EntryHeader {
            suite: SUITE_V1,
            folder: FOLDER,
            entry: at,
            prev_hash,
            epoch,
        }),
        nonce,
        ciphertext: bytes,
        ed25519: [0; 64],
        mldsa65: [0; 3309],
    };
    Entry {
        at,
        hash: entry_hash(&raw),
        prev_hash,
        epoch,
        content,
    }
}

fn built(inputs: &BTreeMap<StepNo, Input>, step: StepNo) -> &Entry {
    match inputs.get(&step) {
        Some(Input::Entry(entry)) => entry,
        _ => panic!("{step:?} is not an earlier entry"),
    }
}

fn name_at(inputs: &BTreeMap<StepNo, Input>, (step, seq): Named) -> LogHead {
    let mut name = built(inputs, step).head();
    name.entry.seq = seq.unwrap_or(name.entry.seq);
    name
}

#[cfg(test)]
mod tests {
    use model::input::{Content, Input, LogId};
    use wire::{DeviceId, EntryRef, Hash32, LogHead, NodeId, NodeKind, Op, VersionId};

    use crate::story::{Action, StepNo, Story, built, node_id, restate_against, settle, version};

    const B: LogId = (DeviceId([2; 32]), 1);
    const X: LogId = (DeviceId([3; 32]), 1);
    const FILE: NodeId = node_id(1, NodeKind::File);

    fn delete(base: &[VersionId]) -> Op {
        Op::Delete {
            node: FILE,
            base: base.to_vec(),
        }
    }

    /// X writes twice. `b1` gets the second of these entries.
    fn settled(x2: Vec<Op>, b1: impl Fn(StepNo) -> Vec<Op>, b2: Vec<Op>) -> Story {
        let mut story = Story::default();
        let first = story.write(X, None, &[], vec![]);
        let second = story.write(X, Some(first), &[], x2);
        let b1 = story.write(B, None, &[], b1(second));
        story.write(B, Some(b1), &[], b2);
        story.numbered();
        story
    }

    /// The wrong number belongs to the name, so it stays when the history gets shorter.
    #[test]
    fn settle_can_have_a_wrong_number() {
        let last = |story: &Story| {
            let entries = story.build().into_iter().filter_map(|input| match input {
                Input::Entry(entry) => Some(entry),
                Input::Cut(_) => None,
            });
            let ops = entries.filter_map(|entry| match entry.content {
                Content::Opened(body) => body.ops.into_iter().next(),
                _ => None,
            });
            let mut lasts = ops.filter_map(|op| match op {
                Op::Settle { entry } => Some(entry),
                _ => None,
            });
            lasts.next_back().expect("something is settled")
        };
        let mut story = Story::default();
        story.write(B, None, &[], vec![]);
        let x1 = story.write(X, None, &[], vec![]);
        let b1 = story.write(B, None, &[], vec![settle(x1)]);
        let right = last(&story);
        story.misnumber(b1, x1, 7);
        let mut wrong = right;
        wrong.entry.seq = 7;
        assert_eq!(last(&story), wrong);
        assert_eq!(last(&story.without(StepNo(0)).renumbered()).entry.seq, 7);
    }

    /// The entries stay, so they stay settled.
    #[test]
    fn settle_stays_without_an_operation() {
        let [last, b1] = [1, 2].map(StepNo);
        let all = |last| vec![delete(&[]), settle(last), delete(&[])];
        let names = |op| vec![delete(&[version(b1, op)])];
        let story = settled(vec![delete(&[])], all, names(2));

        let without = story.without_op(last, 0);
        assert_eq!(without, settled(vec![], all, names(2)));

        let before = |last| vec![settle(last), delete(&[])];
        let without = story.without_op(b1, 0);
        assert_eq!(without, settled(vec![delete(&[])], before, names(1)));

        let without = story.without_op(b1, 1);
        let others = |_| vec![delete(&[]), delete(&[])];
        assert_eq!(without, settled(vec![delete(&[])], others, names(1)));
    }

    /// The other entries in a list say nothing about where the logs of the removed device end.
    #[test]
    fn own_ends_are_those_of_the_removed_device() {
        let mut story = Story::default();
        let b1 = story.write(B, None, &[], vec![]);
        let x1 = story.write(X, None, &[], vec![]);
        let new = story.write((X.0, 2), None, &[], vec![]);
        let removal = story.cut_device_with_list(X.0, &[b1, x1, new]);
        story.misnumber(removal, x1, 7);
        let Action::CutDevice { device, at, .. } = &story.step(removal).action else {
            panic!("this is a removal");
        };
        assert_eq!(at.len(), 3);
        assert_eq!(story.own_ends(*device, at), [(x1, Some(7)), (new, None)]);
        assert_eq!(story.own_ends(B.0, at), [(b1, None)]);
    }

    /// A real hash is not the one of a step.
    #[test]
    fn names_follow_the_new_numbers() {
        let entry = EntryRef {
            device: X.0,
            incarnation: 1,
            seq: 1,
        };
        let hash = Hash32([7; 32]);
        let real = LogHead { entry, hash };
        let write = |gaps: bool| {
            let mut story = Story::default();
            let skip = |story: &mut Story| {
                if gaps {
                    story.skip();
                }
            };
            skip(&mut story);
            let x1 = story.write(X, None, &[], vec![]);
            skip(&mut story);
            let x2 = story.write(X, Some(x1), &[], vec![]);
            let ops = vec![
                settle(x2),
                Op::Settle { entry: real },
                restate_against(x2, 2, &[x1, x2]),
                Op::Restate {
                    last: real,
                    count: 3,
                    against: vec![real],
                },
            ];
            skip(&mut story);
            let b1 = story.write(B, None, &[], ops);
            (story, [x1, x2], b1)
        };
        let (short, named, b1) = write(false);
        assert_eq!(write(true).0.renumbered(), short);

        let inputs = short.numbered();
        let Content::Opened(body) = &built(&inputs, b1).content else {
            panic!("B:1 is readable");
        };
        let [x1, x2] = named.map(|step| built(&inputs, step).head());
        let expected = [
            Op::Settle { entry: x2 },
            Op::Settle { entry: real },
            Op::Restate {
                last: x2,
                count: 2,
                against: vec![x1, x2],
            },
            Op::Restate {
                last: real,
                count: 3,
                against: vec![real],
            },
        ];
        assert_eq!(body.ops, expected);
    }
}
