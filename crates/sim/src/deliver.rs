//! How entries and cuts travel between devices: one at a time, late, twice, in any order.

use std::collections::{BTreeMap, BTreeSet};

use model::input::{Content, Cut, Entry, Input, LogId};
use wire::{DeviceId, EntryRef, Hash32, LogHead};

use crate::generate::{Event, Look, Run, Seen, World};
use crate::oracle::{Known, is_change};
use crate::story::{Action, Body, StepNo};

/// What a device could read of an entry when it came. If it came several times, the best counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Form {
    Locked,
    NewerFormat,
    Damaged,
    /// As its author has written it, even if nobody can read that. Cuts always come like this.
    Original,
}

/// A step that a device has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Arrival {
    pub(crate) step: StepNo,
    pub(crate) form: Form,
}

impl Event {
    pub(crate) fn arrival(self) -> Option<Arrival> {
        let (step, form) = match self {
            Self::Got(step) => (step, Form::Original),
            Self::Locked(step) => (step, Form::Locked),
            Self::Damaged(step) => (step, Form::Damaged),
            Self::NewerFormat(step) => (step, Form::NewerFormat),
            Self::Lost(_) | Self::Restored(_) => return None,
        };
        Some(Arrival { step, form })
    }
}

/// The logs that a cut names, each with the entries that end it. None of them: a closed log ends before
/// its first entry. A removal ends those logs of the device that it does not name in the same way, and
/// they are not here.
pub(crate) fn ends_by_log(cut: &Cut) -> BTreeMap<LogId, BTreeSet<LogHead>> {
    let mut logs: BTreeMap<LogId, BTreeSet<LogHead>> = BTreeMap::new();
    if let Cut::Log { log, .. } = cut {
        logs.entry(*log).or_default();
    }
    for end in cut.ends() {
        logs.entry(end.entry.log()).or_default().insert(end);
    }
    logs
}

/// Adds what is new for a device that already has `arrived`, or takes out what it loses. An entry is
/// new once more if it can be read better or worse than before.
pub(crate) fn arrive(arrived: &mut Vec<Arrival>, event: Event) {
    if let Event::Lost(step) = event {
        arrived.retain(|arrival| arrival.step != step);
    }
    if let Some(new) = event.arrival()
        && !arrived.contains(&new)
    {
        arrived.push(new);
    }
}

/// The events without the backups and what these have undone.
fn lasting(events: &[Event]) -> Vec<Event> {
    let restored = events.iter().rposition(|e| matches!(e, Event::Restored(_)));
    let (mut lasting, later) = match restored.map(|at| (at, events[at])) {
        Some((at, Event::Restored(count))) => (lasting(&events[..count]), &events[at + 1..]),
        _ => (vec![], events),
    };
    lasting.extend(later);
    lasting
}

fn last_loss(events: &[Event]) -> Option<usize> {
    events.iter().rposition(|e| matches!(e, Event::Lost(_)))
}

fn arrivals(events: &[Event]) -> Vec<Arrival> {
    let mut arrived = Vec::new();
    for event in lasting(events) {
        arrive(&mut arrived, event);
    }
    arrived
}

/// What a device has after some of its own events, readable or not, in the order of arrival. A
/// step that arrives again is not listed twice.
pub fn held(events: &[Event]) -> Vec<StepNo> {
    steps(&arrivals(events))
}

pub(crate) fn steps(arrived: &[Arrival]) -> Vec<StepNo> {
    let mut steps: Vec<StepNo> = Vec::new();
    for arrival in arrived {
        if !steps.contains(&arrival.step) {
            steps.push(arrival.step);
        }
    }
    steps
}

/// The same without the entries that never came as they were written.
pub fn readable(events: &[Event]) -> BTreeSet<StepNo> {
    let arrived = arrivals(events).into_iter();
    let readable = arrived.filter(|arrival| arrival.form == Form::Original);
    readable.map(|arrival| arrival.step).collect()
}

/// The entries that a device remembers as its own after these events. If one came back from others
/// after a backup or a loss, the device does not know it. `is_own` tells whether the device is the author.
pub(crate) fn wrote(events: &[Event], is_own: impl Fn(StepNo) -> bool) -> BTreeSet<StepNo> {
    let mut saves: Vec<BTreeSet<StepNo>> = vec![BTreeSet::new()];
    let mut known = BTreeSet::new();
    for event in events {
        let mut wrote = saves[saves.len() - 1].clone();
        match event {
            Event::Restored(count) => wrote.clone_from(&saves[*count]),
            Event::Lost(step) => {
                wrote.remove(step);
            }
            // An author has its entry first, and before all others.
            Event::Got(step) if known.insert(*step) && is_own(*step) => {
                wrote.insert(*step);
            }
            _ => {}
        }
        saves.push(wrote);
    }
    saves.pop().expect("the first one is always there")
}

/// What the device gives to the rules after these events. `inputs` are those of the story. An
/// entry is here several times if it could not always be read in the same way.
///
/// After a loss, the program starts again. It begins with the cuts that it has.
pub fn received(inputs: &BTreeMap<StepNo, Input>, events: &[Event]) -> Vec<Input> {
    let events = lasting(events);
    let mut arrived = arrivals(&events);
    if let Some(loss) = last_loss(&events) {
        let stored = arrivals(&events[..=loss]).len();
        arrived[..stored].sort_by_key(|arrival| matches!(inputs[&arrival.step], Input::Entry(_)));
    }
    let arrived = arrived.into_iter();
    arrived.map(|arrival| input_of(inputs, arrival)).collect()
}

/// The last entries of the branches that the device had applied before it lost some of them. It
/// remembers these names. Empty if it has lost nothing.
///
/// `look` has to be the one that made the history.
pub fn remembered(
    look: Look<'_>,
    inputs: &BTreeMap<StepNo, Input>,
    events: &[Event],
    device: DeviceId,
) -> BTreeSet<LogHead> {
    let events = lasting(events);
    let Some(loss) = last_loss(&events) else {
        return BTreeSet::new();
    };
    let before = &events[..loss];
    let is_cut = |at: &usize| {
        let arrival = before[*at].arrival();
        arrival.is_some_and(|arrival| matches!(inputs[&arrival.step], Input::Cut(_)))
    };
    let mut applied = remembered(look, inputs, before, device);
    // An entry only stops acting because of a cut.
    for count in (0..loss).filter(is_cut).chain([loss]) {
        applied.extend(sees(look, inputs, &before[..count], device).tips);
    }
    last_of(applied, &received(inputs, before))
}

/// The names that are not before another one on its branch. If an entry is not among the inputs,
/// nobody knows what is before it.
pub(crate) fn last_of(mut names: BTreeSet<LogHead>, inputs: &[Input]) -> BTreeSet<LogHead> {
    let entries = entries(inputs);
    for name in names.clone() {
        let mut next = entries.get(&name.hash);
        while let Some(entry) = next.filter(|entry| entry.at.seq > 1) {
            names.remove(&name_before(entry));
            next = entries.get(&entry.prev_hash);
        }
    }
    names
}

/// The name that the entry gives to the one before it. The entry must not be the first of its log.
pub(crate) fn name_before(entry: &Entry) -> LogHead {
    LogHead {
        entry: EntryRef {
            seq: entry.at.seq - 1,
            ..entry.at
        },
        hash: entry.prev_hash,
    }
}

/// What the device sees after these events.
pub fn sees(
    look: Look<'_>,
    inputs: &BTreeMap<StepNo, Input>,
    events: &[Event],
    device: DeviceId,
) -> Seen {
    let applied = remembered(look, inputs, events, device);
    look(&applied, &received(inputs, events), device)
}

pub(crate) fn input_of(inputs: &BTreeMap<StepNo, Input>, arrival: Arrival) -> Input {
    let mut input = inputs[&arrival.step].clone();
    if let Input::Entry(entry) = &mut input {
        match arrival.form {
            Form::Locked => entry.content = Content::Locked,
            Form::NewerFormat => entry.content = Content::NewerFormat,
            Form::Damaged => entry.content = Content::Damaged,
            Form::Original => {}
        }
    }
    input
}

/// The entries among the inputs by hash. If one is there several times, the best one counts.
pub(crate) fn entries(inputs: &[Input]) -> BTreeMap<Hash32, &Entry> {
    let mut entries: BTreeMap<Hash32, &Entry> = BTreeMap::new();
    for input in inputs {
        if let Input::Entry(entry) = input {
            let known = entries.entry(entry.hash).or_insert(entry);
            if form(&known.content) < form(&entry.content) {
                *known = entry;
            }
        }
    }
    entries
}

fn form(content: &Content) -> Form {
    match content {
        Content::Locked => Form::Locked,
        Content::NewerFormat => Form::NewerFormat,
        Content::Damaged => Form::Damaged,
        Content::Opened(_) => Form::Original,
    }
}

impl Run {
    /// The events of one device.
    pub fn events_of(&self, device: DeviceId) -> Vec<Event> {
        let events = self.events.iter();
        events
            .filter(|(id, _)| *id == device)
            .map(|(_, event)| *event)
            .collect()
    }

    /// The devices of the history, in the order of their IDs.
    pub fn devices(&self) -> BTreeSet<DeviceId> {
        self.events.iter().map(|(device, _)| *device).collect()
    }
}

/// Stands in for the synchronization rules. An entry acts once it can be read and the entry
/// before it and all of its `deps` act. Cuts change nothing of this, and there is nothing to vouch
/// for. In a log with a cut, entries behind a damaged or missing one are lost.
pub fn everything_received(_: &BTreeSet<LogHead>, inputs: &[Input], _: DeviceId) -> Seen {
    let entries = entries(inputs);
    let mut acting: BTreeSet<Hash32> = BTreeSet::new();
    loop {
        let before = acting.len();
        for (hash, entry) in &entries {
            let Content::Opened(body) = &entry.content else {
                continue;
            };
            let follows = entry.at.seq == 1 || acting.contains(&entry.prev_hash);
            if follows && body.deps.iter().all(|dep| acting.contains(&dep.hash)) {
                acting.insert(*hash);
            }
        }
        if acting.len() == before {
            break;
        }
    }
    // This is slow, and most of the time there is nothing to find.
    let can_be_lost = |entry: &Entry| {
        matches!(&entry.content, Content::Opened(body) if body.ops.iter().any(is_change))
            && !acting.contains(&entry.hash)
            && inputs.iter().any(|input| match input {
                Input::Cut(Cut::Log { log, .. }) => *log == entry.at.log(),
                Input::Cut(Cut::Device { device, .. }) => *device == entry.at.device,
                Input::Entry(_) => false,
            })
    };
    let lost = match entries.values().any(|entry| can_be_lost(entry)) {
        true => Known::new(inputs).broken_chains(&acting),
        false => BTreeSet::new(),
    };
    let followed: BTreeSet<Hash32> = acting.iter().map(|hash| entries[hash].prev_hash).collect();
    Seen {
        tips: acting
            .difference(&followed)
            .map(|hash| entries[hash].head())
            .collect(),
        vouch: BTreeSet::new(),
        lost,
    }
}

impl World<'_> {
    /// A device gets a few steps from another one. The connection can break at any point, so an
    /// entry can arrive without the ones that it follows or names.
    pub(crate) fn exchange(&mut self) {
        let from = self.random.below(self.devices.len());
        let to = self.random.below(self.devices.len());
        let (sender, receiver) = (&self.devices[from], &self.devices[to]);
        if from == to
            || sender.side != receiver.side
            || self.knows_removal(from, receiver.id)
            || self.knows_removal(to, sender.id)
        {
            return;
        }
        let in_order = self.random.below(4) > 0;
        for _ in 0..1 + self.random.below(8) {
            let sent = self.devices[from].now().steps().into_iter();
            let (old, new): (Vec<StepNo>, Vec<StepNo>) = sent
                .filter(|step| !self.hidden.contains(step))
                .partition(|step| self.devices[to].has(*step));
            let step = if self.random.once_in(20) {
                self.random.pick(&old)
            } else if in_order {
                new.first().copied()
            } else {
                self.random.pick(&new)
            };
            if let Some(step) = step {
                self.arrive(to, step);
            }
        }
    }

    /// Divides the devices into two groups that cannot reach each other, or joins them again.
    pub(crate) fn split_network(&mut self) {
        let joined = self.random.once_in(2);
        for device in &mut self.devices {
            device.side = !joined && self.random.once_in(2);
        }
    }

    /// A stolen device gives one of its hidden entries to somebody.
    pub(crate) fn hand_out(&mut self) {
        let hidden: Vec<StepNo> = self.hidden.iter().copied().collect();
        let to = self.random.pick(&self.good_devices());
        if let (Some(step), Some(to)) = (self.random.pick(&hidden), to) {
            self.hidden.remove(&step);
            self.arrive(to, step);
        }
    }

    /// Now and then, an entry cannot be read, whether the device has read it before or not. The most
    /// common reason is that the key is on its way for longer than the entry itself.
    fn arrive(&mut self, device: usize, step: StepNo) {
        let is_new = !self.devices[device].now().steps().contains(&step);
        let times = if is_new { 12 } else { 3 };
        let event = match self.is_entry(step) && self.random.once_in(times) {
            true => self.unreadable(step),
            false => Event::Got(step),
        };
        self.happen(device, event);
    }

    /// If nobody can read the entry, it says the same to everybody as soon as the key is there. Only
    /// the key can be missing. A device that got it in another form would never get a better one.
    fn unreadable(&mut self, step: StepNo) -> Event {
        if matches!(self.story.entry(step).body, Body::Unreadable(_)) {
            return Event::Locked(step);
        }
        match self.random.below(4) {
            0 => Event::Damaged(step),
            1 => Event::NewerFormat(step),
            _ => Event::Locked(step),
        }
    }

    /// All devices that are left get everything that one of them has, and all cuts. An entry that
    /// none of them has is lost.
    pub(crate) fn finish(&mut self) {
        let mut good = self.good_devices();
        let mut coming: BTreeSet<StepNo> = BTreeSet::new();
        for step in self.story.numbers() {
            let is_cut = !self.is_entry(step);
            if is_cut || (self.hidden.contains(&step) && self.random.once_in(2)) {
                coming.insert(step);
            }
        }
        // Some steps are the last ones on purpose.
        let mut late = BTreeSet::new();
        if self.random.once_in(3) {
            late.extend(self.hidden.intersection(&coming).copied());
        }
        if self.random.once_in(3) {
            for step in &coming {
                match &self.story.step(*step).action {
                    Action::CutDevice { at, .. } => late.extend(at.iter().map(|(at, _)| *at)),
                    Action::CutLog { at, .. } => late.extend(at.iter().map(|(at, _)| *at)),
                    Action::Write(_) => {}
                }
            }
        }
        let mut reviews = self.random.below(7);
        let mut has_another_removal = self.knobs.cuts && self.random.once_in(2);
        loop {
            // Vouching can add entries while this goes on.
            let mut all = coming.clone();
            for device in &good {
                all.extend(self.devices[*device].now().steps());
            }
            let mut missing = Vec::new();
            for device in &good {
                let steps = all.iter().filter(|step| !self.devices[*device].has(**step));
                missing.extend(steps.map(|step| (*device, *step)));
            }
            let (last, first): (Vec<_>, Vec<_>) =
                missing.iter().partition(|(_, step)| late.contains(step));
            let next = self.random.pick(&first).or_else(|| self.random.pick(&last));
            if let Some((device, step)) = next {
                self.happen(device, Event::Got(step));
                if self.is_entry(step) && self.random.once_in(20) {
                    let again = self.unreadable(step);
                    self.happen(device, again);
                }
                continue;
            }
            // A device may have put off its vouching.
            let before = self.story.numbers().len();
            for device in &good {
                self.vouch(*device);
            }
            if self.story.numbers().len() > before {
                continue;
            }
            let device = self.random.pick(&good).expect("somebody is left");
            if reviews > 0 && self.review(device) {
                reviews -= 1;
                continue;
            }
            if !has_another_removal || !self.remove_after_answer(device) {
                break;
            }
            has_another_removal = false;
            good = self.good_devices();
        }
        for step in self.story.numbers() {
            if !good.iter().any(|device| self.devices[*device].has(step)) {
                self.story.lose(step);
            }
        }
    }
}
