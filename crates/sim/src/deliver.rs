//! How entries and cuts travel between devices: one at a time, late, twice, in any order.

use std::collections::{BTreeMap, BTreeSet};

use model::input::{Content, Entry, Input};
use wire::{DeviceId, Hash32};

use crate::generate::{Event, Run, Seen, World};
use crate::story::{Action, StepNo};

/// A step that a device has got. If it is an entry, the device may not have had its key yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Arrival {
    pub(crate) step: StepNo,
    pub(crate) is_locked: bool,
}

/// Adds what is new for a device that already has `arrived`. An entry that could not be read is
/// new once more when it can.
pub(crate) fn arrive(arrived: &mut Vec<Arrival>, event: Event) {
    let new = match event {
        Event::Got(step) => Arrival {
            step,
            is_locked: false,
        },
        Event::Locked(step) => Arrival {
            step,
            is_locked: true,
        },
        Event::Restored(_) => return,
    };
    let is_known = |old: &Arrival| old.step == new.step && old.is_locked <= new.is_locked;
    if !arrived.iter().any(is_known) {
        arrived.push(new);
    }
}

fn arrivals(events: &[Event]) -> Vec<Arrival> {
    let restored = events.iter().rposition(|e| matches!(e, Event::Restored(_)));
    let (mut arrived, later) = match restored.map(|at| (at, events[at])) {
        Some((at, Event::Restored(count))) => (arrivals(&events[..count]), &events[at + 1..]),
        _ => (vec![], events),
    };
    for event in later {
        arrive(&mut arrived, *event);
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

/// The same without the entries whose key the device does not have.
pub fn readable(events: &[Event]) -> BTreeSet<StepNo> {
    let arrived = arrivals(events).into_iter();
    let readable = arrived.filter(|arrival| !arrival.is_locked);
    readable.map(|arrival| arrival.step).collect()
}

/// What the device gives to the rules after these events. `inputs` are those of the story. An
/// entry is here twice if its key came later than itself.
pub fn received(inputs: &BTreeMap<StepNo, Input>, events: &[Event]) -> Vec<Input> {
    let arrived = arrivals(events).into_iter();
    arrived.map(|arrival| input_of(inputs, arrival)).collect()
}

pub(crate) fn input_of(inputs: &BTreeMap<StepNo, Input>, arrival: Arrival) -> Input {
    let mut input = inputs[&arrival.step].clone();
    if let Input::Entry(entry) = &mut input
        && arrival.is_locked
    {
        entry.content = Content::Locked;
    }
    input
}

/// The entries among the inputs by hash. If one is there twice, the readable one counts.
pub(crate) fn entries(inputs: &[Input]) -> BTreeMap<Hash32, &Entry> {
    let mut entries: BTreeMap<Hash32, &Entry> = BTreeMap::new();
    for input in inputs {
        if let Input::Entry(entry) = input {
            let known = entries.entry(entry.hash).or_insert(entry);
            if known.content == Content::Locked {
                *known = entry;
            }
        }
    }
    entries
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
/// before it and all of its `deps` act. Cuts change nothing, and there is nothing to vouch for.
pub fn everything_received(inputs: &[Input], _: DeviceId) -> Seen {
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
    let followed: BTreeSet<Hash32> = acting.iter().map(|hash| entries[hash].prev_hash).collect();
    Seen {
        tips: acting
            .difference(&followed)
            .map(|hash| entries[hash].head())
            .collect(),
        vouch: BTreeSet::new(),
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

    /// Now and then, the key of an entry is on its way for longer than the entry itself.
    fn arrive(&mut self, device: usize, step: StepNo) {
        let is_new = !self.devices[device].now().steps().contains(&step);
        let event = match is_new && self.is_entry(step) && self.random.once_in(12) {
            true => Event::Locked(step),
            false => Event::Got(step),
        };
        self.happen(device, event);
    }

    /// All devices that are left get everything that one of them has, and all cuts. An entry that
    /// none of them has is lost.
    pub(crate) fn finish(&mut self) {
        let good = self.good_devices();
        let mut coming: BTreeSet<StepNo> = BTreeSet::new();
        for step in self.story.numbers() {
            let is_cut = !self.is_entry(step);
            if is_cut || (self.hidden.contains(&step) && self.random.below(4) > 0) {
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
        let mut reviews = self.random.below(4);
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
            if reviews == 0 || !self.review(device) {
                break;
            }
            reviews -= 1;
        }
        for step in self.story.numbers() {
            if !good.iter().any(|device| self.devices[*device].has(step)) {
                self.story.lose(step);
            }
        }
    }
}
