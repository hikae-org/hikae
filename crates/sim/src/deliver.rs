//! How entries and cuts travel between devices: one at a time, late, twice, in any order.

use std::collections::{BTreeMap, BTreeSet};

use model::input::{Content, Entry, Input};
use wire::{DeviceId, Hash32};

use crate::generate::{Event, Run, Seen, World};
use crate::story::{Action, StepNo};

/// What a device has after some of its own events, in the order of arrival.
///
/// A step that arrives again is not listed twice.
pub fn held(events: &[Event]) -> Vec<StepNo> {
    let restored = events.iter().rposition(|e| matches!(e, Event::Restored(_)));
    let (mut held, later) = match restored.map(|at| (at, events[at])) {
        Some((at, Event::Restored(count))) => (self::held(&events[..count]), &events[at + 1..]),
        _ => (vec![], events),
    };
    for event in later {
        if let Event::Got(step) = event
            && !held.contains(step)
        {
            held.push(*step);
        }
    }
    held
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
    let entries: BTreeMap<Hash32, &Entry> = inputs
        .iter()
        .filter_map(|input| match input {
            Input::Entry(entry) => Some((entry.hash, entry)),
            Input::Cut(_) => None,
        })
        .collect();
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
            let sent = self.devices[from].now().held.iter().copied();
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
                self.happen(to, Event::Got(step));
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
            self.happen(to, Event::Got(step));
        }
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
                    Action::CutDevice { at, .. } => late.extend(at),
                    Action::CutLog { at, .. } => late.extend(at),
                    Action::Write(_) => {}
                }
            }
        }
        loop {
            // Vouching can add entries while this goes on.
            let mut all = coming.clone();
            for device in &good {
                all.extend(&self.devices[*device].now().held);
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
            if self.story.numbers().len() == before {
                break;
            }
        }
        for step in self.story.numbers() {
            if !good.iter().any(|device| self.devices[*device].has(step)) {
                self.story.lose(step);
            }
        }
    }
}
