//! Random histories of devices that share a folder.
//!
//! One number always gives the same history. Honest devices behave like the program will: they
//! change what they see, name in `deps` what acts, and vouch when they have to. What they see is
//! the answer of a [`Look`], because this module does not know the synchronization rules. Stolen
//! devices do what they like.

use std::collections::{BTreeMap, BTreeSet};

use model::input::{Content, Input, LogId};
use wire::{
    ChunkRef, DeviceId, EpochId, Hash32, LogHead, Manifest, Mtime, NodeId, NodeKind, Op, VersionId,
};

use crate::deliver::{Arrival, arrive, input_of, steps};
use crate::random::Random;
use crate::story::{Action, Body, StepNo, Story, node_id, step_of, version};

/// What can happen in a history. Each history uses only some of what is allowed, so there are
/// quiet ones too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Knobs {
    /// The most devices, from 2 to 5.
    pub devices: u8,
    /// The most entries and cuts, not counting those that end the history. With much more than
    /// 100, there can be too few numbers for nodes and logs, which is a panic.
    pub entries: u16,
    pub moves: bool,
    /// A device restored from a backup may go on in its old log.
    pub forks: bool,
    pub cuts: bool,
    /// Authors with broken programs.
    pub mistakes: bool,
    /// Stolen devices that also have the rights of an administrator. Only together with `cuts`.
    pub thief: bool,
}

impl Knobs {
    pub const ALL: Self = Self {
        devices: 5,
        entries: 40,
        moves: true,
        forks: true,
        cuts: true,
        mistakes: true,
        thief: true,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The device got one entry or one cut. A device gets its own ones when it writes them.
    Got(StepNo),
    /// The device got one entry, but not its key yet. The same entry comes again later.
    Locked(StepNo),
    /// The device was restored from a backup that it made after this number of its own events.
    Restored(usize),
}

/// A history: what was written, and what each device got and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub story: Story,
    pub events: Vec<(DeviceId, Event)>,
    /// These devices were stolen at some moment. All of them are removed in the end.
    pub stolen: BTreeSet<DeviceId>,
}

/// What a device sees.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Seen {
    /// The last acting entry of every branch.
    pub tips: BTreeSet<LogHead>,
    /// The entries that the device has to vouch for.
    pub vouch: BTreeSet<LogHead>,
}

/// An implementation of the rules. It gets everything that the device has, in the order of
/// arrival.
pub type Look<'a> = &'a dyn Fn(&[Input], DeviceId) -> Seen;

/// In the end, all devices that were not removed have the same entries and cuts.
pub fn generate(seed: u64, knobs: &Knobs, look: Look<'_>) -> Run {
    let mut world = World::new(seed, knobs, look);
    while world.story.steps.len() < world.budget {
        world.tick();
    }
    world.remove_the_stolen();
    world.finish();
    Run {
        story: world.story,
        events: world.events,
        stolen: world.stolen,
    }
}

const NAMES: [&str; 5] = ["a.txt", "b.txt", "A.TXT", "docs", "photos"];
const DAY: i64 = 24 * 60 * 60 * 1000;
/// More entries than this only appear if vouching never ends.
const TOO_MANY: usize = 400;
/// The numbers of the logs of one device are small, so that they are easy to read.
const LOGS: usize = 99;

pub(crate) struct World<'a> {
    pub(crate) random: Random,
    pub(crate) knobs: Knobs,
    look: Look<'a>,
    /// The number of steps after which the history comes to its end.
    budget: usize,
    /// Which of the allowed things this history has.
    mistakes: bool,
    thief: bool,
    pub(crate) story: Story,
    pub(crate) inputs: BTreeMap<StepNo, Input>,
    by_hash: BTreeMap<Hash32, StepNo>,
    pub(crate) events: Vec<(DeviceId, Event)>,
    pub(crate) devices: Vec<Device>,
    pub(crate) stolen: BTreeSet<DeviceId>,
    /// Entries that only stolen devices have, until they hand them out.
    pub(crate) hidden: BTreeSet<StepNo>,
    /// Entries that nobody has ever had. They are only named.
    invented: BTreeSet<StepNo>,
    nodes: u8,
    /// Folders that something was put into, although nothing has created them.
    unknown: Vec<Unknown>,
    now: i64,
}

#[derive(Clone, Copy)]
struct Unknown {
    folder: NodeId,
    inside: NodeId,
}

pub(crate) struct Device {
    pub(crate) id: DeviceId,
    /// What the device had after each of its events, beginning with nothing.
    saves: Vec<Save>,
    clock: i64,
    /// The device cannot notice that its own log has stopped.
    careless: bool,
    /// Devices on different sides cannot reach each other.
    pub(crate) side: bool,
}

#[derive(Clone)]
pub(crate) struct Save {
    arrived: Vec<Arrival>,
    log: LogId,
    /// The last entry that the device wrote into this log.
    last: Option<StepNo>,
}

impl Save {
    /// Everything that is here, readable or not, in the order of arrival.
    pub(crate) fn steps(&self) -> Vec<StepNo> {
        steps(&self.arrived)
    }
}

impl Device {
    pub(crate) fn now(&self) -> &Save {
        self.saves.last().expect("the first one is always there")
    }

    fn now_mut(&mut self) -> &mut Save {
        self.saves
            .last_mut()
            .expect("the first one is always there")
    }

    /// Not if it cannot be read yet.
    pub(crate) fn has(&self, step: StepNo) -> bool {
        let is_open = Arrival {
            step,
            is_locked: false,
        };
        self.now().arrived.contains(&is_open)
    }
}

impl<'a> World<'a> {
    fn new(seed: u64, knobs: &Knobs, look: Look<'a>) -> Self {
        let mut random = Random::new(seed);
        let most = usize::from(knobs.devices.clamp(2, 5));
        let count = 2 + random.below(most - 1);
        let devices = (1..=count)
            .map(|number| {
                let id = DeviceId([number as u8; 32]);
                Device {
                    id,
                    saves: vec![Save {
                        arrived: vec![],
                        log: (id, 1 + random.below(LOGS) as u64),
                        last: None,
                    }],
                    // Some clocks are wrong by decades.
                    clock: match random.below(3) {
                        0 => (random.below(60 * 365) as i64 - 30 * 365) * DAY,
                        _ => random.below(1000) as i64,
                    },
                    careless: false,
                    side: false,
                }
            })
            .collect();
        let most = usize::from(knobs.entries.max(1));
        Self {
            budget: 1 + most / 4 + random.below(most - most / 4),
            mistakes: knobs.mistakes && random.once_in(2),
            thief: knobs.thief && knobs.cuts && count > 2 && random.below(3) > 0,
            random,
            knobs: *knobs,
            look,
            story: Story::default(),
            inputs: BTreeMap::new(),
            by_hash: BTreeMap::new(),
            events: vec![],
            devices,
            stolen: BTreeSet::new(),
            hidden: BTreeSet::new(),
            invented: BTreeSet::new(),
            nodes: 0,
            unknown: vec![],
            now: 1_700_000_000_000,
        }
    }

    fn tick(&mut self) {
        self.now += self.random.below(100_000) as i64;
        let device = self.random.below(self.devices.len());
        match self.random.below(100) {
            0..45 => self.exchange(),
            45..80 => self.write(device),
            80..84 => self.split_network(),
            84..88 => self.restore(device),
            88..94 if self.knobs.cuts => self.cut(device),
            94..97 if self.thief => self.steal(device),
            97.. if self.thief => self.hand_out(),
            _ => self.write(device),
        }
    }

    pub(crate) fn is_stolen(&self, device: usize) -> bool {
        self.stolen.contains(&self.devices[device].id)
    }

    /// Whether `device` has a removal of `other`.
    pub(crate) fn knows_removal(&self, device: usize, other: DeviceId) -> bool {
        self.removals(device).any(|(removed, _)| removed == other)
    }

    /// The removals that `device` has, each with the ends that it names.
    fn removals(&self, device: usize) -> impl Iterator<Item = (DeviceId, Vec<StepNo>)> {
        let steps = self.devices[device].now().steps().into_iter();
        steps.filter_map(|step| match &self.story.step(step).action {
            Action::CutDevice { device, at } => {
                Some((*device, at.iter().map(|(at, _)| *at).collect()))
            }
            _ => None,
        })
    }

    /// The devices that nobody has removed or stolen.
    pub(crate) fn good_devices(&self) -> Vec<usize> {
        let removed = self.story.removed();
        (0..self.devices.len())
            .filter(|i| !self.is_stolen(*i) && !removed.contains(&self.devices[*i].id))
            .collect()
    }

    /// The event has happened. An honest device then checks if it has to vouch.
    pub(crate) fn happen(&mut self, device: usize, event: Event) {
        self.record(device, event);
        self.vouch(device);
    }

    fn record(&mut self, device: usize, event: Event) {
        self.events.push((self.devices[device].id, event));
        let state = &mut self.devices[device];
        let mut save = match event {
            Event::Got(_) | Event::Locked(_) => state.now().clone(),
            Event::Restored(count) => state.saves[count].clone(),
        };
        arrive(&mut save.arrived, event);
        state.saves.push(save);
    }

    /// Without a removal, there is nothing to vouch for, so the rules need not be asked.
    pub(crate) fn vouch(&mut self, device: usize) {
        let id = self.devices[device].id;
        let removed = self.story.removed();
        if self.is_stolen(device)
            || self.knows_removal(device, id)
            || !removed
                .iter()
                .any(|other| self.knows_removal(device, *other))
            || self.story.steps.len() > TOO_MANY
        {
            return;
        }
        let (tips, vouch) = self.see(device);
        // The device may first wait for what the removal names.
        if vouch.is_empty() || (self.story.steps.len() < self.budget && self.random.once_in(8)) {
            return;
        }
        // Nobody can vouch in a branch that has stopped.
        self.devices[device].careless = false;
        let before = self.devices[device].saves.len() - 1;
        let step = self.write_entry(device, &tips, &vouch, vec![]);
        // A crash can wipe out the entry before anybody else has it.
        let crashes = self.story.steps.len() < self.budget && self.random.once_in(6);
        self.publish(device, step);
        if crashes {
            self.happen(device, Event::Restored(before));
        }
    }

    /// The steps of the tips and of the entries to vouch for.
    fn see(&self, device: usize) -> (Vec<StepNo>, Vec<StepNo>) {
        let state = &self.devices[device];
        let arrived = state.now().arrived.iter();
        let inputs: Vec<Input> = arrived
            .map(|arrival| input_of(&self.inputs, *arrival))
            .collect();
        let seen = (self.look)(&inputs, state.id);
        let steps = |heads: BTreeSet<LogHead>| {
            let steps = heads.iter().filter_map(|head| self.by_hash.get(&head.hash));
            steps.copied().collect()
        };
        (steps(seen.tips), steps(seen.vouch))
    }

    /// The entries themselves and everything before them on their branches.
    fn with_earlier(&self, ends: &[StepNo]) -> BTreeSet<StepNo> {
        let mut all = BTreeSet::new();
        for end in ends {
            let mut next = Some(*end);
            while let Some(step) = next
                && all.insert(step)
            {
                next = self.story.entry(step).prev;
            }
        }
        all
    }

    fn entries_of(&self, device: usize) -> Vec<StepNo> {
        let steps = self.devices[device].now().steps().into_iter();
        steps.filter(|step| self.is_entry(*step)).collect()
    }

    fn readable_entries_of(&self, device: usize) -> Vec<StepNo> {
        let mut entries = self.entries_of(device);
        entries.retain(|step| {
            let is_readable = matches!(self.story.entry(*step).body, Body::Readable { .. });
            is_readable && self.devices[device].has(*step)
        });
        entries
    }

    pub(crate) fn is_entry(&self, step: StepNo) -> bool {
        matches!(self.inputs[&step], Input::Entry(_))
    }

    // Writing

    fn write(&mut self, device: usize) {
        if self.is_stolen(device) {
            self.write_as_thief(device);
        } else if !self.knows_removal(device, self.devices[device].id) {
            self.write_honestly(device);
        }
    }

    fn write_honestly(&mut self, device: usize) {
        let sight = self.sight(device);
        let mut ops = match self.random.below(4) {
            0 => vec![],
            _ => self.answer(device, &sight),
        };
        if ops.is_empty() && self.knobs.moves && self.random.once_in(2) {
            ops = self.opposite_move(&sight).into_iter().collect();
        }
        if ops.is_empty() {
            ops = self.change(&sight.view);
        }
        let Sight {
            tips, vouch, view, ..
        } = sight;
        if self.mistakes && self.random.once_in(5) {
            self.write_wrongly(device, &tips, &vouch, ops, &view);
            return;
        }
        let step = self.write_entry(device, &tips, &vouch, ops);
        self.publish(device, step);
    }

    /// The user of one device sees at the end what is still waiting for a decision. Returns
    /// whether there was something.
    pub(crate) fn review(&mut self, device: usize) -> bool {
        let sight = self.sight(device);
        let ops = self.answer(device, &sight);
        if ops.is_empty() {
            return false;
        }
        let step = self.write_entry(device, &sight.tips, &sight.vouch, ops);
        self.publish(device, step);
        true
    }

    /// Something that waits for a decision of the user or that the device has lost.
    fn answer(&mut self, device: usize, sight: &Sight) -> Vec<Op> {
        let ops = self.confirm(sight);
        if !ops.is_empty() && self.random.below(4) > 0 {
            return ops;
        }
        self.bring_back(device, sight)
    }

    fn sight(&self, device: usize) -> Sight {
        let (tips, vouch) = self.see(device);
        let acting = self.with_earlier(&tips);
        let powerless = self.powerless(device, &acting);
        let view = View::new(&self.story, &acting, &powerless);
        Sight {
            tips,
            vouch,
            acting,
            powerless,
            view,
        }
    }

    /// Adds an entry of an honest device. `deps` are the entries that act and have moved on, and
    /// those to vouch for, and nothing else.
    fn write_entry(
        &mut self,
        device: usize,
        tips: &[StepNo],
        vouch: &[StepNo],
        ops: Vec<Op>,
    ) -> StepNo {
        if !self.can_continue(device, tips) {
            self.start_log(device);
        }
        let Save { log, last, .. } = *self.devices[device].now();
        let mut named = BTreeSet::new();
        for step in self.with_earlier(last.as_slice()) {
            if let Body::Readable { deps, .. } = &self.story.entry(step).body {
                // With a wrong number, it is not the name of this entry.
                let right = deps.iter().filter(|(_, wrong)| wrong.is_none());
                named.extend(right.map(|(dep, _)| *dep));
            }
        }
        let mut deps: Vec<StepNo> = tips.iter().chain(vouch).copied().collect();
        deps.retain(|dep| self.story.entry(*dep).log != log && !named.contains(dep));
        deps.sort_unstable();
        deps.dedup();
        let step = self.story.write(log, last, &deps, ops);
        let clock = self.now + self.devices[device].clock;
        self.story.set_wall_time(step, clock);
        if self.random.once_in(10) {
            let number = 2 + self.epoch_of(last).number;
            self.story.set_epoch(step, epoch(number));
        }
        step
    }

    fn seq(&self, step: StepNo) -> u64 {
        match &self.inputs[&step] {
            Input::Entry(entry) => entry.at.seq,
            Input::Cut(_) => 0,
        }
    }

    fn epoch_of(&self, step: Option<StepNo>) -> EpochId {
        match step.map(|step| &self.inputs[&step]) {
            Some(Input::Entry(entry)) => entry.epoch,
            _ => epoch(1),
        }
    }

    /// A log that has stopped, is closed or has another branch is left alone.
    fn can_continue(&self, device: usize, tips: &[StepNo]) -> bool {
        let state = &self.devices[device];
        let Save { log, last, .. } = *state.now();
        let own = self.with_earlier(last.as_slice());
        let is_whole = self
            .entries_of(device)
            .iter()
            .all(|step| self.story.entry(*step).log != log || own.contains(step));
        let is_open = state.now().steps().iter().all(|step| {
            !matches!(self.story.step(*step).action, Action::CutLog { log: cut, .. } if cut == log)
        });
        let acts = last.is_none_or(|last| tips.contains(&last)) || state.careless;
        is_whole && is_open && acts
    }

    fn start_log(&mut self, device: usize) {
        let id = self.devices[device].id;
        let log = self.new_log(id);
        self.devices[device].careless = false;
        let save = self.devices[device].now_mut();
        (save.log, save.last) = (log, None);
    }

    fn new_log(&mut self, device: DeviceId) -> LogId {
        let steps = self.story.steps.iter().flatten();
        let logs = steps.filter_map(|step| match &step.action {
            Action::Write(entry) => Some(entry.log),
            _ => None,
        });
        let current = self.devices.iter().map(|device| device.now().log);
        let used: BTreeSet<LogId> = logs.chain(current).filter(|log| log.0 == device).collect();
        assert!(used.len() < LOGS, "{device:?} has used all numbers of logs");
        loop {
            let log = (device, 1 + self.random.below(LOGS) as u64);
            if !used.contains(&log) {
                return log;
            }
        }
    }

    /// The step is ready, and its author has it.
    fn publish(&mut self, device: usize, step: StepNo) {
        self.build(step);
        self.record(device, Event::Got(step));
        self.devices[device].now_mut().last = Some(step);
        self.vouch(device);
    }

    fn build(&mut self, step: StepNo) {
        let input = self.story.input(step, &self.inputs);
        if let Input::Entry(entry) = &input {
            self.by_hash.insert(entry.hash, step);
        }
        self.inputs.insert(step, input);
    }

    /// The acting entries of removed devices that no removal covers. What they delete or unpin
    /// waits for the user.
    fn powerless(&self, device: usize, acting: &BTreeSet<StepNo>) -> BTreeSet<StepNo> {
        let removals: Vec<(DeviceId, BTreeSet<StepNo>)> = self
            .removals(device)
            .map(|(removed, ends)| (removed, self.with_earlier(&ends)))
            .collect();
        let is_powerless = |step: &StepNo| {
            let author = self.story.entry(*step).log.0;
            let mut removals = removals.iter().filter(|(removed, _)| *removed == author);
            removals.clone().next().is_some() && !removals.any(|(_, kept)| kept.contains(step))
        };
        acting.iter().copied().filter(is_powerless).collect()
    }

    /// What a device writes again of a chain that does not act: of an own one, or if the user
    /// wants it, of one that a removed device has left behind. This names all versions of the
    /// chain, and those acting ones that the chain has closed.
    ///
    /// If a chain of a removed device is whole, the user can also have it vouched for. That is left
    /// out, because it looks the same as a device that vouches without a reason.
    fn bring_back(&mut self, device: usize, sight: &Sight) -> Vec<Op> {
        let Sight { acting, view, .. } = sight;
        let id = self.devices[device].id;
        let entries = self.entries_of(device);
        let readable = self.readable_entries_of(device);
        let lasts = readable.iter().copied().filter(|step| {
            let author = self.story.entry(*step).log.0;
            !acting.contains(step) && (author == id || self.knows_removal(device, author))
        });
        let lasts: Vec<StepNo> = lasts.collect();
        let Some(last) = self.random.pick(&lasts) else {
            return vec![];
        };
        let mut chain = Vec::new();
        let mut next = Some(last);
        let log = self.story.entry(last).log;
        while let Some(step) = next
            && entries.contains(&step)
            && !acting.contains(&step)
            && self.story.entry(step).log == log
        {
            chain.push(step);
            next = self.story.entry(step).prev;
        }
        chain.retain(|step| readable.contains(step));
        let chain: BTreeSet<StepNo> = chain.into_iter().collect();
        let own = View::new(&self.story, &chain, &BTreeSet::new());
        let mut ops = Vec::new();
        for step in &chain {
            let Body::Readable { ops: old, .. } = &self.story.entry(*step).body else {
                continue;
            };
            for op in old {
                if let Op::Create { node, .. } = op
                    && !view.is_created(*node)
                {
                    ops.push(op.clone());
                }
            }
        }
        for node in own
            .nodes
            .keys()
            .copied()
            .filter(|node| node.kind() != Some(NodeKind::Dir))
        {
            let versions = own.versions(node);
            if versions.iter().all(|version| view.closes(node, version)) {
                continue;
            }
            let mut base = view.open(node);
            base.retain(|version| own.closes(node, version));
            base.extend(&versions);
            // Without an open version, the author had deleted the node. Only the author itself does
            // that again.
            let content = own.open(node).last().and_then(|last| self.operation(last));
            if content.is_none() && log.0 != id {
                continue;
            }
            ops.push(match content {
                Some(Op::Put {
                    manifest,
                    mtime,
                    exec,
                    ..
                }) => Op::Put {
                    node,
                    base,
                    manifest: manifest.clone(),
                    mtime: *mtime,
                    exec: *exec,
                },
                _ => Op::Delete { node, base },
            });
        }
        ops
    }

    /// The operation of another entry that a version names.
    fn operation(&self, version: &VersionId) -> Option<&Op> {
        let VersionId::OtherEntry { hash, op } = version else {
            return None;
        };
        match &self.story.entry(step_of(*hash)?).body {
            Body::Readable { ops, .. } => ops.get(usize::from(*op)),
            Body::Unreadable(_) => None,
        }
    }

    /// The user agrees to what one entry of a removed device deletes or unpins.
    fn confirm(&mut self, sight: &Sight) -> Vec<Op> {
        let view = &sight.view;
        let mut waiting = Vec::new();
        for step in &sight.powerless {
            let Body::Readable { ops, .. } = &self.story.entry(*step).body else {
                continue;
            };
            let names = |version: &VersionId| match *version {
                VersionId::SameEntry { op } => version_of((*step, op)),
                VersionId::OtherEntry { .. } => *version,
            };
            for op in ops {
                match op {
                    Op::Delete { node, base } => {
                        let mut base: Vec<VersionId> = base.iter().map(names).collect();
                        let open = view.open(*node);
                        base.retain(|version| open.contains(version));
                        if !base.is_empty() {
                            waiting.push(Op::Delete { node: *node, base });
                        }
                    }
                    Op::Unpin { node, pins } => {
                        let mut pins: Vec<VersionId> = pins.iter().map(names).collect();
                        let pinned = view.pins_of(*node);
                        pins.retain(|pin| pinned.contains(pin));
                        if !pins.is_empty() {
                            waiting.push(Op::Unpin { node: *node, pins });
                        }
                    }
                    _ => {}
                }
            }
        }
        if waiting.is_empty() {
            return waiting;
        }
        // These are rare otherwise.
        let is_unpin = |op: &Op| matches!(op, Op::Unpin { .. });
        if waiting.iter().any(is_unpin) && self.random.below(4) > 0 {
            waiting.retain(is_unpin);
        }
        let chosen = self.random.below(waiting.len());
        vec![waiting.swap_remove(chosen)]
    }

    // What a user does

    fn change(&mut self, view: &View) -> Vec<Op> {
        let files = view.live(|kind| kind != NodeKind::Dir);
        let folders = view.live(|kind| kind == NodeKind::Dir);
        for _ in 0..8 {
            let file = self.random.pick(&files);
            let folder = self.random.pick(&folders);
            let any = match file {
                Some(_) if self.random.once_in(2) => file,
                _ => folder.or(file),
            };
            let choice = self.random.below(26);
            let ops = match (choice, file, folder, any) {
                (0..3, ..) if files.len() < 4 => {
                    let parent = folder.filter(|_| self.random.once_in(2));
                    let kind = match self.random.below(6) {
                        0 => NodeKind::Symlink,
                        _ => NodeKind::File,
                    };
                    let node = self.new_node(kind);
                    let create = self.create(node, parent.unwrap_or(NodeId::ROOT));
                    vec![create, self.put(node, vec![])]
                }
                (3..5, ..) if folders.len() < 4 => {
                    let node = self.new_node(NodeKind::Dir);
                    vec![self.create(node, folder.unwrap_or(NodeId::ROOT))]
                }
                (5..9, Some(file), ..) => {
                    let mut ops = vec![self.put(file, view.open(file))];
                    if self.random.once_in(4) {
                        ops.push(self.put(file, vec![VersionId::SameEntry { op: 0 }]));
                    }
                    ops
                }
                // The user had an older version on the disk.
                (9..11, Some(file), ..) => {
                    let old = self.random.pick(&view.versions(file));
                    vec![self.put(file, old.into_iter().collect())]
                }
                // Only one of several versions was known.
                (11, Some(file), ..) => {
                    let one = self.random.pick(&view.open(file));
                    vec![self.put(file, one.into_iter().collect())]
                }
                (12..14, _, _, Some(node)) if self.knobs.moves => {
                    let parent = view.parent(node).unwrap_or(NodeId::ROOT);
                    vec![self.rename(node, parent)]
                }
                (14..17, _, _, Some(node)) if self.knobs.moves => {
                    let inside = view.inside(node);
                    let parent = view.parent(node);
                    let targets: Vec<NodeId> = folders
                        .iter()
                        .copied()
                        .filter(|folder| *folder != node && !inside.contains(folder))
                        .chain([NodeId::ROOT])
                        .filter(|folder| Some(*folder) != parent)
                        .collect();
                    let target = self.random.pick(&targets);
                    target
                        .map(|target| self.rename(node, target))
                        .into_iter()
                        .collect()
                }
                (17, Some(file), ..) => vec![Op::Delete {
                    node: file,
                    base: view.open(file),
                }],
                // A folder goes with everything in it.
                (18..20, _, Some(folder), _) => {
                    let mut nodes = view.inside(folder);
                    nodes.push(folder);
                    let deletions = nodes.into_iter().filter_map(|node| {
                        let base = view.open(node);
                        (!base.is_empty()).then_some(Op::Delete { node, base })
                    });
                    deletions.collect()
                }
                (20..23, Some(node), ..) => match self.random.pick(&view.versions(node)) {
                    Some(version) => vec![Op::Pin { node, version }],
                    None => vec![],
                },
                (23 | 24, ..) => self.unpin(view).into_iter().collect(),
                (25, ..) => vec![Op::Ack {
                    group: Hash32([1; 32]),
                }],
                _ => vec![],
            };
            if !ops.is_empty() {
                return ops;
            }
        }
        vec![]
    }

    /// All pins of a node or one of them.
    fn unpin(&mut self, view: &View) -> Option<Op> {
        let nodes: Vec<NodeId> = view.pins.values().copied().collect();
        let node = self.random.pick(&nodes)?;
        let mut pins = view.pins_of(node);
        if self.random.once_in(4) {
            pins = self.random.pick(&pins).into_iter().collect();
        }
        Some(Op::Unpin { node, pins })
    }

    /// Somebody else has moved one folder into another. This user does not know yet, and does the
    /// opposite. By chance, that would be rare.
    fn opposite_move(&mut self, sight: &Sight) -> Option<Op> {
        let view = &sight.view;
        let folders = view.live(|kind| kind == NodeKind::Dir);
        let mut found = Vec::new();
        let mut entries = self.real_entries();
        entries.retain(|step| !sight.acting.contains(step));
        for step in entries {
            let Body::Readable { ops, .. } = &self.story.entry(step).body else {
                continue;
            };
            for op in ops {
                if let Op::Move { node, parent, .. } = op
                    && [node, parent].iter().all(|node| folders.contains(node))
                    && !view.inside(*parent).contains(node)
                    && !view.inside(*node).contains(parent)
                {
                    found.push((*parent, *node));
                }
            }
        }
        let (node, parent) = self.random.pick(&found)?;
        Some(self.rename(node, parent))
    }

    fn new_node(&mut self, kind: NodeKind) -> NodeId {
        // An entry makes at most 2 nodes, and there are never so many entries.
        self.nodes = self.nodes.checked_add(1).expect("at most 255 nodes");
        node_id(self.nodes, kind)
    }

    fn name(&mut self) -> String {
        NAMES[self.random.below(NAMES.len())].to_owned()
    }

    fn create(&mut self, node: NodeId, parent: NodeId) -> Op {
        Op::Create {
            node,
            parent,
            name: self.name(),
        }
    }

    fn rename(&mut self, node: NodeId, parent: NodeId) -> Op {
        Op::Move {
            node,
            parent,
            name: self.name(),
        }
    }

    /// There are few contents, so equal ones are common.
    fn put(&mut self, node: NodeId, base: Vec<VersionId>) -> Op {
        let content = 1 + self.random.below(5) as u8;
        Op::Put {
            node,
            base,
            manifest: Manifest::Inline(vec![ChunkRef {
                id: Hash32([content; 32]),
                len: 1,
            }]),
            mtime: Mtime {
                secs: self.now / 1000,
                nanos: 0,
            },
            exec: self.random.once_in(4),
        }
    }

    // Mistakes

    fn write_wrongly(
        &mut self,
        device: usize,
        tips: &[StepNo],
        vouch: &[StepNo],
        mut ops: Vec<Op>,
        view: &View,
    ) {
        let known = self.readable_entries_of(device);
        let file = self.random.pick(&view.live(|kind| kind != NodeKind::Dir));
        let folder = self.random.pick(&view.live(|kind| kind == NodeKind::Dir));
        let mistake = self.random.below(14);
        match (mistake, file) {
            // Names a version of another node, something that is no version, or nothing at all.
            (0..3, Some(node)) => {
                let named = match mistake {
                    0 => {
                        let known = known.into_iter().collect();
                        let all = View::new(&self.story, &known, &BTreeSet::new());
                        self.random.pick(&all.all_versions())
                    }
                    1 => self.random.pick(&self.other_operations(&known)),
                    _ => {
                        let step = self.random.pick(&known);
                        step.map(|step| version_of((step, 50 + self.random.below(50) as u16)))
                    }
                };
                if let Some(version) = named {
                    let mut base = view.open(node);
                    if !base.contains(&version) {
                        base.push(version);
                    }
                    ops = match self.random.once_in(4) {
                        true => vec![Op::Pin { node, version }],
                        false => vec![self.put(node, base)],
                    };
                }
            }
            (3, _) => {
                let unknown = self.new_node(NodeKind::Dir);
                let node = self.new_node(NodeKind::File);
                ops = vec![self.create(node, unknown), self.put(node, vec![])];
                self.unknown.push(Unknown {
                    folder: unknown,
                    inside: folder.unwrap_or(NodeId::ROOT),
                });
            }
            (4 | 5, _) => {
                let unknown = self.new_node(NodeKind::Dir);
                let node = self.new_node(NodeKind::Dir);
                ops = vec![self.create(node, unknown)];
                self.unknown.push(Unknown {
                    folder: unknown,
                    inside: node,
                });
            }
            // A node that is there already gets another parent, or an unknown one gets its
            // first. If this is one that lies in it, the folders make a circle.
            (6..9, _) => ops = self.create_again(view, folder),
            _ => {}
        }
        let step = match mistake {
            // The entry cannot be read, but its author may not know.
            9 | 10 => {
                if !self.can_continue(device, tips) {
                    self.start_log(device);
                }
                let Save { log, last, .. } = *self.devices[device].now();
                let content = match self.random.below(3) {
                    0 => Content::Locked,
                    1 => Content::Damaged,
                    _ => Content::NewerFormat,
                };
                self.story.unreadable(log, last, content)
            }
            _ => self.write_entry(device, tips, vouch, ops),
        };
        let step = match mistake {
            11 => self.name_wrongly(step),
            _ => step,
        };
        if matches!(mistake, 12 | 13) {
            self.misplace(step);
        }
        self.publish(device, step);
        self.devices[device].careless = self.random.below(3) > 0;
    }

    /// Creates a node that is already created somewhere, whether the author knows that or not. Or
    /// one that was only named as a parent.
    fn create_again(&mut self, view: &View, folder: Option<NodeId>) -> Vec<Op> {
        if self.random.below(3) > 0
            && let Some(unknown) = self.random.pick(&self.unknown)
        {
            let parent = match self.random.once_in(3) {
                true => NodeId::ROOT,
                false => unknown.inside,
            };
            return vec![self.create(unknown.folder, parent)];
        }
        let everything = self.real_entries().into_iter().collect();
        let all = View::new(&self.story, &everything, &BTreeSet::new());
        let nodes: Vec<NodeId> = all.nodes.keys().copied().collect();
        let Some(node) = self.random.pick(&nodes) else {
            return vec![];
        };
        let parents = [folder, view.parent(node), Some(NodeId::ROOT)];
        let parents: Vec<NodeId> = parents
            .into_iter()
            .flatten()
            .filter(|parent| *parent != node)
            .collect();
        let parent = self.random.pick(&parents).unwrap_or(NodeId::ROOT);
        vec![self.create(node, parent)]
    }

    /// Operations of these entries that are not versions of anything.
    fn other_operations(&self, entries: &[StepNo]) -> Vec<VersionId> {
        let mut found = Vec::new();
        for step in entries {
            let Body::Readable { ops, .. } = &self.story.entry(*step).body else {
                continue;
            };
            for (i, op) in ops.iter().enumerate() {
                let is_version = match op {
                    Op::Put { .. } => true,
                    Op::Create { node, .. } => node.kind() == Some(NodeKind::Dir),
                    _ => false,
                };
                if !is_version {
                    found.push(version_of((*step, i as u16)));
                }
            }
        }
        found
    }

    /// One of the `deps` gets a wrong number or a wrong hash. The entry can become another step.
    fn name_wrongly(&mut self, step: StepNo) -> StepNo {
        let Body::Readable { deps, .. } = &self.story.entry(step).body else {
            return step;
        };
        let deps: Vec<StepNo> = deps.iter().map(|(dep, _)| *dep).collect();
        let Some(dep) = self.random.pick(&deps) else {
            return step;
        };
        let seq = self.seq(dep);
        if self.random.once_in(2) {
            self.story.misnumber(step, dep, seq + 1);
            return step;
        }
        // The hash is the one of an entry that does not exist. A step can only name earlier
        // ones, so this entry has to come before the one that names it.
        let mut wrong = self.story.entry(step).clone();
        self.story.steps.pop();
        let (log, prev) = (self.story.entry(dep).log, self.story.entry(dep).prev);
        let invented = self.invent(log, prev, Some(seq));
        if let Body::Readable { deps, .. } = &mut wrong.body {
            for (named, _) in deps.iter_mut().filter(|(named, _)| *named == dep) {
                *named = invented;
            }
        }
        self.story.add(Action::Write(wrong))
    }

    /// An entry that nobody has.
    fn invent(&mut self, log: LogId, prev: Option<StepNo>, seq: Option<u64>) -> StepNo {
        let step = self.story.write(log, prev, &[], vec![]);
        self.story.entry_mut(step).seq = seq;
        self.story.lose(step);
        self.invented.insert(step);
        self.build(step);
        step
    }

    fn misplace(&mut self, step: StepNo) {
        let prev = self.story.entry(step).prev;
        let log = self.story.entry(step).log;
        let epoch_number = self.epoch_of(prev).number;
        let foreign: Vec<StepNo> = self
            .real_entries()
            .into_iter()
            .filter(|other| self.story.entry(*other).log != log)
            .collect();
        match (self.random.below(4), prev) {
            (0, Some(_)) => self.story.set_number(step, 1),
            (1, Some(_)) if epoch_number > 1 => {
                self.story.set_epoch(step, epoch(epoch_number - 1));
            }
            (0..3, _) if !foreign.is_empty() => {
                self.story.entry_mut(step).prev = self.random.pick(&foreign);
            }
            (_, Some(prev)) => {
                let Input::Entry(entry) = &self.inputs[&prev] else {
                    return;
                };
                self.story.set_number(step, entry.at.seq + 2);
            }
            (_, None) => self.story.set_number(step, 2),
        }
    }

    /// The entries that somebody has or had.
    fn real_entries(&self) -> Vec<StepNo> {
        let steps = self.inputs.keys().copied();
        steps
            .filter(|step| self.is_entry(*step) && !self.invented.contains(step))
            .collect()
    }

    // Backups

    fn restore(&mut self, device: usize) {
        let mut restored = vec![device];
        if self.random.once_in(4) {
            restored = (0..self.devices.len()).collect();
        }
        for device in restored {
            let state = &self.devices[device];
            let count = state.saves.len() - 1;
            if count == 0 || self.is_stolen(device) {
                continue;
            }
            let back = 1 + self.random.below(count.min(12));
            self.record(device, Event::Restored(count - back));
            // A careful program starts a new log at once.
            if !self.knobs.forks || self.random.once_in(3) {
                self.start_log(device);
            }
            self.vouch(device);
        }
    }

    // Cuts

    fn cut(&mut self, device: usize) {
        if self.is_stolen(device) {
            self.cut_as_thief(device);
            return;
        }
        if self.knows_removal(device, self.devices[device].id) {
            return;
        }
        let removed = self.story.removed();
        let good = self.good_devices();
        let targets: Vec<usize> = (0..self.devices.len())
            .filter(|target| *target != device)
            // Somebody has to be left. A second removal of the same device is fine.
            .filter(|target| {
                removed.contains(&self.devices[*target].id)
                    || self.is_stolen(*target)
                    || good.len() > 2
            })
            .collect();
        // A removal that names two branches would be rare otherwise.
        let (tips, _) = self.see(device);
        let has_fork = |target: &usize| {
            let logs = tips.iter().map(|tip| self.story.entry(*tip).log);
            let logs: Vec<LogId> = logs
                .filter(|log| log.0 == self.devices[*target].id)
                .collect();
            logs.len() > logs.iter().collect::<BTreeSet<_>>().len()
        };
        let forked: Vec<usize> = targets.iter().copied().filter(has_fork).collect();
        let wants_fork = !forked.is_empty() && self.random.below(4) > 0;
        if !wants_fork && self.random.once_in(2) {
            self.close(device);
            return;
        }
        let target = self
            .random
            .pick(if wants_fork { &forked } else { &targets });
        if let Some(target) = target {
            self.remove(device, self.devices[target].id);
        }
    }

    /// Names what the administrator has applied.
    fn remove(&mut self, device: usize, target: DeviceId) {
        let (tips, _) = self.see(device);
        let ends: Vec<StepNo> = tips
            .into_iter()
            .filter(|tip| self.story.entry(*tip).log.0 == target)
            .collect();
        let cut = self.story.cut_device(target, &ends);
        self.publish_cut(device, cut);
        // The device may learn that it was removed. Then nobody talks to it any more.
        let removed = self.devices.iter().position(|device| device.id == target);
        if let Some(removed) = removed.filter(|_| self.random.once_in(3)) {
            self.happen(removed, Event::Got(cut));
        }
    }

    fn publish_cut(&mut self, device: usize, cut: StepNo) {
        self.build(cut);
        self.happen(device, Event::Got(cut));
    }

    fn close(&mut self, device: usize) {
        let logs: Vec<LogId> = self
            .entries_of(device)
            .into_iter()
            .map(|step| self.story.entry(step).log)
            .collect();
        let Some(log) = self.random.pick(&logs) else {
            return;
        };
        let (tips, _) = self.see(device);
        let of_log = |step: &StepNo| self.story.entry(*step).log == log;
        let mut ends: Vec<StepNo> = tips.into_iter().filter(of_log).collect();
        if self.random.once_in(3) {
            ends = self
                .with_earlier(&ends)
                .into_iter()
                .filter(of_log)
                .collect();
        }
        let end = self.random.pick(&ends);
        let cut = self.story.cut_log(log, end);
        self.publish_cut(device, cut);
    }

    // Thieves

    fn steal(&mut self, device: usize) {
        let good = self.good_devices();
        if good.contains(&device) && good.len() > 2 {
            self.stolen.insert(self.devices[device].id);
        } else {
            self.write(device);
        }
    }

    /// Goes on from any own entry, names anything, and often keeps the result back.
    fn write_as_thief(&mut self, device: usize) {
        let id = self.devices[device].id;
        let everything = self.real_entries();
        let own = |step: &StepNo| self.story.entry(*step).log.0 == id;
        let mut prevs: Vec<StepNo> = everything.iter().copied().filter(own).collect();
        // Mostly a long branch, so that something lies behind the end of the log.
        if self.random.below(3) > 0 {
            prevs = prevs.split_off(prevs.len().saturating_sub(1));
        }
        let prev = self.random.pick(&prevs).filter(|_| !self.random.once_in(6));
        let log = match prev {
            Some(prev) => self.story.entry(prev).log,
            None => self.new_log(id),
        };
        let mut others = everything.clone();
        others.retain(|step| self.story.entry(*step).log != log);
        let hidden: Vec<StepNo> = others
            .iter()
            .copied()
            .filter(|step| self.hidden.contains(step))
            .collect();
        let mut deps = BTreeSet::new();
        for _ in 0..self.random.below(4) {
            let from = if self.random.once_in(2) {
                &hidden
            } else {
                &others
            };
            deps.extend(self.random.pick(from));
        }
        let everything = everything.into_iter().collect();
        let view = View::new(&self.story, &everything, &BTreeSet::new());
        let ops = match self.random.below(5) {
            0 => {
                let node = self.random.pick(&view.live(|_| true));
                let deletion = node.map(|node| Op::Delete {
                    node,
                    base: view.versions(node),
                });
                deletion.into_iter().collect()
            }
            1 => self.unpin(&view).into_iter().collect(),
            2 => {
                // Without `deps`, it can come before the `Create` that everybody knows.
                if self.random.below(4) > 0 {
                    deps.clear();
                }
                let folder = self.random.pick(&view.live(|kind| kind == NodeKind::Dir));
                self.create_again(&view, folder)
            }
            _ => self.change(&view),
        };
        let deps: Vec<StepNo> = deps.into_iter().collect();
        // Nothing behind an entry that cannot be read may vouch.
        let step = if self.random.once_in(8) {
            self.story.unreadable(log, prev, Content::Damaged)
        } else {
            let step = self.story.write(log, prev, &deps, ops);
            let clock = self.now + self.devices[device].clock;
            self.story.set_wall_time(step, clock);
            step
        };
        if self.random.below(3) > 0 {
            self.hidden.insert(step);
        }
        self.build(step);
        self.happen(device, Event::Got(step));
    }

    /// A removal that names too much, a hidden branch or nothing.
    fn cut_as_thief(&mut self, device: usize) {
        // Nobody listens to an administrator who was removed.
        if self.story.removed().contains(&self.devices[device].id) {
            return;
        }
        let good = self.good_devices();
        let targets: Vec<usize> = (0..self.devices.len())
            .filter(|target| self.is_stolen(*target) || good.len() > 2)
            .collect();
        let Some(target) = self.random.pick(&targets) else {
            return;
        };
        let target = self.devices[target].id;
        let of_target = |step: &StepNo| self.story.entry(*step).log.0 == target;
        let known: Vec<StepNo> = self.real_entries().into_iter().filter(of_target).collect();
        let hidden: Vec<StepNo> = known
            .iter()
            .copied()
            .filter(|step| self.hidden.contains(step))
            .collect();
        let mut wrong_number = None;
        let end = match self.random.below(4) {
            0 => None,
            1 if !hidden.is_empty() => self.random.pick(&hidden),
            2 => {
                let end = self.random.pick(&known);
                let seq = end.map(|end| self.seq(end) + 1 + self.random.below(3) as u64);
                wrong_number = seq;
                end
            }
            _ => self.random.pick(&known).map(|step| {
                let log = self.story.entry(step).log;
                let first = self.invent(log, Some(step), None);
                self.invent(log, Some(first), None)
            }),
        };
        let cut = self.story.cut_device(target, end.as_slice());
        if let (Some(end), Some(seq)) = (end, wrong_number) {
            self.story.misnumber(cut, end, seq);
        }
        self.publish_cut(device, cut);
    }

    /// Every stolen device is removed by an honest one before the history ends.
    fn remove_the_stolen(&mut self) {
        for device in self.stolen.clone() {
            let good = self.good_devices();
            let is_done = self.devices.iter().enumerate().any(|(i, state)| {
                !self.is_stolen(i)
                    && state
                        .now()
                        .steps()
                        .iter()
                        .any(|step| self.removals_by_honest(*step) == Some(device))
            });
            if !is_done {
                let admin = self.random.pick(&good).expect("somebody is left");
                self.remove(admin, device);
            }
        }
    }

    /// The device that this step removes, if an honest device has written it.
    fn removals_by_honest(&self, step: StepNo) -> Option<DeviceId> {
        let Action::CutDevice { device, .. } = self.story.step(step).action else {
            return None;
        };
        let author = self
            .events
            .iter()
            .find(|(_, event)| *event == Event::Got(step));
        author
            .filter(|(author, _)| !self.stolen.contains(author))
            .map(|_| device)
    }
}

fn epoch(number: u32) -> EpochId {
    EpochId {
        number,
        hash: Hash32([number as u8; 32]),
    }
}

/// What an honest device knows when it writes.
struct Sight {
    tips: Vec<StepNo>,
    vouch: Vec<StepNo>,
    acting: BTreeSet<StepNo>,
    powerless: BTreeSet<StepNo>,
    view: View,
}

/// What a user can choose from. It is only a guess: the order of operations and most of the
/// rules are left out. A wrong guess makes an unusual history, not a wrong one.
struct View {
    nodes: BTreeMap<NodeId, NodeGuess>,
    pins: BTreeMap<(StepNo, u16), NodeId>,
    /// Everything that is named in `base`, whether it is known or not.
    closed: BTreeSet<(NodeId, (StepNo, u16))>,
}

#[derive(Default)]
struct NodeGuess {
    is_created: bool,
    parent: Option<NodeId>,
    /// Whether nobody has replaced or deleted the version yet.
    versions: BTreeMap<(StepNo, u16), bool>,
}

impl View {
    /// The `powerless` ones of the entries cannot delete or unpin anything.
    fn new(story: &Story, entries: &BTreeSet<StepNo>, powerless: &BTreeSet<StepNo>) -> Self {
        let mut view = Self {
            nodes: BTreeMap::new(),
            pins: BTreeMap::new(),
            closed: BTreeSet::new(),
        };
        for step in entries {
            let Body::Readable { ops, .. } = &story.entry(*step).body else {
                continue;
            };
            for (i, op) in ops.iter().enumerate() {
                let takes_away = matches!(op, Op::Delete { .. } | Op::Unpin { .. });
                if !takes_away || !powerless.contains(step) {
                    view.add((*step, i as u16), op);
                }
            }
        }
        view
    }

    fn add(&mut self, id: (StepNo, u16), op: &Op) {
        let find = |version: &VersionId| match *version {
            VersionId::SameEntry { op } => Some((id.0, op)),
            VersionId::OtherEntry { hash, op } => step_of(hash).map(|step| (step, op)),
        };
        match op {
            Op::Create { node, parent, .. } => {
                let guess = self.nodes.entry(*node).or_default();
                guess.is_created = true;
                guess.parent.get_or_insert(*parent);
                if node.kind() == Some(NodeKind::Dir) {
                    guess.versions.insert(id, true);
                }
            }
            Op::Move { node, parent, .. } => {
                self.nodes.entry(*node).or_default().parent = Some(*parent);
            }
            Op::Put { node, base, .. } | Op::Delete { node, base } => {
                let guess = self.nodes.entry(*node).or_default();
                for version in base.iter().filter_map(find) {
                    self.closed.insert((*node, version));
                    if let Some(is_open) = guess.versions.get_mut(&version) {
                        *is_open = false;
                    }
                }
                if matches!(op, Op::Put { .. }) {
                    guess.versions.insert(id, true);
                }
            }
            Op::Pin { node, .. } => {
                self.pins.insert(id, *node);
            }
            Op::Unpin { pins, .. } => {
                for pin in pins.iter().filter_map(find) {
                    self.pins.remove(&pin);
                }
            }
            Op::PackAdded { .. } | Op::PackRetired { .. } | Op::Ack { .. } | Op::Settle { .. } => {}
        }
    }

    fn live(&self, is_wanted: impl Fn(NodeKind) -> bool) -> Vec<NodeId> {
        let nodes = self.nodes.iter();
        nodes
            .filter(|(_, guess)| guess.versions.values().any(|open| *open))
            .filter(|(node, _)| node.kind().is_some_and(&is_wanted))
            .map(|(node, _)| *node)
            .collect()
    }

    fn versions(&self, node: NodeId) -> Vec<VersionId> {
        let guess = self.nodes.get(&node).into_iter();
        guess
            .flat_map(|guess| guess.versions.keys())
            .map(|id| version_of(*id))
            .collect()
    }

    fn all_versions(&self) -> Vec<VersionId> {
        let nodes = self.nodes.keys();
        nodes.flat_map(|node| self.versions(*node)).collect()
    }

    fn open(&self, node: NodeId) -> Vec<VersionId> {
        let guess = self.nodes.get(&node).into_iter();
        guess
            .flat_map(|guess| &guess.versions)
            .filter(|(_, is_open)| **is_open)
            .map(|(id, _)| version_of(*id))
            .collect()
    }

    fn parent(&self, node: NodeId) -> Option<NodeId> {
        self.nodes.get(&node)?.parent
    }

    /// Everything in the folder, at any depth.
    fn inside(&self, folder: NodeId) -> Vec<NodeId> {
        let is_inside = |node: NodeId| {
            // The guess can have circles.
            let mut seen = BTreeSet::from([node]);
            let mut above = self.parent(node);
            while let Some(parent) = above {
                if parent == folder {
                    return true;
                }
                above = seen.insert(parent).then(|| self.parent(parent)).flatten();
            }
            false
        };
        let nodes = self.nodes.keys().copied();
        nodes
            .filter(|node| *node != folder && is_inside(*node))
            .collect()
    }

    fn pins_of(&self, node: NodeId) -> Vec<VersionId> {
        let pins = self.pins.iter().filter(|(_, other)| **other == node);
        pins.map(|(id, _)| version_of(*id)).collect()
    }

    fn is_created(&self, node: NodeId) -> bool {
        self.nodes.get(&node).is_some_and(|guess| guess.is_created)
    }

    /// Whether the version is named in `base` for this node.
    fn closes(&self, node: NodeId, version: &VersionId) -> bool {
        let VersionId::OtherEntry { hash, op } = version else {
            return false;
        };
        step_of(*hash).is_some_and(|step| self.closed.contains(&(node, (step, *op))))
    }
}

fn version_of((step, op): (StepNo, u16)) -> VersionId {
    version(step, op)
}
