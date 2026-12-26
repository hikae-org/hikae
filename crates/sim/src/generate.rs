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

use crate::deliver::{Arrival, Form, arrive, received, remembered, steps};
use crate::random::Random;
use crate::story::{Action, Body, StepNo, Story, node_id, settle, step_of, version};

mod answer;

use answer::{Answer, Lost};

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
    /// The device got one entry without its key. If it is new, it comes again later.
    Locked(StepNo),
    /// It came with contents that the format does not allow. That can also happen to an entry that
    /// the device has read already.
    Damaged(StepNo),
    /// The program of the device was too old for it.
    NewerFormat(StepNo),
    /// The device was started again after a failure, and this entry is gone. What the device
    /// remembers about the entries that it had applied is still there.
    Lost(StepNo),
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
    /// Entries of honest devices that vouch for another one, the second in each pair, because the
    /// user wants that one back. The entries alone do not tell this from vouching without a reason.
    pub wanted: BTreeMap<StepNo, StepNo>,
}

/// What a device sees.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Seen {
    /// The last acting entry of every branch.
    pub tips: BTreeSet<LogHead>,
    /// The entries that the device has to vouch for.
    pub vouch: BTreeSet<LogHead>,
    /// The entries that the user is told about, because they are lost with others before them. See
    /// [`Notice::Recoverable`](model::snapshot::Notice::Recoverable).
    pub lost: BTreeSet<LogHead>,
}

/// An implementation of the rules. It gets everything that the device has, in the order of
/// arrival. The names are those of the entries that the device had applied before it lost some, see
/// [`remembered`].
pub type Look<'a> = &'a dyn Fn(&BTreeSet<LogHead>, &[Input], DeviceId) -> Seen;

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
        wanted: world.wanted,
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
    /// Entries that only their authors have. Stolen devices hand them out when they like.
    pub(crate) hidden: BTreeSet<StepNo>,
    /// Entries that nobody has ever had. They are only named.
    invented: BTreeSet<StepNo>,
    nodes: u8,
    /// Folders that something was put into, although nothing has created them.
    unknown: Vec<Unknown>,
    /// The same for folders that have a place.
    moved_unknown: Vec<NodeId>,
    /// See [`Run`].
    wanted: BTreeMap<StepNo, StepNo>,
    /// The devices that have settled something or answered a question, and those it was about.
    answered: BTreeSet<DeviceId>,
    now: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mistake {
    /// Names a version of another node.
    Base,
    BaseOfOtherKind,
    BaseOfNothing,
    /// Creates a file in a folder that nothing creates.
    FileInUnknown,
    FolderInUnknown,
    /// A node that is there already gets another parent, or an unknown one gets its first. If this
    /// is one that lies in it, the folders make a circle.
    CreateAgain,
    /// Moves a folder that nothing creates.
    MoveUnknown,
    /// Puts a file into a folder without creating the file.
    NoCreate,
    /// Moves a folder without a version and does not create it again.
    MoveOnly,
    /// Deletes a folder, but not what is in it.
    DeleteOnlyFolder,
    /// The entry cannot be read, but its author may not know.
    Unreadable,
    /// A wrong number or hash in `deps`.
    Name,
    Place,
}

/// How often each of them is made.
const MISTAKES: [(Mistake, usize); 13] = [
    (Mistake::Base, 1),
    (Mistake::BaseOfOtherKind, 1),
    (Mistake::BaseOfNothing, 1),
    (Mistake::FileInUnknown, 1),
    (Mistake::FolderInUnknown, 2),
    (Mistake::CreateAgain, 10),
    (Mistake::MoveUnknown, 7),
    (Mistake::NoCreate, 1),
    (Mistake::MoveOnly, 4),
    (Mistake::DeleteOnlyFolder, 6),
    (Mistake::Unreadable, 6),
    (Mistake::Name, 2),
    (Mistake::Place, 8),
];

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
    /// See [`remembered`].
    applied: BTreeSet<LogHead>,
    log: LogId,
    /// The last entry that the device wrote into this log.
    last: Option<StepNo>,
    /// All entries that the device knows to be its own. After a backup or a loss, some can come back
    /// from others that it does not remember.
    wrote: BTreeSet<StepNo>,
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
            form: Form::Original,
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
                        applied: BTreeSet::new(),
                        log: (id, 1 + random.below(LOGS) as u64),
                        last: None,
                        wrote: BTreeSet::new(),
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
            mistakes: knobs.mistakes && random.below(3) > 0,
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
            moved_unknown: vec![],
            wanted: BTreeMap::new(),
            answered: BTreeSet::new(),
            now: 1_700_000_000_000,
        }
    }

    fn tick(&mut self) {
        self.now += self.random.below(100_000) as i64;
        let device = self.random.below(self.devices.len());
        match self.random.below(100) {
            0..45 => self.exchange(),
            45..80 => self.write(device),
            80..83 => self.split_network(),
            83..86 => self.restore(device),
            86..88 => self.lose(device),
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
            Action::CutDevice { device, at, .. } => {
                let ends = self.story.own_ends(*device, at).into_iter();
                Some((*device, ends.map(|(at, _)| at).collect()))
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
        let id = self.devices[device].id;
        self.events.push((id, event));
        let state = &mut self.devices[device];
        let mut save = match event {
            Event::Restored(count) => state.saves[count].clone(),
            _ => state.now().clone(),
        };
        arrive(&mut save.arrived, event);
        state.saves.push(save);
        if let Event::Lost(step) = event {
            let applied = remembered(self.look, &self.inputs, &self.events_of(device), id);
            let save = self.devices[device].now_mut();
            save.applied = applied;
            save.wrote.remove(&step);
        }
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
        let Steps { tips, vouch, .. } = self.see(device);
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

    fn inputs_of(&self, device: usize) -> Vec<Input> {
        received(&self.inputs, &self.events_of(device))
    }

    fn events_of(&self, device: usize) -> Vec<Event> {
        let id = self.devices[device].id;
        let events = self.events.iter().filter(|(other, _)| *other == id);
        events.map(|(_, event)| *event).collect()
    }

    fn see(&self, device: usize) -> Steps {
        let state = &self.devices[device];
        let seen = (self.look)(&state.now().applied, &self.inputs_of(device), state.id);
        let steps = |heads: BTreeSet<LogHead>| {
            let steps = heads.iter().filter_map(|head| self.by_hash.get(&head.hash));
            steps.copied().collect()
        };
        Steps {
            tips: steps(seen.tips),
            vouch: steps(seen.vouch),
            lost: steps(seen.lost),
        }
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
        if self.random.below(3) > 0 {
            let answer = self.answer(device, &sight);
            if !answer.is_empty() {
                self.write_answer(device, &sight, answer);
                return;
            }
        }
        let mut ops = vec![];
        if self.knobs.moves {
            ops = self.opposite_move(&sight).into_iter().collect();
        }
        if ops.is_empty() {
            ops = self.change(&sight.view);
        }
        let Sight {
            tips, vouch, view, ..
        } = sight;
        // A program that has broken its log once often does so again.
        let is_broken = self.devices[device]
            .now()
            .last
            .is_some_and(|last| !tips.contains(&last));
        let breaks = self.devices[device].careless && is_broken && self.random.below(5) < 2;
        if self.mistakes && (breaks || self.random.once_in(3)) {
            self.write_wrongly(device, &tips, &vouch, ops, &view, breaks);
            return;
        }
        let step = self.write_entry(device, &tips, &vouch, ops);
        self.publish(device, step);
    }

    fn write_answer(&mut self, device: usize, sight: &Sight, answer: Answer) {
        let mut vouch = sight.vouch.clone();
        vouch.extend(answer.wanted);
        // Nobody can vouch in a branch that has stopped.
        self.devices[device].careless &= answer.wanted.is_none();
        let step = self.write_entry(device, &sight.tips, &vouch, answer.ops);
        self.wanted
            .extend(answer.wanted.map(|wanted| (step, wanted)));
        self.publish(device, step);
        if answer.later.is_empty() {
            return;
        }
        // Without the first entry before it, the second one could act alone.
        let Steps { tips, vouch, .. } = self.see(device);
        let last = self.devices[device].now().last;
        let is_there = self.with_earlier(last.as_slice()).contains(&step);
        if is_there && self.can_continue(device, &tips) {
            let step = self.write_entry(device, &tips, &vouch, answer.later);
            self.publish(device, step);
        }
    }

    /// The user of one device sees at the end what is still waiting for a decision. Returns
    /// whether there was something.
    pub(crate) fn review(&mut self, device: usize) -> bool {
        // By now, everybody has noticed what is wrong with the own log.
        self.devices[device].careless = false;
        let sight = self.sight(device);
        let answer = self.answer(device, &sight);
        if answer.is_empty() {
            return false;
        }
        self.write_answer(device, &sight, answer);
        true
    }

    fn sight(&self, device: usize) -> Sight {
        let Steps { tips, vouch, lost } = self.see(device);
        let acting = self.with_earlier(&tips);
        let powerless = self.powerless(device, &acting);
        let view = View::new(&self.story, &acting, &powerless);
        Sight {
            lost: self.find_lost(device, &lost, &acting),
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

    fn hash(&self, step: StepNo) -> Hash32 {
        match &self.inputs[&step] {
            Input::Entry(entry) => entry.hash,
            Input::Cut(_) => unreachable!("{step:?} is a cut"),
        }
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

    /// A log that has stopped, is closed, has another branch or has lost an applied entry is left alone.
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
        let held = state.now().steps();
        let applied = state.now().applied.iter();
        let applied = applied.filter(|name| name.entry.log() == log);
        let applied: Vec<StepNo> = applied.map(|name| self.by_hash[&name.hash]).collect();
        let lost_nothing = self.with_earlier(&applied).iter().all(|e| held.contains(e));
        is_whole && is_open && acts && lost_nothing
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
        // Sometimes the author goes on, but this entry never leaves it.
        if self.random.once_in(15) {
            self.hidden.insert(step);
        }
        self.record(device, Event::Got(step));
        let save = self.devices[device].now_mut();
        save.last = Some(step);
        save.wrote.insert(step);
        self.vouch(device);
    }

    fn build(&mut self, step: StepNo) {
        let input = self.story.input(step, &self.inputs);
        if let Input::Entry(entry) = &input {
            self.by_hash.insert(entry.hash, step);
        }
        self.inputs.insert(step, input);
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
            // Two folders at least, or else no moves can make a circle.
            let choice = match folders.len() < 2 && self.random.once_in(6) {
                true => 3,
                false => self.random.below(30),
            };
            // Without pins, nothing can be unpinned.
            let choice = match self.random.once_in(9) {
                true if view.pins.is_empty() => 20,
                true => 23,
                false => choice,
            };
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
                    // The folder is deleted, but there is still something in it.
                    let node = self.random.pick(&view.kept_folders()).unwrap_or(node);
                    let parent = view.parent(node).unwrap_or(NodeId::ROOT);
                    let rename = self.rename(node, parent);
                    view.with_create(rename)
                }
                (14..17 | 26.., _, _, Some(node)) if self.knobs.moves => {
                    // Moves of folders into folders can make circles.
                    let node = match folder {
                        Some(folder) if folders.len() > 1 && choice > 14 => folder,
                        _ => node,
                    };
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
                    target.map_or(vec![], |target| {
                        let rename = self.rename(node, target);
                        view.with_create(rename)
                    })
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
        let pinned = view.pins.values().map(|(node, _)| *node);
        let nodes: Vec<NodeId> = pinned
            .filter(|node| !view.pins_of(*node).is_empty())
            .collect();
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

    fn random_mistake(&mut self) -> Mistake {
        let all = MISTAKES.iter().map(|(_, weight)| weight).sum();
        let mut place = self.random.below(all);
        for (mistake, weight) in MISTAKES {
            match place.checked_sub(weight) {
                Some(rest) => place = rest,
                None => return mistake,
            }
        }
        unreachable!("the place is less than the sum")
    }

    fn write_wrongly(
        &mut self,
        device: usize,
        tips: &[StepNo],
        vouch: &[StepNo],
        mut ops: Vec<Op>,
        view: &View,
        breaks: bool,
    ) {
        let known = self.readable_entries_of(device);
        let file = self.random.pick(&view.live(|kind| kind != NodeKind::Dir));
        let folder = self.random.pick(&view.live(|kind| kind == NodeKind::Dir));
        let mistake = match breaks {
            true => Mistake::Unreadable,
            false => self.random_mistake(),
        };
        let has_moves = self.knobs.moves;
        let kept = view.kept_folders();
        match (mistake, file) {
            (Mistake::Base | Mistake::BaseOfOtherKind | Mistake::BaseOfNothing, Some(node)) => {
                let named = match mistake {
                    Mistake::Base => {
                        let known = known.into_iter().collect();
                        let all = View::new(&self.story, &known, &BTreeSet::new());
                        self.random.pick(&all.all_versions())
                    }
                    Mistake::BaseOfOtherKind => self.random.pick(&self.other_operations(&known)),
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
            (Mistake::FileInUnknown, _) => {
                let unknown = self.new_node(NodeKind::Dir);
                let node = self.new_node(NodeKind::File);
                ops = vec![self.create(node, unknown), self.put(node, vec![])];
                self.unknown.push(Unknown {
                    folder: unknown,
                    inside: folder.unwrap_or(NodeId::ROOT),
                });
            }
            (Mistake::FolderInUnknown, _) => {
                let unknown = self.new_node(NodeKind::Dir);
                let node = self.new_node(NodeKind::Dir);
                ops = vec![self.create(node, unknown)];
                self.unknown.push(Unknown {
                    folder: unknown,
                    inside: node,
                });
            }
            (Mistake::CreateAgain, _) => ops = self.create_again(view, folder),
            (Mistake::MoveUnknown, _) if has_moves => ops = self.move_unknown(view, folder),
            (Mistake::NoCreate, _) if has_moves && folder.is_some() => {
                let node = self.new_node(NodeKind::File);
                let folder = folder.expect("there is one");
                ops = vec![self.put(node, vec![]), self.rename(node, folder)];
                if self.random.once_in(4) {
                    let base = view.open(folder);
                    ops.push(Op::Delete { node: folder, base });
                }
            }
            (Mistake::MoveOnly, _) if has_moves && !kept.is_empty() => {
                let node = self.random.pick(&kept).expect("there is one");
                ops = vec![self.rename(node, NodeId::ROOT)];
            }
            // Later, there may be a folder that needs the other mistake.
            (Mistake::DeleteOnlyFolder | Mistake::MoveOnly, _) => {
                ops = self.delete_only_folder(view)
            }
            _ => {}
        }
        let step = match mistake {
            Mistake::Unreadable => {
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
            Mistake::Name => self.name_wrongly(step),
            _ => step,
        };
        if mistake == Mistake::Place {
            self.misplace(step);
        }
        self.publish(device, step);
        self.devices[device].careless = breaks || self.random.below(3) > 0;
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

    /// Gives a place to a folder that nothing creates, and puts something into it. If the folder has
    /// one already, the folder above can go into it, which makes a circle.
    fn move_unknown(&mut self, view: &View, folder: Option<NodeId>) -> Vec<Op> {
        let mut unknown = self.moved_unknown.clone();
        unknown.extend(self.unknown.iter().map(|unknown| unknown.folder));
        unknown.retain(|folder| !view.is_created(*folder));
        let above = |unknown: &NodeId| {
            let above = view.parent(*unknown);
            above.filter(|above| *above != NodeId::ROOT && above != unknown)
        };
        let placed: Vec<NodeId> = unknown
            .iter()
            .copied()
            .filter(|u| above(u).is_some())
            .collect();
        if let Some(inner) = self.random.pick(&placed)
            && let Some(outer) = above(&inner)
            && self.random.below(5) > 0
        {
            return vec![self.rename(outer, inner)];
        }
        let place = folder.unwrap_or(NodeId::ROOT);
        let unknown = match self
            .random
            .pick(&unknown)
            .filter(|_| self.random.once_in(2))
        {
            Some(unknown) if unknown != place => unknown,
            _ => {
                let new = self.new_node(NodeKind::Dir);
                self.moved_unknown.push(new);
                new
            }
        };
        let node = self.new_node(NodeKind::File);
        vec![
            self.rename(unknown, place),
            self.put(node, vec![]),
            self.rename(node, unknown),
        ]
    }

    /// Prefers one that holds something that nothing creates.
    fn delete_only_folder(&mut self, view: &View) -> Vec<Op> {
        let folders = view.live(|kind| kind == NodeKind::Dir);
        let holds_unknown = |folder: &NodeId| {
            let mut nodes = view.nodes.keys();
            nodes.any(|node| view.parent(*node) == Some(*folder) && !view.is_created(*node))
        };
        let holding: Vec<NodeId> = folders.iter().copied().filter(holds_unknown).collect();
        let any = self.random.pick(&folders);
        let node = self.random.pick(&holding).or(any);
        let deletion = node.map(|node| Op::Delete {
            node,
            base: view.open(node),
        });
        deletion.into_iter().collect()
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
        // One that waits for an entry that only its author has, or nobody.
        let good = self.good_devices();
        let is_known = |step: &StepNo| good.iter().any(|device| self.devices[*device].has(*step));
        let is_waiting =
            |step: &StepNo| is_known(step) && !self.with_earlier(&[*step]).iter().all(is_known);
        let waiting: Vec<StepNo> = foreign.iter().copied().filter(is_waiting).collect();
        if let Some(prev) = self.random.pick(&waiting) {
            self.story.entry_mut(step).prev = Some(prev);
            return;
        }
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

    // Backups and failures

    /// The device loses all of these at once, so it only remembers the last one of each branch. This is
    /// the same as if it lost the first one first.
    fn forget(&mut self, device: usize, mut steps: Vec<StepNo>) {
        steps.sort_unstable();
        for step in steps {
            self.record(device, Event::Lost(step));
        }
    }

    /// The device loses some of its entries in a row. Others may still have them.
    fn lose(&mut self, device: usize) {
        if self.is_stolen(device) {
            return;
        }
        let id = self.devices[device].id;
        let removed = self.story.removed();
        let tips = self.see(device).tips;
        let is_of = |step: &StepNo, id| self.story.entry(*step).log.0 == id;
        let own = tips.iter().copied().filter(|tip| is_of(tip, id));
        let own: Vec<StepNo> = own.collect();
        // Nobody else brings these back into the state by itself.
        let in_danger = tips.iter().copied().filter(|tip| {
            let author = self.story.entry(*tip).log.0;
            author != id && (removed.contains(&author) || self.stolen.contains(&author))
        });
        let in_danger: Vec<StepNo> = in_danger.collect();
        let groups = [own, in_danger, tips, self.entries_of(device)];
        let groups: Vec<&[StepNo]> = groups
            .iter()
            .map(|g| &g[..])
            .filter(|g| !g.is_empty())
            .collect();
        let Some(group) = self.random.pick(&groups) else {
            return;
        };
        let mut lost = Vec::new();
        let mut next = self.random.pick(group);
        while let Some(step) = next.filter(|step| self.entries_of(device).contains(step)) {
            lost.push(step);
            next = self.story.entry(step).prev;
            if self.random.once_in(2) {
                break;
            }
        }
        self.forget(device, lost);
        // The device notices at once that its own log has stopped.
        self.devices[device].careless = false;
        self.vouch(device);
    }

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
        if self.random.once_in(5) && self.remove_unseen(device) {
            return;
        }
        if self.random.once_in(25) && self.remove_after_loss(device) {
            return;
        }
        let removed = self.story.removed();
        let good = self.good_devices();
        let unpins: fn(&Op) -> bool = |op| matches!(op, Op::Unpin { .. });
        // Few devices miss an unpinning that others have.
        let mut admins = good.clone();
        admins.retain(|admin| !self.unknown_to(*admin, &good, unpins).is_empty());
        let device = self.random.pick(&admins).unwrap_or(device);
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
        let tips = self.see(device).tips;
        let has_fork = |target: &usize| {
            let logs = tips.iter().map(|tip| self.story.entry(*tip).log);
            let logs: Vec<LogId> = logs
                .filter(|log| log.0 == self.devices[*target].id)
                .collect();
            logs.len() > logs.iter().collect::<BTreeSet<_>>().len()
        };
        let answered = self.answered_among(&targets);
        if !answered.is_empty() && self.random.once_in(3) {
            let target = self.random.pick(&answered).expect("there is one");
            self.remove(device, self.devices[target].id);
            return;
        }
        let forked: Vec<usize> = targets.iter().copied().filter(has_fork).collect();
        // The administrator can miss entries that others have. Whatever these delete or unpin has no
        // effect until the user agrees.
        let behind = |is_wanted: fn(&Op) -> bool| -> Vec<usize> {
            let steps = self.unknown_to(device, &good, is_wanted).into_iter();
            let authors: BTreeSet<DeviceId> =
                steps.map(|step| self.story.entry(step).log.0).collect();
            let mut targets = targets.clone();
            targets.retain(|target| authors.contains(&self.devices[*target].id));
            targets
        };
        let mut unknown = behind(unpins);
        // Unpinning is rarer than a fork.
        let one_in = if unknown.is_empty() { 4 } else { 2 };
        if unknown.is_empty() {
            unknown = behind(|op| matches!(op, Op::Delete { .. }));
        }
        let wants_fork = !forked.is_empty() && !self.random.once_in(one_in);
        if !wants_fork && unknown.is_empty() && self.random.once_in(2) {
            self.close(device);
            return;
        }
        let target = self.random.pick(match (wants_fork, unknown.is_empty()) {
            (true, _) => &forked,
            (false, false) => &unknown,
            _ => &targets,
        });
        let Some(target) = target else {
            return;
        };
        let target = self.devices[target].id;
        self.remove(device, target);
        // Somebody who does not know about the removal yet names such an entry.
        let mut others = good;
        others.retain(|other| self.devices[*other].id != target);
        others.retain(|other| {
            let mut entries = self.readable_entries_of(*other).into_iter();
            entries.any(|step| {
                self.story.entry(step).log.0 == target
                    && !self.devices[device].has(step)
                    && self.ops_of(step).iter().any(unpins)
            })
        });
        if let Some(other) = self.random.pick(&others) {
            self.write(other);
        }
    }

    /// Somebody deletes or unpins something and is removed. The administrator does not know what it
    /// did, but another device has seen it, and its user has to decide. By chance, this is rare.
    fn remove_unseen(&mut self, admin: usize) -> bool {
        let mut others = self.good_devices();
        others.retain(|other| *other != admin);
        others.retain(|other| !self.knows_removal(*other, self.devices[*other].id));
        if others.len() < 2 {
            return false;
        }
        let removed = others.swap_remove(self.random.below(others.len()));
        let other = self.random.pick(&others).expect("one of two is left");
        let id = self.devices[removed].id;
        let mut sight = self.sight(removed);
        let files = sight.view.live(|kind| kind != NodeKind::Dir);
        // Without a pin, there is nothing to unpin.
        if sight.view.pins.is_empty()
            && let Some(node) = self.random.pick(&files)
            && let Some(version) = self.random.pick(&sight.view.open(node))
        {
            let pin = vec![Op::Pin { node, version }];
            let step = self.write_entry(removed, &sight.tips, &sight.vouch, pin);
            self.publish(removed, step);
            sight = self.sight(removed);
        }
        let Sight {
            tips, vouch, view, ..
        } = sight;
        let node = match self.random.once_in(3) {
            true => self.random.pick(&view.live(|kind| kind != NodeKind::Dir)),
            false => None,
        };
        let op = match node {
            Some(node) => Some(Op::Delete {
                node,
                base: view.open(node),
            }),
            None => self.unpin(&view),
        };
        let Some(op) = op else {
            return false;
        };
        let step = self.write_entry(removed, &tips, &vouch, vec![op]);
        self.publish(removed, step);
        self.bring(other, step);
        self.write(other);
        self.remove(admin, id);
        let mut cuts = self.story.numbers().into_iter();
        let cut = cuts.rfind(|step| !self.is_entry(*step));
        self.happen(other, Event::Got(cut.expect("the removal")));
        if self.random.once_in(2) {
            self.review(other);
        }
        true
    }

    /// A device loses the last entries of a branch that it has applied. Their author is removed by
    /// somebody who does not know the last one. So this one only acts again if the device gets it back,
    /// with those before it, and vouches for it. By chance, this is rare.
    fn remove_after_loss(&mut self, admin: usize) -> bool {
        let mut others = self.good_devices();
        others.retain(|other| *other != admin);
        others.retain(|other| !self.knows_removal(*other, self.devices[*other].id));
        if others.len() < 2 {
            return false;
        }
        let removed = others.swap_remove(self.random.below(others.len()));
        let other = self.random.pick(&others).expect("one of two is left");
        let id = self.devices[removed].id;
        let Sight {
            tips, vouch, view, ..
        } = self.sight(removed);
        let ops = self.change(&view);
        let step = self.write_entry(removed, &tips, &vouch, ops);
        self.publish(removed, step);
        self.bring(other, step);
        let prev = self.story.entry(step).prev;
        let prev = prev.filter(|prev| self.devices[other].has(*prev));
        self.forget(other, prev.into_iter().chain([step]).collect());
        self.remove(admin, id);
        let mut cuts = self.story.numbers().into_iter();
        let cut = cuts.rfind(|step| !self.is_entry(*step));
        self.happen(other, Event::Got(cut.expect("the removal")));
        self.bring(admin, step);
        self.happen(other, Event::Got(step));
        true
    }

    /// The entries with such an operation that this device does not have, but one of the others, who
    /// is not the author.
    fn unknown_to(
        &self,
        device: usize,
        others: &[usize],
        is_wanted: fn(&Op) -> bool,
    ) -> Vec<StepNo> {
        let mut steps = self.real_entries();
        steps.retain(|step| {
            let author = self.story.entry(*step).log.0;
            let mut others = others.iter().map(|other| &self.devices[*other]);
            self.ops_of(*step).iter().any(is_wanted)
                && !self.devices[device].has(*step)
                && others.any(|other| other.id != author && other.has(*step))
        });
        steps
    }

    /// The devices that have decided something about lost or ineffective changes, and those that it
    /// was about.
    fn answered_among(&self, devices: &[usize]) -> Vec<usize> {
        let mut answered = devices.to_vec();
        answered.retain(|device| self.answered.contains(&self.devices[*device].id));
        answered
    }

    /// Removes one of these devices, maybe for the second time, now that the user has decided.
    /// Returns `false` if there is none.
    pub(crate) fn remove_after_answer(&mut self, admin: usize) -> bool {
        let good = self.good_devices();
        let others = (0..self.devices.len()).filter(|other| *other != admin);
        let others: Vec<usize> = others
            .filter(|other| good.len() > 1 || !good.contains(other))
            .collect();
        let answered = self.answered_among(&others);
        // The one that has answered is most often still there.
        let mut left = answered.clone();
        left.retain(|device| good.contains(device));
        let prefers_left = !left.is_empty() && self.random.once_in(2);
        let target = self
            .random
            .pick(if prefers_left { &left } else { &answered });
        if let Some(target) = target {
            self.remove(admin, self.devices[target].id);
        }
        target.is_some()
    }

    /// Names what the administrator has applied.
    fn remove(&mut self, device: usize, target: DeviceId) {
        let tips = self.see(device).tips;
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
        let tips = self.see(device).tips;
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
        if self.random.once_in(5) {
            self.cut_as_thief(device);
            return;
        }
        if self.vouch_as_thief(device) {
            return;
        }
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
        let named = self.random.pick(&everything);
        let everything = everything.into_iter().collect();
        let view = View::new(&self.story, &everything, &BTreeSet::new());
        let is_removed = self.story.removed().contains(&id);
        let choice = match is_removed && !view.pins.is_empty() && self.random.once_in(2) {
            true => 1,
            false => self.random.below(8),
        };
        let ops = match choice {
            // Any entry, perhaps with some before it. This hides what is lost until the thief is
            // removed.
            3 if named.is_some() => {
                let count = self.random.pick(&[1, 2, 3, 50]).unwrap_or(1);
                let row = named.map(|last| self.branch(last).take(count));
                let settles: Vec<Op> = row.into_iter().flatten().map(settle).collect();
                let mut ops = match self.random.once_in(2) {
                    true => self.change(&view),
                    false => vec![],
                };
                ops.extend(settles);
                // Another log can reach further than the first one.
                let other = self.random.pick(&others);
                if let Some(other) = other.filter(|step| Some(*step) != named) {
                    ops.push(settle(other));
                }
                ops
            }
            0 | 5 => {
                let node = self.random.pick(&view.live(|_| true));
                let deletion = node.map(|node| Op::Delete {
                    node,
                    base: view.versions(node),
                });
                deletion.into_iter().collect()
            }
            1 | 4 | 6 => self.unpin(&view).into_iter().collect(),
            2 => {
                // Without `deps`, it can come before the `Create` that everybody knows.
                if self.random.below(4) > 0 {
                    deps.clear();
                }
                let folder = self.random.pick(&view.live(|kind| kind == NodeKind::Dir));
                self.create_again(&view, folder)
            }
            _ => {
                let mut ops = self.change(&view);
                // A thief does not create the folder again that it moves.
                if ops.len() == 2 && matches!(ops[1], Op::Move { .. }) {
                    ops.remove(0);
                }
                ops
            }
        };
        let others_stolen = |step: &StepNo| {
            let author = self.story.entry(*step).log.0;
            author != id && self.stolen.contains(&author)
        };
        let of_thieves: Vec<StepNo> = others.iter().copied().filter(others_stolen).collect();
        if self.random.below(4) > 0 {
            deps.extend(of_thieves.last());
        }
        let deps: Vec<StepNo> = deps.into_iter().collect();
        let settled = named.filter(|_| ops.iter().any(|op| matches!(op, Op::Settle { .. })));
        // Nothing behind an entry that cannot be read may vouch.
        let step = if self.random.once_in(3) {
            let content = match self.random.below(8) {
                0 => Content::Locked,
                1 => Content::NewerFormat,
                _ => Content::Damaged,
            };
            self.story.unreadable(log, prev, content)
        } else {
            let step = self.story.write(log, prev, &deps, ops);
            if let Some(named) = settled.filter(|named| !deps.contains(named))
                && self.random.once_in(4)
            {
                let seq = self.seq(named) + 1;
                self.story.misnumber(step, named, seq);
            }
            let clock = self.now + self.devices[device].clock;
            self.story.set_wall_time(step, clock);
            if self.random.once_in(8) {
                self.name_wrongly(step)
            } else {
                step
            }
        };
        let number = self.epoch_of(prev).number;
        if self.random.once_in(6) {
            self.misplace(step);
        } else if number > 1 && self.random.once_in(4) {
            self.story.set_epoch(step, epoch(number - 1));
        } else if self.random.once_in(4) {
            self.story.set_epoch(step, epoch(number + 1));
        }
        let is_readable = matches!(self.story.entry(step).body, Body::Readable { .. });
        if self.random.below(3) > 0 && (is_readable || self.random.once_in(3)) {
            self.hidden.insert(step);
        }
        self.build(step);
        self.happen(device, Event::Got(step));
    }

    /// Vouches for an entry of another thief that is removed already, and gives an honest device
    /// all that is needed. Returns `false` if there is nothing to vouch for. By chance, something
    /// would almost always be missing.
    fn vouch_as_thief(&mut self, device: usize) -> bool {
        let id = self.devices[device].id;
        if self.story.removed().contains(&id) {
            return false;
        }
        let mut honest = self.good_devices();
        honest.retain(|honest| !self.knows_removal(*honest, id));
        let mut found = Vec::new();
        for step in self.real_entries() {
            let author = self.story.entry(step).log.0;
            if author == id || !self.stolen.contains(&author) || !self.has_change(step) {
                continue;
            }
            let needed = self.needed_by(step);
            let can_act = needed
                .iter()
                .all(|step| self.is_readable(*step) && !self.invented.contains(step));
            // The removal that does not cover it.
            let mut cuts = self.story.numbers().into_iter();
            let cut = cuts.find(|cut| match &self.story.step(*cut).action {
                Action::CutDevice { device, at, .. } if *device == author => {
                    let ends = self.story.own_ends(author, at).into_iter();
                    let ends: Vec<StepNo> = ends.map(|(end, _)| end).collect();
                    !self.with_earlier(&ends).contains(&step)
                }
                _ => false,
            });
            if can_act {
                found.extend(cut.map(|cut| (step, cut)));
            }
        }
        let honest = self.random.pick(&honest);
        let Some((honest, (named, cut))) = honest.zip(self.random.pick(&found)) else {
            return false;
        };
        let log = self.new_log(id);
        let step = self.story.write(log, None, &[named], vec![]);
        self.build(step);
        self.happen(device, Event::Got(step));
        self.bring(honest, step);
        self.happen(honest, Event::Got(cut));
        true
    }

    /// The device gets the entry and all that have to act before it, if they are anywhere.
    fn bring(&mut self, device: usize, step: StepNo) {
        for step in self.needed_by(step) {
            if !self.invented.contains(&step) && !self.devices[device].has(step) {
                self.hidden.remove(&step);
                self.happen(device, Event::Got(step));
            }
        }
    }

    /// The entry and all that have to act before it, in the order in which they were written.
    fn needed_by(&self, step: StepNo) -> BTreeSet<StepNo> {
        let mut needed = BTreeSet::new();
        let mut next = vec![step];
        while let Some(step) = next.pop() {
            if !needed.insert(step) {
                continue;
            }
            let entry = self.story.entry(step);
            next.extend(entry.prev);
            if let Body::Readable { deps, .. } = &entry.body {
                next.extend(deps.iter().map(|(dep, _)| *dep));
            }
        }
        needed
    }

    /// A removal that names too much, a hidden branch or nothing.
    fn cut_as_thief(&mut self, device: usize) {
        // Nobody listens to an administrator who was removed.
        if self.story.removed().contains(&self.devices[device].id) {
            return;
        }
        let good = self.good_devices();
        if self.random.once_in(7) {
            self.close_as_thief(device, &good);
            return;
        }
        let targets: Vec<usize> = (0..self.devices.len())
            .filter(|target| self.is_stolen(*target) || good.len() > 2)
            .collect();
        let forked = self.random.pick(&self.forks_of(&targets));
        if let Some((target, ends)) = forked.filter(|_| self.random.once_in(2)) {
            let cut = self.story.cut_device(self.devices[target].id, &ends);
            self.publish_cut(device, cut);
            return;
        }
        // Their deletions stay in force if the end of the log never comes.
        let mut deleting = good.clone();
        deleting.retain(|target| good.len() > 1 && !self.deletions_of(*target).is_empty());
        // One good device is enough for that.
        let is_far = !deleting.is_empty() && self.random.below(8) > 0;
        let target = self.random.pick(if is_far { &deleting } else { &targets });
        let Some(target) = target else {
            return;
        };
        let deletions = self.deletions_of(target);
        let target = self.devices[target].id;
        let of_target = |step: &StepNo| self.story.entry(*step).log.0 == target;
        let known: Vec<StepNo> = self.real_entries().into_iter().filter(of_target).collect();
        let hidden: Vec<StepNo> = known
            .iter()
            .copied()
            .filter(|step| self.hidden.contains(step))
            .collect();
        let mut wrong_number = None;
        let choice = if is_far { 3 } else { self.random.below(4) };
        let end = match choice {
            0 => None,
            1 if !hidden.is_empty() => self.random.pick(&hidden),
            2 => {
                let end = self.random.pick(&known);
                let seq = end.map(|end| self.seq(end) + 1 + self.random.below(3) as u64);
                wrong_number = seq;
                end
            }
            _ => self
                .random
                .pick(if is_far { &deletions } else { &known })
                .map(|step| {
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
        // Somebody has seen such a deletion and goes on.
        let mut others = good;
        others.retain(|other| self.devices[*other].id != target);
        let deletion = self.random.pick(&deletions).filter(|_| is_far);
        if let Some((other, deletion)) = self.random.pick(&others).zip(deletion) {
            self.bring(other, deletion);
            self.write(other);
        }
    }

    /// Ends the log of an honest device, although nothing is wrong with it.
    fn close_as_thief(&mut self, device: usize, good: &[usize]) {
        let mut entries = self.real_entries();
        entries.retain(|step| {
            let author = self.story.entry(*step).log.0;
            good.iter().any(|good| self.devices[*good].id == author)
        });
        let Some(last) = self.random.pick(&entries) else {
            return;
        };
        let end = match self.random.once_in(4) {
            true => None,
            false => self.story.entry(last).prev,
        };
        let log = self.story.entry(last).log;
        // It can be in a wrong place.
        let end = end.filter(|end| self.story.entry(*end).log == log);
        let cut = self.story.cut_log(log, end);
        self.publish_cut(device, cut);
    }

    /// Two entries of one log that come after the same one, for every fork of these devices.
    fn forks_of(&self, devices: &[usize]) -> Vec<(usize, [StepNo; 2])> {
        let entries = self.real_entries();
        let mut forks = Vec::new();
        for (i, one) in entries.iter().enumerate() {
            let entry = self.story.entry(*one);
            let author = |device: &usize| self.devices[*device].id == entry.log.0;
            let Some(device) = devices.iter().copied().find(author) else {
                continue;
            };
            for other in &entries[..i] {
                let old = self.story.entry(*other);
                if old.log == entry.log && old.prev == entry.prev {
                    forks.push((device, [*other, *one]));
                }
            }
        }
        forks
    }

    /// The entries of a device that delete something.
    fn deletions_of(&self, device: usize) -> Vec<StepNo> {
        let id = self.devices[device].id;
        let mut entries = self.real_entries();
        entries.retain(|step| {
            let entry = self.story.entry(*step);
            let is_deletion = |op: &Op| matches!(op, Op::Delete { .. });
            entry.log.0 == id
                && matches!(&entry.body, Body::Readable { ops, .. } if ops.iter().any(is_deletion))
        });
        entries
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

/// The steps of [`Seen`].
struct Steps {
    tips: Vec<StepNo>,
    vouch: Vec<StepNo>,
    lost: Vec<StepNo>,
}

/// What an honest device knows when it writes.
struct Sight {
    tips: Vec<StepNo>,
    vouch: Vec<StepNo>,
    acting: BTreeSet<StepNo>,
    powerless: BTreeSet<StepNo>,
    view: View,
    lost: Lost,
}

/// What a user can choose from. It is only a guess: the order of operations and most of the
/// rules are left out. A wrong guess makes an unusual history, not a wrong one.
struct View {
    nodes: BTreeMap<NodeId, NodeGuess>,
    /// Each pin with the version that it keeps, also if somebody has unpinned it.
    pins: BTreeMap<(StepNo, u16), (NodeId, VersionId)>,
    unpinned: BTreeSet<(NodeId, (StepNo, u16))>,
    /// Everything that is named in `base`, whether it is known or not.
    closed: BTreeSet<(NodeId, (StepNo, u16))>,
}

#[derive(Default)]
struct NodeGuess {
    /// The place of the first `Create`.
    created: Option<(NodeId, String)>,
    /// The place of the last `Move`.
    moved: Option<(NodeId, String)>,
    /// Whether nobody has replaced or deleted the version yet.
    versions: BTreeMap<(StepNo, u16), bool>,
}

impl View {
    /// The `powerless` ones of the entries cannot delete or unpin anything.
    fn new(story: &Story, entries: &BTreeSet<StepNo>, powerless: &BTreeSet<StepNo>) -> Self {
        let mut view = Self {
            nodes: BTreeMap::new(),
            pins: BTreeMap::new(),
            unpinned: BTreeSet::new(),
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
            Op::Create { node, parent, name } => {
                let guess = self.nodes.entry(*node).or_default();
                guess.created.get_or_insert_with(|| (*parent, name.clone()));
                if node.kind() == Some(NodeKind::Dir) {
                    guess.versions.insert(id, true);
                }
            }
            Op::Move { node, parent, name } => {
                self.nodes.entry(*node).or_default().moved = Some((*parent, name.clone()));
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
            Op::Pin { node, version } => {
                let version = find(version).map_or(*version, version_of);
                self.pins.insert(id, (*node, version));
            }
            Op::Unpin { node, pins } => {
                let pins = pins.iter().filter_map(find);
                self.unpinned.extend(pins.map(|pin| (*node, pin)));
            }
            Op::PackAdded { .. }
            | Op::PackRetired { .. }
            | Op::Ack { .. }
            | Op::Settle { .. }
            | Op::Restate { .. } => {}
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

    /// The folders without a version that are still shown, because something is in them.
    fn kept_folders(&self) -> Vec<NodeId> {
        let nodes = self.nodes.iter();
        let folders = nodes.filter(|(node, guess)| {
            node.kind() == Some(NodeKind::Dir)
                && guess.created.is_some()
                && !guess.versions.values().any(|open| *open)
        });
        let live = self.live(|_| true);
        folders
            .map(|(node, _)| *node)
            .filter(|folder| self.inside(*folder).iter().any(|node| live.contains(node)))
            .collect()
    }

    /// Somebody who moves such a folder creates it again. Otherwise it would go away when nothing
    /// is left in it.
    fn with_create(&self, op: Op) -> Vec<Op> {
        match op {
            Op::Move { node, parent, name } if self.kept_folders().contains(&node) => {
                let create = Op::Create {
                    node,
                    parent,
                    name: name.clone(),
                };
                vec![create, Op::Move { node, parent, name }]
            }
            _ => vec![op],
        }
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
        self.place(node).map(|(parent, _)| *parent)
    }

    fn place(&self, node: NodeId) -> Option<&(NodeId, String)> {
        let guess = self.nodes.get(&node)?;
        guess.moved.as_ref().or(guess.created.as_ref())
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

    /// The pins in force.
    fn pins_of(&self, node: NodeId) -> Vec<VersionId> {
        let mut pins = self.all_pins_of(node);
        pins.retain(|pin| !self.unpins(node, pin));
        pins
    }

    fn all_pins_of(&self, node: NodeId) -> Vec<VersionId> {
        let pins = self.pins.iter().filter(|(_, (other, _))| *other == node);
        pins.map(|(id, _)| version_of(*id)).collect()
    }

    /// The nodes that somebody has pinned or unpinned.
    fn pinned_nodes(&self) -> BTreeSet<NodeId> {
        let pinned = self.pins.values().map(|(node, _)| *node);
        let unpinned = self.unpinned.iter().map(|(node, _)| *node);
        pinned.chain(unpinned).collect()
    }

    /// The version that a pin keeps.
    fn pinned_by(&self, pin: &VersionId) -> Option<VersionId> {
        self.pins.get(&id_of(pin)?).map(|(_, version)| *version)
    }

    fn unpins(&self, node: NodeId, pin: &VersionId) -> bool {
        id_of(pin).is_some_and(|pin| self.unpinned.contains(&(node, pin)))
    }

    fn is_created(&self, node: NodeId) -> bool {
        let guess = self.nodes.get(&node);
        guess.is_some_and(|guess| guess.created.is_some())
    }

    /// Whether the version is named in `base` for this node.
    fn closes(&self, node: NodeId, version: &VersionId) -> bool {
        id_of(version).is_some_and(|id| self.closed.contains(&(node, id)))
    }
}

fn id_of(version: &VersionId) -> Option<(StepNo, u16)> {
    match *version {
        VersionId::OtherEntry { hash, op } => step_of(hash).map(|step| (step, op)),
        VersionId::SameEntry { .. } => None,
    }
}

fn version_of((step, op): (StepNo, u16)) -> VersionId {
    version(step, op)
}
