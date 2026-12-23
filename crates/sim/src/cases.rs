//! Which rare situations a history has.
//!
//! This is found from the history alone, not told by the code that makes it. So it also shows if
//! something stopped being made.

use std::collections::{BTreeMap, BTreeSet};

use model::input::{Content, Cut, End, Entry, Input, LogId};
use wire::{DeviceId, Hash32, LogHead, Manifest, NodeId, NodeKind, Op, VersionId};

use crate::deliver::{Arrival, arrive, everything_received, held, received, steps};
use crate::generate::{Event, Look, Run};
use crate::story::StepNo;

macro_rules! cases {
    ($($(#[$text:meta])* $name:ident,)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Case {
            $($(#[$text])* $name,)*
        }

        impl Case {
            pub const ALL: &[Self] = &[$(Self::$name,)*];
        }
    };
}

cases! {
    // What users do. Stolen devices do not count here.
    CreateFile,
    CreateFolder,
    CreateLink,
    Edit,
    /// A new version has the same content as the one that it replaces.
    EqualContents,
    /// All versions in `base` were already replaced, and the author knew it.
    EditOldCopy,
    Rename,
    MoveIntoFolder,
    DeleteFile,
    /// A folder together with something in it.
    DeleteFolder,
    /// A folder is created in one that another device deletes at the same time.
    NewFolderInDeleted,
    Pin,
    Unpin,
    /// One operation unpins at least two pins.
    UnpinSeveral,
    Ack,
    /// An author writes the contents of an own entry again that does not act, and names them.
    WrittenAgain,
    /// The same for an entry of a removed device.
    BroughtBack,
    /// A deletion of a removed device is repeated by somebody who knows about the removal.
    DeletionConfirmed,
    UnpinConfirmed,

    // What the network and the clocks do.
    ArrivesTwice,
    /// An entry comes before the one that it follows.
    ArrivesBeforePrevious,
    /// An entry comes at least 3 events before one that it names.
    ArrivesLongBeforeDependency,
    /// A device gets something else before the next entry of a log, which was ready by then.
    BrokenOff,
    /// A deletion comes first, then a version of the same node that it did not know.
    DeletionBeforeContent,
    /// Two devices write without having seen each other's entry.
    Concurrent,
    /// The key of an entry comes later than the entry.
    OpenedLater,
    /// An entry closes a version that comes later than itself.
    BaseArrivesLater,
    /// The clocks of two authors are more than 10 years apart.
    WrongClock,

    // Several entries together make a strange tree. The order is the one that all entries would
    // have without cuts.
    /// A move is skipped because the folder would lie in itself.
    MoveInCircle,
    /// The smallest `Create` of a node would put it into itself.
    CreateInCircle,
    /// Two authors create one node in different places without knowing of each other.
    ConcurrentCreates,
    /// The smallest `Create` comes after one that puts the node somewhere else.
    SmallestCreateLater,
    /// The folder of a node is created by an entry that comes later.
    ParentLater,

    // Backups and lost entries.
    RestoredWithNewLog,
    /// The device goes on in its old log and makes a second branch.
    RestoredWithFork,
    SeveralRestored,
    Fork,
    /// An entry that only its author ever had. The author stays in the group.
    NeverSent,
    /// The same, but the author was removed.
    LostWithAuthor,

    // Cuts.
    Removal,
    Closing,
    SeveralRemovals,
    /// One log is cut in two different places.
    SeveralCuts,
    RemovalOfTwoBranches,
    /// The last thing that a device gets is an entry that one of its cuts names.
    EndArrivesLast,
    /// An entry behind the end of a closed log comes after the cut.
    LateInClosedLog,
    /// The removed device was not stolen.
    HonestRemoved,
    /// It also gets the removal.
    LearnsOfRemoval,
    DeleteByRemoved,
    UnpinByRemoved,

    // Mistakes of authors who are not thieves.
    ForeignBase,
    /// `base` or a pin names an operation that is not a version.
    BaseOfOtherKind,
    /// The same with an operation that the named entry does not have.
    BaseOfNothing,
    UnknownParent,
    SecondCreate,
    WrongHash,
    WrongNumber,
    Misplaced,
    NeverOpened,
    /// Signed by its author, but the format does not allow the contents.
    Damaged,
    NewerFormat,
    /// A readable entry behind an unreadable one.
    BehindUnreadable,

    // Stolen devices.
    Stolen,
    TwoStolen,
    WritesAfterRemoval,
    /// An honest device gets an entry of a stolen one when it already knows about the removal.
    HandedOutLate,
    ForkByThief,
    /// An entry names one that no honest device has yet.
    NamesHidden,
    /// The same, and the other entry belongs to another stolen device.
    NamesHiddenOfOther,
    /// An entry behind one that cannot be read names an entry of another device.
    NamesBehindUnreadable,
    /// `base` names a version whose entry is not named in `deps`.
    ClosesUnnamed,
    DeleteByThief,
    /// A removal by a thief names an entry that does not exist.
    RemovalTooFar,
    /// It names the hash of a real entry with a larger number.
    EndWithWrongNumber,
    RemovalOfHiddenBranch,
    RemovalOfEverything,
}

/// Vouching is up to the rules, so these are not in [`Case::ALL`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Vouching {
    /// A device names an entry because it has to vouch for it.
    Vouched,
    /// The device is restored from a backup before anybody else gets what it has written.
    LostInCrash,
    /// The same device vouches for the same entry again.
    Again,
    /// A device that has vouched is removed too.
    VoucherRemoved,
}

impl Vouching {
    pub const ALL: [Self; 4] = [
        Self::Vouched,
        Self::LostInCrash,
        Self::Again,
        Self::VoucherRemoved,
    ];
}

pub fn cases(run: &Run) -> BTreeSet<Case> {
    Replay::new(run).find()
}

/// `look` has to be the one that made the history.
pub fn vouching(run: &Run, look: Look<'_>) -> BTreeSet<Vouching> {
    let mut found = BTreeSet::new();
    let inputs = run.story.numbered();
    let removed = run.story.removed();
    for device in run.devices().difference(&run.stolen) {
        let events = run.events_of(*device);
        let mut vouched = BTreeSet::new();
        for (at, event) in events.iter().enumerate() {
            let Event::Got(step) = event else {
                continue;
            };
            let Input::Entry(entry) = &inputs[step] else {
                continue;
            };
            let is_new = !events[..at].contains(event);
            let deps = deps(entry);
            if entry.at.device != *device || !is_new || deps.is_empty() {
                continue;
            }
            let seen = look(&received(&inputs, &events[..at]), *device);
            for dep in deps.iter().filter(|dep| seen.vouch.contains(dep)) {
                found.insert(Vouching::Vouched);
                if !vouched.insert(*dep) {
                    found.insert(Vouching::Again);
                }
                if removed.contains(device) {
                    found.insert(Vouching::VoucherRemoved);
                }
                if matches!(events.get(at + 1), Some(Event::Restored(count)) if *count <= at) {
                    found.insert(Vouching::LostInCrash);
                }
            }
        }
    }
    found
}

fn is_readable(entry: &Entry) -> bool {
    matches!(entry.content, Content::Opened(_))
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

struct Replay<'a> {
    run: &'a Run,
    inputs: BTreeMap<StepNo, Input>,
    by_hash: BTreeMap<Hash32, StepNo>,
    /// What the author of each entry had seen: the entries that it named, those before them, and
    /// its own earlier ones.
    seen: BTreeMap<StepNo, BTreeSet<StepNo>>,
    /// Who had each step first. An entry without an author does not exist, it is only named.
    authors: BTreeMap<StepNo, DeviceId>,
    removed: BTreeSet<DeviceId>,
    cases: BTreeSet<Case>,
}

impl<'a> Replay<'a> {
    fn new(run: &'a Run) -> Self {
        let mut authors = BTreeMap::new();
        for (device, event) in &run.events {
            if let Event::Got(step) = event {
                authors.entry(*step).or_insert(*device);
            }
        }
        let inputs = run.story.numbered();
        let entries = inputs.iter().filter_map(|(step, input)| match input {
            Input::Entry(entry) => Some((entry.hash, *step)),
            Input::Cut(_) => None,
        });
        let mut replay = Self {
            run,
            by_hash: entries.collect(),
            inputs,
            seen: BTreeMap::new(),
            authors,
            removed: run.story.removed(),
            cases: BTreeSet::new(),
        };
        let entries: Vec<StepNo> = replay.by_hash.values().copied().collect();
        replay.seen = entries
            .into_iter()
            .map(|step| (step, replay.seen(step)))
            .collect();
        replay
    }

    fn find(mut self) -> BTreeSet<Case> {
        self.look_at_steps();
        self.look_at_events();
        self.look_at_tree();
        self.cases
    }

    fn entry(&self, step: StepNo) -> Option<&Entry> {
        match self.inputs.get(&step) {
            Some(Input::Entry(entry)) => Some(entry),
            _ => None,
        }
    }

    fn ops(&self, step: StepNo) -> &[Op] {
        self.entry(step).map_or(&[], ops)
    }

    fn deps(&self, step: StepNo) -> &[LogHead] {
        self.entry(step).map_or(&[], deps)
    }

    fn find_entry(&self, hash: Hash32) -> Option<StepNo> {
        self.by_hash.get(&hash).copied()
    }

    fn add_if(&mut self, case: Case, is_there: bool) {
        if is_there {
            self.cases.insert(case);
        }
    }

    // What the steps say by themselves

    fn look_at_steps(&mut self) {
        let steps: Vec<StepNo> = self.authors.keys().copied().collect();
        let mut created: BTreeSet<NodeId> = BTreeSet::new();
        let mut clocks = Vec::new();
        let mut heads: BTreeMap<_, StepNo> = BTreeMap::new();
        for step in &steps {
            let Some(entry) = self.entry(*step).cloned() else {
                self.look_at_cut(*step);
                continue;
            };
            let author = entry.at.device;
            let is_stolen = self.run.stolen.contains(&author);
            let is_removed = self.removed.contains(&author);
            if heads.insert(entry.at, *step).is_some() {
                self.cases.insert(Case::Fork);
            }
            for op in self.ops(*step).to_vec() {
                if !is_stolen {
                    self.look_at_op(&op, &created);
                }
                if let Op::Create { node, .. } = op {
                    created.insert(node);
                }
                let deletes = matches!(op, Op::Delete { .. });
                self.add_if(Case::DeleteByRemoved, is_removed && deletes);
                self.add_if(
                    Case::UnpinByRemoved,
                    is_removed && matches!(op, Op::Unpin { .. }),
                );
            }
            let deletions = self.ops(*step).iter().filter_map(|op| match op {
                Op::Delete { node, .. } => Some(node.kind() == Some(NodeKind::Dir)),
                _ => None,
            });
            let deletions: Vec<bool> = deletions.collect();
            self.add_if(
                Case::DeleteFolder,
                !is_stolen && deletions.len() > 1 && deletions.contains(&true),
            );
            for dep in self.deps(*step).to_vec() {
                let named = self.find_entry(dep.hash);
                let is_real = named.is_some_and(|named| self.authors.contains_key(&named));
                let fits = named
                    .and_then(|named| self.entry(named))
                    .is_some_and(|named| named.head() == dep);
                self.add_if(Case::WrongHash, !is_real);
                self.add_if(Case::WrongNumber, is_real && !fits);
            }
            match &entry.content {
                Content::Opened(body) => clocks.push((author, body.wall_time_ms)),
                Content::Locked => self.add_if(Case::NeverOpened, !is_stolen),
                Content::Damaged => self.add_if(Case::Damaged, !is_stolen),
                Content::NewerFormat => self.add_if(Case::NewerFormat, !is_stolen),
            }
            self.look_at_place(&entry);
            let is_kept_back = self.run.story.step(*step).lost;
            self.add_if(
                Case::NeverSent,
                is_kept_back && !is_removed && self.holders(*step) == 1,
            );
            self.add_if(
                Case::LostWithAuthor,
                is_kept_back && is_removed && !is_stolen,
            );
        }
        const YEARS: i64 = 10 * 365 * 24 * 60 * 60 * 1000;
        let is_wrong = clocks.iter().any(|(a, time)| {
            clocks
                .iter()
                .any(|(b, other)| a != b && time - other > YEARS)
        });
        self.add_if(Case::WrongClock, is_wrong);
        self.add_if(Case::Stolen, !self.run.stolen.is_empty());
        self.add_if(Case::TwoStolen, self.run.stolen.len() > 1);
        self.add_if(
            Case::HonestRemoved,
            !self.removed.is_subset(&self.run.stolen),
        );
        self.look_at_cuts_together(&steps);
    }

    fn holders(&self, step: StepNo) -> usize {
        let events = self.run.events.iter();
        let devices: BTreeSet<DeviceId> = events
            .filter(|(_, event)| *event == Event::Got(step))
            .map(|(device, _)| *device)
            .collect();
        devices.len()
    }

    /// `created` has the nodes that earlier operations create.
    fn look_at_op(&mut self, op: &Op, created: &BTreeSet<NodeId>) {
        match op {
            Op::Create { node, parent, .. } => {
                self.add_if(Case::SecondCreate, created.contains(node));
                let is_known = *parent == NodeId::ROOT || created.contains(parent);
                self.add_if(Case::UnknownParent, !is_known);
                self.add_if(Case::CreateFile, node.kind() == Some(NodeKind::File));
                self.add_if(Case::CreateFolder, node.kind() == Some(NodeKind::Dir));
            }
            Op::Put { node, base, .. } => {
                self.add_if(Case::Edit, !base.is_empty());
                let is_link = node.kind() == Some(NodeKind::Symlink);
                self.add_if(Case::CreateLink, is_link && base.is_empty());
            }
            Op::Delete { node, .. } => {
                self.add_if(Case::DeleteFile, node.kind() == Some(NodeKind::File));
            }
            Op::Pin { .. } => self.add_if(Case::Pin, true),
            Op::Unpin { pins, .. } => {
                self.add_if(Case::Unpin, true);
                self.add_if(Case::UnpinSeveral, pins.len() > 1);
            }
            Op::Ack { .. } => self.add_if(Case::Ack, true),
            Op::Move { .. } | Op::PackAdded { .. } | Op::PackRetired { .. } | Op::Settle { .. } => {
            }
        }
    }

    fn look_at_place(&mut self, entry: &Entry) {
        let prev = self.find_entry(entry.prev_hash);
        let prev = prev.and_then(|prev| self.entry(prev));
        let is_right = match prev {
            None => entry.at.seq == 1,
            Some(prev) => {
                prev.at.log() == entry.at.log()
                    && prev.at.seq + 1 == entry.at.seq
                    && prev.epoch <= entry.epoch
            }
        };
        let is_behind = is_readable(entry) && prev.is_some_and(|prev| !is_readable(prev));
        self.add_if(Case::Misplaced, !is_right);
        self.add_if(Case::BehindUnreadable, is_behind);
    }

    fn look_at_cut(&mut self, step: StepNo) {
        let by_thief = self.run.stolen.contains(&self.authors[&step]);
        match self.inputs[&step].clone() {
            Input::Cut(Cut::Device { logs, .. }) => {
                self.cases.insert(Case::Removal);
                self.add_if(
                    Case::RemovalOfTwoBranches,
                    logs.values().any(|ends| ends.len() > 1),
                );
                if by_thief {
                    let ends = logs.values().flatten();
                    let ends: Vec<Option<StepNo>> =
                        ends.map(|end| self.find_entry(end.hash)).collect();
                    let is_real = |end: &Option<StepNo>| {
                        end.is_some_and(|end| self.authors.contains_key(&end))
                    };
                    let is_too_far = !ends.iter().all(is_real);
                    self.add_if(Case::RemovalTooFar, is_too_far);
                    let mut ends = logs.values().flatten();
                    let has_wrong_number = ends.any(|end| {
                        let named = self.find_entry(end.hash).and_then(|end| self.entry(end));
                        named.is_some_and(|named| named.at.seq < end.seq)
                    });
                    self.add_if(Case::EndWithWrongNumber, has_wrong_number);
                    self.add_if(Case::RemovalOfEverything, logs.is_empty());
                }
            }
            _ => self.add_if(Case::Closing, true),
        }
    }

    fn look_at_cuts_together(&mut self, steps: &[StepNo]) {
        let mut devices = BTreeSet::new();
        let mut ends: BTreeMap<LogId, BTreeSet<_>> = BTreeMap::new();
        for step in steps {
            match &self.inputs[step] {
                Input::Entry(_) => {}
                Input::Cut(Cut::Log { log, end }) => {
                    ends.entry(*log)
                        .or_default()
                        .insert(end.iter().copied().collect());
                }
                Input::Cut(Cut::Device { device, logs }) => {
                    if !devices.insert(*device) {
                        self.cases.insert(Case::SeveralRemovals);
                    }
                    for (incarnation, named) in logs {
                        let named: BTreeSet<_> = named.clone();
                        ends.entry((*device, *incarnation))
                            .or_default()
                            .insert(named);
                    }
                }
            }
        }
        self.add_if(Case::SeveralCuts, ends.values().any(|ends| ends.len() > 1));
    }

    // What happens on the devices

    fn look_at_events(&mut self) {
        let mut saves: BTreeMap<DeviceId, Vec<Vec<Arrival>>> = BTreeMap::new();
        // Everything that an honest device has had.
        let mut public: BTreeSet<StepNo> = BTreeSet::new();
        let mut written: BTreeSet<StepNo> = BTreeSet::new();
        let mut removals: BTreeSet<DeviceId> = BTreeSet::new();
        let mut restored: BTreeSet<DeviceId> = BTreeSet::new();
        // The steps that each device had before it was restored.
        let mut forgotten: BTreeMap<DeviceId, Vec<StepNo>> = BTreeMap::new();
        for (at, (device, event)) in self.run.events.clone().into_iter().enumerate() {
            let saves = saves.entry(device).or_insert_with(|| vec![vec![]]);
            let mut arrived = saves[saves.len() - 1].clone();
            let held = steps(&arrived);
            match event {
                Event::Restored(count) => {
                    restored.insert(device);
                    forgotten.insert(device, held);
                    arrived = saves[count].clone();
                }
                Event::Got(step) if written.insert(step) => {
                    if self.run.stolen.contains(&device) {
                        self.look_at_theft(step, &public, &removals);
                    } else {
                        self.look_at_author(step, &held);
                    }
                    if let Some(before) = forgotten.get(&device) {
                        self.look_at_restored(step, before, &held);
                    }
                }
                Event::Got(step) if held.contains(&step) => {
                    let is_open = Arrival {
                        step,
                        is_locked: false,
                    };
                    let case = match arrived.contains(&is_open) {
                        true => Case::ArrivesTwice,
                        false => Case::OpenedLater,
                    };
                    self.cases.insert(case);
                }
                Event::Got(step) | Event::Locked(step) => {
                    self.look_at_arrival(device, step, &held, at, &written);
                }
            }
            arrive(&mut arrived, event);
            if let Event::Got(step) = event {
                let is_honest = !self.run.stolen.contains(&device);
                let learns = is_honest && self.knows_removal(&[step], device);
                self.add_if(Case::LearnsOfRemoval, learns);
                if !self.run.stolen.contains(&device) {
                    public.insert(step);
                }
                if let Input::Cut(Cut::Device { device, .. }) = &self.inputs[&step] {
                    removals.insert(*device);
                }
            }
            saves.push(arrived);
        }
        self.add_if(Case::SeveralRestored, restored.len() > 1);
        for device in &self.run.devices() - &self.removed {
            let held = held(&self.run.events_of(device));
            let Some((last, before)) = held.split_last() else {
                continue;
            };
            let is_end = self.entry(*last).is_some_and(|last| {
                let cuts = before.iter().map(|step| &self.inputs[step]);
                cuts.flat_map(ends).any(|end| end.hash == last.hash)
            });
            self.add_if(Case::EndArrivesLast, is_end);
        }
    }

    fn knows_removal(&self, held: &[StepNo], device: DeviceId) -> bool {
        held.iter().any(|step| {
            matches!(&self.inputs[step],
                Input::Cut(Cut::Device { device: removed, .. }) if *removed == device)
        })
    }

    /// The first entry after a backup was restored.
    fn look_at_restored(&mut self, step: StepNo, before: &[StepNo], held: &[StepNo]) {
        let Some(entry) = self.entry(step) else {
            return;
        };
        let (log, seq) = (entry.at.log(), entry.at.seq);
        let is_second = before.iter().any(|old| {
            self.entry(*old).is_some_and(|old| old.at == entry.at) && !held.contains(old)
        });
        let had_a_log = held.iter().any(|old| {
            self.entry(*old)
                .is_some_and(|old| old.at.device == log.0 && old.at.log() != log)
        });
        self.add_if(Case::RestoredWithFork, is_second);
        self.add_if(Case::RestoredWithNewLog, seq == 1 && had_a_log);
    }

    fn look_at_author(&mut self, step: StepNo, held: &[StepNo]) {
        let seen = self.seen.get(&step).cloned().unwrap_or_default();
        // What the author had seen being replaced, and the folder of each node.
        let mut replaced: BTreeSet<(NodeId, VersionId)> = BTreeSet::new();
        let mut parents: BTreeMap<NodeId, NodeId> = BTreeMap::new();
        let mut contents: BTreeMap<VersionId, (NodeId, Option<Manifest>)> = BTreeMap::new();
        for old in self.inputs.keys().copied().filter(|old| *old < step) {
            let Some(hash) = self.entry(old).map(|entry| entry.hash) else {
                continue;
            };
            let is_seen = seen.contains(&old);
            for (i, op) in self.ops(old).iter().enumerate() {
                let id = VersionId::OtherEntry { hash, op: i as u16 };
                match op {
                    Op::Put { node, manifest, .. } => {
                        contents.insert(id, (*node, Some(manifest.clone())));
                    }
                    Op::Create { node, parent, .. } => {
                        if node.kind() == Some(NodeKind::Dir) {
                            contents.insert(id, (*node, None));
                        }
                        if is_seen {
                            parents.entry(*node).or_insert(*parent);
                        }
                    }
                    Op::Move { node, parent, .. } if is_seen => {
                        parents.insert(*node, *parent);
                    }
                    _ => {}
                }
                if let Op::Put { node, base, .. } | Op::Delete { node, base } = op
                    && is_seen
                {
                    replaced.extend(base.iter().map(|version| match *version {
                        VersionId::SameEntry { op } => (*node, VersionId::OtherEntry { hash, op }),
                        VersionId::OtherEntry { .. } => (*node, *version),
                    }));
                }
            }
        }
        self.look_at_repeated(step, &seen, held);
        for op in self.ops(step).to_vec() {
            if let Op::Pin { version, .. } = &op {
                self.look_at_named(step, version);
            }
            let (node, base, content) = match op {
                Op::Put {
                    node,
                    base,
                    manifest,
                    ..
                } => (node, base, Some(manifest)),
                Op::Delete { node, base } => (node, base, None),
                Op::Move { node, parent, .. } => {
                    let is_moved = parents.get(&node) != Some(&parent);
                    self.add_if(Case::Rename, !is_moved);
                    self.add_if(Case::MoveIntoFolder, is_moved && parent != NodeId::ROOT);
                    continue;
                }
                _ => continue,
            };
            let is_old =
                !base.is_empty() && base.iter().all(|old| replaced.contains(&(node, *old)));
            self.add_if(Case::EditOldCopy, content.is_some() && is_old);
            for version in base {
                self.look_at_named(step, &version);
                let old = contents.get(&version);
                self.add_if(
                    Case::ForeignBase,
                    old.is_some_and(|(other, _)| *other != node),
                );
                self.add_if(
                    Case::EqualContents,
                    content.is_some() && old.is_some_and(|(_, old)| *old == content),
                );
            }
        }
    }

    fn look_at_arrival(
        &mut self,
        device: DeviceId,
        step: StepNo,
        held: &[StepNo],
        at: usize,
        written: &BTreeSet<StepNo>,
    ) {
        let has = |hash| {
            self.find_entry(hash)
                .is_some_and(|step| held.contains(&step))
        };
        let mut found = Vec::new();
        let later: Vec<StepNo> = self.run.events[at + 1..]
            .iter()
            .filter(|(other, _)| *other == device)
            .map_while(|(_, event)| match event {
                Event::Got(step) | Event::Locked(step) => Some(*step),
                Event::Restored(_) => None,
            })
            .collect();
        let comes_later = |hash| {
            let step = self.find_entry(hash);
            !has(hash) && step.is_some_and(|step| later.contains(&step))
        };
        match &self.inputs[&step] {
            Input::Cut(_) => {}
            Input::Entry(entry) => {
                let follows_unknown = entry.at.seq > 1 && !has(entry.prev_hash);
                found.push((Case::ArrivesBeforePrevious, follows_unknown));
                let mut deps = self.deps(step).iter().filter(|dep| !has(dep.hash));
                let is_long = deps.any(|dep| {
                    let named = self.find_entry(dep.hash);
                    let place = later.iter().position(|later| Some(*later) == named);
                    place.is_some_and(|place| place >= 3)
                });
                found.push((Case::ArrivesLongBeforeDependency, is_long));
                let mut closed = ops(entry).iter().flat_map(base);
                let is_early = closed.any(|version| match version {
                    VersionId::OtherEntry { hash, .. } => comes_later(*hash),
                    VersionId::SameEntry { .. } => false,
                });
                found.push((Case::BaseArrivesLater, is_early));
                let next = written.iter().copied().find(|next| {
                    self.entry(*next)
                        .is_some_and(|next| next.prev_hash == entry.hash)
                });
                let breaks_off = next.is_some_and(|next| {
                    !held.contains(&next) && later.first().is_some_and(|first| *first != next)
                });
                found.push((Case::BrokenOff, breaks_off));
                let is_late = held.iter().any(|cut| {
                    matches!(&self.inputs[cut], Input::Cut(Cut::Log { log, end })
                        if *log == entry.at.log()
                            && end.map_or(0, |end| end.seq) < entry.at.seq)
                });
                found.push((Case::LateInClosedLog, is_late));
                found.push((
                    Case::HandedOutLate,
                    self.run.stolen.contains(&entry.at.device)
                        && !self.run.stolen.contains(&device)
                        && self.knows_removal(held, entry.at.device),
                ));
                found.extend(self.missed(step, held));
            }
        }
        for (case, is_there) in found {
            self.add_if(case, is_there);
        }
    }

    /// What an arriving entry and those that are here did not know of each other.
    fn missed(&self, step: StepNo, held: &[StepNo]) -> Vec<(Case, bool)> {
        let mut found = Vec::new();
        let seen = &self.seen[&step];
        for old in held.iter().filter(|old| self.entry(**old).is_some()) {
            if seen.contains(old) || self.seen[old].contains(&step) {
                continue;
            }
            found.push((Case::Concurrent, true));
            let deleted = |step: StepNo| {
                let ops = self.ops(step).iter();
                ops.filter_map(|op| match op {
                    Op::Delete { node, .. } => Some(*node),
                    _ => None,
                })
                .collect::<BTreeSet<NodeId>>()
            };
            let before = deleted(*old);
            let has_content = self.ops(step).iter().any(|op| match op {
                Op::Put { node, .. } => before.contains(node),
                _ => false,
            });
            found.push((Case::DeletionBeforeContent, has_content));
            for (new, deleter) in [(step, *old), (*old, step)] {
                let gone = deleted(deleter);
                let is_new_in_gone = self.ops(new).iter().any(|op| match op {
                    Op::Create { node, parent, .. } => {
                        node.kind() == Some(NodeKind::Dir) && gone.contains(parent)
                    }
                    _ => false,
                });
                found.push((Case::NewFolderInDeleted, is_new_in_gone));
            }
        }
        found
    }

    fn seen(&self, step: StepNo) -> BTreeSet<StepNo> {
        let mut seen = BTreeSet::new();
        let mut own = Some(step);
        while let Some(entry) = own.filter(|own| seen.insert(*own)) {
            let named = self.deps(entry).iter();
            for dep in named.filter_map(|dep| self.find_entry(dep.hash)) {
                let mut next = Some(dep);
                while let Some(before) = next.filter(|next| seen.insert(*next)) {
                    next = self.run.story.entry(before).prev;
                }
            }
            own = self.run.story.entry(entry).prev;
        }
        seen
    }

    fn look_at_theft(
        &mut self,
        step: StepNo,
        public: &BTreeSet<StepNo>,
        removals: &BTreeSet<DeviceId>,
    ) {
        if let Input::Cut(Cut::Device { logs, .. }) = &self.inputs[&step] {
            let ends = logs.values().flatten();
            let mut ends = ends.filter_map(|end| self.find_entry(end.hash));
            let is_hidden = ends
                .any(|end| self.authors.contains_key(&end) && end < step && !public.contains(&end));
            self.add_if(Case::RemovalOfHiddenBranch, is_hidden);
        }
        let Some(entry) = self.entry(step).cloned() else {
            return;
        };
        let device = entry.at.device;
        self.add_if(Case::WritesAfterRemoval, removals.contains(&device));
        let is_second = self.authors.keys().any(|old| {
            *old < step
                && self.entry(*old).is_some_and(|old| {
                    old.at.log() == entry.at.log() && old.prev_hash == entry.prev_hash
                })
        });
        self.add_if(Case::ForkByThief, is_second);
        let deletes = self
            .ops(step)
            .iter()
            .any(|op| matches!(op, Op::Delete { .. }));
        self.add_if(Case::DeleteByThief, deletes);
        let mut closed = self.ops(step).iter().flat_map(base);
        let is_unnamed = closed.any(|version| match version {
            VersionId::OtherEntry { hash, .. } => {
                let named = self.find_entry(*hash);
                named.is_some_and(|named| !self.seen[&step].contains(&named))
            }
            VersionId::SameEntry { .. } => false,
        });
        self.add_if(Case::ClosesUnnamed, is_unnamed);
        let mut before = self.run.story.entry(step).prev;
        let mut is_behind = false;
        while let Some(old) = before {
            is_behind |= !matches!(self.entry(old), Some(entry) if is_readable(entry));
            before = self.run.story.entry(old).prev;
        }
        let names_other = self.deps(step).iter().any(|dep| dep.entry.device != device);
        self.add_if(Case::NamesBehindUnreadable, is_behind && names_other);
        for dep in self.deps(step).to_vec() {
            let named = self.find_entry(dep.hash);
            let is_hidden = named.is_some_and(|named| !public.contains(&named));
            self.add_if(Case::NamesHidden, is_hidden);
            self.add_if(
                Case::NamesHiddenOfOther,
                is_hidden && dep.entry.device != device,
            );
        }
    }

    /// An operation that `base` or a pin of an honest author names.
    fn look_at_named(&mut self, step: StepNo, version: &VersionId) {
        let (named, op) = match *version {
            VersionId::SameEntry { op } => (Some(step), op),
            VersionId::OtherEntry { hash, op } => (self.find_entry(hash), op),
        };
        let Some(named) = named.filter(|named| !self.ops(*named).is_empty()) else {
            return;
        };
        let is_version = self.ops(named).get(usize::from(op)).map(|op| match op {
            Op::Put { .. } => true,
            Op::Create { node, .. } => node.kind() == Some(NodeKind::Dir),
            _ => false,
        });
        self.add_if(Case::BaseOfOtherKind, is_version == Some(false));
        self.add_if(Case::BaseOfNothing, is_version.is_none());
    }

    /// What an author takes over from an entry that others have written, or that does not act.
    fn look_at_repeated(&mut self, step: StepNo, seen: &BTreeSet<StepNo>, held: &[StepNo]) {
        let author = self.authors[&step];
        let mut found = Vec::new();
        for old in held.iter().filter(|old| self.entry(**old).is_some()) {
            let other = self.inputs_author(*old);
            let is_removed = self.knows_removal(held, other);
            let hash = self.entry(*old).map(|entry| entry.hash);
            for op in self.ops(step) {
                for (i, old_op) in self.ops(*old).iter().enumerate() {
                    let i = i as u16;
                    let names_it = base(op).iter().any(|version| {
                        matches!(*version, VersionId::OtherEntry { hash: named, op }
                            if Some(named) == hash && op == i)
                    });
                    if names_it && !seen.contains(old) && is_same_content(op, old_op) {
                        found.push((Case::WrittenAgain, other == author));
                        found.push((Case::BroughtBack, other != author && is_removed));
                    }
                    let is_repeated = is_removed
                        && match (op, old_op) {
                            (
                                Op::Delete { node, base },
                                Op::Delete {
                                    node: other,
                                    base: old,
                                },
                            ) => node == other && base.iter().any(|version| old.contains(version)),
                            _ => false,
                        };
                    found.push((Case::DeletionConfirmed, is_repeated));
                    let is_repeated = is_removed
                        && match (op, old_op) {
                            (
                                Op::Unpin { node, pins },
                                Op::Unpin {
                                    node: other,
                                    pins: old,
                                },
                            ) => node == other && pins.iter().any(|pin| old.contains(pin)),
                            _ => false,
                        };
                    found.push((Case::UnpinConfirmed, is_repeated));
                }
            }
        }
        for (case, is_there) in found {
            self.add_if(case, is_there);
        }
    }

    fn inputs_author(&self, step: StepNo) -> DeviceId {
        self.entry(step).expect("an entry").at.device
    }

    // What all operations together make

    fn look_at_tree(&mut self) {
        // One device that is left stands for all, as they end with the same.
        let mut left = self.run.devices().into_iter();
        let Some(device) = left.find(|device| !self.removed.contains(device)) else {
            return;
        };
        let events = self.run.events_of(device);
        let arrived = held(&events);
        let inputs: Vec<Input> = arrived
            .iter()
            .map(|step| self.inputs[step].clone())
            .collect();
        let mut acting: Vec<StepNo> = Vec::new();
        for tip in everything_received(&inputs, device).tips {
            let mut next = self.find_entry(tip.hash);
            while let Some(step) = next.filter(|step| !acting.contains(step)) {
                acting.push(step);
                next = self.run.story.entry(step).prev;
            }
        }
        // A step only names earlier ones.
        acting.sort_unstable();
        let mut times: BTreeMap<StepNo, u64> = BTreeMap::new();
        for step in &acting {
            let named = self.deps(*step).iter().map(|dep| dep.hash);
            let before = named.chain([self.entry(*step).expect("an entry").prev_hash]);
            let before = before.filter_map(|hash| times.get(&self.find_entry(hash)?));
            times.insert(*step, 1 + before.max().unwrap_or(&0));
        }
        acting.sort_by_key(|step| {
            let entry = self.entry(*step).expect("an entry");
            (times[step], entry.at, entry.hash)
        });

        let place = |step: &StepNo| arrived.iter().position(|other| other == step);
        let mut found = Vec::new();
        let mut parents: BTreeMap<NodeId, NodeId> = BTreeMap::new();
        let mut creates: BTreeMap<NodeId, Vec<(StepNo, NodeId)>> = BTreeMap::new();
        let mut placed: Vec<(StepNo, NodeId)> = Vec::new();
        for step in &acting {
            for op in self.ops(*step) {
                let (node, parent, case) = match op {
                    Op::Create { node, parent, .. } => (node, parent, Case::CreateInCircle),
                    Op::Move { node, parent, .. } => (node, parent, Case::MoveInCircle),
                    _ => continue,
                };
                placed.push((*step, *parent));
                let is_create = case == Case::CreateInCircle;
                let is_first = !creates.contains_key(node);
                if is_create {
                    creates.entry(*node).or_default().push((*step, *parent));
                    if !is_first || parents.contains_key(node) {
                        continue;
                    }
                }
                let mut above = Some(parent);
                while let Some(folder) = above.filter(|folder| *folder != node) {
                    above = parents.get(folder);
                }
                match above {
                    Some(_) => found.push((case, true)),
                    None => {
                        parents.insert(*node, *parent);
                    }
                }
            }
        }
        for creates in creates.values() {
            let (smallest, first_parent) = creates[0];
            for (at, (step, parent)) in creates.iter().enumerate() {
                let is_late = parent != &first_parent && place(step) < place(&smallest);
                found.push((Case::SmallestCreateLater, is_late));
                let are_apart = creates[..at].iter().any(|(other, elsewhere)| {
                    let knows = |a: &StepNo, b: &StepNo| self.seen[a].contains(b);
                    elsewhere != parent && !knows(step, other) && !knows(other, step)
                });
                found.push((Case::ConcurrentCreates, are_apart));
            }
        }
        for (step, parent) in placed {
            let is_late = creates
                .get(&parent)
                .is_some_and(|creates| creates.iter().all(|(new, _)| place(new) > place(&step)));
            found.push((Case::ParentLater, is_late));
        }
        for (case, is_there) in found {
            self.add_if(case, is_there);
        }
    }
}

fn base(op: &Op) -> &[VersionId] {
    match op {
        Op::Put { base, .. } | Op::Delete { base, .. } => base,
        _ => &[],
    }
}

fn ends(cut: &Input) -> Vec<End> {
    match cut {
        Input::Cut(Cut::Device { logs, .. }) => logs.values().flatten().copied().collect(),
        Input::Cut(Cut::Log { end, .. }) => end.iter().copied().collect(),
        Input::Entry(_) => vec![],
    }
}

fn is_same_content(new: &Op, old: &Op) -> bool {
    match (new, old) {
        (
            Op::Put {
                manifest, mtime, ..
            },
            Op::Put {
                manifest: old,
                mtime: time,
                ..
            },
        ) => manifest == old && mtime == time,
        _ => false,
    }
}
