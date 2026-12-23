//! Which rare situations a history has.
//!
//! This is found from the history alone, not told by the code that makes it. So it also shows if
//! something stopped being made.

use std::collections::{BTreeMap, BTreeSet};

use model::input::{Content, Cut, Entry, Input, LogId};
use wire::{DeviceId, Hash32, LogHead, Manifest, NodeId, NodeKind, Op, VersionId};

use crate::generate::{Event, Run};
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
    Ack,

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
    /// The clocks of two authors are more than 10 years apart.
    WrongClock,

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
    /// A device has a cut, and an entry that it names comes later.
    EndArrivesLast,
    /// An entry behind the end of a closed log comes after the cut.
    LateInClosedLog,
    /// The removed device was not stolen.
    HonestRemoved,
    DeleteByRemoved,
    UnpinByRemoved,

    // Mistakes of authors who are not thieves.
    ForeignBase,
    UnseenBase,
    UnknownParent,
    SecondCreate,
    WrongHash,
    WrongNumber,
    Misplaced,
    Unreadable,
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
    DeleteByThief,
    /// A removal by a thief names an entry that does not exist.
    RemovalTooFar,
    RemovalOfHiddenBranch,
    RemovalOfEverything,
}

/// Vouching needs real rules, so these are not in [`Case::ALL`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Vouching {
    /// An honest device names an entry of a device that it knows to be removed.
    Vouched,
    /// The same device vouches for the same entry again, after it was restored.
    Again,
    /// A device that has vouched is removed too.
    VoucherRemoved,
}

impl Vouching {
    pub const ALL: [Self; 3] = [Self::Vouched, Self::Again, Self::VoucherRemoved];
}

pub fn cases(run: &Run) -> BTreeSet<Case> {
    Replay::new(run).find().0
}

pub fn vouching(run: &Run) -> BTreeSet<Vouching> {
    Replay::new(run).find().1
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
    vouching: BTreeSet<Vouching>,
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
            vouching: BTreeSet::new(),
        };
        let entries: Vec<StepNo> = replay.by_hash.values().copied().collect();
        replay.seen = entries
            .into_iter()
            .map(|step| (step, replay.seen(step)))
            .collect();
        replay
    }

    fn find(mut self) -> (BTreeSet<Case>, BTreeSet<Vouching>) {
        self.look_at_steps();
        self.look_at_events();
        (self.cases, self.vouching)
    }

    fn entry(&self, step: StepNo) -> Option<&Entry> {
        match self.inputs.get(&step) {
            Some(Input::Entry(entry)) => Some(entry),
            _ => None,
        }
    }

    fn ops(&self, step: StepNo) -> &[Op] {
        match self.entry(step).map(|entry| &entry.content) {
            Some(Content::Opened(body)) => &body.ops,
            _ => &[],
        }
    }

    fn deps(&self, step: StepNo) -> &[LogHead] {
        match self.entry(step).map(|entry| &entry.content) {
            Some(Content::Opened(body)) => &body.deps,
            _ => &[],
        }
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
                _ => self.add_if(Case::Unreadable, true),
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
            Op::Unpin { .. } => self.add_if(Case::Unpin, true),
            Op::Ack { .. } => self.add_if(Case::Ack, true),
            Op::Move { .. } | Op::PackAdded { .. } | Op::PackRetired { .. } => {}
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
        let is_readable = |entry: &Entry| matches!(entry.content, Content::Opened(_));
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
                    self.add_if(Case::RemovalOfEverything, ends.is_empty());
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
        let mut saves: BTreeMap<DeviceId, Vec<Vec<StepNo>>> = BTreeMap::new();
        // Everything that an honest device has had.
        let mut public: BTreeSet<StepNo> = BTreeSet::new();
        let mut written: BTreeSet<StepNo> = BTreeSet::new();
        let mut removals: BTreeSet<DeviceId> = BTreeSet::new();
        let mut restored: BTreeSet<DeviceId> = BTreeSet::new();
        let mut vouched: BTreeSet<(DeviceId, LogHead)> = BTreeSet::new();
        // The steps that each device had before it was restored.
        let mut forgotten: BTreeMap<DeviceId, Vec<StepNo>> = BTreeMap::new();
        for (at, (device, event)) in self.run.events.clone().into_iter().enumerate() {
            let saves = saves.entry(device).or_insert_with(|| vec![vec![]]);
            let mut held = saves[saves.len() - 1].clone();
            match event {
                Event::Restored(count) => {
                    restored.insert(device);
                    forgotten.insert(device, held);
                    held = saves[count].clone();
                }
                Event::Got(step) if written.insert(step) => {
                    if self.run.stolen.contains(&device) {
                        self.look_at_theft(step, &public, &removals);
                    } else {
                        self.look_at_vouching(step, &held, &mut vouched);
                        self.look_at_author(step, &held);
                    }
                    if let Some(before) = forgotten.get(&device) {
                        self.look_at_restored(step, before, &held);
                    }
                    held.push(step);
                }
                Event::Got(step) if held.contains(&step) => {
                    self.cases.insert(Case::ArrivesTwice);
                }
                Event::Got(step) => {
                    self.look_at_arrival(device, step, &held, at, &written);
                    held.push(step);
                }
            }
            if let Event::Got(step) = event {
                if !self.run.stolen.contains(&device) {
                    public.insert(step);
                }
                if let Input::Cut(Cut::Device { device, .. }) = &self.inputs[&step] {
                    removals.insert(*device);
                }
            }
            saves.push(held);
        }
        self.add_if(Case::SeveralRestored, restored.len() > 1);
        let is_removed = vouched
            .iter()
            .any(|(device, _)| self.removed.contains(device));
        if is_removed {
            self.vouching.insert(Vouching::VoucherRemoved);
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
        for op in self.ops(step).to_vec() {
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
                let VersionId::OtherEntry { hash, .. } = version else {
                    continue;
                };
                let is_seen = self.find_entry(hash).is_some_and(|old| held.contains(&old));
                let old = contents.get(&version);
                self.add_if(Case::UnseenBase, !is_seen);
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
                Event::Got(step) => Some(*step),
                Event::Restored(_) => None,
            })
            .collect();
        match &self.inputs[&step] {
            Input::Cut(Cut::Device { logs, .. }) => {
                let mut ends = logs.values().flatten();
                let comes_later = ends.any(|end| {
                    !has(end.hash)
                        && self
                            .find_entry(end.hash)
                            .is_some_and(|end| later.contains(&end))
                });
                found.push((Case::EndArrivesLast, comes_later));
            }
            Input::Cut(Cut::Log { end, .. }) => {
                let comes_later = end.is_some_and(|end| {
                    !has(end.hash)
                        && self
                            .find_entry(end.hash)
                            .is_some_and(|end| later.contains(&end))
                });
                found.push((Case::EndArrivesLast, comes_later));
            }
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

    fn look_at_vouching(
        &mut self,
        step: StepNo,
        held: &[StepNo],
        vouched: &mut BTreeSet<(DeviceId, LogHead)>,
    ) {
        let author = self.authors[&step];
        for dep in self.deps(step).to_vec() {
            if self.knows_removal(held, dep.entry.device) {
                self.vouching.insert(Vouching::Vouched);
                if !vouched.insert((author, dep)) {
                    self.vouching.insert(Vouching::Again);
                }
            }
        }
    }
}
