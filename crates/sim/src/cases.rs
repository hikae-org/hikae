//! Which rare situations a history has.
//!
//! This is found from the history alone, not told by the code that makes it. So it also shows if
//! something stopped being made.

use std::collections::{BTreeMap, BTreeSet};

use model::input::{Content, Cut, End, Entry, Input, LogId};
use wire::{DeviceId, Hash32, LogHead, Manifest, NodeId, NodeKind, Op, VersionId};

use crate::deliver::{Arrival, Form, arrive, everything_received, held, input_of, sees, steps};
use crate::generate::{Event, Look, Run};
use crate::oracle::{Known, is_change};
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
    /// A folder without a version is shown because of something in it. Whoever moves it creates it
    /// again.
    MoveDeletedFolder,
    /// A thief or an old program only moves it.
    MoveDeletedFolderOnly,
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
    /// A deletion of a removed device waits for the user, and the user agrees.
    DeletionConfirmed,
    UnpinConfirmed,
    /// Instead, the user keeps what the deletion names, so the device writes just that again.
    KeptFile,
    KeptFolder,
    KeptPin,

    // Which entries are settled, and by whom.
    /// An author settles own entries after it has written them again.
    SettledByAuthor,
    /// It does not wait until somebody closes the log.
    SettledWhileOpen,
    /// The same for entries of another device, because the user wanted them back.
    SettledByOther,
    /// The user does not need what was lost.
    NotNeeded,
    /// The `Settle` is in a later entry than the operations that it belongs to.
    SettledLater,
    /// Something between the settled entries is not settled, so there are several operations.
    SettledInParts,
    /// The count is too small for all lost entries of the branch.
    SettledWithoutEarlier,
    /// The user wanted back only what came up to some entry.
    SettledWithoutLater,
    /// The count is larger than the number of entries that are there.
    SettledTooMany,
    /// The log of the settled entries has a fork.
    SettledOnFork,
    /// The `Settle` comes before the entry that it names.
    SettleArrivesFirst,

    // What happens after the user has decided.
    /// Another removal of the device whose entries were settled.
    RemovedAfterSettle,
    /// Another removal of the device whose deletion or unpinning was confirmed or not.
    RemovedAfterAnswer,
    /// The removal of the device that has settled something.
    SettlerRemoved,
    AnswererRemoved,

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
    /// An entry can be read later than it comes.
    OpenedLater,
    /// An entry that was read comes again and cannot be read.
    LockedAfterReadable,
    DamagedAfterReadable,
    NewerFormatAfterReadable,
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
    /// A file with a version that nothing creates.
    FileWithoutCreate,
    /// The circle goes through a folder that nothing creates.
    CircleWithoutCreate,
    /// A node that nothing creates is the only thing in a deleted folder.
    KeepsDeletedFolder,
    /// A folder that nothing creates has a place, and something in it.
    InFolderWithoutCreate,

    // Backups and lost entries.
    RestoredWithNewLog,
    /// The device goes on in its old log and makes a second branch.
    RestoredWithFork,
    SeveralRestored,
    /// A device loses an entry of another one that it has applied, but remembers that it has.
    LostApplied,
    /// The same with the last entry of its own log.
    LostOwnEnd,
    /// The device knows that the author was removed, and does not have the entry back.
    LostOfRemoved,
    /// Then the entry comes back, but not the one before it, which the device has lost too.
    LostBeforeReturned,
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
    /// An entry follows one of another log, which has a missing entry before it.
    FollowsWaitingLog,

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
    /// Somebody has vouched for a deletion of a removed device, and all removals name an end that
    /// nobody has.
    DeletionBeforeMissingEnd,
    SettledByThief,
    /// The `Settle` has a wrong number, so it names nothing.
    SettledWrongNumber,
    /// One entry settles entries of two logs. So the logical time can depend on any `Settle` in it.
    SettledInTwoLogs,
    /// An entry of a stolen device acts on an honest one only because another stolen device vouches
    /// for it, which was not removed yet.
    VouchedByThief,
    /// A thief closes the log of an honest device before its last entry.
    ClosingByThief,
    TwoBranchesByThief,
    /// An entry follows one of another log, has a wrong number, or an older epoch than the one before
    /// it.
    OtherLogByThief,
    WrongPlaceByThief,
    OldEpochByThief,
    LockedByThief,
    NewerFormatByThief,
    /// `deps` have a wrong number or a wrong hash.
    WrongNameByThief,
    /// One entry of a thief changes something and settles something.
    SettledWithChanges,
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
    /// The user wants something back, and it is enough to vouch for it.
    Restored,
    /// The device had lost the entry, and got it back from others.
    AfterLoss,
}

impl Vouching {
    pub const ALL: [Self; 6] = [
        Self::Vouched,
        Self::LostInCrash,
        Self::Again,
        Self::VoucherRemoved,
        Self::Restored,
        Self::AfterLoss,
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
    if !run.wanted.is_empty() {
        found.insert(Vouching::Restored);
    }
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
            let seen = sees(look, &inputs, &events[..at], *device);
            for dep in deps.iter().filter(|dep| seen.vouch.contains(dep)) {
                found.insert(Vouching::Vouched);
                if !vouched.insert(*dep) {
                    found.insert(Vouching::Again);
                }
                if removed.contains(device) {
                    found.insert(Vouching::VoucherRemoved);
                }
                let is_dep = |step: &StepNo| hash_of(&inputs[step]) == Some(dep.hash);
                let is_loss = |event: &Event| matches!(event, Event::Lost(step) if is_dep(step));
                if events[..at].iter().any(is_loss) {
                    found.insert(Vouching::AfterLoss);
                }
                if matches!(events.get(at + 1), Some(Event::Restored(count)) if *count <= at) {
                    found.insert(Vouching::LostInCrash);
                }
            }
        }
    }
    found
}

fn hash_of(input: &Input) -> Option<Hash32> {
    match input {
        Input::Entry(entry) => Some(entry.hash),
        Input::Cut(_) => None,
    }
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
    answers: Vec<Answer>,
    cases: BTreeSet<Case>,
}

/// Something that the user of a device has decided about an entry of a removed device.
struct Answer {
    step: StepNo,
    author: DeviceId,
    about: DeviceId,
    /// Or it is about a deletion or an unpinning that has no effect.
    settles: bool,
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
            answers: vec![],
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
        self.look_at_later_removals();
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
                self.add_if(Case::WrongNameByThief, is_stolen && !fits);
            }
            match &entry.content {
                Content::Opened(body) => clocks.push((author, body.wall_time_ms)),
                Content::Damaged => self.add_if(Case::Damaged, !is_stolen),
                Content::Locked => {
                    let by_thief = Case::LockedByThief;
                    self.cases.insert(if is_stolen {
                        by_thief
                    } else {
                        Case::NeverOpened
                    });
                }
                Content::NewerFormat => {
                    let by_thief = Case::NewerFormatByThief;
                    self.cases.insert(if is_stolen {
                        by_thief
                    } else {
                        Case::NewerFormat
                    });
                }
            }
            let has = |wanted: fn(&Op) -> bool| self.ops(*step).iter().any(wanted);
            let settles = has(|op| matches!(op, Op::Settle { .. }));
            let does_both = settles && has(is_change);
            self.add_if(Case::SettledWithChanges, is_stolen && does_both);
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
        let prev = prev.and_then(|prev| self.entry(prev)).cloned();
        let is_right = match &prev {
            None => entry.at.seq == 1,
            Some(prev) => {
                prev.at.log() == entry.at.log()
                    && prev.at.seq + 1 == entry.at.seq
                    && prev.epoch <= entry.epoch
            }
        };
        let is_behind = is_readable(entry) && prev.as_ref().is_some_and(|prev| !is_readable(prev));
        self.add_if(Case::Misplaced, !is_right);
        if self.run.stolen.contains(&entry.at.device)
            && let Some(prev) = prev
        {
            let is_same_log = prev.at.log() == entry.at.log();
            let is_next = prev.at.seq + 1 == entry.at.seq;
            let is_older = prev.epoch > entry.epoch;
            self.add_if(Case::OtherLogByThief, !is_same_log);
            self.add_if(Case::WrongPlaceByThief, is_same_log && !is_next);
            self.add_if(Case::OldEpochByThief, is_same_log && is_next && is_older);
        }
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
                    let is_twice = logs.values().any(|ends| ends.len() > 1);
                    self.add_if(Case::TwoBranchesByThief, is_twice);
                }
            }
            Input::Cut(Cut::Log { log, end }) => {
                self.add_if(Case::Closing, true);
                let is_later = |old: &StepNo| {
                    let entry = self.entry(*old).filter(|_| *old < step);
                    entry.is_some_and(|entry| {
                        entry.at.log() == log && end.is_none_or(|end| end.seq < entry.at.seq)
                    })
                };
                let is_false =
                    !self.run.stolen.contains(&log.0) && self.authors.keys().any(is_later);
                self.add_if(Case::ClosingByThief, by_thief && is_false);
            }
            Input::Entry(_) => {}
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
        // The applied entries that each device has lost since then.
        let mut lost: BTreeMap<DeviceId, BTreeSet<StepNo>> = BTreeMap::new();
        // What each device had before that, if this was the last thing that happened to it.
        let mut before_loss: BTreeMap<DeviceId, Vec<Arrival>> = BTreeMap::new();
        for (at, (device, event)) in self.run.events.clone().into_iter().enumerate() {
            let saves = saves.entry(device).or_insert_with(|| vec![vec![]]);
            let mut arrived = saves[saves.len() - 1].clone();
            let held = steps(&arrived);
            if !matches!(event, Event::Lost(_)) {
                before_loss.remove(&device);
            }
            match event {
                Event::Restored(count) => {
                    restored.insert(device);
                    forgotten.insert(device, held);
                    arrived = saves[count].clone();
                    lost.remove(&device);
                }
                Event::Lost(step) => {
                    let before = before_loss.entry(device).or_insert(arrived.clone());
                    if self.look_at_loss(device, step, before) {
                        lost.entry(device).or_default().insert(step);
                    }
                }
                Event::Got(step) if written.insert(step) => {
                    if self.run.stolen.contains(&device) {
                        self.look_at_theft(step, &public, &removals);
                    } else {
                        self.look_at_author(step, &held, &arrived);
                    }
                    if let Some(before) = forgotten.get(&device) {
                        self.look_at_restored(step, before, &held);
                    }
                }
                Event::Got(step) if held.contains(&step) => {
                    let is_open = is_open(&arrived, step);
                    self.add_if(Case::ArrivesTwice, is_open);
                    self.add_if(Case::OpenedLater, !is_open);
                }
                Event::Got(step)
                | Event::Locked(step)
                | Event::Damaged(step)
                | Event::NewerFormat(step) => {
                    let case = match event {
                        Event::Locked(_) => Some(Case::LockedAfterReadable),
                        Event::Damaged(_) => Some(Case::DamagedAfterReadable),
                        Event::NewerFormat(_) => Some(Case::NewerFormatAfterReadable),
                        _ => None,
                    };
                    if !held.contains(&step) {
                        self.look_at_arrival(device, step, &held, at, &written);
                    } else if let Some(case) = case {
                        let was_read =
                            is_open(&arrived, step) && self.entry(step).is_some_and(is_readable);
                        self.add_if(case, was_read);
                    }
                }
            }
            arrive(&mut arrived, event);
            let held = steps(&arrived);
            let is_of_removed = lost.get(&device).into_iter().flatten().any(|step| {
                let author = self.inputs_author(*step);
                author != device && !held.contains(step) && self.knows_removal(&held, author)
            });
            let is_left = !self.knows_removal(&held, device);
            self.add_if(Case::LostOfRemoved, is_of_removed && is_left);
            if let (Event::Got(step), Some(lost)) = (event, lost.get(&device))
                && lost.contains(&step)
            {
                let is_gone = |step| lost.contains(&step) && !held.contains(&step);
                let is_of_removed = self.knows_removal(&held, self.inputs_author(step));
                let is_broken = self.run.story.entry(step).prev.is_some_and(is_gone);
                self.add_if(
                    Case::LostBeforeReturned,
                    is_of_removed && is_left && is_broken,
                );
            }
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
                let is_found = self.cases.contains(&Case::VouchedByThief);
                if is_honest && self.run.stolen.len() > 1 && !is_found {
                    self.look_at_thieves_together(&arrived);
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

    /// Whether the device had applied the entry that it loses now.
    fn look_at_loss(&mut self, device: DeviceId, step: StepNo, arrived: &[Arrival]) -> bool {
        let inputs = self.inputs_of(arrived);
        let tips = everything_received(&BTreeSet::new(), &inputs, device).tips;
        let tips = tips.iter().filter_map(|tip| self.find_entry(tip.hash));
        let mut tips = tips.collect::<Vec<_>>().into_iter();
        let is_own = self.inputs_author(step) == device;
        let is_end = tips.clone().any(|tip| tip == step);
        let is_applied = tips.any(|tip| self.branch(tip).any(|applied| applied == step));
        self.add_if(Case::LostApplied, is_applied && !is_own);
        self.add_if(Case::LostOwnEnd, is_end && is_own);
        is_applied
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

    fn look_at_author(&mut self, step: StepNo, held: &[StepNo], arrived: &[Arrival]) {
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
        self.look_at_answers(step, &seen, held, arrived);
        self.look_at_settled(step, &seen, held);
        self.look_at_moved_folders(step, &seen);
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
                Event::Restored(_) => None,
                _ => Some(event.arrival().map(|arrival| arrival.step)),
            })
            .flatten()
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
                let is_early = ops(entry)
                    .iter()
                    .any(|op| matches!(op, Op::Settle { last, .. } if comes_later(last.hash)));
                found.push((Case::SettleArrivesFirst, is_early));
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
        // A stolen device can know everything that was ever written.
        let known: Vec<StepNo> = self
            .authors
            .keys()
            .copied()
            .filter(|old| *old < step)
            .collect();
        let seen = self.seen[&step].clone();
        self.look_at_settled(step, &seen, &known);
        self.look_at_moved_folders(step, &seen);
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
                }
            }
        }
        for (case, is_there) in found {
            self.add_if(case, is_there);
        }
    }

    /// What the user has decided about deletions and unpinnings that have no effect. Only entries that
    /// act ask something, and only about what is still there. An answer names nothing else.
    fn look_at_answers(
        &mut self,
        step: StepNo,
        seen: &BTreeSet<StepNo>,
        held: &[StepNo],
        arrived: &[Arrival],
    ) {
        let is_from_removed = |old: &StepNo| self.knows_removal(held, self.inputs_author(*old));
        let before = || seen.iter().filter(|old| **old != step);
        let takes_away = |op: &Op| matches!(op, Op::Delete { .. } | Op::Unpin { .. });
        if !self.ops(step).iter().any(|op| !named_by(op).is_empty())
            || !before().any(|old| is_from_removed(old) && self.ops(*old).iter().any(takes_away))
        {
            return;
        }
        let inputs = self.inputs_of(arrived);
        let known = Known::new(&inputs);
        // By node, what waits, and whose entry it is.
        let mut asked: BTreeMap<(NodeId, Named), DeviceId> = BTreeMap::new();
        let mut gone: BTreeSet<(NodeId, Named)> = BTreeSet::new();
        for old in before() {
            let Some(entry) = self.entry(*old) else {
                continue;
            };
            let may_delete = known.may_delete(entry);
            for op in ops(entry) {
                let Some(node) = node_of(op) else {
                    continue;
                };
                let named = named_by(op).iter().filter_map(|v| self.named(*old, v));
                let named = named.filter(|(old, _)| seen.contains(old));
                match takes_away(op) && !may_delete {
                    true => asked.extend(named.map(|id| ((node, id), entry.at.device))),
                    false => gone.extend(named.map(|id| (node, id))),
                }
            }
        }
        asked.retain(|id, _| !gone.contains(id));

        let (mut found, mut answers) = (Vec::new(), Vec::new());
        let ops = self.ops(step);
        for (i, op) in ops.iter().enumerate() {
            let Some(node) = node_of(op) else {
                continue;
            };
            let named: Vec<Option<Named>> =
                named_by(op).iter().map(|v| self.named(step, v)).collect();
            let about = named.iter().map(|id| asked.get(&(node, (*id)?)).copied());
            let about: Option<Vec<DeviceId>> = about.collect();
            let Some(about) = about.filter(|about| !about.is_empty()) else {
                continue;
            };
            let earlier = &ops[..i];
            let is_created = earlier
                .iter()
                .any(|op| matches!(op, Op::Create { node: new, .. } if *new == node));
            let is_pinned = earlier
                .iter()
                .any(|op| matches!(op, Op::Pin { node: new, .. } if *new == node));
            let case = match op {
                Op::Delete { .. } if is_created => Case::KeptFolder,
                Op::Delete { .. } => Case::DeletionConfirmed,
                Op::Unpin { .. } if is_pinned => Case::KeptPin,
                Op::Unpin { .. } => Case::UnpinConfirmed,
                Op::Put { base, .. } => {
                    let mut old = base.iter().map(|version| self.operation(version));
                    match old.all(|old| old.is_some_and(|old| is_same_content(op, old))) {
                        true => Case::KeptFile,
                        // That is an ordinary change.
                        false => continue,
                    }
                }
                _ => continue,
            };
            found.push(case);
            answers.extend(about.into_iter().map(|about| Answer {
                step,
                author: self.inputs_author(step),
                about,
                settles: false,
            }));
        }
        self.cases.extend(found);
        self.answers.append(&mut answers);
    }

    /// The operation that this name in an entry of `step` is about.
    fn named(&self, step: StepNo, version: &VersionId) -> Option<Named> {
        match *version {
            VersionId::SameEntry { op } => Some((step, op)),
            VersionId::OtherEntry { hash, op } => Some((self.find_entry(hash)?, op)),
        }
    }

    /// What the rules get from a device with these arrivals.
    fn inputs_of(&self, arrived: &[Arrival]) -> Vec<Input> {
        let arrived = arrived.iter();
        arrived
            .map(|arrival| input_of(&self.inputs, *arrival))
            .collect()
    }

    /// The operation of another entry that a version or a pin names.
    fn operation(&self, version: &VersionId) -> Option<&Op> {
        match *version {
            VersionId::OtherEntry { hash, op } => {
                self.ops(self.find_entry(hash)?).get(usize::from(op))
            }
            VersionId::SameEntry { .. } => None,
        }
    }

    /// The entry and those before it on its branch.
    fn branch(&self, step: StepNo) -> impl Iterator<Item = StepNo> {
        let story = &self.run.story;
        let log = story.entry(step).log;
        std::iter::successors(Some(step), |step| story.entry(*step).prev)
            .take_while(move |step| story.entry(*step).log == log)
    }

    /// Whether the entry has a change that does not act for somebody who has seen just this.
    fn is_dead(&self, step: StepNo, seen: &BTreeSet<StepNo>) -> bool {
        !seen.contains(&step) && self.ops(step).iter().any(is_change)
    }

    /// What an author who has `held` settles. A stolen one can settle anything.
    fn look_at_settled(&mut self, step: StepNo, seen: &BTreeSet<StepNo>, held: &[StepNo]) {
        let mut settled: Vec<(usize, Vec<StepNo>)> = Vec::new();
        let mut is_wrong = false;
        let mut logs = BTreeSet::new();
        for op in self.ops(step) {
            if let Op::Settle { last: name, count } = op
                && let Some(last) = self.find_entry(name.hash)
            {
                logs.insert(name.entry.log());
                if self.entry(last).map(Entry::head) != Some(*name) {
                    is_wrong = true;
                    continue;
                }
                let named = self.branch(last).take_while(|step| held.contains(step));
                settled.push((*count as usize, named.take(*count as usize).collect()));
            }
        }
        self.add_if(Case::SettledWrongNumber, is_wrong);
        self.add_if(Case::SettledInTwoLogs, logs.len() > 1);
        let all: BTreeSet<StepNo> = settled.iter().flat_map(|(_, all)| all).copied().collect();
        let Some(last) = all.last().copied() else {
            return;
        };
        let author = self.entry(step).expect("an entry").at.device;
        let is_left_out = |step: &StepNo| !all.contains(step) && self.is_dead(*step, seen);
        let mut found = Vec::new();
        for (count, named) in &settled {
            found.push((Case::SettledTooMany, *count > named.len()));
            let Some((last, first)) = named.first().zip(named.last()) else {
                continue;
            };
            let mut before = self.branch(*first).take_while(|step| held.contains(step));
            found.push((Case::SettledWithoutEarlier, before.any(|s| is_left_out(&s))));
            let mut later = held.iter().filter(|step| self.entry(**step).is_some());
            let has_later = later
                .any(|step| is_left_out(step) && self.branch(*step).any(|before| before == *last));
            found.push((Case::SettledWithoutLater, has_later));
        }
        let log = self.run.story.entry(last).log;
        let of_log = held.iter().filter_map(|step| self.entry(*step));
        let places = of_log.filter(|e| e.at.log() == log).map(|e| e.at);
        let places: Vec<_> = places.collect();
        let has_fork = places.iter().collect::<BTreeSet<_>>().len() < places.len();
        found.push((Case::SettledOnFork, has_fork));

        let is_stolen = self.run.stolen.contains(&author);
        found.push((Case::SettledByThief, is_stolen));
        if !is_stolen {
            let names_them = |step: &StepNo| {
                let named = self.ops(*step).iter().flat_map(|op| match op {
                    Op::Pin { version, .. } => std::slice::from_ref(version),
                    Op::Unpin { pins, .. } => pins,
                    _ => base(op),
                });
                let mut named = named.filter_map(|version| match version {
                    VersionId::OtherEntry { hash, .. } => self.find_entry(*hash),
                    VersionId::SameEntry { .. } => None,
                });
                named.any(|step| all.contains(&step))
            };
            let lasts = || settled.iter().filter_map(|(_, named)| named.first());
            let is_divided = lasts().any(|last| {
                let mut before = self.branch(*last).skip(1);
                before.any(|step| lasts().any(|other| *other == step))
            });
            let is_own = log.0 == author;
            let is_open = !held.iter().any(|cut| match &self.inputs[cut] {
                Input::Cut(Cut::Log { log: closed, .. }) => *closed == log,
                Input::Cut(Cut::Device { device, .. }) => *device == log.0,
                Input::Entry(_) => false,
            });
            let has_new = self.ops(step).iter().any(is_change);
            let is_redone = self.branch(step).any(|step| names_them(&step));
            // Otherwise nobody can tell if something was written again.
            let mut named = all.iter().flat_map(|step| self.ops(*step));
            let has_versions = named.any(|op| match op {
                Op::Put { .. } => true,
                Op::Create { node, .. } => node.kind() == Some(NodeKind::Dir),
                _ => false,
            });
            found.extend([
                (Case::SettledByAuthor, is_own && is_redone),
                (Case::SettledWhileOpen, is_own && is_redone && is_open),
                (Case::SettledByOther, !is_own && is_redone),
                (Case::SettledLater, !has_new && is_redone),
                (Case::NotNeeded, !has_new && !is_redone && has_versions),
                (Case::SettledInParts, is_divided),
            ]);
            self.answers.push(Answer {
                step,
                author,
                about: log.0,
                settles: true,
            });
        }
        for (case, is_there) in found {
            self.add_if(case, is_there);
        }
    }

    fn look_at_moved_folders(&mut self, step: StepNo, seen: &BTreeSet<StepNo>) {
        let mut created = BTreeSet::new();
        for op in self.ops(step).to_vec() {
            if let Op::Create { node, .. } = op {
                created.insert(node);
            }
            let Op::Move { node, .. } = op else {
                continue;
            };
            if node.kind() != Some(NodeKind::Dir) {
                continue;
            }
            let before: Vec<StepNo> = seen.iter().copied().filter(|old| *old != step).collect();
            let open: BTreeSet<NodeId> = self
                .open(&before)
                .into_iter()
                .map(|(node, _)| node)
                .collect();
            let mut parents = BTreeMap::new();
            let mut was_created = false;
            for op in before.iter().flat_map(|old| self.ops(*old)) {
                match op {
                    Op::Create {
                        node: new, parent, ..
                    } => {
                        was_created |= *new == node;
                        parents.entry(*new).or_insert(*parent);
                    }
                    Op::Move { node, parent, .. } => {
                        parents.insert(*node, *parent);
                    }
                    _ => {}
                }
            }
            let holds = |inner: &NodeId| {
                let above = std::iter::successors(parents.get(inner), |above| parents.get(above));
                // There can be circles.
                above.take(parents.len()).any(|above| *above == node)
            };
            if was_created && !open.contains(&node) && open.iter().any(holds) {
                self.cases.insert(match created.contains(&node) {
                    true => Case::MoveDeletedFolder,
                    false => Case::MoveDeletedFolderOnly,
                });
            }
        }
    }

    fn look_at_later_removals(&mut self) {
        let removals = self
            .authors
            .keys()
            .filter_map(|step| match &self.inputs[step] {
                Input::Cut(Cut::Device { device, .. }) => Some((*step, *device)),
                _ => None,
            });
        let removals: Vec<(StepNo, DeviceId)> = removals.collect();
        for answer in std::mem::take(&mut self.answers) {
            let is_removed = |device, times: &dyn Fn(&StepNo) -> bool| {
                let mut removals = removals.iter();
                removals.any(|(step, removed)| *removed == device && times(step))
            };
            let is_again = is_removed(answer.about, &|step| *step < answer.step)
                && is_removed(answer.about, &|step| *step > answer.step);
            let is_author = is_removed(answer.author, &|step| *step > answer.step);
            self.add_if(Case::RemovedAfterSettle, answer.settles && is_again);
            self.add_if(Case::RemovedAfterAnswer, !answer.settles && is_again);
            self.add_if(Case::SettlerRemoved, answer.settles && is_author);
            self.add_if(Case::AnswererRemoved, !answer.settles && is_author);
        }
    }

    /// Whether an entry is outside a removal of its device that `held` has.
    fn is_cut_off(&self, entry: StepNo, held: &[StepNo]) -> bool {
        let device = self.run.story.entry(entry).log.0;
        held.iter().any(|cut| {
            let cut = &self.inputs[cut];
            matches!(cut, Input::Cut(Cut::Device { device: removed, .. }) if *removed == device)
                && !ends(cut)
                    .iter()
                    .filter_map(|end| self.find_entry(end.hash))
                    .any(|end| self.branch(end).any(|kept| kept == entry))
        })
    }

    fn look_at_thieves_together(&mut self, arrived: &[Arrival]) {
        let held = &steps(arrived)[..];
        let is_there = held.iter().any(|step| {
            let Some(voucher) = self.entry(*step).map(|entry| entry.at.device) else {
                return false;
            };
            self.run.stolen.contains(&voucher)
                && !self.knows_removal(held, voucher)
                && self.deps(*step).iter().any(|dep| {
                    let named = self.find_entry(dep.hash);
                    let named = named.filter(|named| held.contains(named));
                    self.run.stolen.contains(&dep.entry.device)
                        && named.is_some_and(|named| self.is_cut_off(named, held))
                })
        });
        // This takes long, and most of the time there is nothing to find.
        if is_there {
            let inputs = self.inputs_of(arrived);
            let acts = Known::new(&inputs).acts_because_of(&self.run.stolen);
            self.add_if(Case::VouchedByThief, acts);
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
        for tip in everything_received(&BTreeSet::new(), &inputs, device).tips {
            let mut next = self.find_entry(tip.hash);
            while let Some(step) = next.filter(|step| !acting.contains(step)) {
                acting.push(step);
                next = self.run.story.entry(step).prev;
            }
        }
        // A step only names earlier ones.
        acting.sort_unstable();
        self.look_at_waiting(&arrived, &acting);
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
        let mut circles: Vec<Vec<NodeId>> = Vec::new();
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
                let mut path = vec![*node];
                while let Some(folder) = above.filter(|folder| *folder != node) {
                    path.push(*folder);
                    above = parents.get(folder);
                }
                match above {
                    Some(_) => {
                        found.push((case, true));
                        if !is_create {
                            circles.push(path);
                        }
                    }
                    None => {
                        parents.insert(*node, *parent);
                    }
                }
            }
        }
        let is_created = |node: &NodeId| creates.contains_key(node);
        let is_unknown = circles.iter().flatten().any(|node| !is_created(node));
        found.push((Case::CircleWithoutCreate, is_unknown));
        let open = self.open(&acting);
        let is_open = |node: &NodeId| open.iter().any(|(other, _)| other == node);
        for (node, folder) in &parents {
            let is_shown = node.kind() != Some(NodeKind::Dir) && is_open(node);
            found.push((Case::FileWithoutCreate, is_shown && !is_created(node)));
            let keeps = !is_created(node) && is_created(folder) && !is_open(folder);
            found.push((Case::KeepsDeletedFolder, is_shown && keeps));
            let is_inside = !is_created(folder) && parents.contains_key(folder);
            found.push((Case::InFolderWithoutCreate, is_shown && is_inside));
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

impl Replay<'_> {
    /// The versions that no acting entry closes.
    fn open(&self, acting: &[StepNo]) -> BTreeSet<(NodeId, VersionId)> {
        let mut open = BTreeSet::new();
        let mut closed = BTreeSet::new();
        for step in acting {
            let hash = self.entry(*step).expect("an entry").hash;
            for (i, op) in (0..).zip(self.ops(*step)) {
                let own = |op| VersionId::OtherEntry { hash, op };
                match op {
                    Op::Create { node, .. } if node.kind() == Some(NodeKind::Dir) => {
                        open.insert((*node, own(i)));
                    }
                    Op::Put { node, .. } => {
                        open.insert((*node, own(i)));
                    }
                    _ => {}
                }
                if let Op::Put { node, .. } | Op::Delete { node, .. } = op {
                    closed.extend(base(op).iter().map(|version| match *version {
                        VersionId::SameEntry { op } => (*node, own(op)),
                        VersionId::OtherEntry { .. } => (*node, *version),
                    }));
                }
            }
        }
        &open - &closed
    }

    /// Entries that are not in their place because one is missing.
    fn look_at_waiting(&mut self, arrived: &[StepNo], acting: &[StepNo]) {
        let is_missing = |step: StepNo| {
            let mut branch = self.branch(step);
            branch.any(|step| !arrived.contains(&step))
        };
        let story = &self.run.story;
        let entries = || arrived.iter().filter(|step| self.entry(**step).is_some());
        let follows_waiting = entries().any(|step| {
            let prev = story.entry(*step).prev;
            prev.is_some_and(|prev| {
                let is_other = story.entry(prev).log != story.entry(*step).log;
                is_other && arrived.contains(&prev) && is_missing(prev)
            })
        });
        let is_waiting = |deletion: StepNo| {
            let at = self.entry(deletion).expect("an entry").at;
            let mut named = Vec::new();
            for cut in arrived {
                if let Input::Cut(Cut::Device { device, logs }) = &self.inputs[cut]
                    && *device == at.device
                {
                    let ends = logs.get(&at.incarnation).into_iter().flatten();
                    let ends = ends.map(|end| {
                        let entry = self.find_entry(end.hash);
                        let fits = entry.is_some_and(|step| {
                            self.entry(step).is_some_and(|e| e.at.seq == end.seq)
                        });
                        (end.seq, fits && !entry.is_some_and(is_missing))
                    });
                    named.push(ends.collect::<Vec<(u64, bool)>>());
                }
            }
            let is_here = named.iter().any(|ends| ends.iter().all(|(_, here)| *here));
            let mut ends = named.iter().flatten();
            !is_here && ends.any(|(seq, here)| !here && *seq > at.seq)
        };
        let deletions = acting.iter().copied().filter(|step| {
            let mut ops = self.ops(*step).iter();
            ops.any(|op| matches!(op, Op::Delete { .. }))
        });
        let mut members = acting.iter().filter(|step| {
            let author = self.entry(**step).expect("an entry").at.device;
            !self.removed.contains(&author)
        });
        let waiting: Vec<StepNo> = deletions.filter(|step| is_waiting(*step)).collect();
        let counts = members.any(|step| waiting.iter().any(|old| self.seen[step].contains(old)));
        self.add_if(Case::FollowsWaitingLog, follows_waiting);
        self.add_if(Case::DeletionBeforeMissingEnd, counts);
    }
}

fn is_open(arrived: &[Arrival], step: StepNo) -> bool {
    let form = Form::Original;
    arrived.contains(&Arrival { step, form })
}

/// An operation of an entry.
type Named = (StepNo, u16);

/// The versions or pins that the operation takes away.
fn named_by(op: &Op) -> &[VersionId] {
    match op {
        Op::Unpin { pins, .. } => pins,
        _ => base(op),
    }
}

fn node_of(op: &Op) -> Option<NodeId> {
    match op {
        Op::Put { node, .. } | Op::Delete { node, .. } | Op::Unpin { node, .. } => Some(*node),
        _ => None,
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
