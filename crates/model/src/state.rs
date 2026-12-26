//! The state of a folder, kept up to date as entries arrive.

mod answers;

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use wire::{
    ChunkRef, DeviceId, EntryRef, Hash32, LogHead, Manifest, NodeId, NodeKind, Op, VersionId,
};

use crate::duty::{Lifted, Mark};
use crate::input::{Cut, Entry, LogId};
use crate::log::{Arrival, EntryNo, Logs, OpNo, deletes};
use crate::lost;
use crate::snapshot::{
    FileVersion, LogView, Misplaced, NodeView, Notice, OpId, Order, Snapshot, VersionView,
};
use crate::versions::{Node, Nodes, node_of};
use crate::vouch::Applied;

/// A folder as this device knows it.
///
/// Entries can arrive in any order. Those that have to wait are kept until they can act.
#[derive(Debug, Clone)]
pub struct FolderState {
    own: DeviceId,
    applied: Applied,
    logs: Logs,
    nodes: Nodes,
    /// Names of versions and pins in entries that cannot be read yet or have not arrived, each
    /// with the operation that has the name. Refused entries are left out: nobody will ever read
    /// them.
    unknown: BTreeSet<(OpId, OpNo)>,
    /// The shown nodes without a place, and those in a folder that nothing creates.
    homeless: BTreeSet<NodeId>,
}

/// What new entries or cuts have changed. If something is named here, the caller has to read it again.
/// Some of it can look the same as before.
///
/// This says nothing about [`FolderState::missing`]. The list can be shorter or longer after
/// every entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changed {
    /// Entries that act now, by themselves or by name, in the [order](crate::snapshot::Order) that
    /// decides which operation wins: if two of them rename a file, the later one gives the name. So
    /// every entry comes after those that it follows.
    pub applied: Vec<LogHead>,
    /// Entries that do not act any more, neither by themselves nor by name. Only the removal of a
    /// device causes this.
    pub dropped: Vec<LogHead>,
    /// Entries that turned out to be in a wrong place.
    pub rejected: Vec<LogHead>,
    /// All nodes with another [`NodeView`], other pins, idle ones too, other messages, or another
    /// question in [`Snapshot::postponed`]. A message or a question about an operation belongs to the
    /// node that the operation names.
    ///
    /// If a node is here, the [names](FolderState::list) of others can change too: of those in its
    /// folder, and after a move of those in the folder where it was before. They are not here for
    /// that.
    pub nodes: BTreeSet<NodeId>,
    /// All logs with another [`LogView`], other messages, or other entries in [`Snapshot::declined`].
    /// Such an entry belongs to the log in its name, whether it is here or not.
    pub logs: BTreeSet<LogId>,
    /// The marks that are new or larger after this call. Always empty so far.
    pub marks: BTreeMap<LogHead, Mark>,
    /// What this call has added to [`Lifted`]. Always empty so far.
    pub lifted: Lifted,
}

impl FolderState {
    /// The state without any entries.
    ///
    /// `own` is this device. `applied` are the last entries of all branches that it had
    /// [applied](Self::applied) before the program was started again. Neither changes the
    /// [snapshot](Self::snapshot).
    ///
    /// Pass all entries that this device has kept before looking at [`missing`](Self::missing) and
    /// [`can_continue`](Self::can_continue). Until then, all of `applied` are missing.
    ///
    /// `cuts` are all cuts that this device knows, in any order. If one of them came after the
    /// entries, some entries that it had stopped would act until then. The device would take them for
    /// applied and [vouch](Self::to_vouch) for them, also for those of a thief.
    pub fn new(
        own: DeviceId,
        applied: BTreeSet<LogHead>,
        cuts: impl IntoIterator<Item = Cut>,
    ) -> Self {
        let mut state = Self {
            own,
            applied: Applied::new(applied),
            logs: Logs::default(),
            nodes: Nodes::default(),
            unknown: BTreeSet::new(),
            homeless: BTreeSet::new(),
        };
        state.cut(cuts);
        state
    }

    /// Takes entries, whatever arrived before them.
    ///
    /// If there are many, pass all of them in one call, and read the answers once after it.
    /// [`log`](Self::log) and [`missing`](Self::missing) go through all names that entries still
    /// wait for. So with a call after every entry, the time would grow with the number of these
    /// names. And if a call brings old operations on folders, all later ones are carried out
    /// again, once for the whole call.
    ///
    /// A thief can name an entry that nobody has, with a huge number. Everything that is written after
    /// it has to come after all entries of the named log. So as long as the name is here, every call
    /// with a new entry of that log can move the whole folder in the [order](crate::snapshot::Order),
    /// however small the entry is. For 100,000 files this takes about 0.1 seconds on a laptop, for
    /// 500,000 about 0.6 seconds, and with 60,000 such names up to 2.5 seconds. One call does this
    /// once, whatever the number of entries in it. The caller has to collect entries, and to limit how
    /// often it makes a call for one device.
    ///
    /// If another device sends entries and cuts together, pass the [cuts](Self::cut) first. Otherwise
    /// entries that a cut stops would act until then, and this device would have to
    /// [vouch](Self::to_vouch) for them.
    ///
    /// An entry that is here already changes nothing, unless more is known about its
    /// [`content`](Entry::content) now. An entry in a wrong place may be noticed only when the
    /// one before it arrives.
    pub fn insert(&mut self, entries: impl IntoIterator<Item = Entry>) -> Changed {
        let mut arrival = Arrival::default();
        for entry in entries {
            self.logs.insert(entry, &mut arrival);
        }
        self.update(arrival)
    }

    /// Takes records that say where logs end. One that is here already changes nothing.
    ///
    /// Pass those that arrive together in one call. There is no state between them. If each came in its
    /// own call, one that closes a log could let an entry act that the next one stops again.
    ///
    /// What has acted until now was applied, and this device [vouches](Self::to_vouch) for it. So pass
    /// cuts before the entries that arrive together with them, and pass those that are known when the
    /// program starts to [`new`](Self::new).
    ///
    /// If entries stop acting, this takes about as long as it took when all entries arrived.
    pub fn cut(&mut self, cuts: impl IntoIterator<Item = Cut>) -> Changed {
        let mut arrival = Arrival::default();
        self.logs.cut(cuts, &mut arrival);
        self.update(arrival)
    }

    /// The last entry of every branch that this device has ever applied, whether it still acts or
    /// not. The caller has to keep this, and pass it to [`new`](Self::new) when the program starts
    /// again.
    pub fn applied(&self) -> &BTreeSet<LogHead> {
        self.applied.ends()
    }

    /// The entries that this device has to vouch for: entries of removed devices that it has applied
    /// and that do not act any more, whatever the reason. Only the last one of each branch is here.
    /// Empty as long as no device is removed, and if this device is removed itself.
    ///
    /// Entries for which a device vouches already are left out, this one or another that was not
    /// removed. If they still do not act, they wait for others, and to vouch for them again would
    /// change nothing. If all of these devices are removed, the entries are here again. An entry that
    /// this device has lost is not here until it arrives again. [`missing`](Self::missing) asks for it.
    ///
    /// To vouch for them, the caller writes entries with [`deps_for`](Self::deps_for) until this is
    /// empty. Only then it changes files on the disk. It can wait with this while
    /// [`missing_ends`](LogView::missing_ends) of a removed device is not empty. If its own log
    /// [cannot go on](Self::can_continue), it begins a new one.
    ///
    /// The caller has to look at this after every change and every start: a vouching that is written
    /// already can get lost, or its device can be removed.
    pub fn to_vouch(&self) -> BTreeSet<LogHead> {
        let names = self.logs.to_vouch(self.own, self.applied.ends());
        names.into_iter().collect()
    }

    /// Brings the nodes up to date.
    fn update(&mut self, mut arrival: Arrival) -> Changed {
        self.logs.finish(&mut arrival);
        self.applied.update(&self.logs, &arrival);
        let mut nodes = BTreeSet::new();
        for refused in &arrival.rejected {
            self.take_names_of(refused.hash);
        }
        let Arrival {
            dropped,
            retimed,
            switched,
            ..
        } = &arrival;
        if !dropped.is_empty() || !retimed.is_empty() || !switched.is_empty() {
            self.change_old(&arrival, &mut nodes);
        }
        for entry in arrival.opened {
            let hash = self.logs.head(entry).hash;
            for (OpId { op, .. }, by) in self.take_names_of(hash) {
                let target = OpNo { entry, op };
                self.nodes.add_name(&self.logs, by, target, &mut nodes);
            }
        }
        for entry in &arrival.applied {
            for (no, op) in self.logs.ops(*entry) {
                self.nodes.add(&self.logs, no, op, &mut nodes);
                add_names(
                    &self.logs,
                    &mut self.nodes,
                    &mut self.unknown,
                    (no, op),
                    &mut nodes,
                );
            }
        }
        self.nodes.settle(&self.logs, &mut nodes);
        for id in &nodes {
            if self.is_homeless(*id) {
                self.homeless.insert(*id);
            } else {
                self.homeless.remove(id);
            }
        }
        // The nodes take the entries as if they had come one by one. So nothing is named only because
        // an entry was undone by another one that began to act before it.
        let mut applied = arrival.applied;
        applied.sort_unstable_by_key(|entry| {
            let first = OpNo {
                entry: *entry,
                op: 0,
            };
            self.logs.order(first)
        });
        let heads = |entries: &[EntryNo]| entries.iter().map(|no| self.logs.head(*no)).collect();
        let dropped: Vec<EntryNo> = arrival.dropped.iter().map(|(no, _)| *no).collect();
        Changed {
            applied: heads(&applied),
            dropped: heads(&dropped),
            rejected: arrival.rejected,
            nodes,
            logs: arrival.logs,
            marks: BTreeMap::new(),
            lifted: Lifted::new(),
        }
    }

    /// Brings the operations up to date that are here already.
    fn change_old(&mut self, arrival: &Arrival, changed: &mut BTreeSet<NodeId>) {
        let new: BTreeSet<EntryNo> = arrival.applied.iter().copied().collect();
        let known = self.logs.acting_entries().filter(|no| !new.contains(no));
        let known: Vec<EntryNo> = known.collect();
        if !arrival.dropped.is_empty() || !arrival.switched.is_empty() {
            self.take_back(arrival, &known, changed);
        }
        let logs = &self.logs;
        let reordered = arrival.retimed.iter().flat_map(|(entry, time)| {
            let ops = logs.ops(*entry);
            ops.map(|(no, _)| (no, logs.order_at(no, *time)))
        });
        self.nodes.reorder(logs, reordered, &known, changed);
    }

    /// Takes back what entries did that do not act any more, or that can delete something only now or
    /// not any more. For the nodes in their operations, everything is computed once more from the
    /// `known` entries.
    fn take_back(&mut self, arrival: &Arrival, known: &[EntryNo], changed: &mut BTreeSet<NodeId>) {
        let dropped = arrival.dropped.iter().map(|(no, _)| *no);
        let entries: BTreeSet<EntryNo> = dropped.chain(arrival.switched.iter().copied()).collect();
        self.unknown.retain(|(_, by)| !entries.contains(&by.entry));
        let switched = arrival.switched.iter().flat_map(|no| self.logs.ops(*no));
        let mut ids: BTreeSet<NodeId> = switched.filter_map(|(_, op)| node_of(op)).collect();
        for (entry, time) in &arrival.dropped {
            for (no, op) in self.logs.ops(*entry) {
                let Some(id) = node_of(op) else {
                    continue;
                };
                ids.insert(id);
                if id.kind() == Some(NodeKind::Dir)
                    && matches!(op, Op::Create { .. } | Op::Move { .. })
                {
                    self.nodes.take_back(self.logs.order_at(no, *time));
                }
            }
        }
        self.nodes.forget(&self.logs, &ids, changed);
        for (no, op) in known.iter().flat_map(|entry| self.logs.ops(*entry)) {
            if node_of(op).is_some_and(|id| ids.contains(&id)) {
                self.nodes.add_again(&self.logs, no, op, changed);
                add_names(
                    &self.logs,
                    &mut self.nodes,
                    &mut self.unknown,
                    (no, op),
                    changed,
                );
            }
        }
    }

    /// The names in [`unknown`](Self::unknown) that belong to this entry. They do not wait any more:
    /// either the entry can be read now, or it was refused.
    fn take_names_of(&mut self, hash: Hash32) -> Vec<(OpId, OpNo)> {
        let id = |op| OpId { entry: hash, op };
        let names = (id(0), OpNo::FIRST)..=(id(u16::MAX), OpNo::LAST);
        let names = self.unknown.range(names);
        let names: Vec<_> = names.copied().collect();
        for name in &names {
            self.unknown.remove(name);
        }
        names
    }

    /// One log of the [snapshot](Self::snapshot).
    pub fn log(&self, log: LogId) -> Option<LogView> {
        self.logs.view(log)
    }

    /// Entries in a wrong place. The user has to know about them, but nothing depends on them.
    pub fn rejected(&self) -> &BTreeMap<LogHead, Misplaced> {
        self.logs.rejected()
    }

    /// The entries to ask other devices for. They are not here, but another entry has them in
    /// `deps` or as the one before it.
    ///
    /// The ends of all cuts are here too, and the entries of removed devices that somebody vouches for.
    /// What an entry names that does not count is left out, because a thief can make up names.
    ///
    /// So are the ends of all branches that this device has [applied](Self::applied) and lost since, also
    /// those of its own logs. Nothing takes them from the list before they arrive: neither the end of a
    /// closed log nor the removal of the device nor a `Settle`. Such an entry can still act for others,
    /// or this device has to [vouch](Self::to_vouch) for it once it is here.
    ///
    /// An entry that the caller has erased on purpose, for example because a checkpoint covers it, must
    /// not be in the `applied` of [`new`](Self::new). It would be asked for without an end.
    ///
    /// If one of all these entries is here, but not accepted, the one that is missing before it is here
    /// instead. A name with the hash of a [rejected](Self::rejected) entry is left out: that entry has
    /// arrived, and there is no other one with its hash.
    ///
    /// Entries that are named only in `base`, `Pin` or `Unpin` are left out. Such a name is only a
    /// hash, so nobody knows the log and the number.
    pub fn missing(&self) -> Vec<LogHead> {
        self.logs.missing(self.applied.ends())
    }

    /// The `deps` for the next entry of this log: the end of every branch of other logs that
    /// this log has not named yet.
    ///
    /// There are never more than fit into an entry without operations. The rest comes once an
    /// entry with these is here.
    ///
    /// If this device has to [vouch](Self::to_vouch) for entries, they are here too, before all others.
    /// Once an entry names them, they are not here any more, even if they still do not act. No other
    /// entry is here that does not act, because this device would vouch for it.
    ///
    /// It is best to vouch with separate entries that have no operations. As long as an end that a
    /// removal names has not arrived, an entry that vouches for others of the removed device can have to
    /// wait for them, and its own operations would wait too.
    pub fn deps_for(&self, log: LogId) -> Vec<LogHead> {
        let vouch = self.logs.to_vouch(self.own, self.applied.ends());
        self.logs.deps_for(log, vouch)
    }

    /// `false` if the log has a fork or has stopped, and if there is a cut of it, even when its ends
    /// have not arrived. Then its device has to begin a new log.
    ///
    /// Also `false` as long as an entry of this log is not accepted that this device has
    /// [applied](Self::applied) before. It was lost, and the next entry would make a fork.
    /// [`missing`](Self::missing) asks for it, or for one before it. Once all of them are accepted, the
    /// log can go on, unless something else is in the way. The device does not have to wait for that, it
    /// can begin a new log.
    ///
    /// This cannot know about entries that only others have. After this device was restored from a copy,
    /// others can have more entries of its log than `applied` names, and the next one would make a fork.
    /// So before writing, the caller also has to check that [`missing`](Self::missing) names no entry of
    /// this log.
    ///
    /// Nor can it know about an entry that this device has written and lost before it acted, because
    /// `applied` never had it. The caller has to keep the last entry that it wrote in every log of its
    /// own, and must not go on with the log while that one is not here.
    pub fn can_continue(&self, log: LogId) -> bool {
        self.logs.can_continue(log, self.applied.ends())
    }

    /// The accepted entries that an entry covers: the entry itself, those before it on its branch,
    /// all that `deps` on this branch name, and those before them. What the `deps` of other
    /// branches name is not covered. There are none if the entry does not act.
    pub fn covered(&self, entry: Hash32) -> BTreeSet<Hash32> {
        self.logs.covered(entry)
    }

    /// One node of the [snapshot](Self::snapshot). It has all versions that nothing has closed,
    /// also those with equal contents. An edit or a deletion has to name all of them.
    pub fn node(&self, id: NodeId) -> Option<NodeView> {
        self.view(id, self.nodes.get(id)?)
    }

    /// The nodes with this [parent](NodeView::place), shown or not. The parent does not have to
    /// be known.
    pub fn children(&self, dir: NodeId) -> Vec<NodeId> {
        self.nodes.children(dir).collect()
    }

    pub fn snapshot(&self) -> Snapshot {
        let mut snapshot = Snapshot::default();
        for id in self.logs.ids() {
            if let Some(view) = self.logs.view(id) {
                snapshot.logs.insert(id, view);
            }
            if self.logs.is_forked(id) {
                snapshot.notices.insert(Notice::Forked(id));
            }
        }
        let skipped = self.nodes.skipped_moves().map(|no| self.logs.id(no));
        snapshot.notices.extend(skipped.map(Notice::MoveSkipped));
        let unseen = self.nodes.unseen_renames();
        snapshot
            .notices
            .extend(unseen.map(Notice::RenamedAndDeleted));
        snapshot.notices.extend(self.unconfirmed());
        let lost = lost::chains(&self.logs).into_iter();
        snapshot.notices.extend(lost.map(Notice::Recoverable));
        for (id, node) in self.nodes.iter() {
            let pins = node
                .pins()
                .filter(|(_, version)| self.logs.acts(version.entry));
            let pins: BTreeSet<_> = pins
                .map(|(pin, version)| (self.logs.id(pin), self.logs.id(version)))
                .collect();
            if !pins.is_empty() {
                snapshot.pins.insert(id, pins);
            }
            if let Some(view) = self.view(id, node) {
                self.add_notices(&view, &mut snapshot.notices);
                snapshot.nodes.insert(id, view);
            }
        }
        snapshot
    }

    /// Every `Delete` and `Unpin` of a removed device about which the user has to decide.
    fn unconfirmed(&self) -> impl Iterator<Item = Notice> {
        let ops = self.logs.powerless().flat_map(|no| self.logs.ops(no));
        ops.filter_map(|(no, op)| {
            let asked = self.undecided(no, op).map(|(about, _)| self.logs.id(about));
            let asked: BTreeSet<OpId> = asked.collect();
            if asked.is_empty() {
                return None;
            }
            let id = self.logs.id(no);
            match op {
                Op::Delete { .. } => Some(Notice::UnconfirmedDelete {
                    delete: id,
                    versions: asked,
                }),
                Op::Unpin { .. } => Some(Notice::UnconfirmedUnpin {
                    unpin: id,
                    pins: asked,
                }),
                _ => None,
            }
        })
    }

    /// The versions that this `Delete` would close now, or the pins that this `Unpin` would cancel,
    /// each with the version that is closed or pinned.
    fn undecided(&self, no: OpNo, op: &Op) -> impl Iterator<Item = (OpNo, OpNo)> {
        let node = node_of(op).and_then(|id| self.nodes.get(id));
        let names = if deletes(op) { names(op) } else { &[] };
        let is_unpin = matches!(op, Op::Unpin { .. });
        names.iter().filter_map(move |name| {
            let node = node?;
            let target = match *name {
                VersionId::SameEntry { op } => OpNo { op, ..no },
                VersionId::OtherEntry { hash, op } => OpNo {
                    entry: self.logs.readable(hash)?,
                    op,
                },
            };
            if is_unpin {
                let version = node.pinned_by(target)?;
                self.logs.acts(version.entry).then_some((target, version))
            } else {
                node.has_version(target).then_some((target, target))
            }
        })
    }

    fn view(&self, id: NodeId, node: &Node) -> Option<NodeView> {
        let versions = node.versions().map(|version| VersionView {
            id: self.logs.id(version),
            order: self.logs.order(version),
            file: self.logs.op(version).and_then(file_version),
        });
        let created = node.created();
        node.is_known().then(|| {
            let mut versions: Vec<VersionView> = versions.collect();
            versions.sort_unstable_by_key(|version| Reverse(version.order));
            NodeView {
                id,
                kind: created.and_then(|_| id.kind()),
                created: created.map(|created| self.logs.order(created)),
                place: self
                    .place(node)
                    .map(|(parent, name)| (parent, name.to_owned())),
                versions,
                shown: node.is_shown(),
            }
        })
    }

    /// Where the node lies.
    fn place(&self, node: &Node) -> Option<(NodeId, &str)> {
        self.place_in(node.placed_by()?)
    }

    /// The parent and the name in the smallest `Create`, even if it would close a circle.
    fn first_place(&self, node: &Node) -> Option<(NodeId, &str)> {
        self.place_in(node.created()?)
    }

    fn place_in(&self, no: OpNo) -> Option<(NodeId, &str)> {
        match self.logs.op(no)? {
            Op::Create { parent, name, .. } | Op::Move { parent, name, .. } => {
                Some((*parent, name))
            }
            _ => None,
        }
    }

    pub(crate) fn is_created(&self, id: NodeId) -> bool {
        let node = self.nodes.get(id);
        id == NodeId::ROOT || node.is_some_and(|node| node.created().is_some())
    }

    fn is_homeless(&self, id: NodeId) -> bool {
        let node = self.nodes.get(id).filter(|node| node.is_shown());
        node.is_some_and(|node| {
            let place = self.place(node);
            place.is_none_or(|(parent, _)| !self.is_created(parent))
        })
    }

    /// The nodes that are shown in the root because they have no parent. If the `Create` of a node
    /// would close a circle and no `Move` places the node, the name and the parent in this `Create`
    /// are in `place` here, but not in [`node`](Self::node).
    pub(crate) fn homeless(&self) -> impl Iterator<Item = NodeView> {
        self.homeless.iter().filter_map(|id| {
            let node = self.nodes.get(*id)?;
            let mut view = self.view(*id, node)?;
            if view.place.is_none() {
                let place = self.first_place(node);
                view.place = place.map(|(parent, name)| (parent, name.to_owned()));
            }
            Some(view)
        })
    }

    fn add_notices(&self, view: &NodeView, notices: &mut BTreeSet<Notice>) {
        if view.shown {
            if view.created.is_none() {
                notices.insert(Notice::NoCreate(view.id));
            }
            let has_parent = match &view.place {
                Some((parent, _)) => self.is_created(*parent),
                // Without a `Create` and a `Move`, no parent was ever named.
                None => view.created.is_none(),
            };
            if !has_parent {
                notices.insert(Notice::NoParent(view.id));
            }
        }
        if exec_differs(&view.versions) {
            notices.insert(Notice::ExecDiffers(view.id));
        }
    }

    /// The same as [`Snapshot::state_hash`].
    pub fn state_hash(&self) -> Hash32 {
        self.snapshot().state_hash()
    }
}

/// Adds the versions and pins that an operation names, if it has an effect. If the entry of a name
/// cannot be read yet, it goes to `unknown`.
fn add_names(
    logs: &Logs,
    nodes: &mut Nodes,
    unknown: &mut BTreeSet<(OpId, OpNo)>,
    (no, op): (OpNo, &Op),
    changed: &mut BTreeSet<NodeId>,
) {
    if !logs.has_effect(no, op) {
        // But the user has to know about it.
        changed.extend(node_of(op));
        return;
    }
    for name in names(op) {
        let target = match *name {
            VersionId::SameEntry { op } => OpNo { op, ..no },
            VersionId::OtherEntry { hash, op } => match logs.readable(hash) {
                Some(entry) => OpNo { entry, op },
                None if logs.is_refused(hash) => continue,
                None => {
                    unknown.insert((OpId { entry: hash, op }, no));
                    continue;
                }
            },
        };
        nodes.add_name(logs, no, target, changed);
    }
}

/// The versions and pins that an operation names.
fn names(op: &Op) -> &[VersionId] {
    match op {
        Op::Put { base, .. } | Op::Delete { base, .. } => base,
        Op::Pin { version, .. } => std::slice::from_ref(version),
        Op::Unpin { pins, .. } => pins,
        Op::Create { .. }
        | Op::Move { .. }
        | Op::PackAdded { .. }
        | Op::PackRetired { .. }
        | Op::Ack { .. }
        | Op::Settle { .. }
        | Op::Restate { .. } => &[],
    }
}

fn file_version(op: &Op) -> Option<FileVersion> {
    match op {
        Op::Put {
            manifest,
            mtime,
            exec,
            ..
        } => Some(FileVersion {
            manifest: manifest.clone(),
            mtime: *mtime,
            exec: *exec,
        }),
        _ => None,
    }
}

/// Whether two versions have equal manifests, but only one of them is executable.
fn exec_differs(versions: &[VersionView]) -> bool {
    if versions.len() < 2 {
        return false;
    }
    let mut known: BTreeMap<Vec<u8>, bool> = BTreeMap::new();
    let mut files = versions.iter().filter_map(|version| version.file.as_ref());
    files.any(|file| {
        let manifest = manifest_key(&file.manifest);
        *known.entry(manifest).or_insert(file.exec) != file.exec
    })
}

/// Only equal contents have equal keys.
fn manifest_key(manifest: &Manifest) -> Vec<u8> {
    let mut key = Encoder::default();
    key.manifest(manifest);
    key.0
}

impl Snapshot {
    /// Covers what is left after old entries and deleted nodes are cleaned up: the shown nodes
    /// with their versions, the pins, and the end of every branch with its logical time.
    ///
    /// Two devices with the same entries get the same hash. It is only for comparing states:
    /// how it is computed can change with every version of the program.
    pub fn state_hash(&self) -> Hash32 {
        let mut out = Encoder::default();
        let tips = self.logs.values().flat_map(|log| &log.tips);
        out.list(tips, |out, (tip, time)| {
            out.entry(&tip.entry);
            out.bytes(&tip.hash.0);
            out.number(*time);
        });
        let shown = self.nodes.values().filter(|node| node.shown);
        out.list(shown, Encoder::node);
        let pins = self.pins.iter();
        let pins = pins.flat_map(|(node, pins)| pins.iter().map(move |pin| (node, pin)));
        out.list(pins, |out, (node, (pin, version))| {
            out.bytes(&node.0);
            out.op(pin);
            out.op(version);
        });
        crypto::state_hash(&out.0)
    }
}

/// Writes values so that different ones give different bytes: every number has 8 bytes, and
/// every list and every text begins with its length.
#[derive(Default)]
struct Encoder(Vec<u8>);

impl Encoder {
    /// Only for values with a fixed length.
    fn bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    fn number(&mut self, number: u64) {
        self.bytes(&number.to_le_bytes());
    }

    fn list<T>(&mut self, items: impl IntoIterator<Item = T>, write: impl Fn(&mut Self, T)) {
        let start = self.0.len();
        self.number(0);
        let mut len = 0u64;
        for item in items {
            write(self, item);
            len += 1;
        }
        self.0[start..start + 8].copy_from_slice(&len.to_le_bytes());
    }

    fn option<T>(&mut self, value: Option<T>, write: impl Fn(&mut Self, T)) {
        self.list(value, write);
    }

    fn entry(&mut self, at: &EntryRef) {
        self.bytes(&at.device.0);
        self.number(at.incarnation);
        self.number(at.seq);
    }

    fn op(&mut self, id: &OpId) {
        self.bytes(&id.entry.0);
        self.number(id.op.into());
    }

    fn order(&mut self, order: &Order) {
        self.number(order.time);
        self.entry(&order.at);
        self.bytes(&order.entry.0);
        self.number(order.op.into());
    }

    fn node(&mut self, node: &NodeView) {
        // The kind is a part of the ID.
        let NodeView {
            id,
            kind: _,
            created,
            place,
            versions,
            shown: _,
        } = node;
        self.bytes(&id.0);
        self.option(created.as_ref(), Self::order);
        self.option(place.as_ref(), |out, (parent, name)| {
            out.bytes(&parent.0);
            out.number(name.len() as u64);
            out.bytes(name.as_bytes());
        });
        self.list(versions, |out, version| {
            // The ID is a part of the order.
            let VersionView { id: _, order, file } = version;
            out.order(order);
            out.option(file.as_ref(), Self::file);
        });
    }

    fn file(&mut self, file: &FileVersion) {
        let FileVersion {
            manifest,
            mtime,
            exec,
        } = file;
        self.manifest(manifest);
        self.bytes(&mtime.secs.to_le_bytes());
        self.number(mtime.nanos.into());
        self.number(u64::from(*exec));
    }

    fn manifest(&mut self, manifest: &Manifest) {
        let (kind, chunks, size) = match manifest {
            Manifest::Inline(chunks) => (0, chunks, 0),
            Manifest::Segmented { segments, size } => (1, segments, *size),
        };
        self.number(kind);
        self.number(size);
        self.list(chunks, |out, ChunkRef { id, len }| {
            out.bytes(&id.0);
            out.number((*len).into());
        });
    }
}

#[cfg(test)]
mod tests {
    use wire::{EntryBody, EpochId, Mtime, decode_body, encode_body};

    use super::*;
    use crate::input::Content;

    const FILE: u8 = 1;

    fn node(no: u16) -> NodeId {
        let mut id = [FILE; 16];
        id[..2].copy_from_slice(&no.to_be_bytes());
        NodeId(id)
    }

    /// The first entry of a new log. The format allows it.
    fn entry(log: u8, ops: Vec<Op>) -> Entry {
        let body = EntryBody {
            deps: vec![],
            wall_time_ms: 0,
            ops,
        };
        assert_eq!(decode_body(&encode_body(&body)).as_ref(), Ok(&body));
        Entry {
            at: EntryRef {
                device: DeviceId([log; 32]),
                incarnation: 1,
                seq: 1,
            },
            hash: Hash32([log; 32]),
            prev_hash: Hash32([0; 32]),
            epoch: EpochId {
                number: 1,
                hash: Hash32([1; 32]),
            },
            content: Content::Opened(body),
        }
    }

    fn delete(no: u16, base: impl Iterator<Item = VersionId>) -> Op {
        Op::Delete {
            node: node(no),
            base: base.collect(),
        }
    }

    fn put(no: u16) -> Op {
        Op::Put {
            node: node(no),
            base: vec![],
            manifest: Manifest::Inline(vec![]),
            mtime: Mtime { secs: 0, nanos: 0 },
            exec: false,
        }
    }

    fn rename(no: u16) -> Op {
        Op::Move {
            node: node(no),
            parent: NodeId::ROOT,
            name: "moved".to_owned(),
        }
    }

    /// Two bytes in an entry can name an operation. If all such names were kept, a few entries
    /// would fill the memory of every device.
    #[test]
    fn useless_references_are_not_kept() {
        let stored = |state: &FolderState| {
            let in_nodes = state.nodes.iter().map(|(_, node)| node.names());
            (state.unknown.len(), in_nodes.sum::<usize>())
        };
        let nothing = |no| delete(no, std::iter::empty());
        let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new(), []);

        // Operations of the same entry, but on other nodes.
        let mut ops: Vec<Op> = (0..127).map(nothing).collect();
        ops.extend((127..587).map(|no| {
            let names = (0..127).map(|op| VersionId::SameEntry { op });
            delete(no, names)
        }));
        let changed = state.insert([entry(1, ops)]);
        assert_eq!(changed.applied.len(), 1);
        assert_eq!(changed.nodes, BTreeSet::new());
        assert_eq!(stored(&state), (0, 0));
        assert_eq!(state.nodes.iter().count(), 0);

        // A pin of another node, and a version of another node in a pin.
        let same = |op| VersionId::SameEntry { op };
        let pin = |no, version| Op::Pin {
            node: node(no),
            version,
        };
        let unpin = Op::Unpin {
            node: node(2),
            pins: vec![same(1)],
        };
        let ops = vec![put(1), pin(1, same(0)), pin(2, same(0)), unpin];
        let mut other = FolderState::new(DeviceId([1; 32]), BTreeSet::new(), []);
        other.insert([entry(1, ops)]);
        assert_eq!(stored(&other), (0, 1));
        assert_eq!(other.nodes.iter().count(), 1);

        // Operations of an entry that comes later. Until then, the names have to be kept.
        let late = |op| VersionId::OtherEntry {
            hash: Hash32([3; 32]),
            op,
        };
        state.insert([entry(2, vec![delete(500, (0..127).map(late))])]);
        assert_eq!(stored(&state), (127, 0));
        state.insert([entry(3, (0..127).map(nothing).collect())]);
        assert_eq!(stored(&state), (0, 0));
        assert_eq!(state.nodes.iter().count(), 0);
    }

    /// A refused entry will never be readable, so nothing waits for it.
    #[test]
    fn names_of_refused_entries_are_forgotten() {
        let first = entry(1, vec![]);
        // Its number does not fit to the entry before it.
        let mut refused = entry(3, vec![]);
        refused.at = EntryRef { seq: 9, ..first.at };
        refused.prev_hash = first.hash;
        let name = VersionId::OtherEntry {
            hash: refused.hash,
            op: 0,
        };
        let names = entry(2, vec![delete(1, std::iter::once(name))]);

        // The entry is refused when the one before it arrives.
        let one_by_one = [
            [&first, &refused, &names],
            [&first, &names, &refused],
            [&refused, &names, &first],
            [&refused, &first, &names],
            [&names, &refused, &first],
            [&names, &first, &refused],
        ];
        for order in one_by_one {
            let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new(), []);
            let mut batch = state.clone();
            for entry in order {
                state.insert([entry.clone()]);
                let is_named = state.logs.readable(names.hash).is_some();
                let is_refused = !state.rejected().is_empty();
                assert_eq!(state.unknown.len(), usize::from(is_named && !is_refused));
            }
            batch.insert(order.map(Entry::clone));
            for state in [state, batch] {
                assert_eq!(state.rejected().len(), 1);
                assert_eq!(state.unknown.len(), 0);
            }
        }
    }

    /// Names in `Settle` that somebody has made up are never found. A new entry of their log is
    /// another replacement for them, but only until its author has seen them.
    #[test]
    fn made_up_names_do_not_change_times_forever() {
        const OWN: u8 = 1;
        const THIEF: u8 = 2;
        let name = |log: u8, seq: u64| {
            let mut hash = [log; 32];
            hash[..8].copy_from_slice(&seq.to_be_bytes());
            LogHead {
                entry: EntryRef {
                    device: DeviceId([log; 32]),
                    incarnation: 1,
                    seq,
                },
                hash: Hash32(hash),
            }
        };
        let write = |log, seq, deps, ops| {
            let mut entry = entry(log, ops);
            let LogHead { entry: at, hash } = name(log, seq);
            (entry.at, entry.hash) = (at, hash);
            if seq > 1 {
                entry.prev_hash = name(log, seq - 1).hash;
            }
            if let Content::Opened(body) = &mut entry.content {
                body.deps = deps;
            }
            entry
        };
        let mut state = FolderState::new(DeviceId([OWN; 32]), BTreeSet::new(), []);
        let mut recounts = |entries: Vec<Entry>| {
            let before = state.logs.recounts;
            state.insert(entries);
            state.logs.recounts - before
        };

        let own =
            |seqs: std::ops::RangeInclusive<u64>| seqs.map(|seq| write(OWN, seq, vec![], vec![]));
        assert_eq!(recounts(own(1..=5).collect()), 0);
        let made_up = (1000..1100).map(|seq| Op::Settle {
            entry: name(OWN, seq),
        });
        // The entry with the names is the last one, so nothing depends on it yet.
        assert_eq!(
            recounts(vec![write(THIEF, 1, vec![], made_up.collect())]),
            0
        );
        assert_eq!(recounts(own(6..=6).collect()), 1);
        assert_eq!(recounts(own(7..=20).collect()), 1);

        let seen = vec![name(THIEF, 1)];
        assert_eq!(recounts(vec![write(OWN, 21, seen, vec![])]), 0);
        for seq in 22..=50 {
            assert_eq!(recounts(own(seq..=seq).collect()), 0);
        }
        // Another branch has not seen the names.
        let mut fork = write(OWN, 21, vec![], vec![]);
        fork.hash = Hash32([9; 32]);
        assert_eq!(recounts(vec![fork]), 1);
        assert_eq!(recounts(own(51..=51).collect()), 0);
    }

    /// The last entry before a number can be far back on its branch. It is not searched for one entry
    /// at a time.
    #[test]
    fn long_branches_are_searched_in_large_steps() {
        const LEN: u16 = 2000;
        let hash = |seq: u16| {
            let mut hash = [1; 32];
            hash[..2].copy_from_slice(&seq.to_be_bytes());
            Hash32(hash)
        };
        let own = |seq: u16| {
            let mut entry = entry(1, vec![]);
            entry.at.seq = seq.into();
            entry.hash = hash(seq);
            entry.prev_hash = if seq == 1 {
                Hash32([0; 32])
            } else {
                hash(seq - 1)
            };
            entry
        };
        let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new(), []);
        state.insert((1..=LEN).map(own));
        for (log, seq) in (2..).zip([1, 2, 3, 500, 1000, LEN - 1, LEN, LEN + 1]) {
            // Nobody has another entry with this number.
            let name = LogHead {
                entry: EntryRef {
                    seq: seq.into(),
                    ..own(1).at
                },
                hash: Hash32([0xee; 32]),
            };
            state.logs.steps.set(0);
            state.insert([entry(log, vec![Op::Settle { entry: name }])]);
            let tips = state.log((DeviceId([log; 32]), 1)).unwrap().tips;
            assert_eq!(tips.into_values().collect::<Vec<_>>(), [u64::from(seq)]);
            // The length of the branch has 11 bits.
            assert!(state.logs.steps.get() <= 3 * 11, "{seq}");
        }
    }

    /// The first entry of a branch waits forever. Then thousands of entries count, one after another:
    /// somebody vouches for them, or a removal names them. The first one is not searched one entry at a
    /// time for each of them.
    #[test]
    fn waiting_branch_is_searched_in_large_steps() {
        const LEN: usize = 1000;
        for (is_fork, is_vouched) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut history = History::default();
            let lost = history.write(0, None, &[], vec![]);
            let first = history.write(1, None, &[lost], vec![]);
            let mut named = vec![first];
            for _ in 1..LEN {
                named.push(history.write(1, named.last().copied(), &[], vec![]));
            }
            if is_fork {
                // Many branches at the end of the long one.
                let end = named.last().copied();
                named = (0..LEN)
                    .map(|_| history.write(1, end, &[], vec![]))
                    .collect();
            }
            let vouching = history.0.len();
            let ends = named.iter().map(|no| history.0[*no].head());
            let removal = Cut::Device {
                device: history.0[first].at.device,
                list: ends.filter(|_| !is_vouched).collect(),
            };
            if is_vouched {
                let mut last = None;
                for no in named {
                    last = Some(history.write(2, last, &[no], vec![]));
                }
            }
            let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new(), [removal]);
            state.insert(history.0[1..vouching].iter().cloned());
            let changed = state.insert(history.0[vouching..].iter().cloned());
            // Nothing waits for entries of a closed log, so those that vouch act at once.
            let acting = changed.applied.len();
            assert_eq!(acting, if is_vouched { LEN } else { 0 });
            // The length of the branch has 10 bits.
            let steps = state.logs.steps.get();
            assert!(
                steps <= 3 * 10 * LEN,
                "{is_fork}, {is_vouched}: {steps} steps"
            );
            let changed = state.insert([history.0[lost].clone()]);
            assert_eq!(changed.applied.len(), history.0.len() - acting);
        }
    }

    /// The name of an entry has its hash, so two entries cannot name each other. If they do anyway,
    /// nothing goes wrong, and an entry still comes after the one before it.
    #[test]
    fn entries_that_name_each_other() {
        let chain = |log: u8, other: u8| {
            (1..=3).map(move |seq| {
                let name = LogHead {
                    entry: EntryRef {
                        device: DeviceId([other; 32]),
                        incarnation: 1,
                        seq: 2,
                    },
                    hash: Hash32([other + 1; 32]),
                };
                let mut entry = entry(log, vec![put(seq.into()), Op::Settle { entry: name }]);
                entry.at.seq = seq.into();
                entry.hash = Hash32([log + seq - 1; 32]);
                let before = if seq == 1 { 0 } else { log + seq - 2 };
                entry.prev_hash = Hash32([before; 32]);
                entry
            })
        };
        let entries: Vec<Entry> = chain(10, 20).chain(chain(20, 10)).collect();
        let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new(), []);
        let mut other = state.clone();
        state.insert(entries.iter().rev().cloned());
        for entry in entries {
            other.insert([entry]);
        }
        assert_eq!(state.snapshot(), other.snapshot());
        let time = |no| state.node(node(no)).unwrap().versions[1].order.time;
        assert!(time(1) < time(2) && time(2) < time(3));
    }

    /// All operations of one entry come before those of another one, which is here already. If
    /// each of them undid the later ones, there would be thousands of steps for each.
    #[test]
    fn later_moves_are_undone_only_once() {
        const LEN: u16 = 300;
        let dir = |no: u16| {
            let mut id = [2; 16];
            id[..2].copy_from_slice(&no.to_be_bytes());
            NodeId(id)
        };
        let moves = |log: u8| {
            let into = |no| Op::Move {
                node: dir(no),
                parent: dir(LEN + u16::from(log)),
                name: "moved".to_owned(),
            };
            entry(log, (0..LEN).map(into).collect())
        };
        let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new(), []);
        state.insert([moves(2)]);
        let first = state.nodes.tree().steps();
        state.insert([moves(1)]);
        let steps = state.nodes.tree().steps() - first;
        assert!(steps < 100 * usize::from(LEN), "{steps} steps");
        // The later moves are carried out again.
        let place = state.node(dir(0)).and_then(|node| node.place);
        assert_eq!(place, Some((dir(LEN + 2), "moved".to_owned())));
    }

    /// Entries of many logs. The place of an entry in the list is its number.
    #[derive(Default)]
    struct History(Vec<Entry>);

    impl History {
        fn write(
            &mut self,
            log: usize,
            prev: Option<usize>,
            deps: &[usize],
            ops: Vec<Op>,
        ) -> usize {
            let no = self.0.len();
            let mut entry = entry(1, ops);
            entry.at.device.0[..8].copy_from_slice(&log.to_be_bytes());
            entry.hash.0[..8].copy_from_slice(&no.to_be_bytes());
            if let Some(prev) = prev {
                entry.at.seq = self.0[prev].at.seq + 1;
                entry.prev_hash = self.0[prev].hash;
            }
            if let Content::Opened(body) = &mut entry.content {
                body.deps = deps.iter().map(|dep| self.0[*dep].head()).collect();
                body.deps.sort_unstable();
            }
            self.0.push(entry);
            no
        }
    }

    /// Many logs delete a file, and then they name the end of a branch. The file is renamed again
    /// and again on another branch with smaller numbers. The last deletion had seen the larger
    /// one, and it is enough to find this out once.
    #[test]
    fn known_deletions_are_not_compared_again() {
        const LEN: usize = 100;
        let mut history = History::default();
        let puts = history.write(0, None, &[], vec![put(1)]);
        let hash = history.0[puts].hash;
        let version = VersionId::OtherEntry { hash, op: 0 };
        let deletion = || vec![delete(1, std::iter::once(version))];
        let first = history.write(1, None, &[puts], vec![]);
        let end = (0..LEN).fold(first, |last, _| history.write(1, Some(last), &[], vec![]));
        for log in 2..LEN + 2 {
            let deleted = history.write(log, None, &[puts], deletion());
            let named = history.write(log, Some(deleted), &[end], vec![]);
            if log == LEN + 1 {
                history.write(log, Some(named), &[], deletion());
            }
        }
        let before = history.0.len();
        (0..LEN).fold(first, |last, _| {
            history.write(1, Some(last), &[], vec![rename(1)])
        });

        let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new(), []);
        state.insert(history.0[..before].iter().cloned());
        state.logs.steps.set(0);
        for entry in &history.0[before..] {
            assert_eq!(state.insert([entry.clone()]).applied.len(), 1);
            assert_eq!(
                state.snapshot().notices,
                [Notice::Forked(entry.at.log())].into()
            );
        }
        let steps = state.logs.steps.get();
        assert!(steps < 10 * LEN, "{steps} steps");
    }

    /// How `len` entries delete `len` files, and `len` logs rename all of them.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Deletions {
        /// All in one log. Nobody there had seen a rename.
        OneLog,
        /// Each in another log. Nobody there had seen a rename.
        ManyLogs,
        /// Each in another log. Everybody knew the logs with the renames, but not the renames.
        Behind,
        /// All in one log. In every entry, one more rename had been seen.
        OneMoreSeen,
        /// Each in another log, after a single one of the renames.
        OneSeen,
        /// Each in another log, after five of the renames.
        FiveSeen,
        /// The same, but everybody knew the logs with the other renames.
        OneSeenOthersBehind,
        /// Each in another log, after all renames.
        AllSeen,
        /// Each in another log. Everybody had seen one number, and the renames arrive later. They
        /// have the same numbers, but are on other branches.
        OtherBranch,
    }

    /// The first entries, and those that arrive after them.
    fn renames_and_deletions(len: usize, deletions: Deletions) -> (Vec<Entry>, Vec<Entry>) {
        let mut history = History::default();
        let files = 0..len as u16;
        let puts = history.write(0, None, &[], files.clone().map(put).collect());
        let first: Vec<usize> = (1..=len)
            .map(|log| history.write(log, None, &[], vec![]))
            .collect();
        let renames: Vec<Op> = files.clone().map(rename).collect();
        let branches = |history: &mut History, ops: &[Op]| -> Vec<usize> {
            let write = |log| history.write(log, Some(first[log - 1]), &[puts], ops.to_vec());
            (1..=len).map(write).collect()
        };
        let is_late = deletions == Deletions::OtherBranch;
        let seen = branches(&mut history, if is_late { &[] } else { &renames });
        let mut before = history.0.len();
        let hash = history.0[puts].hash;
        let version = |op| std::iter::once(VersionId::OtherEntry { hash, op });
        let mut last = None;
        for no in 0..len {
            let (log, prev) = match deletions {
                Deletions::OneLog | Deletions::OneMoreSeen => (len + 1, last),
                _ => (len + 1 + no, None),
            };
            let mut deps = match deletions {
                Deletions::OneLog | Deletions::ManyLogs => vec![],
                Deletions::Behind => first.clone(),
                Deletions::OneMoreSeen | Deletions::OneSeen | Deletions::OtherBranch => {
                    vec![seen[no]]
                }
                Deletions::FiveSeen => (no..no + 5).map(|other| seen[other % len]).collect(),
                Deletions::OneSeenOthersBehind => {
                    let mut deps = first.clone();
                    deps[no] = seen[no];
                    deps
                }
                Deletions::AllSeen => seen.clone(),
            };
            deps.push(puts);
            let ops = files.clone().map(|file| delete(file, version(file)));
            last = Some(history.write(log, prev, &deps, ops.collect()));
        }
        if is_late {
            before = history.0.len();
            branches(&mut history, &renames);
        }
        let late = history.0.split_off(before);
        (history.0, late)
    }

    /// If every deletion were compared with every rename of the file, there would be a hundred
    /// steps for each operation.
    #[test]
    fn deletions_are_compared_with_few_renames() {
        const LEN: usize = 100;
        for (deletions, is_reported) in [
            (Deletions::OneLog, true),
            (Deletions::ManyLogs, true),
            (Deletions::Behind, true),
            (Deletions::OneMoreSeen, false),
            (Deletions::OneSeen, false),
            (Deletions::FiveSeen, false),
            (Deletions::OneSeenOthersBehind, false),
            (Deletions::AllSeen, false),
            (Deletions::OtherBranch, false),
        ] {
            let (before, late) = renames_and_deletions(LEN, deletions);
            for at_once in [1, LEN] {
                let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new(), []);
                state.insert(before.clone());
                state.logs.steps.set(0);
                for part in late.chunks(at_once) {
                    let changed = state.insert(part.to_vec());
                    assert_eq!(changed.applied.len(), at_once);
                }
                let steps = state.logs.steps.get() as f64 / (LEN * LEN) as f64;
                println!("{deletions:?}, {at_once} at once: {steps} steps for each operation");
                assert!(
                    steps < 25.0,
                    "{deletions:?}, {at_once} at once: {steps} steps"
                );

                let mut notices = state.snapshot().notices;
                notices.retain(|notice| !matches!(notice, Notice::Forked(_)));
                let files = (0..LEN as u16).filter(|_| is_reported);
                let expected = files.map(|no| Notice::RenamedAndDeleted(node(no)));
                assert_eq!(notices, expected.collect());
            }
        }
    }

    fn dir(no: usize) -> NodeId {
        let mut id = [2; 16];
        id[..8].copy_from_slice(&no.to_be_bytes());
        NodeId(id)
    }

    fn into(no: usize, parent: NodeId) -> Op {
        Op::Move {
            node: dir(no),
            parent,
            name: "moved".to_owned(),
        }
    }

    /// Delivers the entries one by one, and gives the steps of each.
    fn steps_of_each(state: &mut FolderState, entries: &[Entry]) -> Vec<usize> {
        let steps = entries.iter().map(|entry| {
            state.logs.steps.set(0);
            assert_eq!(state.insert([entry.clone()]).applied.len(), 1);
            state.logs.steps.get()
        });
        steps.collect()
    }

    /// Folders 1 to `DIRS` lie in each other, with folder 0 at the bottom. Many logs rename them, and
    /// then move all into folder 0. This is a circle until folder 0 leaves. One small move after
    /// another takes it out and puts it back, so the last renames work and are skipped in turns.
    ///
    /// Only the last deletion had seen the first renames, so all deletions have to be looked at.
    /// Once is enough.
    #[test]
    fn skipped_renames_are_not_compared_again() {
        const DIRS: usize = 10;
        const LOGS: usize = 10;
        const DELETIONS: usize = 50;
        const TURNS: usize = 11;
        const RENAMES: usize = DIRS * LOGS;
        let mut history = History::default();
        let parent = |no| if no == 1 { NodeId::ROOT } else { dir(no - 1) };
        let create = |no| Op::Create {
            node: dir(no),
            parent: parent(no),
            name: "name".to_owned(),
        };
        let creates = history.write(0, None, &[], (1..=DIRS).map(create).collect());
        let hash = history.0[creates].hash;
        let delete = |no: usize| Op::Delete {
            node: dir(no),
            base: vec![VersionId::OtherEntry {
                hash,
                op: no as u16 - 1,
            }],
        };
        let deletes: Vec<Op> = (1..=DIRS).map(delete).collect();

        let to_bottom = history.write(1, None, &[creates], vec![into(0, dir(DIRS))]);
        // The last renames come after all turns.
        let late = (0..=TURNS).fold(to_bottom, |last, _| {
            history.write(1, Some(last), &[], vec![])
        });
        let renames: Vec<Op> = (1..=DIRS).map(|no| into(no, parent(no))).collect();
        let first: Vec<usize> = (0..LOGS)
            .map(|log| history.write(log + 2, None, &[creates], renames.clone()))
            .collect();
        let circles: Vec<Op> = (1..=DIRS).map(|no| into(no, dir(0))).collect();
        let last: Vec<usize> = (0..LOGS)
            .map(|log| history.write(log + 2, Some(first[log]), &[late], circles.clone()))
            .collect();
        let fork = history.write(LOGS + 2, None, &[creates], vec![]);
        for no in 1..=DELETIONS {
            let deps = if no == DELETIONS { &first[..] } else { &[] };
            history.write(LOGS + 2, Some(fork), deps, deletes.clone());
        }
        let turns = history.0.len();
        let out = history.write(LOGS + 3, None, &[to_bottom], vec![into(0, NodeId::ROOT)]);
        (1..TURNS).fold(out, |last, turn| {
            let parent = if turn % 2 == 0 {
                NodeId::ROOT
            } else {
                dir(DIRS)
            };
            history.write(LOGS + 3, Some(last), &[], vec![into(0, parent)])
        });
        let end = history.0.len();
        history.write(LOGS + 4, None, &last, deletes);

        let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new(), []);
        let reported = |state: &FolderState| {
            let notices = state.snapshot().notices.into_iter();
            let is_unseen = |notice: &Notice| matches!(notice, Notice::RenamedAndDeleted(_));
            notices.filter(is_unseen).count()
        };
        // Folder 0 has one more rename with each turn, but no deletion.
        state.insert(history.0[..turns].iter().cloned());
        assert_eq!(state.nodes.renames().sizes(), [1, 0, RENAMES]);
        for (turn, entry) in (0..).zip(&history.0[turns..end]) {
            let steps = steps_of_each(&mut state, std::slice::from_ref(entry));
            assert!(steps[0] < DELETIONS, "turn {turn}: {steps:?} steps");
            let work = turn % 2 == 0;
            assert_eq!(reported(&state), if work { DIRS } else { 0 });
            let unseen = turn + 2 + if work { RENAMES } else { 0 };
            assert_eq!(state.nodes.renames().sizes(), [unseen, 0, RENAMES]);
        }
        // Now the last renames work. This deletion had seen them, so they are not needed any more.
        state.insert(history.0[end..].iter().cloned());
        assert_eq!(state.nodes.renames().sizes(), [TURNS + 1, 0, RENAMES]);
        assert_eq!(reported(&state), 0);
    }

    /// Folder 1 is renamed in two logs, each time into another folder. Both of these go into folder 1
    /// and out again, so the renames of the two logs are skipped in turns. While the rename in the
    /// first log works, nothing else is compared. The second log has a new rename in every round,
    /// and what is known about the ones before it holds for the new one, though they are skipped.
    #[test]
    fn new_renames_are_compared_only_with_new_deletions() {
        const DELETIONS: usize = 100;
        const ROUNDS: usize = 5;
        let mut history = History::default();
        let create = Op::Create {
            node: dir(1),
            parent: NodeId::ROOT,
            name: "name".to_owned(),
        };
        let created = history.write(0, None, &[], vec![create]);
        let hash = history.0[created].hash;
        let delete = || Op::Delete {
            node: dir(1),
            base: vec![VersionId::OtherEntry { hash, op: 0 }],
        };
        // All renames come after all turns.
        let late =
            (0..5 * ROUNDS).fold(created, |last, _| history.write(0, Some(last), &[], vec![]));
        let first = history.write(1, None, &[late], vec![into(1, dir(2))]);
        let mut second = history.write(2, None, &[first], vec![]);
        let fork = history.write(3, None, &[created], vec![]);
        for _ in 0..DELETIONS {
            history.write(3, Some(fork), &[], vec![delete()]);
        }
        let mut turn = history.write(4, None, &[created], vec![into(3, dir(1))]);
        let before = history.0.len();
        for _ in 0..ROUNDS {
            second = history.write(2, Some(second), &[], vec![into(1, dir(3))]);
            // The log of the deletions names the rename, but on another branch. So each deletion
            // has to be looked at.
            history.write(3, Some(fork), &[second], vec![]);
            for (no, parent) in [
                (3, NodeId::ROOT),
                (2, dir(1)),
                (2, NodeId::ROOT),
                (3, dir(1)),
            ] {
                turn = history.write(4, Some(turn), &[], vec![into(no, parent)]);
            }
        }
        let end = history.0.len();
        history.write(5, None, &[first, second], vec![delete()]);

        let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new(), []);
        state.insert(history.0[..before].iter().cloned());
        let steps = steps_of_each(&mut state, &history.0[before..end]);
        let (first, others) = steps.split_at(steps.len() / ROUNDS);
        assert!(first.iter().sum::<usize>() >= DELETIONS, "{steps:?}");
        assert!(others.iter().all(|steps| *steps < 10), "{steps:?}");
        let is_reported = |state: &FolderState| {
            let notices = state.snapshot().notices;
            notices.contains(&Notice::RenamedAndDeleted(dir(1)))
        };
        assert!(is_reported(&state));
        // One number in each log is enough.
        assert_eq!(state.nodes.renames().sizes()[1..], [2, 0]);

        // The last deletion had seen everything. Only the rename in the first log works now, so
        // nothing is known yet about the others.
        state.insert(history.0[end..].iter().cloned());
        assert!(!is_reported(&state));
        assert_eq!(state.nodes.renames().sizes()[1..], [1, 1]);
        // They work again.
        history.write(4, Some(turn), &[], vec![into(3, NodeId::ROOT)]);
        state.insert(history.0[end + 1..].iter().cloned());
        assert!(!is_reported(&state));
        assert_eq!(state.nodes.renames().sizes()[1..], [0, 2]);
    }

    /// Moves of files are never skipped, so only the last one in each log is needed.
    #[test]
    fn only_the_last_rename_of_a_file_is_kept() {
        let mut history = History::default();
        let puts = history.write(0, None, &[], vec![put(1)]);
        let hash = history.0[puts].hash;
        let version = VersionId::OtherEntry { hash, op: 0 };
        let (mut renamed, mut deleted) = (None, None);
        for _ in 0..10 {
            let ops = vec![delete(1, std::iter::once(version))];
            deleted = Some(history.write(1, deleted, &[puts], ops));
            renamed = Some(history.write(2, renamed, &[], vec![rename(1)]));
        }
        let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new(), []);
        for entry in &history.0 {
            state.insert([entry.clone()]);
        }
        assert_eq!(state.nodes.renames().sizes(), [1, 1, 0]);
        let notices = state.snapshot().notices;
        assert_eq!(notices, [Notice::RenamedAndDeleted(node(1))].into());
    }

    /// If the bytes of one node were the beginning of the bytes of another one, two different
    /// folders could have the same bytes.
    #[test]
    fn no_encoded_node_begins_with_another_one() {
        let encoded = ["", "a", "a\0", "a\0\0\0\0\0\0\0\0", "ab"].map(|name| {
            let mut out = Encoder::default();
            out.node(&NodeView {
                id: node(1),
                kind: None,
                created: None,
                place: Some((NodeId::ROOT, name.to_owned())),
                versions: vec![],
                shown: true,
            });
            out.0
        });
        for (no, one) in encoded.iter().enumerate() {
            for (other_no, other) in encoded.iter().enumerate() {
                assert_eq!(other.starts_with(one), no == other_no, "{no}, {other_no}");
            }
        }
    }
}
