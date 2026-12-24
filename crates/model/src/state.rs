//! The state of a folder, kept up to date as entries arrive.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use wire::{ChunkRef, DeviceId, EntryRef, Hash32, LogHead, Manifest, NodeId, Op, VersionId};

use crate::input::{Entry, LogId};
use crate::log::{Arrival, EntryNo, Logs, OpNo};
use crate::snapshot::{
    FileVersion, LogView, Misplaced, NodeView, Notice, OpId, Order, Snapshot, VersionView,
};
use crate::versions::{Node, Nodes};

/// A folder as this device knows it.
///
/// Entries can arrive in any order. Those that have to wait are kept until they can act.
#[derive(Debug, Clone)]
pub struct FolderState {
    #[expect(dead_code, reason = "matters only once devices can be removed")]
    own: DeviceId,
    #[expect(dead_code, reason = "matters only once devices can be removed")]
    applied: BTreeSet<LogHead>,
    logs: Logs,
    nodes: Nodes,
    /// Names of versions and pins in entries that cannot be read yet or have not arrived, each
    /// with the operation that has the name. Refused entries are left out: nobody will ever read
    /// them.
    unknown: BTreeSet<(OpId, OpNo)>,
    /// The shown nodes without a place, and those in a folder that nothing creates.
    homeless: BTreeSet<NodeId>,
}

/// What new entries have changed. If something is named here, the caller has to read it again.
/// Some of it can look the same as before.
///
/// This says nothing about [`FolderState::missing`]. The list can be shorter or longer after
/// every entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changed {
    /// Entries that act now. Every entry comes after those that it follows.
    pub applied: Vec<LogHead>,
    /// Entries that do not act any more. A new entry never causes this.
    pub dropped: Vec<LogHead>,
    /// Entries that turned out to be in a wrong place.
    pub rejected: Vec<LogHead>,
    /// All nodes with another [`NodeView`], other pins or other messages. A message about a skipped
    /// `Move` belongs to the node that it would have moved.
    ///
    /// If a node is here, the [names](FolderState::list) of others can change too: of those in its
    /// folder, and after a move of those in the folder where it was before. They are not here for
    /// that.
    pub nodes: BTreeSet<NodeId>,
    /// All logs with another [`LogView`] or other messages.
    pub logs: BTreeSet<LogId>,
}

impl FolderState {
    /// The state without any entries.
    ///
    /// `own` is this device. `applied` are the last entries of all branches that it had applied
    /// before the program was started again. Neither changes the [snapshot](Self::snapshot).
    pub fn new(own: DeviceId, applied: BTreeSet<LogHead>) -> Self {
        Self {
            own,
            applied,
            logs: Logs::default(),
            nodes: Nodes::default(),
            unknown: BTreeSet::new(),
            homeless: BTreeSet::new(),
        }
    }

    /// Takes entries, whatever arrived before them.
    ///
    /// If there are many, pass all of them in one call, and read the answers once after it.
    /// [`log`](Self::log) and [`missing`](Self::missing) go through all names that entries still
    /// wait for. So with a call after every entry, the time would grow with the number of these
    /// names. And if a call brings old operations on folders, all later ones are carried out
    /// again, once for the whole call.
    ///
    /// An entry that is here already changes nothing, unless more is known about its
    /// [`content`](Entry::content) now. An entry in a wrong place may be noticed only when the
    /// one before it arrives.
    pub fn insert(&mut self, entries: impl IntoIterator<Item = Entry>) -> Changed {
        let mut arrival = Arrival::default();
        for entry in entries {
            self.logs.insert(entry, &mut arrival);
        }
        let mut nodes = BTreeSet::new();
        for refused in &arrival.rejected {
            self.take_names_of(refused.hash);
        }
        for entry in arrival.opened {
            let hash = self.logs.head(entry).hash;
            for (OpId { op, .. }, by) in self.take_names_of(hash) {
                let target = OpNo { entry, op };
                self.nodes.add_name(&self.logs, by, target, &mut nodes);
            }
        }
        for entry in &arrival.applied {
            self.apply(*entry, &mut nodes);
        }
        self.nodes.settle(&self.logs, &mut nodes);
        for id in &nodes {
            if self.is_homeless(*id) {
                self.homeless.insert(*id);
            } else {
                self.homeless.remove(id);
            }
        }
        let applied = arrival.applied.iter();
        Changed {
            applied: applied.map(|entry| self.logs.head(*entry)).collect(),
            dropped: vec![],
            rejected: arrival.rejected,
            nodes,
            logs: arrival.logs,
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

    /// Carries out the operations of an entry that has begun to act.
    fn apply(&mut self, entry: EntryNo, changed: &mut BTreeSet<NodeId>) {
        let Some(body) = self.logs.body(entry) else {
            return;
        };
        for (op_no, op) in (0..).zip(&body.ops) {
            let no = OpNo { entry, op: op_no };
            self.nodes.add(&self.logs, no, op, changed);
            for name in names(op) {
                let target = match *name {
                    VersionId::SameEntry { op } => OpNo { entry, op },
                    VersionId::OtherEntry { hash, op } => match self.logs.readable(hash) {
                        Some(entry) => OpNo { entry, op },
                        None if self.logs.is_refused(hash) => continue,
                        None => {
                            self.unknown.insert((OpId { entry: hash, op }, no));
                            continue;
                        }
                    },
                };
                self.nodes.add_name(&self.logs, no, target, changed);
            }
        }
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
    /// Entries that are named only in `base`, `Pin` or `Unpin` are left out. Such a name is only a
    /// hash, so nobody knows the log and the number.
    pub fn missing(&self) -> Vec<LogHead> {
        self.logs.missing()
    }

    /// The `deps` for the next entry of this log: the end of every branch of other logs that
    /// this log has not named yet.
    ///
    /// There are never more than fit into an entry without operations. The rest comes once an
    /// entry with these is here.
    pub fn deps_for(&self, log: LogId) -> Vec<LogHead> {
        self.logs.deps_for(log)
    }

    /// `false` if the log has a fork or has stopped. Then its device has to begin a new log.
    ///
    /// This looks only at entries that are here. After this device was restored from a copy, others
    /// can have more entries of its log, and the next one would make a fork. So before writing, the
    /// caller also has to check that [`missing`](Self::missing) names no entry of this log.
    pub fn can_continue(&self, log: LogId) -> bool {
        self.logs.can_continue(log)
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
        | Op::Settle { .. } => &[],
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
        let mut manifest = Encoder::default();
        manifest.manifest(&file.manifest);
        *known.entry(manifest.0).or_insert(file.exec) != file.exec
    })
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
        let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new());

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
        let mut other = FolderState::new(DeviceId([1; 32]), BTreeSet::new());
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
            let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new());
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
        let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new());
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

        let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new());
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
                let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new());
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

        let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new());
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

        let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new());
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
        let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new());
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
