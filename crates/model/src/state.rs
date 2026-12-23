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
        let put = Op::Put {
            node: node(1),
            base: vec![],
            manifest: Manifest::Inline(vec![]),
            mtime: Mtime { secs: 0, nanos: 0 },
            exec: false,
        };
        let pin = |no, version| Op::Pin {
            node: node(no),
            version,
        };
        let unpin = Op::Unpin {
            node: node(2),
            pins: vec![same(1)],
        };
        let ops = vec![put, pin(1, same(0)), pin(2, same(0)), unpin];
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
