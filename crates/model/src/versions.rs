//! Files and folders: their versions, pins and places.
//!
//! Only operations of acting entries come here. Operations are kept as short numbers, and what
//! they say is looked up in the [`Logs`].

use std::collections::{BTreeMap, BTreeSet};

use wire::{NodeId, NodeKind, Op};

use crate::log::{EntryNo, Logs, OpNo};
use crate::renames::Renames;
use crate::snapshot::Order;
use crate::tree::{Late, Moved, Tree};

#[derive(Debug, Clone, Default)]
pub(crate) struct Node {
    /// Whether an operation creates, writes or moves the node.
    is_known: bool,
    /// The smallest `Create`.
    created: Option<OpNo>,
    place: Option<Place>,
    /// The versions that nothing has closed.
    versions: BTreeSet<OpNo>,
    /// The pins that nothing has cancelled, each with its version. That one may be closed, and
    /// its entry does not have to act yet.
    pins: BTreeMap<OpNo, OpNo>,
    /// The versions that are closed and the pins that are cancelled. Their entries do not have to
    /// act yet.
    closed: BTreeSet<OpNo>,
    is_shown: bool,
    /// The parent that counts this node among the shown ones.
    counted_in: Option<NodeId>,
    /// How many nodes that lie in this one are shown.
    shown_inside: usize,
}

#[derive(Debug, Clone, Copy)]
struct Place {
    /// The operation that has the parent and the name.
    by: OpNo,
    parent: NodeId,
}

impl Node {
    pub(crate) fn is_known(&self) -> bool {
        self.is_known
    }

    pub(crate) fn created(&self) -> Option<OpNo> {
        self.created
    }

    /// The operation that places the node.
    pub(crate) fn placed_by(&self) -> Option<OpNo> {
        self.place.map(|place| place.by)
    }

    /// In the order of arrival.
    pub(crate) fn versions(&self) -> impl Iterator<Item = OpNo> {
        self.versions.iter().copied()
    }

    /// The pins that nothing has cancelled, each with its version.
    pub(crate) fn pins(&self) -> impl Iterator<Item = (OpNo, OpNo)> {
        self.pins.iter().map(|(pin, version)| (*pin, *version))
    }

    pub(crate) fn is_shown(&self) -> bool {
        self.is_shown
    }

    pub(crate) fn has_version(&self, no: OpNo) -> bool {
        self.versions.contains(&no)
    }

    /// The version that this pin keeps. `None` if the pin is cancelled.
    pub(crate) fn pinned_by(&self, pin: OpNo) -> Option<OpNo> {
        self.pins.get(&pin).copied()
    }

    /// How many names of versions and pins are kept.
    #[cfg(test)]
    pub(crate) fn names(&self) -> usize {
        self.closed.len() + self.pins.len()
    }

    /// Whether the node has to be shown. Only [`Nodes::settle`] brings `is_shown` up to date.
    fn should_be_shown(&self) -> bool {
        // Only folders have something inside.
        !self.versions.is_empty() || (self.created.is_some() && self.shown_inside > 0)
    }
}

/// Whether this operation makes a version of the node: any `Create` of a folder, or a `Put`.
fn is_version(op: &Op, id: NodeId) -> bool {
    match op {
        Op::Create { node, .. } => *node == id && id.kind() == Some(NodeKind::Dir),
        Op::Put { node, .. } => *node == id && id.kind() != Some(NodeKind::Dir),
        _ => false,
    }
}

/// The node that an operation is about.
pub(crate) fn node_of(op: &Op) -> Option<NodeId> {
    match op {
        Op::Create { node, .. }
        | Op::Put { node, .. }
        | Op::Move { node, .. }
        | Op::Delete { node, .. }
        | Op::Pin { node, .. }
        | Op::Unpin { node, .. } => Some(*node),
        Op::PackAdded { .. }
        | Op::PackRetired { .. }
        | Op::Ack { .. }
        | Op::Settle { .. }
        | Op::Restate { .. } => None,
    }
}

/// All nodes that operations name.
#[derive(Debug, Clone, Default)]
pub(crate) struct Nodes {
    nodes: BTreeMap<NodeId, Node>,
    /// Every node that has a place, after its parent. The parent itself can be unknown.
    children: BTreeSet<(NodeId, NodeId)>,
    tree: Tree,
    /// Operations that place folders, but have not come to the [`Tree`] yet.
    folder_ops: Vec<OpNo>,
    /// Operations that are in the [`Tree`], but at a wrong place.
    late: Late,
    /// Moves of folders that are in the [`Tree`], but not in `renames`.
    moves_again: Vec<OpNo>,
    renames: Renames,
    /// Versions of entries that do not act yet, each with an entry whose `Delete` closes it.
    early_deletions: BTreeSet<(OpNo, EntryNo)>,
}

/// `changed` gets every node that may look different now. After the last operation, [`settle`]
/// has to be called. Until then, folders are where they were before.
///
/// [`settle`]: Self::settle
impl Nodes {
    pub(crate) fn get(&self, id: NodeId) -> Option<&Node> {
        self.nodes.get(&id)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (NodeId, &Node)> {
        self.nodes.iter().map(|(id, node)| (*id, node))
    }

    /// The nodes that lie in this one, shown or not.
    pub(crate) fn children(&self, id: NodeId) -> impl Iterator<Item = NodeId> {
        let children = (id, NodeId([0; 16]))..=(id, NodeId([0xff; 16]));
        self.children.range(children).map(|(_, child)| *child)
    }

    /// The deleted nodes with a rename that nobody had seen who deleted them.
    pub(crate) fn unseen_renames(&self) -> impl Iterator<Item = NodeId> {
        let is_deleted = |id: &NodeId| self.nodes[id].versions.is_empty();
        self.renames.unseen().filter(is_deleted)
    }

    /// Every `Move` that would have closed a circle.
    pub(crate) fn skipped_moves(&self) -> impl Iterator<Item = OpNo> {
        self.tree.skipped()
    }

    #[cfg(test)]
    pub(crate) fn tree(&self) -> &Tree {
        &self.tree
    }

    #[cfg(test)]
    pub(crate) fn renames(&self) -> &Renames {
        &self.renames
    }

    fn node(&mut self, id: NodeId) -> &mut Node {
        self.nodes.entry(id).or_default()
    }

    /// Forgets what the operations said about these nodes. Those that still act have to be
    /// [added again](Self::add_again), with the names in them.
    ///
    /// Nothing is said here about places of folders. If an operation on a folder does not act any
    /// more, it also has to be [taken back](Self::take_back).
    pub(crate) fn forget(
        &mut self,
        logs: &Logs,
        ids: &BTreeSet<NodeId>,
        changed: &mut BTreeSet<NodeId>,
    ) {
        for id in ids {
            let Some(node) = self.nodes.get_mut(id) else {
                continue;
            };
            changed.insert(*id);
            // The rest says how the node is shown now, and `settle` needs to know that.
            node.is_known = false;
            node.versions.clear();
            node.pins.clear();
            node.closed.clear();
            if node.created.take().is_some() {
                changed.extend(self.children(*id));
            }
            if id.kind() != Some(NodeKind::Dir) {
                self.put(*id, None);
            }
        }
        self.early_deletions.retain(|(version, _)| {
            let node = logs.op(*version).and_then(node_of);
            node.is_none_or(|node| !ids.contains(&node))
        });
        self.renames.forget_nodes(ids);
    }

    /// Takes back an operation on a folder that does not act any more. It has to be added before.
    pub(crate) fn take_back(&mut self, order: Order) {
        self.late.gone.push(order);
    }

    /// Changes the places that operations have in the order. All of them have to be added before.
    /// `reordered` are those of entries with another logical time, each with its old place, and
    /// `known` are all entries whose operations are here.
    ///
    /// Which versions and pins are there does not depend on the order, and neither does what a
    /// deletion had seen.
    pub(crate) fn reorder(
        &mut self,
        logs: &Logs,
        reordered: impl IntoIterator<Item = (OpNo, Order)>,
        known: &[EntryNo],
        changed: &mut BTreeSet<NodeId>,
    ) {
        let mut placed = BTreeSet::new();
        for (no, old) in reordered {
            let Some(Op::Create { node, .. } | Op::Put { node, .. } | Op::Move { node, .. }) =
                logs.op(no)
            else {
                continue;
            };
            changed.insert(*node);
            if matches!(logs.op(no), Some(Op::Put { .. })) {
                continue;
            }
            placed.insert(*node);
            if node.kind() == Some(NodeKind::Dir) {
                self.late.reordered.push((old, logs.order(no)));
            }
        }
        if placed.is_empty() {
            return;
        }
        // The operations that were chosen until now are among these too.
        for (no, op) in known.iter().flat_map(|entry| logs.ops(*entry)) {
            let (Op::Create { node, parent, .. } | Op::Move { node, parent, .. }) = op else {
                continue;
            };
            if !placed.contains(node) {
                continue;
            }
            if matches!(op, Op::Create { .. }) {
                self.add_create(logs, *node, no);
            }
            if node.kind() != Some(NodeKind::Dir) {
                let parent = *parent;
                self.place_file(logs, *node, Place { by: no, parent });
            }
        }
    }

    /// Adds an operation without the names of versions and pins in it.
    pub(crate) fn add(&mut self, logs: &Logs, no: OpNo, op: &Op, changed: &mut BTreeSet<NodeId>) {
        self.add_op(logs, no, op, true, changed);
    }

    /// The same for an operation that acted before, after its node was [forgotten](Self::forget).
    pub(crate) fn add_again(
        &mut self,
        logs: &Logs,
        no: OpNo,
        op: &Op,
        changed: &mut BTreeSet<NodeId>,
    ) {
        self.add_op(logs, no, op, false, changed);
    }

    fn add_op(
        &mut self,
        logs: &Logs,
        no: OpNo,
        op: &Op,
        is_new: bool,
        changed: &mut BTreeSet<NodeId>,
    ) {
        let (Op::Create { node, .. } | Op::Put { node, .. } | Op::Move { node, .. }) = op else {
            return;
        };
        let id = *node;
        let is_dir = id.kind() == Some(NodeKind::Dir);
        changed.insert(id);
        let node = self.node(id);
        node.is_known = true;
        if is_version(op, id) {
            if node.closed.contains(&no) {
                self.add_early_deletions(logs, id, no);
            } else {
                node.versions.insert(no);
            }
        }
        let parent = match op {
            Op::Create { parent, .. } => {
                if self.add_create(logs, id, no) {
                    // Until now, the nodes in this folder were shown as if they had no parent.
                    changed.extend(self.children(id));
                }
                *parent
            }
            Op::Move { parent, .. } => {
                if is_dir && !is_new {
                    self.moves_again.push(no);
                } else {
                    // If it turns out that the move is skipped, this is taken back.
                    self.renames.add(logs, id, no);
                }
                *parent
            }
            _ => return,
        };
        if is_dir {
            if is_new {
                self.folder_ops.push(no);
            }
        } else {
            self.place_file(logs, id, Place { by: no, parent });
        }
    }

    /// `true` if this is the first one.
    fn add_create(&mut self, logs: &Logs, id: NodeId, no: OpNo) -> bool {
        let node = self.node(id);
        let smallest = node.created;
        if smallest.is_none_or(|smallest| logs.order(no) < logs.order(smallest)) {
            node.created = Some(no);
        }
        smallest.is_none()
    }

    /// The deletions that had named this version before its entry acted.
    fn add_early_deletions(&mut self, logs: &Logs, id: NodeId, version: OpNo) {
        let range = (version, 0)..=(version, EntryNo::MAX);
        let deletions: Vec<_> = self.early_deletions.range(range).copied().collect();
        for deletion in deletions {
            self.early_deletions.remove(&deletion);
            self.renames.add_deletion(logs, id, deletion.1);
        }
    }

    /// The last `Move` places a file. If there is none, the first `Create` does.
    fn place_file(&mut self, logs: &Logs, id: NodeId, place: Place) {
        let is_move = |place: Place| matches!(logs.op(place.by), Some(Op::Move { .. }));
        let wins = self.node(id).place.is_none_or(|old| {
            let is_later = logs.order(old.by) < logs.order(place.by);
            match (is_move(old), is_move(place)) {
                (true, true) => is_later,
                (false, false) => !is_later,
                (_, is_move) => is_move,
            }
        });
        if wins {
            self.put(id, Some(place));
        }
    }

    fn put(&mut self, id: NodeId, place: Option<Place>) {
        let old = std::mem::replace(&mut self.node(id).place, place);
        let [old, new] = [old, place].map(|place| place.map(|place| place.parent));
        if old == new {
            return;
        }
        if let Some(parent) = old {
            self.children.remove(&(parent, id));
        }
        if let Some(parent) = new {
            self.children.insert((parent, id));
        }
    }

    /// Places the folders that the new operations name, and all others that have to move
    /// because of that.
    fn place_folders(&mut self, logs: &Logs, changed: &mut BTreeSet<NodeId>) {
        let ops = std::mem::take(&mut self.folder_ops);
        let late = std::mem::take(&mut self.late);
        let Moved { places, skipped } = self.tree.change(logs, late, ops);
        for (id, place) in places {
            self.put(id, place.map(|(by, parent)| Place { by, parent }));
            changed.insert(id);
        }
        for (no, is_skipped) in skipped {
            let Some(Op::Move { node, .. }) = logs.op(no) else {
                continue;
            };
            changed.insert(*node);
            if is_skipped {
                self.renames.remove(logs, *node, no);
            } else {
                self.renames.add(logs, *node, no);
            }
        }
        for no in std::mem::take(&mut self.moves_again) {
            if let Some(Op::Move { node, .. }) = logs.op(no)
                && !self.tree.is_skipped(logs.order(no))
            {
                self.renames.add(logs, *node, no);
            }
        }
    }

    /// Adds the name of a version or a pin in an operation. It has no effect if the named operation
    /// has another kind or belongs to another node.
    ///
    /// The entry of the named operation can be read, but it does not have to act. Its operations
    /// may come later.
    pub(crate) fn add_name(
        &mut self,
        logs: &Logs,
        by: OpNo,
        target: OpNo,
        changed: &mut BTreeSet<NodeId>,
    ) {
        let (Some(op), Some(named)) = (logs.op(by), logs.op(target)) else {
            return;
        };
        match op {
            Op::Put { node, .. } | Op::Delete { node, .. } if is_version(named, *node) => {
                let id = *node;
                let node = self.node(id);
                node.closed.insert(target);
                if node.versions.remove(&target) {
                    changed.insert(id);
                }
                if matches!(op, Op::Put { .. }) {
                    return;
                }
                if logs.acts(target.entry) {
                    self.renames.add_deletion(logs, id, by.entry);
                } else {
                    self.early_deletions.insert((target, by.entry));
                }
            }
            Op::Pin { node, .. } if is_version(named, *node) => {
                let id = *node;
                let node = self.node(id);
                if !node.closed.contains(&by) {
                    node.pins.insert(by, target);
                    // Otherwise the pin cannot be seen until the version is there.
                    if logs.acts(target.entry) {
                        changed.insert(id);
                    }
                }
            }
            Op::Unpin { node, .. } if matches!(named, Op::Pin { node: id, .. } if id == node) => {
                let id = *node;
                let node = self.node(id);
                node.closed.insert(target);
                let version = node.pins.remove(&target);
                if version.is_some_and(|version| logs.acts(version.entry)) {
                    changed.insert(id);
                }
            }
            _ => {}
        }
    }

    /// Finds out where the folders are and which nodes are shown now. All that `changed` has been
    /// collecting are looked at.
    ///
    /// First everything appears, then the rest disappears. So a deep folder that loses its last
    /// file and gets another one does not go away in between, together with all folders around it.
    pub(crate) fn settle(&mut self, logs: &Logs, changed: &mut BTreeSet<NodeId>) {
        self.place_folders(logs, changed);
        self.renames.settle(logs, changed);
        // Nodes that have changed an odd number of times.
        let mut switched = BTreeSet::new();
        let mut switch = |id| {
            if !switched.remove(&id) {
                switched.insert(id);
            }
        };
        let mut queue: Vec<NodeId> = changed.iter().copied().collect();
        let mut rest = Vec::new();
        while let Some(id) = queue.pop() {
            let node = self.node(id);
            if !node.should_be_shown() {
                rest.push(id);
                continue;
            }
            if !node.is_shown {
                node.is_shown = true;
                switch(id);
            }
            let place = node.place.map(|place| place.parent);
            if node.counted_in == place {
                continue;
            }
            let old = std::mem::replace(&mut node.counted_in, place);
            if let Some(parent) = place {
                self.node(parent).shown_inside += 1;
                queue.push(parent);
            }
            if let Some(parent) = old {
                self.node(parent).shown_inside -= 1;
                rest.push(parent);
            }
        }
        while let Some(id) = rest.pop() {
            let node = self.node(id);
            if node.should_be_shown() || !node.is_shown {
                continue;
            }
            node.is_shown = false;
            switch(id);
            if let Some(parent) = node.counted_in.take() {
                self.node(parent).shown_inside -= 1;
                rest.push(parent);
            }
        }
        changed.extend(switched);
    }
}
