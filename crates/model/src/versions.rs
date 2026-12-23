//! Files and folders: their versions, pins and places.
//!
//! Only operations of acting entries come here. Operations are kept as short numbers, and what
//! they say is looked up in the [`Logs`].

use std::collections::{BTreeMap, BTreeSet};

use wire::{NodeId, NodeKind, Op};

use crate::log::{Logs, OpNo};

#[derive(Debug, Clone, Default)]
pub(crate) struct Node {
    /// Whether an operation creates, writes or moves the node.
    is_known: bool,
    /// The smallest `Create`.
    created: Option<OpNo>,
    /// The versions that nothing has closed.
    versions: BTreeSet<OpNo>,
    /// The pins that nothing has cancelled, each with its version. That one may be closed, and
    /// its entry does not have to act yet.
    pins: BTreeMap<OpNo, OpNo>,
    /// The versions that are closed and the pins that are cancelled. Their entries do not have to
    /// act yet.
    closed: BTreeSet<OpNo>,
    /// The parent in the smallest `Create`. The node does not lie there if that would close a
    /// circle.
    parent: Option<NodeId>,
    has_place: bool,
    /// The nodes with this parent, also the one that has no place because of a circle. This node
    /// itself can be unknown.
    children: BTreeSet<NodeId>,
    is_shown: bool,
    /// The parent that counts this node among the shown ones.
    counted_in: Option<NodeId>,
    /// How many nodes that lie in this one are shown.
    shown_inside: usize,
}

impl Node {
    pub(crate) fn is_known(&self) -> bool {
        self.is_known
    }

    pub(crate) fn created(&self) -> Option<OpNo> {
        self.created
    }

    pub(crate) fn has_place(&self) -> bool {
        self.has_place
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

    /// How many names of versions and pins are kept.
    #[cfg(test)]
    pub(crate) fn names(&self) -> usize {
        self.closed.len() + self.pins.len()
    }

    /// Where the node lies.
    fn place(&self) -> Option<NodeId> {
        self.parent.filter(|_| self.has_place)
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

/// The nodes that operations name, also as a parent.
#[derive(Debug, Clone, Default)]
pub(crate) struct Nodes(BTreeMap<NodeId, Node>);

/// `changed` gets every node that may look different now. After the last operation, [`settle`]
/// has to be called.
///
/// [`settle`]: Self::settle
impl Nodes {
    pub(crate) fn get(&self, id: NodeId) -> Option<&Node> {
        self.0.get(&id)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (NodeId, &Node)> {
        self.0.iter().map(|(id, node)| (*id, node))
    }

    /// The nodes that lie in this one, shown or not.
    pub(crate) fn children(&self, id: NodeId) -> impl Iterator<Item = NodeId> {
        let children = self.0.get(&id).into_iter().flat_map(|node| &node.children);
        children.copied().filter(|child| self.0[child].has_place)
    }

    fn node(&mut self, id: NodeId) -> &mut Node {
        self.0.entry(id).or_default()
    }

    /// Adds an operation without the names of versions and pins in it.
    pub(crate) fn add(&mut self, logs: &Logs, no: OpNo, op: &Op, changed: &mut BTreeSet<NodeId>) {
        let (Op::Create { node, .. } | Op::Put { node, .. } | Op::Move { node, .. }) = op else {
            return;
        };
        let id = *node;
        changed.insert(id);
        let node = self.node(id);
        node.is_known = true;
        if is_version(op, id) && !node.closed.contains(&no) {
            node.versions.insert(no);
        }
        if let Op::Create { parent, .. } = op {
            self.create(logs, id, no, *parent, changed);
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

    /// Adds a `Create`. Only the smallest one of a node gives a place.
    ///
    /// Every node wants to lie in one other node, so it is in at most one circle. If the places
    /// are given in the order of the operations, it is the largest `Create` of a circle that
    /// closes it. So this one gets no place, and all others do. It does not matter whether all
    /// folders of the circle are created: the rest can come later.
    fn create(
        &mut self,
        logs: &Logs,
        id: NodeId,
        no: OpNo,
        parent: NodeId,
        changed: &mut BTreeSet<NodeId>,
    ) {
        let smallest = self.node(id).created;
        if smallest.is_some_and(|smallest| logs.order(smallest) < logs.order(no)) {
            return;
        }
        if smallest.is_none() {
            // Until now, the nodes in this folder were shown as if they had no parent.
            changed.extend(self.children(id).collect::<Vec<_>>());
        }

        // The circle that this node was in is open now.
        let mut placed: BTreeSet<NodeId> = self.circle(id).into_iter().collect();
        placed.retain(|id| !self.0[id].has_place);
        placed.insert(id);
        let node = self.node(id);
        node.created = Some(no);
        if let Some(old) = node.parent.replace(parent) {
            self.node(old).children.remove(&id);
        }
        self.node(parent).children.insert(id);

        let circle = self.circle(id).into_iter();
        let order = |id: &NodeId| self.0[id].created.map(|created| logs.order(created));
        if let Some(last) = circle.max_by_key(order) {
            self.node(last).has_place = false;
            changed.insert(last);
            placed.remove(&last);
        }
        for id in placed {
            self.node(id).has_place = true;
            changed.insert(id);
        }
    }

    /// The nodes of the circle that this node is in, if all of them were where they want to be.
    fn circle(&self, start: NodeId) -> Vec<NodeId> {
        // Nothing wants to lie in a new node. This saves a walk up to the root for each one.
        if self.0[&start].children.is_empty() {
            return vec![];
        }
        let mut circle = vec![start];
        let mut seen = BTreeSet::from([start]);
        let mut id = start;
        loop {
            let Some(parent) = self.0.get(&id).and_then(|node| node.parent) else {
                return vec![];
            };
            if parent == start {
                return circle;
            }
            // The walk has come to another circle.
            if !seen.insert(parent) {
                return vec![];
            }
            circle.push(parent);
            id = parent;
        }
    }

    /// Finds out which nodes are shown now. All that `changed` has been collecting are looked at.
    ///
    /// First everything appears, then the rest disappears. So a deep folder that loses its last
    /// file and gets another one does not go away in between, together with all folders around it.
    pub(crate) fn settle(&mut self, changed: &mut BTreeSet<NodeId>) {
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
            let place = node.place();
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
