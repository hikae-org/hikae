//! The operations of the acting entries, and what they do to versions and pins.

use std::collections::{BTreeMap, BTreeSet};

use model::snapshot::{FileVersion, OpId, Order};
use wire::{Hash32, NodeId, NodeKind, Op, VersionId};

use super::entries::ops;
use super::logs::Logs;

pub(crate) struct Operation<'a> {
    pub(crate) id: OpId,
    pub(crate) order: Order,
    pub(crate) op: &'a Op,
}

/// A `Put`, or a `Create` of a folder.
pub(crate) struct Version {
    pub(crate) node: NodeId,
    pub(crate) order: Order,
    /// `None` for a folder.
    pub(crate) file: Option<FileVersion>,
}

pub(crate) struct Changes<'a> {
    /// In the order in which they are applied.
    pub(crate) operations: Vec<Operation<'a>>,
    /// The smallest `Create` of each node.
    pub(crate) created: BTreeMap<NodeId, Order>,
    /// All versions, closed ones too.
    pub(crate) versions: BTreeMap<OpId, Version>,
    /// The operations that closed each version. One that nothing has closed is not here.
    pub(crate) closed: BTreeMap<OpId, BTreeSet<OpId>>,
    /// Each `Delete` that needs the user, with the versions that it would close.
    pub(crate) unconfirmed_deletes: BTreeMap<OpId, BTreeSet<OpId>>,
    /// The pins in force, with their nodes and versions.
    pub(crate) pins: BTreeMap<OpId, (NodeId, OpId)>,
    /// Each `Unpin` that needs the user, with the pins that it would cancel.
    pub(crate) unconfirmed_unpins: BTreeMap<OpId, BTreeSet<OpId>>,
}

impl<'a> Changes<'a> {
    pub(crate) fn new(logs: &Logs<'a>, times: &BTreeMap<Hash32, u64>) -> Self {
        let mut changes = Self {
            operations: operations(logs, times),
            created: BTreeMap::new(),
            versions: BTreeMap::new(),
            closed: BTreeMap::new(),
            unconfirmed_deletes: BTreeMap::new(),
            pins: BTreeMap::new(),
            unconfirmed_unpins: BTreeMap::new(),
        };
        for Operation { order, op, .. } in &changes.operations {
            if let Op::Create { node, .. } = op {
                changes.created.entry(*node).or_insert(*order);
            }
        }
        changes.find_versions();
        changes.close_versions(logs);
        changes.find_pins();
        changes.cancel_pins(logs);
        changes
    }

    /// The kind is in the ID, but it is not known before something creates the node.
    pub(crate) fn kind(&self, node: NodeId) -> Option<NodeKind> {
        self.created.get(&node).and_then(|_| node.kind())
    }

    /// Every `Put` is a version of its node, and every `Create` of a folder is a version of the
    /// folder. The format does not allow a `Put` into a folder.
    fn find_versions(&mut self) {
        for Operation { id, order, op } in &self.operations {
            let (node, file) = match op {
                Op::Create { node, .. } if node.kind() == Some(NodeKind::Dir) => (*node, None),
                Op::Put {
                    node,
                    manifest,
                    mtime,
                    exec,
                    ..
                } => {
                    let file = FileVersion {
                        manifest: manifest.clone(),
                        mtime: *mtime,
                        exec: *exec,
                    };
                    (*node, Some(file))
                }
                _ => continue,
            };
            let order = *order;
            self.versions.insert(*id, Version { node, order, file });
        }
    }

    /// Those of the named operations that are versions of this node. They are from acting entries,
    /// because there are no others in `versions`. All other names have no effect.
    ///
    /// It does not matter whether `deps` names the entry of the version, or whether something else
    /// has closed it.
    fn named_versions(&self, by: OpId, node: NodeId, names: &[VersionId]) -> BTreeSet<OpId> {
        let named = names.iter().map(|name| op_id(*name, by.entry));
        named
            .filter(|id| self.versions.get(id).is_some_and(|v| v.node == node))
            .collect()
    }

    /// A version is closed by a `Put` or a `Delete` that names it in `base`.
    fn close_versions(&mut self, logs: &Logs) {
        for Operation { id, op, .. } in &self.operations {
            let named = match op {
                Op::Put { node, base, .. } => self.named_versions(*id, *node, base),
                Op::Delete { node, base } => {
                    let named = self.named_versions(*id, *node, base);
                    if !logs.may_delete(logs.entries.known[&id.entry]) {
                        self.unconfirmed_deletes.insert(*id, named);
                        continue;
                    }
                    named
                }
                _ => continue,
            };
            for version in named {
                self.closed.entry(version).or_default().insert(*id);
            }
        }
    }

    /// The version of a `Pin` has to meet the same conditions as one in `base`. It may be closed.
    fn find_pins(&mut self) {
        for Operation { id, op, .. } in &self.operations {
            if let Op::Pin { node, version } = op {
                for version in self.named_versions(*id, *node, &[*version]) {
                    self.pins.insert(*id, (*node, version));
                }
            }
        }
    }

    /// `Unpin` names a `Pin` of the same node from an acting entry.
    fn cancel_pins(&mut self, logs: &Logs) {
        let mut cancelled = BTreeSet::new();
        for Operation { id, op, .. } in &self.operations {
            let Op::Unpin { node, pins } = op else {
                continue;
            };
            let named: BTreeSet<OpId> = pins
                .iter()
                .map(|name| op_id(*name, id.entry))
                .filter(|pin| self.pins.get(pin).is_some_and(|(of, _)| of == node))
                .collect();
            if logs.may_delete(logs.entries.known[&id.entry]) {
                cancelled.extend(named);
            } else {
                self.unconfirmed_unpins.insert(*id, named);
            }
        }
        self.pins.retain(|pin, _| !cancelled.contains(pin));
    }

    /// The versions of the node that nothing has closed, the largest order first.
    pub(crate) fn open_versions(&self, node: NodeId) -> Vec<(OpId, &Version)> {
        let versions = self.versions.iter();
        let mut open: Vec<(OpId, &Version)> = versions
            .filter(|(id, version)| version.node == node && !self.closed.contains_key(id))
            .map(|(id, version)| (*id, version))
            .collect();
        open.sort_by_key(|(_, version)| version.order);
        open.reverse();
        open
    }
}

/// All operations of the acting entries. They are ordered by the logical time, the device, the
/// incarnation, the number, the hash of the entry, and the place in the entry.
fn operations<'a>(logs: &Logs<'a>, times: &BTreeMap<Hash32, u64>) -> Vec<Operation<'a>> {
    let mut operations = Vec::new();
    for (hash, time) in times {
        let entry = logs.entries.known[hash];
        for (op, number) in ops(entry).iter().zip(0..) {
            operations.push(Operation {
                id: OpId {
                    entry: *hash,
                    op: number,
                },
                order: Order {
                    time: *time,
                    at: entry.at,
                    entry: *hash,
                    op: number,
                },
                op,
            });
        }
    }
    operations.sort_by_key(|operation| operation.order);
    operations
}

/// The operation that is named in an entry with this hash.
pub(crate) fn op_id(name: VersionId, entry: Hash32) -> OpId {
    match name {
        VersionId::SameEntry { op } => OpId { entry, op },
        VersionId::OtherEntry { hash, op } => OpId { entry: hash, op },
    }
}
