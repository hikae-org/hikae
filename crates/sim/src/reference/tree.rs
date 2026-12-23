//! Where the nodes are.

use std::collections::{BTreeMap, BTreeSet};

use model::snapshot::OpId;
use wire::{NodeId, Op};

use super::changes::{Changes, Operation};

pub(crate) struct Tree {
    /// The parent and the name of each node that has a place.
    pub(crate) places: BTreeMap<NodeId, (NodeId, String)>,
    /// Each `Move` that would have closed a circle.
    pub(crate) skipped: BTreeSet<OpId>,
}

impl Tree {
    /// Applies every `Create` and `Move` in the order of the operations, beginning with an empty
    /// tree. So the last `Move` of a node wins.
    pub(crate) fn new(changes: &Changes) -> Self {
        let mut tree = Self {
            places: BTreeMap::new(),
            skipped: BTreeSet::new(),
        };
        for Operation { id, order, op } in &changes.operations {
            match op {
                // Only the smallest `Create` gives a place, and only if the node has none yet. If
                // it would close a circle, it gives none, and the others do not either.
                Op::Create { node, parent, name } => {
                    let is_smallest = changes.created[node] == *order;
                    if is_smallest
                        && !tree.places.contains_key(node)
                        && !tree.closes_a_circle(*node, *parent)
                    {
                        tree.places.insert(*node, (*parent, name.clone()));
                    }
                }
                Op::Move { node, parent, name } => {
                    if tree.closes_a_circle(*node, *parent) {
                        tree.skipped.insert(*id);
                    } else {
                        tree.places.insert(*node, (*parent, name.clone()));
                    }
                }
                _ => {}
            }
        }
        tree
    }

    /// Whether `parent` is the node itself or lies inside of it at any depth. All places count,
    /// also those of folders without a `Create`: it can arrive later.
    fn closes_a_circle(&self, node: NodeId, parent: NodeId) -> bool {
        let mut above = Some(parent);
        while let Some(id) = above {
            if id == node {
                return true;
            }
            above = self.places.get(&id).map(|(parent, _)| *parent);
        }
        false
    }
}
