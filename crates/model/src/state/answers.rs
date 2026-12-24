//! What a device writes when its user answers a [`Notice`](crate::snapshot::Notice).

use std::collections::{BTreeMap, BTreeSet};

use wire::{LogHead, NodeId, NodeKind, Op, VersionId};

use super::{FolderState, manifest_key};
use crate::log::OpNo;
use crate::lost::{Inactive, Settled, inactive};
use crate::snapshot::OpId;

/// The answers. All of them name only what is here now, so the operations have to be written before
/// anything else arrives. If there is no such [`Notice`](crate::snapshot::Notice) any more, there is
/// nothing to write.
impl FolderState {
    /// The user wants the deletion in an
    /// [`UnconfirmedDelete`](crate::snapshot::Notice::UnconfirmedDelete).
    pub fn confirm_delete(&self, delete: OpId) -> Option<Op> {
        let (node, versions) = self.unconfirmed_delete(delete)?;
        Some(Op::Delete {
            node,
            base: self.version_ids(versions),
        })
    }

    /// The user does not want it, and keeps the versions. So they are written again, one for each
    /// different content.
    ///
    /// If the operations do not fit into one entry, they can be written into several, in this order.
    pub fn keep_deleted(&self, delete: OpId) -> Vec<Op> {
        let Some((id, versions)) = self.unconfirmed_delete(delete) else {
            return vec![];
        };
        if id.kind() != Some(NodeKind::Dir) {
            let puts = self.puts(versions).into_iter();
            let puts = puts.map(|(mut put, same)| {
                if let Op::Put { base, .. } = &mut put {
                    *base = self.version_ids(same);
                }
                put
            });
            return puts.collect();
        }
        let node = self.nodes.get(id);
        let place = node.and_then(|node| self.place(node).or_else(|| self.first_place(node)));
        let (parent, name) = place.expect("a version of a folder has a place");
        let created = Op::Create {
            node: id,
            parent,
            name: name.to_owned(),
        };
        let earlier = Op::Delete {
            node: id,
            base: self.version_ids(versions),
        };
        vec![created, earlier]
    }

    /// The user does not want to keep the versions in an
    /// [`UnconfirmedUnpin`](crate::snapshot::Notice::UnconfirmedUnpin) any more.
    pub fn confirm_unpin(&self, unpin: OpId) -> Option<Op> {
        let (node, pins) = self.unconfirmed_unpin(unpin)?;
        Some(Op::Unpin {
            node,
            pins: self.version_ids(pins.into_keys()),
        })
    }

    /// The user still wants to keep them. So they are pinned again.
    ///
    /// If the operations do not fit into one entry, they can be written into several, in this order.
    pub fn keep_pinned(&self, unpin: OpId) -> Vec<Op> {
        let Some((node, pins)) = self.unconfirmed_unpin(unpin) else {
            return vec![];
        };
        let versions: BTreeSet<OpNo> = pins.values().copied().collect();
        let versions = self.version_ids(versions).into_iter();
        let new = versions.map(|version| Op::Pin { node, version });
        let earlier = Op::Unpin {
            node,
            pins: self.version_ids(pins.into_keys()),
        };
        new.chain([earlier]).collect()
    }

    /// The user does not want the changes in a
    /// [`Recoverable`](crate::snapshot::Notice::Recoverable). `end` is the end of the chain, or an
    /// earlier entry that the user has chosen. Then there is still a message about the rest.
    ///
    /// If the operations do not fit into one entry, they can be written into several.
    pub fn dismiss(&self, end: LogHead) -> Vec<Op> {
        settles(&self.lost_branch(end))
    }

    /// The node of this deletion, and the versions about which the user has to decide.
    fn unconfirmed_delete(&self, id: OpId) -> Option<(NodeId, BTreeSet<OpNo>)> {
        let (no, op) = self.unconfirmed_op(id)?;
        let Op::Delete { node, .. } = op else {
            return None;
        };
        let versions: BTreeSet<OpNo> = self.undecided(no, op).map(|(version, _)| version).collect();
        (!versions.is_empty()).then_some((*node, versions))
    }

    /// The same for the pins, each with its version.
    fn unconfirmed_unpin(&self, id: OpId) -> Option<(NodeId, BTreeMap<OpNo, OpNo>)> {
        let (no, op) = self.unconfirmed_op(id)?;
        let Op::Unpin { node, .. } = op else {
            return None;
        };
        let pins: BTreeMap<OpNo, OpNo> = self.undecided(no, op).collect();
        (!pins.is_empty()).then_some((*node, pins))
    }

    /// This operation, if it acts without an effect.
    fn unconfirmed_op(&self, id: OpId) -> Option<(OpNo, &Op)> {
        let entry = self.logs.readable(id.entry)?;
        let no = OpNo { entry, op: id.op };
        let op = self.logs.op(no)?;
        (!self.logs.has_effect(no, op)).then_some((no, op))
    }

    /// The entries that do not act on the branch up to this one, the first one first. Empty if the
    /// user is not asked about it.
    fn lost_branch(&self, end: LogHead) -> Vec<Inactive<'_>> {
        let entries = inactive(&self.logs, end.entry.log(), &Settled::new(&self.logs));
        let mut last = entries.iter().filter(|entry| entry.entry.head() == end);
        let last = last.next().filter(|entry| entry.is_reported());
        let before = |entry: &&Inactive| entry.before.map(|before| &entries[before]);
        let branch = std::iter::successors(last, before);
        let mut branch: Vec<Inactive> = branch.copied().collect();
        branch.reverse();
        branch
    }

    /// A new `Put` for each different content of these versions, together with the versions that have
    /// this content. The last one stays the last one.
    fn puts(&self, versions: impl IntoIterator<Item = OpNo>) -> Vec<(Op, Vec<OpNo>)> {
        let mut versions: Vec<OpNo> = versions.into_iter().collect();
        versions.sort_unstable_by_key(|version| self.logs.order(*version));
        // By the place of the last version with this content.
        let mut last: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        let mut equal: BTreeMap<usize, Vec<OpNo>> = BTreeMap::new();
        for (place, version) in versions.into_iter().enumerate() {
            let Some(Op::Put { manifest, .. }) = self.logs.op(version) else {
                continue;
            };
            let earlier = last.insert(manifest_key(manifest), place);
            let mut same = earlier
                .and_then(|place| equal.remove(&place))
                .unwrap_or_default();
            same.push(version);
            equal.insert(place, same);
        }
        let puts = equal
            .into_values()
            .filter_map(|same| Some((self.put_again(*same.last()?)?, same)));
        puts.collect()
    }

    /// The same version once more. It names no other ones yet.
    fn put_again(&self, version: OpNo) -> Option<Op> {
        let mut put = self.logs.op(version)?.clone();
        let Op::Put { base, .. } = &mut put else {
            return None;
        };
        base.clear();
        Some(put)
    }

    /// In one order, whatever the order of arrival.
    fn version_ids(&self, versions: impl IntoIterator<Item = OpNo>) -> Vec<VersionId> {
        let versions = versions.into_iter().map(|version| self.logs.id(version));
        let versions: BTreeSet<OpId> = versions.collect();
        versions.into_iter().map(VersionId::from).collect()
    }
}

/// One `Settle` for each row of entries about which the user is asked. Entries that change nothing
/// can lie between them.
fn settles(branch: &[Inactive]) -> Vec<Op> {
    let mut found: Vec<(LogHead, u32)> = Vec::new();
    // How many entries without changes come before the first one of the row. `None` if it is over.
    let mut between: Option<u32> = None;
    for entry in branch.iter().rev() {
        if entry.is_reported() {
            match (found.last_mut(), between) {
                (Some((_, count)), Some(between)) => *count += between + 1,
                _ => found.push((entry.entry.head(), 1)),
            }
            between = Some(0);
        } else if entry.is_without_changes() {
            between = between.map(|between| between + 1);
        } else {
            between = None;
        }
    }
    let settles = found.into_iter();
    let settles = settles.map(|(last, count)| Op::Settle { last, count });
    settles.collect()
}
