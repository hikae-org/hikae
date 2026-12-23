//! Which changes can be restored.

use std::collections::BTreeSet;

use model::input::{Content, Entry};
use model::snapshot::{LogEnd, OpId};
use wire::{Hash32, LogHead, NodeId, Op};

use super::changes::{Changes, Operation, op_id};
use super::entries::{is_readable, ops};
use super::logs::Logs;

/// The last entry of each chain that can still be restored.
pub(crate) fn recoverable(logs: &Logs, changes: &Changes) -> BTreeSet<LogHead> {
    let lost: BTreeSet<Hash32> = logs
        .entries
        .known
        .values()
        .filter(|entry| is_lost(logs, entry))
        .map(|entry| entry.hash)
        .collect();
    let mut ends = logs.entries.last_of_branches(&lost);
    ends.retain(|end| {
        // Unreadable entries between two others do not split a chain, a missing one does. An
        // acting entry has no lost ones before it, so the chain begins after it.
        let mut chain = logs.entries.branch(end.hash);
        chain.retain(|entry| lost.contains(&entry.hash));
        !is_replaced(logs, changes, &chain)
    });
    ends
}

/// Whether the entry can be read, but will not act by itself any more.
fn is_lost(logs: &Logs, entry: &Entry) -> bool {
    if !is_readable(entry) || logs.acting.contains(&entry.hash) {
        return false;
    }
    // Entries that are not accepted do not count, so this includes those after a missing one.
    if logs.cuts.is_removed(entry.at.device) && !logs.counted.contains(&entry.hash) {
        return true;
    }
    // As long as the log is not closed, the user sees where it has stopped instead.
    logs.end(entry.at.log()) == LogEnd::Closed
        && (logs.entries.follows_a_missing_one(entry.hash)
            || logs
                .entries
                .branch(entry.hash)
                .iter()
                .any(|before| matches!(before.content, Content::Damaged | Content::NewerFormat)))
}

/// Whether every version that a `Put` of the chain makes is replaced. If there is no `Put`, there is
/// nothing to replace, and the answer is no. The versions of folders do not matter.
fn is_replaced(logs: &Logs, changes: &Changes, chain: &[&Entry]) -> bool {
    let mut versions = Vec::new();
    // What the operations of the chain name in `base`, and on which node.
    let mut named = BTreeSet::new();
    for entry in chain {
        for (op, number) in ops(entry).iter().zip(0..) {
            if let Op::Put { node, .. } = op {
                let id = OpId {
                    entry: entry.hash,
                    op: number,
                };
                versions.push((*node, id));
            }
            // A `Delete` counts here even if it would need the user.
            named.extend(names_in_base(op, entry.hash));
        }
    }
    for Operation { id, op, .. } in &changes.operations {
        // An acting `Delete` that has no effect does not count, whether there is still a message
        // about it or not.
        let is_effective =
            !matches!(op, Op::Delete { .. }) || logs.may_delete(logs.entries.known[&id.entry]);
        if is_effective {
            named.extend(names_in_base(op, id.entry));
        }
    }
    !versions.is_empty() && versions.iter().all(|version| named.contains(version))
}

/// What a `Put` or a `Delete` names in `base`, together with its own node. A name replaces a
/// version only if the version belongs to the same node.
fn names_in_base(op: &Op, entry: Hash32) -> Vec<(NodeId, OpId)> {
    let (Op::Put { node, base, .. } | Op::Delete { node, base }) = op else {
        return Vec::new();
    };
    let names = base.iter().map(|name| (*node, op_id(*name, entry)));
    names.collect()
}
