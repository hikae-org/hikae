//! Puts the state of the folder together.

use std::collections::{BTreeMap, BTreeSet};

use model::input::{Content, Entry, LogId};
use model::snapshot::{LogEnd, LogView, NodeView, Notice, OpId, Snapshot, Stop, VersionView};
use wire::{EntryRef, Hash32, LogHead, NodeId, Op};

use super::changes::{Changes, Operation};
use super::entries::{NO_ENTRY, deps};
use super::logs::Logs;
use super::lost;
use super::time::times;
use super::tree::Tree;

pub(crate) fn snapshot(logs: &Logs) -> Snapshot {
    let times = times(logs);
    let changes = Changes::new(logs, &times);
    let tree = Tree::new(&changes);
    let nodes = nodes(&changes, &tree);
    let notices = notices(logs, &changes, &tree, &nodes);
    let mut pins: BTreeMap<NodeId, BTreeSet<(OpId, OpId)>> = BTreeMap::new();
    for (pin, (node, version)) in &changes.pins {
        pins.entry(*node).or_default().insert((*pin, *version));
    }
    Snapshot {
        logs: log_views(logs, &times),
        nodes,
        pins,
        notices,
        // Nothing here follows `Restate` or declines an entry yet.
        idle_pins: BTreeMap::new(),
        postponed: BTreeMap::new(),
        declined: BTreeSet::new(),
    }
}

// Logs

/// The logs that have an entry that counts, a stop or a missing end.
fn log_views(logs: &Logs, times: &BTreeMap<Hash32, u64>) -> BTreeMap<LogId, LogView> {
    let known = logs.entries.known.values().map(|entry| entry.at.log());
    let ids: BTreeSet<LogId> = known.chain(logs.cuts.named_logs()).collect();
    let mut views = BTreeMap::new();
    for id in ids {
        let view = LogView {
            tips: tips(logs, times, id),
            stops: stops(logs, id),
            end: logs.end(id),
            missing_ends: missing_ends(logs, id),
        };
        let counts = |hash: &Hash32| logs.entries.known[hash].at.log() == id;
        if logs.counted.iter().any(counts)
            || !view.stops.is_empty()
            || !view.missing_ends.is_empty()
        {
            views.insert(id, view);
        }
    }
    views
}

/// The acting entries that no acting entry follows, with their times.
fn tips(logs: &Logs, times: &BTreeMap<Hash32, u64>, id: LogId) -> BTreeMap<LogHead, u64> {
    let mut tips = BTreeMap::new();
    for (hash, time) in times {
        let entry = logs.entries.known[hash];
        let mut acting = logs.acting.iter().map(|hash| logs.entries.known[hash]);
        if entry.at.log() == id && acting.all(|next| next.prev_hash != *hash) {
            tips.insert(entry.head(), *time);
        }
    }
    tips
}

fn stops(logs: &Logs, id: LogId) -> BTreeMap<LogHead, Stop> {
    let entries = logs.entries.known.values();
    entries
        .filter(|entry| entry.at.log() == id)
        .filter_map(|entry| Some((entry.head(), stop(logs, entry)?)))
        .collect()
}

/// Why the branch stops at this entry. `None` if it does not, or if it has stopped before.
///
/// If the log is closed, its cuts explain damaged entries and missing previous ones, so these are
/// not shown. But they are shown again if the log goes past its cuts. Closing a log does not end any
/// waiting: for a secret, for an update of the program, or for `deps`.
fn stop(logs: &Logs, entry: &Entry) -> Option<Stop> {
    let log = entry.at.log();
    let is_explained = logs.end(log) == LogEnd::Closed && !logs.goes_past_its_cuts(log);
    // The entry before this one is missing or was refused. If the device was removed, other
    // messages tell this.
    if entry.prev_hash != NO_ENTRY && logs.entries.previous(entry).is_none() {
        // The number is at least 2 here. The format does not allow 0, so the inputs must not have
        // it, and an entry with the number 1 and a previous hash is refused.
        let previous = LogHead {
            entry: EntryRef {
                seq: entry.at.seq - 1,
                ..entry.at
            },
            hash: entry.prev_hash,
        };
        let is_shown = !is_explained && !logs.cuts.is_removed(entry.at.device);
        return is_shown.then_some(Stop::Previous(previous));
    }
    let is_at_the_stop = logs.counted.contains(&entry.hash)
        && !logs.acting.contains(&entry.hash)
        && logs.previous_acts(entry);
    if !is_at_the_stop {
        return None;
    }
    match entry.content {
        Content::Locked => Some(Stop::Locked),
        Content::Damaged => (!is_explained).then_some(Stop::Damaged),
        Content::NewerFormat => Some(Stop::NewerFormat),
        Content::Opened(_) => Some(Stop::Dependencies(logs.waits_for(entry))),
    }
}

/// The entries that the cuts of this log name and that are not accepted.
fn missing_ends(logs: &Logs, id: LogId) -> BTreeSet<LogHead> {
    let cuts = logs.cuts.of_log(id).into_iter();
    cuts.flatten()
        .filter(|end| logs.entries.named_accepted(end).is_none())
        .collect()
}

// Nodes

/// Every node that a `Create`, a `Put` or a `Move` names.
fn nodes(changes: &Changes, tree: &Tree) -> BTreeMap<NodeId, NodeView> {
    let shown = shown(changes, tree);
    let mut nodes = BTreeMap::new();
    for Operation { op, .. } in &changes.operations {
        let (Op::Create { node, .. } | Op::Put { node, .. } | Op::Move { node, .. }) = op else {
            continue;
        };
        let versions = changes.open_versions(*node).into_iter();
        let view = NodeView {
            id: *node,
            kind: changes.kind(*node),
            created: changes.created.get(node).copied(),
            place: tree.places.get(node).cloned(),
            versions: versions
                .map(|(id, version)| VersionView {
                    id,
                    order: version.order,
                    file: version.file.clone(),
                })
                .collect(),
            shown: shown.contains(node),
        };
        nodes.insert(*node, view);
    }
    nodes
}

/// A node is shown if it has a version that nothing has closed, and it keeps all folders around it.
/// This ends at a folder without a `Create`: such a folder is not shown and holds nothing, so what
/// lies in it is shown as if it had no parent.
fn shown(changes: &Changes, tree: &Tree) -> BTreeSet<NodeId> {
    let mut shown = BTreeSet::new();
    for (id, version) in &changes.versions {
        if changes.closed.contains_key(id) {
            continue;
        }
        let mut next = Some(version.node);
        while let Some(node) = next {
            // If the node is here already, so are the folders around it.
            if !shown.insert(node) {
                break;
            }
            let parent = tree.places.get(&node).map(|(parent, _)| *parent);
            next = parent.filter(|parent| changes.created.contains_key(parent));
        }
    }
    shown
}

// Messages

fn notices(
    logs: &Logs,
    changes: &Changes,
    tree: &Tree,
    nodes: &BTreeMap<NodeId, NodeView>,
) -> BTreeSet<Notice> {
    let mut notices = BTreeSet::new();
    notices.extend(tree.skipped.iter().map(|id| Notice::MoveSkipped(*id)));
    for (id, node) in nodes {
        if node.shown && node.kind.is_none() {
            notices.insert(Notice::NoCreate(*id));
        }
        if node.shown && has_no_parent(changes, node) {
            notices.insert(Notice::NoParent(*id));
        }
        if is_renamed_and_deleted(logs, changes, tree, *id) {
            notices.insert(Notice::RenamedAndDeleted(*id));
        }
        if has_different_exec(node) {
            notices.insert(Notice::ExecDiffers(*id));
        }
    }
    notices.extend(forked(logs).into_iter().map(Notice::Forked));
    // The user is asked about a deletion as long as there is something left to delete. A `Settle` is
    // not an answer to this.
    for (delete, versions) in &changes.unconfirmed_deletes {
        let mut versions = versions.clone();
        versions.retain(|version| !changes.closed.contains_key(version));
        if !versions.is_empty() {
            let delete = *delete;
            notices.insert(Notice::UnconfirmedDelete { delete, versions });
        }
    }
    for (unpin, pins) in &changes.unconfirmed_unpins {
        let mut pins = pins.clone();
        pins.retain(|pin| changes.pins.contains_key(pin));
        if !pins.is_empty() {
            let unpin = *unpin;
            notices.insert(Notice::UnconfirmedUnpin { unpin, pins });
        }
    }
    let chains = lost::recoverable(logs).into_iter();
    notices.extend(chains.map(Notice::Recoverable));
    notices
}

/// Whether the node was created without getting a place, or lies in a folder that nothing creates. A
/// node without a `Create` and without a place is in the root, and this is not reported again.
fn has_no_parent(changes: &Changes, node: &NodeView) -> bool {
    match &node.place {
        None => node.created.is_some(),
        Some((parent, _)) => *parent != NodeId::ROOT && !changes.created.contains_key(parent),
    }
}

/// All versions of the node are closed, at least one of them by a `Delete`, and there is a rename
/// of the node that no entry with such a `Delete` had seen. A `Move` that was skipped does not
/// count, and neither does a `Delete` that closed nothing.
fn is_renamed_and_deleted(logs: &Logs, changes: &Changes, tree: &Tree, node: NodeId) -> bool {
    if !changes.open_versions(node).is_empty() {
        return false;
    }
    // The entries whose `Delete` closed a version of the node.
    let mut deleted_by = BTreeSet::new();
    for (version, closed_by) in &changes.closed {
        if changes.versions[version].node != node {
            continue;
        }
        for Operation { id, op, .. } in &changes.operations {
            if closed_by.contains(id) && matches!(op, Op::Delete { .. }) {
                deleted_by.insert(id.entry);
            }
        }
    }
    !deleted_by.is_empty()
        && changes
            .operations
            .iter()
            .any(|Operation { id, order, op }| {
                matches!(op, Op::Move { node: moved, .. } if *moved == node)
                    && !tree.skipped.contains(id)
                    && !deleted_by.iter().any(|by| had_seen(logs, *by, order.at))
            })
}

/// Whether the entry, one before it, or one that these name in `deps` is in the same log as the
/// rename and has the same number or a larger one. Only the numbers count. So a named entry may be
/// missing, and branches are not told apart.
fn had_seen(logs: &Logs, by: Hash32, rename: EntryRef) -> bool {
    let is_enough = |at: EntryRef| at.log() == rename.log() && at.seq >= rename.seq;
    logs.entries
        .branch(by)
        .iter()
        .any(|entry| is_enough(entry.at) || deps(entry).iter().any(|name| is_enough(name.entry)))
}

/// Two versions have the same contents, but only one of them is executable.
fn has_different_exec(node: &NodeView) -> bool {
    let files: Vec<_> = node
        .versions
        .iter()
        .filter_map(|v| v.file.as_ref())
        .collect();
    files.iter().any(|one| {
        files
            .iter()
            .any(|two| one.manifest == two.manifest && one.exec != two.exec)
    })
}

/// The logs that are not closed and in which two entries that count have the same number.
fn forked(logs: &Logs) -> BTreeSet<LogId> {
    let counted: Vec<EntryRef> = logs
        .counted
        .iter()
        .map(|hash| logs.entries.known[hash].at)
        .collect();
    counted
        .iter()
        .filter(|at| counted.iter().filter(|other| other == at).count() > 1)
        .map(EntryRef::log)
        .filter(|log| logs.end(*log) != LogEnd::Closed)
        .collect()
}
