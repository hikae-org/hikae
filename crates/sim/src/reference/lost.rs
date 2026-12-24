//! Which changes are lost.

use std::collections::BTreeSet;

use model::input::{Content, Entry};
use model::snapshot::LogEnd;
use wire::{Hash32, LogHead, Op};

use super::entries::{is_readable, ops};
use super::logs::Logs;

/// The entries that a `Settle` names: its `last` entry and those before it, `count` in total. Only
/// a `Settle` in an acting entry of a device that was not removed counts. Here it only ends the
/// message about the loss of these entries. That its own entry is later than they are is a matter of
/// the logical time.
fn settled(logs: &Logs) -> BTreeSet<Hash32> {
    let mut settled = BTreeSet::new();
    for hash in &logs.acting {
        let entry = logs.entries.known[hash];
        // An entry inside the removal acts, but it settles nothing.
        if logs.cuts.is_removed(entry.at.device) {
            continue;
        }
        for op in ops(entry) {
            let Op::Settle { last, count } = op else {
                continue;
            };
            // Without such an entry, the `Settle` means nothing yet. The entry does not have to be
            // accepted, because what comes after a missing one has to be settled too.
            let Some(last) = logs.entries.named(last) else {
                continue;
            };
            // Entries that cannot be read are counted like all others. If the branch is shorter
            // than the count, or if an entry is missing, everything up to there is settled.
            let branch = logs.entries.branch(last.hash).into_iter();
            settled.extend(branch.take(*count as usize).map(|entry| entry.hash));
        }
    }
    settled
}

/// The last entry of each chain of lost changes.
///
/// First, the settled entries are left out, and those that change no files. What is left on one
/// branch is a chain. A branch ends at a missing entry, so this splits chains, and nothing else
/// does. The last entries of all branches are enough: any other chain is a part of one of theirs.
pub(crate) fn recoverable(logs: &Logs) -> BTreeSet<LogHead> {
    let settled = settled(logs);
    let left: BTreeSet<Hash32> = logs
        .entries
        .known
        .values()
        .filter(|entry| is_lost(logs, entry))
        .filter(|entry| ops(entry).iter().any(changes_files))
        .map(|entry| entry.hash)
        .filter(|hash| !settled.contains(hash))
        .collect();
    logs.entries.last_of_branches(&left)
}

/// Whether the entry can be read, but does not act and will not act by itself any more.
fn is_lost(logs: &Logs, entry: &Entry) -> bool {
    if !is_readable(entry) || logs.acting.contains(&entry.hash) {
        return false;
    }
    // Entries that are not accepted do not count, so this includes those after a missing one.
    if logs.cuts.is_removed(entry.at.device) && !logs.counted.contains(&entry.hash) {
        return true;
    }
    // As long as the log is not closed, the user sees where it has stopped instead. An entry before
    // this one that waits changes nothing, whatever it waits for.
    logs.end(entry.at.log()) == LogEnd::Closed
        && (logs.entries.follows_a_missing_one(entry.hash)
            || logs
                .entries
                .branch(entry.hash)
                .iter()
                .any(|before| matches!(before.content, Content::Damaged)))
}

/// Only these operations can be written again.
fn changes_files(op: &Op) -> bool {
    match op {
        Op::Create { .. }
        | Op::Put { .. }
        | Op::Move { .. }
        | Op::Delete { .. }
        | Op::Pin { .. }
        | Op::Unpin { .. } => true,
        Op::PackAdded { .. } | Op::PackRetired { .. } | Op::Ack { .. } | Op::Settle { .. } => false,
    }
}
