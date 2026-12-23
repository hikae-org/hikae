//! A second implementation of the synchronization rules, to compare the first one with.
//!
//! It is simple and slow. Nothing is kept between two calls: each one begins with the whole list
//! of inputs and works everything out again, in this order:
//!
//! 1. [`entries`]: which entries are accepted.
//! 2. [`cuts`]: where logs end.
//! 3. [`logs`]: which entries count, and which of them act.
//! 4. [`time`]: the logical time of the acting entries.
//! 5. [`changes`]: the operations in their order, and what they do to versions and pins.
//! 6. [`tree`]: where the nodes are.
//! 7. [`lost`]: which changes are lost, and which entries are settled.
//! 8. [`view`]: all of this as a [`Snapshot`].
//!
//! [`cover`] is only for [`covered`]: nothing in the state depends on it.

mod changes;
mod cover;
mod cuts;
mod entries;
mod logs;
mod lost;
mod time;
mod tree;
mod view;

use std::collections::{BTreeMap, BTreeSet};

use model::input::Input;
use model::snapshot::{Misplaced, Snapshot};
use wire::{DeviceId, Hash32, LogHead};

use self::entries::Entries;
use self::logs::Logs;

/// The state of the folder. The order of the list does not change it.
pub fn run(inputs: &[Input]) -> Snapshot {
    view::snapshot(&Logs::new(inputs))
}

/// The entries in a wrong place. They change nothing in the result of [`run`].
pub fn rejected(inputs: &[Input]) -> BTreeMap<LogHead, Misplaced> {
    Entries::new(inputs).refused
}

/// What the device `own` has to vouch for if it has received all of this in this order.
///
/// These are the entries of removed devices that acted after some delivery and do not act in the
/// end. Only the last of them on each branch are listed: they vouch for the ones before them.
pub fn to_vouch(inputs: &[Input], own: DeviceId) -> BTreeSet<LogHead> {
    let logs = Logs::new(inputs);
    // A removed device vouches for nothing.
    if logs.cuts.is_removed(own) {
        return BTreeSet::new();
    }
    let mut lost = BTreeSet::new();
    for received in 1..=inputs.len() {
        lost.extend(Logs::new(&inputs[..received]).acting);
    }
    lost.retain(|hash| {
        let device = logs.entries.known[hash].at.device;
        logs.cuts.is_removed(device) && !logs.acting.contains(hash)
    });
    logs.entries.last_of_branches(&lost)
}

/// What an `Ack` in this entry confirms: the entry with those before it, and all accepted entries
/// that they name in `deps` with those before them. Entries that only take the place of a named one
/// are not here. Empty if the entry does not act.
pub fn covered(inputs: &[Input], entry: Hash32) -> BTreeSet<Hash32> {
    let logs = Logs::new(inputs);
    if !logs.acting.contains(&entry) {
        return BTreeSet::new();
    }
    cover::exact(&logs.entries, entry)
}
