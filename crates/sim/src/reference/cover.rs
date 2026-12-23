//! What an entry covers.

use std::collections::BTreeSet;

use wire::Hash32;

use super::entries::{Entries, deps};

/// The entry and those before it, all accepted entries that these name in `deps`, and those before
/// the named ones. The named entries do not have to act. Their own `deps` add nothing.
///
/// Only acting entries cover anything, so the caller has to check this first.
pub(crate) fn exact(entries: &Entries, hash: Hash32) -> BTreeSet<Hash32> {
    let mut covered = BTreeSet::new();
    for entry in entries.branch(hash) {
        covered.insert(entry.hash);
        let names = deps(entry).iter();
        for named in names.filter_map(|name| entries.named_accepted(name)) {
            covered.extend(entries.branch(named.hash).iter().map(|entry| entry.hash));
        }
    }
    covered
}
