//! How the nodes of a folder are named on a disk.
//!
//! One tree has to fit on file systems with different rules, and no file may be lost because its
//! name is taken. So names that clash or are not allowed get a suffix. All of this is computed
//! from the state. It changes neither the state nor the names on other devices.

mod names;
mod rules;

use std::collections::BTreeSet;

use wire::{DeviceId, NodeId};

use crate::state::FolderState;

use names::arrange;
pub use names::{Shown, Suffix};
pub use rules::NameRules;

impl FolderState {
    /// All that is shown in one folder, sorted by name.
    ///
    /// `dir` is the root, or all [nodes](Shown::nodes) of a folder that is shown as one. This does
    /// not look into any other folder. The root also has the nodes without a parent. `device` gives
    /// the name of a device for copies of what it wrote.
    ///
    /// - Folders with one name become one, and so do files with one name and equal contents.
    /// - If names clash, the node that was created first keeps its name. The others get the
    ///   beginning of their ID: `name.~1a2b3c4d.txt`. So does everything with a name that is not
    ///   allowed here, and everything without a parent. [`Shown::suffix`] tells why.
    /// - All versions of a file after the first one become copies, unless their contents are
    ///   already there: `name.conflict-<device>-<hash of the entry>.txt`.
    /// - A name that a user gave is never taken by a generated one. That one gets a longer ID.
    ///
    /// The same state, rules and names of devices give the same result everywhere. An operation
    /// always has the [original](Shown::original) name, never one that was made here.
    pub fn list(
        &self,
        dir: &[NodeId],
        rules: &NameRules,
        device: &dyn Fn(DeviceId) -> String,
    ) -> Vec<Shown> {
        let in_root = dir.contains(&NodeId::ROOT);
        // What lies in a folder that nothing creates is shown in the root.
        let dirs: BTreeSet<NodeId> = dir.iter().copied().collect();
        let dirs = dirs.into_iter().filter(|dir| self.is_created(*dir));
        let children = dirs.flat_map(|dir| self.children(dir));
        let mut children: Vec<_> = children.filter_map(|id| self.node(id)).collect();
        if in_root {
            children.extend(self.homeless());
        }
        arrange(&children, in_root, rules, device)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    use proptest::prelude::*;
    use wire::{
        ChunkRef, EntryBody, EntryRef, EpochId, Hash32, LogHead, Manifest, Mtime, Op, VersionId,
        decode_body, encode_body,
    };

    use super::*;
    use crate::input::{Content, Entry};
    use crate::snapshot::{NodeView, Notice, OpId, Snapshot};

    const ROOT: NodeId = NodeId::ROOT;
    const FILE: u8 = 1;
    const DIR: u8 = 2;

    /// The short ID is eight times the digit.
    const fn id(digit: u8, kind: u8) -> NodeId {
        let mut bytes = [digit * 0x11; 16];
        bytes[15] = kind;
        NodeId(bytes)
    }

    const F: NodeId = id(1, FILE);
    const G: NodeId = id(2, FILE);
    const L: NodeId = id(3, 3);
    const D: NodeId = id(0xd, DIR);
    const E: NodeId = id(0xe, DIR);
    const P: NodeId = id(0xf, DIR);

    fn create(node: NodeId, parent: NodeId, name: &str) -> Op {
        Op::Create {
            node,
            parent,
            name: name.to_owned(),
        }
    }

    fn put(node: NodeId, content: u8) -> Op {
        put_over(node, vec![], content)
    }

    fn put_over(node: NodeId, base: Vec<VersionId>, content: u8) -> Op {
        let chunk = ChunkRef {
            id: Hash32([content; 32]),
            len: 1,
        };
        Op::Put {
            node,
            base,
            manifest: Manifest::Inline(vec![chunk]),
            mtime: Mtime { secs: 0, nanos: 0 },
            exec: false,
        }
    }

    /// The only entry of a new log, so its time is 1. Among such entries, the device decides about
    /// the order.
    fn entry(device: u8, ops: Vec<Op>) -> Entry {
        let body = EntryBody {
            deps: vec![],
            wall_time_ms: 0,
            ops,
        };
        assert_eq!(decode_body(&encode_body(&body)).as_ref(), Ok(&body));
        Entry {
            at: EntryRef {
                device: DeviceId([device; 32]),
                incarnation: 1,
                seq: 1,
            },
            hash: Hash32([device; 32]),
            prev_hash: Hash32([0; 32]),
            epoch: EpochId {
                number: 1,
                hash: Hash32([1; 32]),
            },
            content: Content::Opened(body),
        }
    }

    /// The operations of every entry, by device from 1.
    fn state<const N: usize>(entries: [Vec<Op>; N]) -> FolderState {
        let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new(), []);
        for (device, ops) in (1..).zip(entries) {
            state.insert([entry(device, ops)]);
        }
        state
    }

    fn device(id: DeviceId) -> String {
        format!("pc{}", id.0[0])
    }

    fn list(state: &FolderState, dir: &[NodeId]) -> Vec<Shown> {
        state.list(dir, &NameRules::LINUX, &device)
    }

    /// Without the versions.
    fn names(state: &FolderState, dir: &[NodeId]) -> Vec<(String, Vec<NodeId>)> {
        let shown = list(state, dir).into_iter();
        shown.map(|shown| (shown.name, shown.nodes)).collect()
    }

    fn named(name: &str, nodes: &[NodeId]) -> (String, Vec<NodeId>) {
        (name.to_owned(), nodes.to_vec())
    }

    #[test]
    fn contents_of_one_shown_folder_are_put_together() {
        let state = state([
            vec![
                create(D, ROOT, "Docs"),
                create(F, D, "a.txt"),
                put(F, 1),
                create(P, D, "old"),
            ],
            vec![
                create(E, ROOT, "Docs"),
                create(G, E, "a.txt"),
                put(G, 2),
                create(L, E, "link"),
                put(L, 3),
            ],
        ]);
        assert_eq!(names(&state, &[ROOT]), [named("Docs", &[D, E])]);
        let expected = [
            named("a.txt", &[F]),
            named("a.~22222222.txt", &[G]),
            named("link", &[L]),
            named("old", &[P]),
        ];
        assert_eq!(names(&state, &[D, E]), expected);
        assert_eq!(names(&state, &[E, D, E]), expected);
        assert_eq!(names(&state, &[P]), []);
        assert_eq!(names(&state, &[F]), []);
    }

    #[test]
    fn copy_names_the_device_that_wrote_it() {
        let state = state([
            vec![create(F, ROOT, "a.txt"), put(F, 1)],
            vec![put(F, 2)],
            vec![put(F, 3)],
        ]);
        let shown = list(&state, &[ROOT]);
        let shown: Vec<_> = shown
            .iter()
            .map(|shown| (&*shown.name, shown.version.unwrap().entry.0[0]))
            .collect();
        assert_eq!(
            shown,
            [
                ("a.conflict-pc1-01010101.txt", 1),
                ("a.conflict-pc2-02020202.txt", 2),
                ("a.txt", 3)
            ]
        );
    }

    #[test]
    fn homeless_nodes_are_listed_in_the_root() {
        // Nothing creates the parent.
        let mut state = state([
            vec![create(F, P, "a.txt"), put(F, 1), create(D, P, "dir")],
            vec![create(E, ROOT, "e"), create(L, E, "link"), put(L, 1)],
            // Nothing creates or moves the file.
            vec![put(G, 2)],
        ]);
        let expected = [
            named("22222222", &[G]),
            named("a.~11111111.txt", &[F]),
            named("dir.~dddddddd", &[D]),
            named("e", &[E]),
        ];
        assert_eq!(names(&state, &[ROOT]), expected);
        // Otherwise they would be at two places.
        assert_eq!(names(&state, &[P]), []);
        assert_eq!(names(&state, &[E]), [named("link", &[L])]);
        assert_eq!(names(&state, &[D]), []);

        // Then the parent arrives, and the file gets its name.
        state.insert([entry(
            4,
            vec![create(P, ROOT, "p"), create(G, ROOT, "g.txt")],
        )]);
        let expected = [named("e", &[E]), named("g.txt", &[G]), named("p", &[P])];
        assert_eq!(names(&state, &[ROOT]), expected);
        let expected = [named("a.txt", &[F]), named("dir", &[D])];
        assert_eq!(names(&state, &[P]), expected);
    }

    #[test]
    fn deleted_nodes_are_not_listed() {
        let created = |op| VersionId::OtherEntry {
            hash: Hash32([1; 32]),
            op,
        };
        let delete = |node, op| Op::Delete {
            node,
            base: vec![created(op)],
        };
        let mut state = state([
            vec![
                create(F, P, "a"),
                put(F, 1),
                create(D, ROOT, "d"),
                create(G, D, "g"),
                put(G, 1),
            ],
            vec![delete(F, 1), delete(D, 2)],
        ]);
        // The folder is deleted, but it still has a file.
        assert_eq!(names(&state, &[ROOT]), [named("d", &[D])]);
        assert_eq!(names(&state, &[D]), [named("g", &[G])]);
        state.insert([entry(3, vec![delete(G, 4)])]);
        assert_eq!(names(&state, &[ROOT]), []);
        assert_eq!(names(&state, &[D]), []);
    }

    /// Two devices have put two folders into each other. One of them has no place then, but its
    /// name is still known.
    #[test]
    fn folder_from_a_circle_keeps_its_name() {
        let state = state([
            vec![create(E, D, "e"), create(F, D, "a"), put(F, 1)],
            vec![create(D, E, "d.old")],
            vec![create(D, ROOT, "d")],
        ]);
        let shown = list(&state, &[ROOT]);
        assert_eq!(names(&state, &[ROOT]), [named("d.old.~dddddddd", &[D])]);
        assert_eq!(shown[0].original, "d.old");
        let expected = [named("a", &[F]), named("e", &[E])];
        assert_eq!(names(&state, &[D]), expected);
        assert_eq!(names(&state, &[E]), []);
    }

    /// Every entry has a smaller `Create` than those before it. The third one closes a circle, and
    /// the other folder loses its place. The last one opens the circle again.
    #[test]
    fn folder_loses_its_place_and_gets_it_back() {
        let entries = [
            (4, create(D, ROOT, "d"), vec![]),
            (3, create(E, D, "e"), vec![]),
            (2, create(D, E, "d"), vec![E]),
            (1, create(D, ROOT, "d"), vec![]),
        ];
        let mut state = state([]);
        for (device, op, expected) in entries {
            state.insert([entry(device, vec![op])]);
            assert_eq!(homeless(&state), BTreeSet::from_iter(expected), "{device}");
            assert_eq!(
                homeless(&state),
                without_parent(&state.snapshot()),
                "{device}"
            );
        }
    }

    #[test]
    fn list_of_the_root_does_not_look_into_folders() {
        let mut state = state([vec![create(D, ROOT, "d")]]);
        let mut first = 0u32;
        let entries = (2..102).map(|device| {
            let ops = (0..500).flat_map(|_| {
                first += 1;
                let mut id = F;
                id.0[..4].copy_from_slice(&first.to_be_bytes());
                [create(id, D, &first.to_string()), put(id, 1)]
            });
            entry(device, ops.collect())
        });
        state.insert(entries.collect::<Vec<_>>());
        assert_eq!(state.children(D).len(), 50_000);
        let start = Instant::now();
        for _ in 0..5_000 {
            assert_eq!(list(&state, &[ROOT]).len(), 1);
        }
        // Takes about a second. A look at every node would take more than a minute.
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{:?}",
            start.elapsed()
        );
    }

    // Random folders

    /// Entries of three devices in a random order. Logs can fork, and an entry can be missing. One
    /// that cannot be read at first may arrive once more, and `deps` can make an entry wait.
    fn any_entries() -> impl Strategy<Value = Vec<Entry>> {
        let nodes = prop::sample::select(&[F, G, L, D, E, P][..]);
        let parents = prop::sample::select(&[ROOT, ROOT, D, E, P][..]);
        let names = prop::sample::select(&["a.txt", "A.txt", "a", ".hikae"][..]);
        let any = any::<prop::sample::Index>;
        let some = || prop::collection::vec(any(), 0..3);
        let op = (0..12u8, nodes, parents, names, 0..3u8, some());
        let ops = prop::collection::vec(op, 1..6);
        let written = (1..4u8, (0..6u8, any()), some(), 0..12u8, ops);
        let entries = prop::collection::vec(written, 1..12);
        let entries = entries.prop_map(|entries| {
            let mut versions: BTreeMap<NodeId, Vec<VersionId>> = BTreeMap::new();
            let mut written: Vec<LogHead> = vec![];
            let mut arrive = vec![];
            for (no, (device, (branch, before), deps, arrival, ops)) in (1..).zip(entries) {
                let hash = Hash32([no; 32]);
                let mut made = vec![];
                let ops = (0..).zip(ops);
                let ops = ops.map(|(op, (what, node, parent, name, content, base))| {
                    let known = versions.get(&node).map_or(&[][..], |known| known);
                    let base = base.iter().filter(|_| !known.is_empty());
                    let base: BTreeSet<_> = base.map(|index| *index.get(known)).collect();
                    let base = base.into_iter().collect();
                    // No node is its own parent.
                    let parent = if parent == node { ROOT } else { parent };
                    let is_dir = node.0[15] == DIR;
                    let id = VersionId::OtherEntry { hash, op };
                    match what {
                        0..4 => {
                            if is_dir {
                                made.push((node, id));
                            }
                            create(node, parent, name)
                        }
                        4..7 if !is_dir => {
                            made.push((node, id));
                            put_over(node, base, content)
                        }
                        7..10 => Op::Move {
                            node,
                            parent,
                            name: name.to_owned(),
                        },
                        _ => Op::Delete { node, base },
                    }
                });
                let mut entry = entry(device, ops.collect());
                entry.hash = hash;
                for (node, version) in made {
                    versions.entry(node).or_default().push(version);
                }
                let is_own = |head: &LogHead| head.entry.device == entry.at.device;
                let (own, others): (Vec<LogHead>, Vec<LogHead>) =
                    written.iter().copied().partition(is_own);
                let previous = match branch {
                    0 if !own.is_empty() => Some(*before.get(&own)),
                    _ => own.last().copied(),
                };
                if let Some(previous) = previous {
                    entry.at.seq = previous.entry.seq + 1;
                    entry.prev_hash = previous.hash;
                }
                if let Content::Opened(body) = &mut entry.content {
                    let deps = deps.iter().filter(|_| !others.is_empty());
                    let deps: BTreeSet<LogHead> = deps.map(|dep| *dep.get(&others)).collect();
                    body.deps = deps.into_iter().collect();
                }
                written.push(entry.head());
                let locked = Entry {
                    content: Content::Locked,
                    ..entry.clone()
                };
                match arrival {
                    0 => {}
                    1 => arrive.push(locked),
                    2..5 => arrive.extend([locked, entry]),
                    _ => arrive.push(entry),
                }
            }
            arrive
        });
        entries.prop_shuffle()
    }

    /// The nodes that the state has in its list. It changes the list with every entry.
    fn homeless(state: &FolderState) -> BTreeSet<NodeId> {
        state.homeless().map(|node| node.id).collect()
    }

    /// The same nodes, found by looking at all of them.
    fn without_parent(snapshot: &Snapshot) -> BTreeSet<NodeId> {
        let is_created = |id: &NodeId| {
            let node = snapshot.nodes.get(id);
            *id == ROOT || node.is_some_and(|node| node.created.is_some())
        };
        let nodes = snapshot.nodes.values().filter(|node| {
            let parent = node.place.as_ref().map(|(parent, _)| parent);
            node.shown && !parent.is_some_and(is_created)
        });
        nodes.map(|node| node.id).collect()
    }

    /// The same as [`FolderState::list`], but every node is looked at.
    fn slow_list(
        snapshot: &Snapshot,
        entries: &[Entry],
        dir: &[NodeId],
        rules: &NameRules,
    ) -> Vec<Shown> {
        let in_root = dir.contains(&ROOT);
        let homeless = without_parent(snapshot);
        let nodes = snapshot.nodes.values().filter_map(|node| {
            let mut node = node.clone();
            if homeless.contains(&node.id) {
                // The first `Create` still has the name.
                if let (None, Some(created)) = (&node.place, node.created) {
                    let mut bodies = entries.iter().filter_map(|entry| match &entry.content {
                        Content::Opened(body) if entry.hash == created.entry => Some(body),
                        _ => None,
                    });
                    let op = &bodies.next().unwrap().ops[usize::from(created.op)];
                    let Op::Create { parent, name, .. } = op else {
                        panic!("{op:?} creates nothing")
                    };
                    node.place = Some((*parent, name.clone()));
                }
                return in_root.then_some(node);
            }
            let is_here = matches!(&node.place, Some((parent, _)) if dir.contains(parent));
            is_here.then_some(node)
        });
        arrange(&nodes.collect::<Vec<_>>(), in_root, rules, &device)
    }

    struct Tree {
        paths: BTreeSet<Vec<String>>,
        shown: Vec<Shown>,
        dirs: Vec<Vec<NodeId>>,
    }

    fn walk(state: &FolderState, rules: &NameRules) -> Tree {
        let mut tree = Tree {
            paths: BTreeSet::new(),
            shown: vec![],
            dirs: vec![],
        };
        let mut queue = vec![(vec![], vec![ROOT])];
        while let Some((path, dir)) = queue.pop() {
            for shown in state.list(&dir, rules, &device) {
                let mut path = path.clone();
                path.push(rules.key(&shown.name));
                if shown.version.is_none() {
                    queue.push((path.clone(), shown.nodes.clone()));
                }
                assert!(tree.paths.insert(path), "{shown:?}");
                tree.shown.push(shown);
            }
            tree.dirs.push(dir);
        }
        tree
    }

    fn contents(snapshot: &Snapshot) -> BTreeMap<OpId, &Manifest> {
        let versions = snapshot.nodes.values().flat_map(|node| &node.versions);
        let contents = versions.filter_map(|version| {
            let file = version.file.as_ref()?;
            Some((version.id, &file.manifest))
        });
        contents.collect()
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 1024, ..ProptestConfig::default() })]

        #[test]
        fn every_active_version_is_visible_once(entries in any_entries(), size in 1..5usize) {
            let all = &entries;
            let mut state = FolderState::new(DeviceId([1; 32]), BTreeSet::new(), []);
            for entries in entries.chunks(size) {
                state.insert(entries.to_vec());
                let snapshot = state.snapshot();
                prop_assert_eq!(homeless(&state), without_parent(&snapshot));
                let contents = contents(&snapshot);
                let shown_nodes = snapshot.nodes.values().filter(|node| node.shown);
                let shown_nodes: Vec<&NodeView> = shown_nodes.collect();
                for rules in [NameRules::LINUX, NameRules::MACOS] {
                    let tree = walk(&state, &rules);
                    for dir in &tree.dirs {
                        let expected = slow_list(&snapshot, all, dir, &rules);
                        prop_assert_eq!(state.list(dir, &rules, &device), expected);
                    }
                    let main = tree.shown.iter().filter(|shown| !shown.is_conflict_copy);
                    let mut nodes: Vec<_> = main.flat_map(|shown| &shown.nodes).collect();
                    nodes.sort_unstable();
                    let expected: Vec<_> = shown_nodes.iter().map(|node| &node.id).collect();
                    prop_assert_eq!(nodes, expected);
                    for node in &shown_nodes {
                        let here = tree.shown.iter().filter(|shown| shown.nodes.contains(&node.id));
                        let here: Vec<_> = here.filter_map(|shown| shown.version).collect();
                        for version in &node.versions {
                            let Some(content) = contents.get(&version.id) else { continue };
                            let same = here.iter().filter(|other| contents[*other] == *content);
                            prop_assert_eq!(same.count(), 1, "{:?}", version);
                        }
                    }
                    // A message about the parent comes with a suffix.
                    for shown in &tree.shown {
                        let no_parent = Notice::NoParent(shown.nodes[0]);
                        if snapshot.notices.contains(&no_parent) && !shown.is_conflict_copy {
                            prop_assert!(shown.name.contains(".~"), "{:?}", shown);
                        }
                    }
                }
                prop_assert_eq!(state.snapshot(), snapshot);
            }
        }
    }
}
