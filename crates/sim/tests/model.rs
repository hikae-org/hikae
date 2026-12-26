//! Checks the synchronization rules in `hikae-model`.

use std::collections::{BTreeMap, BTreeSet};
use std::thread;
use std::time::{Duration, Instant};

use hikae_sim::scenarios;
use hikae_sim::story::{StepNo, Story, settle, settle_row, version};
use model::input::{Content, Cut, Entry, Input, LogId};
use model::snapshot::{LogEnd, LogView, Misplaced, NodeView, Notice, OpId, Order, Snapshot, Stop};
use model::{Changed, FolderState, NameRules};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;
use wire::{
    ChunkRef, DeviceId, EntryBody, EntryRef, EpochId, Hash32, LogHead, Manifest, Mtime, NodeId,
    NodeKind, Op, VersionId, decode_body, encode_body,
};

const A: LogId = (DeviceId([0x0a; 32]), 1);
const B: LogId = (DeviceId([0x0b; 32]), 1);
const C: LogId = (DeviceId([0x0c; 32]), 1);
const X: LogId = (DeviceId([0x0f; 32]), 1);
/// Another device that is removed sometimes.
const Y: LogId = (DeviceId([0x1f; 32]), 1);
/// Another log of device X.
const X_NEW: LogId = (DeviceId([0x0f; 32]), 2);

const ROOT: NodeId = NodeId::ROOT;
const FILE: u8 = 1;
const DIR: u8 = 2;
const LINK: u8 = 3;
const F: NodeId = node_id(0xf1, FILE);
const G: NodeId = node_id(0xf2, FILE);
const L: NodeId = node_id(0xf3, LINK);
const D: NodeId = node_id(0xd1, DIR);
const E: NodeId = node_id(0xd2, DIR);
/// Used as a parent and moved, but usually nothing creates it.
const P: NodeId = node_id(0xd3, DIR);

/// The last byte of an ID is the kind.
const fn node_id(id: u8, kind: u8) -> NodeId {
    let mut bytes = [id; 16];
    bytes[15] = kind;
    NodeId(bytes)
}

/// Any number of folders. Number 0 is the root.
fn folder(no: u32) -> NodeId {
    if no == 0 {
        return ROOT;
    }
    let mut id = D;
    id.0[..4].copy_from_slice(&no.to_be_bytes());
    id
}

fn create(node: NodeId, parent: NodeId) -> Op {
    Op::Create {
        node,
        parent,
        name: "name".to_owned(),
    }
}

fn rename(node: NodeId, parent: NodeId, name: &str) -> Op {
    Op::Move {
        node,
        parent,
        name: name.to_owned(),
    }
}

fn chunk(id: u8, len: u32) -> ChunkRef {
    ChunkRef {
        id: Hash32([id; 32]),
        len,
    }
}

fn put(node: NodeId, base: &[VersionId], content: u8) -> Op {
    put_manifest(node, base, Manifest::Inline(vec![chunk(content, 1)]))
}

fn put_manifest(node: NodeId, base: &[VersionId], manifest: Manifest) -> Op {
    Op::Put {
        node,
        base: base.to_vec(),
        manifest,
        mtime: Mtime { secs: 0, nanos: 0 },
        exec: false,
    }
}

fn delete(node: NodeId, base: &[VersionId]) -> Op {
    Op::Delete {
        node,
        base: base.to_vec(),
    }
}

/// A new file in the root. Its first version is the second operation.
fn file(node: NodeId) -> Vec<Op> {
    vec![create(node, ROOT), put(node, &[], 1)]
}

fn entry(story: &Story, step: StepNo) -> Entry {
    match &story.numbered()[&step] {
        Input::Entry(entry) => entry.clone(),
        Input::Cut(cut) => panic!("{step:?} is a cut: {cut:?}"),
    }
}

fn head(story: &Story, step: StepNo) -> LogHead {
    entry(story, step).head()
}

fn op_id(story: &Story, step: StepNo, op: u16) -> OpId {
    OpId {
        entry: entry(story, step).hash,
        op,
    }
}

fn entries(story: &Story) -> Vec<Entry> {
    let entries = story.build().into_iter().map(|input| match input {
        Input::Entry(entry) => entry,
        Input::Cut(cut) => panic!("unexpected cut: {cut:?}"),
    });
    entries.collect()
}

fn new_state() -> FolderState {
    FolderState::new(B.0, BTreeSet::new(), [])
}

fn deliver(entries: impl IntoIterator<Item = Entry>) -> FolderState {
    let mut state = new_state();
    for entry in entries {
        state.insert([entry]);
    }
    state
}

fn state_of(story: &Story) -> FolderState {
    let mut state = new_state();
    for input in story.build() {
        give(&mut state, input);
    }
    state
}

/// Entries and cuts come the same way.
fn give(state: &mut FolderState, input: Input) -> Changed {
    match input {
        Input::Entry(entry) => state.insert([entry]),
        Input::Cut(cut) => state.cut([cut]),
    }
}

/// Everything in one call. There cannot be both entries and cuts.
fn give_together(state: &mut FolderState, inputs: &[Input]) -> Changed {
    let (mut cuts, mut entries) = (vec![], vec![]);
    for input in inputs.iter().cloned() {
        match input {
            Input::Cut(cut) => cuts.push(cut),
            Input::Entry(entry) => entries.push(entry),
        }
    }
    assert!(cuts.is_empty() || entries.is_empty(), "these are two calls");
    match entries.is_empty() {
        true => state.cut(cuts),
        false => state.insert(entries),
    }
}

fn input(story: &Story, step: StepNo) -> Input {
    story.numbered()[&step].clone()
}

fn log(state: &FolderState, log: LogId) -> LogView {
    state.log(log).expect("the log is shown")
}

fn node(state: &FolderState, id: NodeId) -> NodeView {
    state.node(id).expect("the node is known")
}

/// The versions of a node, the largest order first.
fn versions(state: &FolderState, id: NodeId) -> Vec<OpId> {
    let versions = node(state, id).versions;
    versions.into_iter().map(|version| version.id).collect()
}

fn notices(state: &FolderState) -> Vec<Notice> {
    state.snapshot().notices.into_iter().collect()
}

/// The question whether this `Delete` closes these versions.
fn asks_to_delete(story: &Story, by: (StepNo, u16), versions: &[(StepNo, u16)]) -> Notice {
    let versions = versions.iter().map(|(step, op)| op_id(story, *step, *op));
    Notice::UnconfirmedDelete {
        delete: op_id(story, by.0, by.1),
        versions: versions.collect(),
    }
}

/// The question whether this `Unpin` cancels these pins.
fn asks_to_unpin(story: &Story, by: (StepNo, u16), pins: &[(StepNo, u16)]) -> Notice {
    let pins = pins.iter().map(|(step, op)| op_id(story, *step, *op));
    Notice::UnconfirmedUnpin {
        unpin: op_id(story, by.0, by.1),
        pins: pins.collect(),
    }
}

/// Where a node lies and what it is called.
fn place(state: &FolderState, id: NodeId) -> Option<(NodeId, String)> {
    node(state, id).place
}

/// The names on a disk in one folder.
fn names_in(state: &FolderState, dir: &[NodeId]) -> Vec<String> {
    let shown = state.list(dir, &NameRules::LINUX, &|_| "device".to_owned());
    shown.into_iter().map(|shown| shown.name).collect()
}

fn at(parent: NodeId, name: &str) -> Option<(NodeId, String)> {
    Some((parent, name.to_owned()))
}

/// Delivers scenarios that have no cuts.
fn check_scenarios(names: &[&str]) {
    scenarios::check(names, |calls| {
        let mut state = new_state();
        for call in calls {
            let entries = call.iter().map(|input| match input {
                Input::Entry(entry) => entry.clone(),
                Input::Cut(cut) => panic!("unexpected cut: {cut:?}"),
            });
            state.insert(entries);
        }
        (state.snapshot(), BTreeSet::new())
    });
}

#[test]
fn scenarios_without_moves_and_cuts() {
    check_scenarios(&[
        "seen_version_is_replaced",
        "concurrent_edits_conflict",
        "edit_of_an_old_copy_conflicts",
        "equal_contents_do_not_conflict",
        "edit_survives_concurrent_delete",
        "folder_with_a_live_file_stays",
        "named_version_is_closed_without_deps",
        "smallest_create_counts",
        "unknown_parent_is_reported",
        "put_into_a_folder_is_damaged",
        "missing_dependency_waits",
        "broken_entry_stops_only_its_log",
        "broken_branch_does_not_stop_the_other",
        "both_branches_of_a_fork_act",
        "fork_does_not_make_two_devices_wait",
        "author_names_both_branches",
        "different_exec_is_reported",
        "right_hash_with_a_wrong_number_is_another_entry",
        "new_folder_keeps_the_deleted_one",
        "pinned_version_stays_after_an_edit",
        "entry_after_a_refused_one_waits",
        "foreign_create_changes_only_the_place",
        "branch_stays_in_its_log",
        "every_create_of_a_folder_is_a_version",
        "smallest_create_in_a_circle_gives_no_place",
        "settle_leaves_the_stop",
    ]);
}

#[test]
fn scenarios_with_moves() {
    check_scenarios(&[
        "later_move_wins",
        "cycle_is_skipped",
        "earlier_move_makes_room",
        "rename_and_edit_both_apply",
        "rename_of_a_deleted_file_is_reported",
        "own_rename_before_a_deletion_is_not_reported",
        "node_without_create_is_reported",
        "node_without_a_create_keeps_its_folder",
        "folder_without_a_create_is_not_a_parent",
        "circle_through_a_folder_without_create_is_skipped",
        "renamed_folder_lives_again",
    ]);
}

/// The names on a disk in the scenarios where a `Move` places something that nothing creates.
#[test]
fn moved_nodes_without_a_create_are_listed() {
    let state = |name: &str| {
        let scenarios = scenarios::all().into_iter();
        let mut scenarios = scenarios.filter(|scenario| scenario.name == name);
        let story = scenarios.next().expect("there is such a scenario").story;
        assert!(scenarios.next().is_none());
        state_of(&story)
    };
    // The scenarios have a file `a.txt` in the root.
    let state_with_a_name = state("node_without_create_is_reported");
    let names = names_in(&state_with_a_name, &[ROOT]);
    assert_eq!(names, ["a.txt", "f3f3f3f3", "g.txt"]);

    let state_in_a_folder = state("node_without_a_create_keeps_its_folder");
    let names = names_in(&state_in_a_folder, &[ROOT]);
    assert_eq!(names, ["a.txt", "d"]);
    assert_eq!(names_in(&state_in_a_folder, &[D]), ["g.txt"]);

    // Nothing creates the folder, so everything in it is in the root.
    let state_without_a_folder = state("folder_without_a_create_is_not_a_parent");
    let names = names_in(&state_without_a_folder, &[ROOT]);
    assert_eq!(names, ["a.txt", "g.~f2f2f2f2.txt", "h.~f3f3f3f3.txt"]);
    assert_eq!(names_in(&state_without_a_folder, &[P]), [""; 0]);
}

// Random histories

/// What one step of a random history does. The numbers choose from what is there at that step,
/// so every value gives a valid history.
#[derive(Debug, Clone)]
struct Choice {
    log: usize,
    /// 0 begins the log once more, 1 and 2 can fork it, larger numbers go on from the last entry.
    prev: u8,
    any: usize,
    deps: Vec<usize>,
    ops: Vec<(u8, usize, usize, Vec<usize>)>,
    /// Small numbers are mistakes of the author or of the network.
    mistake: u8,
}

fn choices(len: usize) -> impl Strategy<Value = Vec<Choice>> {
    let any = 0..usize::MAX;
    let op = (
        0..24u8,
        any.clone(),
        any.clone(),
        prop::collection::vec(any.clone(), 0..4),
    );
    let choice = (
        0..4usize,
        0..24u8,
        any.clone(),
        prop::collection::vec(any, 0..4),
        prop::collection::vec(op, 0..7),
        0..160u8,
    );
    let choice = choice.prop_map(|(log, prev, any, deps, ops, mistake)| Choice {
        log,
        prev,
        any,
        deps,
        ops,
        mistake,
    });
    prop::collection::vec(choice, len)
}

fn pick<T: Copy>(from: &[T], number: usize) -> Option<T> {
    (!from.is_empty()).then(|| from[number % from.len()])
}

/// Few logs and nodes, so that most steps meet each other.
fn random_story(choices: &[Choice]) -> Story {
    const NODES: [NodeId; 6] = [F, G, L, D, E, P];
    let mut story = Story::default();
    let mut steps: Vec<(StepNo, LogId)> = Vec::new();
    // For every node, the operations that could be a version or a pin.
    let mut named: BTreeMap<NodeId, Vec<(StepNo, u16)>> = BTreeMap::new();
    for choice in choices {
        let log = [A, B, X, X_NEW][choice.log];
        let is_own = |(_, other): &&(StepNo, LogId)| *other == log;
        let own: Vec<StepNo> = steps.iter().filter(is_own).map(|(step, _)| *step).collect();
        let prev = match choice.prev {
            0 => None,
            1 | 2 => pick(&own, choice.any),
            _ => own.last().copied(),
        };
        if choice.mistake < 3 {
            let content = [Content::Damaged, Content::Locked, Content::NewerFormat];
            let step = story.unreadable(log, prev, content[usize::from(choice.mistake)].clone());
            steps.push((step, log));
            continue;
        }
        let others: Vec<StepNo> = steps
            .iter()
            .filter(|step| !is_own(step))
            .map(|(step, _)| *step)
            .collect();
        // The hash of an entry of another log, as the one before it.
        let prev = match choice.mistake {
            8 => pick(&others, choice.any).or(prev),
            _ => prev,
        };
        // Half of the names are among the newest entries, as devices write them. The names of
        // versions and pins come from all entries, and `deps` do not have to name those.
        let newest = &others[others.len().saturating_sub(3)..];
        let deps: BTreeSet<StepNo> = choice
            .deps
            .iter()
            .filter_map(|number| {
                pick(
                    if number.is_multiple_of(2) {
                        newest
                    } else {
                        &others
                    },
                    number / 2,
                )
            })
            .collect();
        let deps: Vec<StepNo> = deps.into_iter().collect();

        let step = StepNo(steps.len());
        let mut ops: Vec<Op> = Vec::new();
        for (kind, number, other, base) in &choice.ops {
            let place = ops.len() as u16;
            let is_move = matches!(kind, 14..18);
            // P is only moved.
            let node = NODES[number % (NODES.len() - usize::from(!is_move))];
            let parents = [ROOT, D, E, P, D, E];
            let parents = parents.into_iter().filter(|parent| *parent != node);
            let parent = pick(&parents.collect::<Vec<_>>(), *other).expect("there are others");
            // No other operation has this name.
            let name = format!("{}.{place}", step.0);
            let create = Op::Create {
                node,
                parent,
                name: name.clone(),
            };
            // Now and then, a name of another node.
            let from = if number / 8 % 16 == 0 { F } else { node };
            let known = named.entry(from).or_default();
            let base: BTreeSet<(StepNo, u16)> = if *kind == 11 {
                // Deletes everything that is known, as a user does.
                known.iter().copied().collect()
            } else {
                let picked = base.iter().filter_map(|number| pick(known, *number));
                picked.collect()
            };
            let base: Vec<VersionId> = base
                .into_iter()
                .map(|(target, op)| match target == step {
                    true => VersionId::SameEntry { op },
                    false => version(target, op),
                })
                .collect();
            let op = match kind {
                0..5 => create,
                // A folder has no contents.
                5..11 if node.kind() == Some(NodeKind::Dir) => create,
                5..11 => Op::Put {
                    node,
                    base,
                    manifest: Manifest::Inline(vec![chunk((other % 2) as u8, 1)]),
                    mtime: Mtime { secs: 0, nanos: 0 },
                    exec: other / 2 % 4 == 0,
                },
                11..14 => delete(node, &base),
                14..18 => rename(node, parent, &name),
                18..21 => match base.first() {
                    Some(version) => Op::Pin {
                        node,
                        version: *version,
                    },
                    None => continue,
                },
                21 | 22 if base.is_empty() => continue,
                21 | 22 => Op::Unpin { node, pins: base },
                // Some names are made up, also in the log of the entry itself.
                _ if number % 3 == 0 => Op::Settle {
                    entry: LogHead {
                        entry: EntryRef {
                            device: [A, B, X, X, log][other % 5].0,
                            incarnation: [1, 1, 1, 2, log.1][other % 5],
                            seq: (other % 9) as u64 + 1,
                        },
                        hash: Hash32([(other % 251) as u8; 32]),
                    },
                },
                _ => match pick(&steps, *number) {
                    Some((last, _)) => settle(last),
                    None => continue,
                },
            };
            if !matches!(op, Op::Move { .. } | Op::Delete { .. } | Op::Unpin { .. }) {
                named.entry(node).or_default().push((step, place));
            }
            ops.push(op);
        }
        assert_eq!(story.write(log, prev, &deps, ops), step);
        steps.push((step, log));
        match (choice.mistake, deps.first()) {
            (3, _) => story.set_number(step, choice.any as u64 % 5 + 1),
            (4, Some(dep)) => story.misnumber(step, *dep, choice.any as u64 % 5 + 1),
            (5, _) => story.set_epoch(step, epoch(2)),
            (6, _) => story.set_epoch(step, epoch(1)),
            (7, _) => story.lose(step),
            _ => {}
        }
    }
    story
}

fn epoch(number: u32) -> EpochId {
    EpochId {
        number,
        hash: Hash32([1; 32]),
    }
}

/// The same order for the same seed.
fn shuffled<T>(mut items: Vec<T>, seed: u64) -> Vec<T> {
    // SplitMix64.
    let mut state = seed;
    let mut random = |below: usize| {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % below as u64) as usize
    };
    for last in (1..items.len()).rev() {
        items.swap(last, random(last + 1));
    }
    items
}

/// The operations of the entries that act.
fn acting_ops(state: &FolderState, entries: &[Entry]) -> Vec<(OpId, Op)> {
    let acting = acting(state, entries);
    let entries = entries.iter().filter(|e| acting.contains(&e.head()));
    entries
        .flat_map(|entry| {
            let Content::Opened(body) = &entry.content else {
                panic!("an unreadable entry acts");
            };
            let id = |op| OpId {
                entry: entry.hash,
                op,
            };
            let ops = (0..).zip(&body.ops).map(|(op, it)| (id(op), it.clone()));
            ops.collect::<Vec<_>>()
        })
        .collect()
}

/// The entries that act, found from the ends of the branches.
fn acting(state: &FolderState, entries: &[Entry]) -> BTreeSet<LogHead> {
    let by_hash: BTreeMap<Hash32, &Entry> = entries.iter().map(|e| (e.hash, e)).collect();
    let logs = state.snapshot().logs;
    let tips = logs.values().flat_map(|log| log.tips.keys());
    tips.flat_map(|tip| {
        std::iter::successors(by_hash.get(&tip.hash), |e| by_hash.get(&e.prev_hash))
    })
    .map(|entry| entry.head())
    .collect()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    #[test]
    fn any_order_gives_one_state(choices in choices(30), seed: u64) {
        let story = random_story(&choices);
        let entries = entries(&story);
        let expected = deliver(entries.clone());
        let snapshot = expected.snapshot();
        for order in 0..20 {
            let mut delivered = entries.clone();
            // Some entries come first without the secret, or damaged on the way.
            for (no, entry) in entries.iter().enumerate() {
                let content = [Content::Locked, Content::NewerFormat, Content::Damaged];
                if let Some(content) = content.get((seed as usize ^ no ^ order) % 8)
                    && matches!(entry.content, Content::Opened(_))
                {
                    delivered.push(Entry { content: content.clone(), ..entry.clone() });
                }
            }
            let state = deliver(shuffled(delivered, seed.wrapping_add(order as u64)));
            prop_assert_eq!(state.snapshot(), snapshot.clone());
            prop_assert_eq!(state.state_hash(), expected.state_hash());
            prop_assert_eq!(state.rejected(), expected.rejected());
            prop_assert_eq!(state.missing(), expected.missing());
            for log in [A, B, C, X, X_NEW] {
                prop_assert_eq!(state.deps_for(log), expected.deps_for(log));
                prop_assert_eq!(state.can_continue(log), expected.can_continue(log));
            }
            for entry in &entries {
                prop_assert_eq!(state.covered(entry.hash), expected.covered(entry.hash));
            }
        }
    }

    #[test]
    fn insert_cancels_nothing(choices in choices(30), seed: u64) {
        let entries = shuffled(entries(&random_story(&choices)), seed);
        let mut state = new_state();
        let mut applied = BTreeSet::new();
        let mut before = Snapshot::default();
        for entry in &entries {
            let changed = state.insert([entry.clone()]);
            prop_assert_eq!(&changed.dropped, &[]);
            for head in &changed.applied {
                prop_assert!(applied.insert(*head), "applied twice");
            }
            prop_assert_eq!(&acting(&state, &entries), &applied);
            check_order(&changed, &state, &entries);

            // Whatever looks different is named.
            let after = state.snapshot();
            let (nodes, logs) = different(&before, &after, &entries);
            prop_assert!(changed.nodes.is_superset(&nodes), "{:?}, {:?}", nodes, changed);
            prop_assert!(changed.logs.is_superset(&logs), "{:?}, {:?}", logs, changed);
            before = after;
            prop_assert_eq!(state.insert([entry.clone()]), Changed::default());
        }
    }

    #[test]
    fn batch_equals_one_by_one(choices in choices(30), seed: u64, size in 1..31usize) {
        let entries = shuffled(entries(&random_story(&choices)), seed);
        let mut state = new_state();
        let mut one_by_one = new_state();
        for batch in entries.chunks(size) {
            let before = state.snapshot();
            let changed = state.insert(batch.to_vec());
            let mut expected = Changed::default();
            for entry in batch {
                let changed = one_by_one.insert([entry.clone()]);
                expected.applied.extend(changed.applied);
                expected.rejected.extend(changed.rejected);
                expected.nodes.extend(changed.nodes);
                expected.logs.extend(changed.logs);
            }
            let after = state.snapshot();
            prop_assert_eq!(&after, &one_by_one.snapshot());
            prop_assert_eq!(state.missing(), one_by_one.missing());
            let [applied, expected_applied] = [&changed, &expected]
                .map(|changed| changed.applied.iter().copied().collect::<BTreeSet<_>>());
            prop_assert_eq!(applied, expected_applied);
            check_order(&changed, &state, &entries);
            prop_assert_eq!(&changed.rejected, &expected.rejected);
            prop_assert!(changed.nodes.is_subset(&expected.nodes));
            prop_assert!(changed.logs.is_subset(&expected.logs));
            let (nodes, logs) = different(&before, &after, &entries);
            prop_assert!(changed.nodes.is_superset(&nodes));
            prop_assert!(changed.logs.is_superset(&logs));
        }
    }

    /// Names that lead in a circle, to later operations or to the same log, and folders that lie in
    /// themselves. The format or the hashes rule out most of this, but nothing here may depend on
    /// that.
    #[test]
    fn strange_entries_do_no_harm(
        choices in choices(20),
        changes in prop::collection::vec((0..6u8, 0..usize::MAX, 0..usize::MAX), 14),
        seed: u64,
    ) {
        let mut entries = entries(&random_story(&choices));
        let heads: Vec<LogHead> = entries.iter().map(Entry::head).collect();
        for (what, one, other) in changes {
            let (Some(name), false) = (pick(&heads, other), entries.is_empty()) else { continue };
            let len = entries.len();
            let entry = &mut entries[one % len];
            entry.prev_hash = if what == 0 { name.hash } else { entry.prev_hash };
            entry.at.seq = if what == 1 { [0, 1, 2, u64::MAX][other % 4] } else { entry.at.seq };
            let Content::Opened(body) = &mut entry.content else { continue };
            if what == 2 {
                body.deps.push(name);
            }
            for op in &mut body.ops {
                if let Op::Create { node, parent, .. } | Op::Move { node, parent, .. } = op
                    && node.kind() == Some(NodeKind::Dir)
                    && what == 5
                {
                    *parent = *node;
                }
                if let Op::Put { base, .. } | Op::Delete { base, .. } = op && what > 2 {
                    let op = (other % 5) as u16;
                    base.push(VersionId::SameEntry { op });
                    base.push(VersionId::OtherEntry { hash: name.hash, op: u16::MAX - op });
                }
            }
        }
        let expected = deliver(entries.clone());
        for order in 0..4 {
            let state = deliver(shuffled(entries.clone(), seed.wrapping_add(order)));
            prop_assert_eq!(state.snapshot(), expected.snapshot());
            prop_assert_eq!(state.rejected(), expected.rejected());
            prop_assert_eq!(state.missing(), expected.missing());
            prop_assert_eq!(state.deps_for(A), expected.deps_for(A));
            for entry in &entries {
                prop_assert_eq!(state.covered(entry.hash), expected.covered(entry.hash));
            }
        }
    }

    /// The answers about one log or node are the same as in the snapshot.
    #[test]
    fn parts_agree_with_the_snapshot(choices in choices(30)) {
        let state = state_of(&random_story(&choices));
        let snapshot = state.snapshot();
        prop_assert_eq!(state.state_hash(), snapshot.state_hash());
        for log in [A, B, C, X, X_NEW] {
            prop_assert_eq!(state.log(log), snapshot.logs.get(&log).cloned());
        }
        for id in [ROOT, F, G, L, D, E, P] {
            prop_assert_eq!(state.node(id), snapshot.nodes.get(&id).cloned());
            let inside = snapshot.nodes.values().filter(|node| {
                node.place.as_ref().is_some_and(|(parent, _)| *parent == id)
            });
            let inside: Vec<NodeId> = inside.map(|node| node.id).collect();
            prop_assert_eq!(state.children(id), inside);
        }
    }

    /// Computes the versions and pins once more, in the slow way that the rules describe.
    #[test]
    fn versions_and_pins_follow_from_their_definitions(choices in choices(30)) {
        let entries = entries(&random_story(&choices));
        let state = deliver(entries.clone());
        let snapshot = state.snapshot();
        let ops: BTreeMap<OpId, Op> = acting_ops(&state, &entries).into_iter().collect();
        for (id, node) in &snapshot.nodes {
            let is_version = |op: &OpId| match ops.get(op) {
                Some(Op::Create { node, .. }) => node == id && id.kind() == Some(NodeKind::Dir),
                Some(Op::Put { node, .. }) => node == id,
                _ => false,
            };
            let is_pin = |op: &OpId| matches!(ops.get(op), Some(Op::Pin { node, .. }) if node == id);
            let mut expected: BTreeSet<OpId> =
                ops.keys().filter(|op| is_version(op)).copied().collect();
            let mut pins = BTreeSet::new();
            let mut cancelled = BTreeSet::new();
            for (by, op) in &ops {
                let named = |version: &VersionId| match *version {
                    VersionId::SameEntry { op } => OpId { op, ..*by },
                    VersionId::OtherEntry { hash, op } => OpId { entry: hash, op },
                };
                match op {
                    Op::Put { node, base, .. } | Op::Delete { node, base } if node == id => {
                        for version in base {
                            expected.remove(&named(version));
                        }
                    }
                    Op::Pin { node, version } if node == id && is_version(&named(version)) => {
                        pins.insert((*by, named(version)));
                    }
                    Op::Unpin { node, pins } if node == id => {
                        cancelled.extend(pins.iter().map(named).filter(is_pin));
                    }
                    _ => {}
                }
            }
            pins.retain(|(pin, _)| !cancelled.contains(pin));
            let found: BTreeSet<OpId> = node.versions.iter().map(|version| version.id).collect();
            prop_assert_eq!(found, expected);
            prop_assert_eq!(snapshot.pins.get(id).cloned().unwrap_or_default(), pins);
        }
    }

    /// The same for logical times, places and what is shown.
    #[test]
    fn places_and_times_follow_from_their_definitions(choices in choices(30)) {
        let entries = entries(&random_story(&choices));
        check_places_and_times(&deliver(entries.clone()), &entries);
    }

    /// The same for renames that nobody had seen who deleted the node.
    #[test]
    fn unseen_renames_follow_from_their_definition(choices in choices(30)) {
        let entries = entries(&random_story(&choices));
        check_unseen_renames(&deliver(entries.clone()), &entries);
    }

    /// Many logs rename and delete the same nodes, and some of them fork. The folders can lie in
    /// each other, so some of their moves are skipped.
    #[test]
    fn unseen_renames_of_many_logs(
        logs in 1..16usize,
        steps in prop::collection::vec(
            (0..usize::MAX, any::<u8>(), 0..3usize, 0..8u8,
             prop::collection::vec(0..usize::MAX, 0..3)), 40),
        seed: u64,
    ) {
        let mut story = Story::default();
        let nodes = [F, D, E];
        let ops = nodes.map(|node| match node == F {
            true => put(F, &[], 1),
            false => create(node, ROOT),
        });
        let mut written = vec![(story.write(A, None, &[], ops.to_vec()), A)];
        for (writer, prev, node, kind, deps) in steps {
            let log = device(writer % logs);
            let (own, others): (Vec<_>, Vec<_>) =
                written.iter().copied().partition(|(_, other)| *other == log);
            let prev = match prev {
                0..64 => pick(&own, usize::from(prev)),
                _ => own.last().copied(),
            };
            let deps = deps.iter().filter_map(|dep| pick(&others, *dep));
            let deps: BTreeSet<StepNo> = deps.map(|(step, _)| step).collect();
            let deps: Vec<StepNo> = deps.into_iter().collect();
            let parent = match nodes[node] {
                F => ROOT,
                D => E,
                _ => D,
            };
            let parent = if kind % 2 == 0 { ROOT } else { parent };
            let name = format!("{}", written.len());
            let rename = rename(nodes[node], parent, &name);
            let delete = delete(nodes[node], &[version(written[0].0, node as u16)]);
            let ops = match kind {
                0..4 => vec![rename],
                4..6 => vec![delete],
                6 => vec![rename, delete],
                _ => vec![delete, rename],
            };
            let step = story.write(log, prev.map(|(step, _)| step), &deps, ops);
            written.push((step, log));
        }
        let entries = entries(&story);
        let mut state = new_state();
        let mut before = state.snapshot();
        for entry in shuffled(entries.clone(), seed) {
            let changed = state.insert([entry]);
            check_unseen_renames(&state, &entries);
            let after = state.snapshot();
            let (nodes, _) = different(&before, &after, &entries);
            prop_assert!(changed.nodes.is_superset(&nodes), "{:?}, {:?}", nodes, changed.nodes);
            before = after;
        }
        prop_assert_eq!(&deliver(entries).snapshot(), &before);
    }
}

/// Finds the renames that nobody had seen who deleted the node once more, in the slow way that the
/// rules describe.
fn check_unseen_renames(state: &FolderState, entries: &[Entry]) {
    let snapshot = state.snapshot();
    let ops: BTreeMap<OpId, Op> = acting_ops(state, entries).into_iter().collect();
    let by_hash: BTreeMap<Hash32, &Entry> = entries.iter().map(|e| (e.hash, e)).collect();
    // Whether this entry or one before it is in the log and not below the number, or names such an
    // entry.
    let has_seen = |by: Hash32, rename: EntryRef| {
        let mut branch = std::iter::successors(by_hash.get(&by), |e| by_hash.get(&e.prev_hash));
        branch.any(|entry| {
            let Content::Opened(body) = &entry.content else {
                panic!("it acts")
            };
            let mut seen = body.deps.iter().map(|dep| dep.entry).chain([entry.at]);
            seen.any(|at| at.log() == rename.log() && at.seq >= rename.seq)
        })
    };
    for (id, node) in &snapshot.nodes {
        let mut deleted_by: BTreeSet<Hash32> = BTreeSet::new();
        for (by, op) in &ops {
            let Op::Delete { node, base } = op else {
                continue;
            };
            let closes_one = base.iter().any(|version| {
                let version = match *version {
                    VersionId::SameEntry { op } => OpId { op, ..*by },
                    VersionId::OtherEntry { hash, op } => OpId { entry: hash, op },
                };
                match ops.get(&version) {
                    Some(Op::Put { node, .. }) => node == id,
                    Some(Op::Create { node, .. }) => node == id && id.kind() == Some(NodeKind::Dir),
                    _ => false,
                }
            });
            if node == id && closes_one {
                deleted_by.insert(by.entry);
            }
        }
        let mut renames = ops.iter().filter(|(rename, op)| {
            matches!(op, Op::Move { node, .. } if node == id)
                && !snapshot.notices.contains(&Notice::MoveSkipped(**rename))
        });
        let is_unseen = renames.any(|(rename, _)| {
            let rename = by_hash[&rename.entry].at;
            !deleted_by.iter().any(|by| has_seen(*by, rename))
        });
        let expected = node.versions.is_empty() && !deleted_by.is_empty() && is_unseen;
        let notice = Notice::RenamedAndDeleted(*id);
        assert_eq!(snapshot.notices.contains(&notice), expected, "{id:?}");
    }
}

/// Computes the logical times of the acting entries, in the slow way that the rules describe.
fn logical_times(acting: &BTreeSet<LogHead>, entries: &[Entry]) -> BTreeMap<Hash32, u64> {
    let mut real: BTreeMap<LogHead, BTreeSet<LogHead>> = BTreeMap::new();
    let mut missing: Vec<(LogHead, LogHead)> = Vec::new();
    for entry in entries.iter().filter(|e| acting.contains(&e.head())) {
        let Content::Opened(body) = &entry.content else {
            panic!("it acts")
        };
        let settled = body.ops.iter().filter_map(|op| match op {
            Op::Settle { entry } => Some(entry),
            _ => None,
        });
        let names = body.deps.iter().chain(settled).copied();
        let (named, others): (Vec<_>, Vec<_>) = names.partition(|name| acting.contains(name));
        let before = acting.iter().filter(|head| head.hash == entry.prev_hash);
        let follows = named.into_iter().chain(before.copied()).collect();
        real.insert(entry.head(), follows);
        missing.extend(others.into_iter().map(|name| (entry.head(), name)));
    }
    let replacements = missing.into_iter().flat_map(|(by, name)| {
        let others = acting.iter().filter(move |head| {
            head.entry.log() == name.entry.log() && head.entry.seq < name.entry.seq
        });
        others.map(move |head| (by, *head))
    });
    let mut replacements: Vec<(LogHead, LogHead)> = replacements.collect();
    // Leaves out those that lead back to the entry with the name.
    let mut leave_out = |links: &BTreeMap<LogHead, BTreeSet<LogHead>>| {
        let mut back: BTreeMap<LogHead, Vec<LogHead>> = BTreeMap::new();
        for (from, targets) in links {
            for to in targets {
                back.entry(*to).or_default().push(*from);
            }
        }
        let leading_to = |by: LogHead| {
            let mut found = BTreeSet::from([by]);
            let mut queue = vec![by];
            while let Some(head) = queue.pop() {
                let before = back.get(&head).into_iter().flatten();
                queue.extend(before.filter(|before| found.insert(**before)));
            }
            found
        };
        let owners: BTreeSet<LogHead> = replacements.iter().map(|(by, _)| *by).collect();
        let circles = owners.into_iter().map(|by| (by, leading_to(by)));
        let circles: BTreeMap<LogHead, BTreeSet<LogHead>> = circles.collect();
        replacements.retain(|(by, other)| !circles[by].contains(other));
        replacements.clone()
    };
    let mut all = real.clone();
    for (by, other) in leave_out(&real) {
        all.get_mut(&by).unwrap().insert(other);
    }
    let replacements = leave_out(&all);
    for (by, other) in replacements {
        real.get_mut(&by).unwrap().insert(other);
    }
    let mut times: BTreeMap<Hash32, u64> = BTreeMap::new();
    while times.len() < real.len() {
        let known = times.len();
        for (head, follows) in &real {
            let last = follows.iter().map(|head| times.get(&head.hash).copied());
            if let Some(last) = last.collect::<Option<Vec<u64>>>() {
                times.insert(head.hash, last.into_iter().max().unwrap_or(0) + 1);
            }
        }
        assert!(times.len() > known, "there is a circle");
    }
    times
}

/// Whoever takes over the new entries one after another has to end with the same state.
fn check_order(changed: &Changed, state: &FolderState, entries: &[Entry]) {
    if changed.applied.len() < 2 {
        return;
    }
    let times = logical_times(&acting(state, entries), entries);
    let order = |head: &LogHead| (times[&head.hash], head.entry, head.hash);
    assert!(changed.applied.is_sorted_by_key(order), "{changed:?}");
}

/// The entry with a pin has to wait. When it begins to act, another device has cancelled the pin
/// already. So nobody has to look at the file again, although the pin comes first in the order.
#[test]
fn cancelled_pin_changes_nothing() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    let b1 = story.write(B, None, &[], vec![]);
    let pin = Op::Pin {
        node: F,
        version: version(a1, 1),
    };
    let b2 = story.write(B, Some(b1), &[], vec![pin]);
    let x1 = story.write(X, None, &[a1], vec![]);
    let unpin = Op::Unpin {
        node: F,
        pins: vec![version(b2, 0)],
    };
    let x2 = story.write(X, Some(x1), &[], vec![unpin]);
    let input = |step| entry(&story, step);
    for (calls, count) in [(vec![vec![x2], vec![b1]], 2), (vec![vec![x2, b1]], 3)] {
        let mut state = new_state();
        state.insert([a1, b2, x1].map(input));
        let changed = calls.into_iter().map(|steps| {
            let changed = state.insert(steps.into_iter().map(input));
            assert_eq!(changed.nodes, [].into());
            changed.applied
        });
        let applied = changed.last().unwrap();
        let expected = [b1, b2, x2].map(|step| head(&story, step));
        assert_eq!(applied, expected[..count]);
        assert_eq!(state.snapshot(), deliver(entries(&story)).snapshot());
    }
}

/// Computes the logical times, the places and what is shown once more, in the slow way that the
/// rules describe.
fn check_places_and_times(state: &FolderState, entries: &[Entry]) {
    let snapshot = state.snapshot();
    let acting = acting(state, entries);

    let times = logical_times(&acting, entries);
    assert_eq!(times.len(), acting.len());
    for (tip, time) in snapshot.logs.values().flat_map(|log| &log.tips) {
        assert_eq!(*time, times[&tip.hash]);
    }

    // All operations, in their order.
    let by_hash: BTreeMap<Hash32, &Entry> = entries.iter().map(|e| (e.hash, e)).collect();
    let ops = acting_ops(state, entries).into_iter().map(|(id, op)| {
        let at = by_hash[&id.entry].at;
        (
            Order {
                time: times[&id.entry],
                at,
                entry: id.entry,
                op: id.op,
            },
            op,
        )
    });
    let ops: BTreeMap<Order, Op> = ops.collect();
    let mut created: BTreeMap<NodeId, Order> = BTreeMap::new();
    let mut places: BTreeMap<NodeId, (NodeId, String)> = BTreeMap::new();
    let mut skipped: BTreeSet<OpId> = BTreeSet::new();
    for (order, op) in ops {
        let (Op::Create { node, parent, name } | Op::Move { node, parent, name }) = &op else {
            continue;
        };
        let up = |id: &NodeId| places.get(id).map(|(parent, _)| *parent);
        let is_circle = std::iter::successors(Some(*parent), up).any(|id| id == *node);
        let place = (*parent, name.clone());
        if matches!(op, Op::Move { .. }) {
            if is_circle {
                skipped.insert(OpId {
                    entry: order.entry,
                    op: order.op,
                });
            } else {
                places.insert(*node, place);
            }
        } else if !created.contains_key(node) {
            created.insert(*node, order);
            if !is_circle {
                places.entry(*node).or_insert(place);
            }
        }
    }
    let found = snapshot.notices.iter().filter_map(|notice| match notice {
        Notice::MoveSkipped(id) => Some(*id),
        _ => None,
    });
    assert_eq!(found.collect::<BTreeSet<_>>(), skipped);
    for (id, node) in &snapshot.nodes {
        assert_eq!(node.created, created.get(id).copied());
        assert_eq!(node.kind, created.get(id).and_then(|_| id.kind()));
        assert_eq!(node.place.as_ref(), places.get(id));
        assert_eq!(node.shown, is_shown(&snapshot, *id));

        let no_create = node.shown && node.created.is_none();
        let has_parent = match places.get(id) {
            Some((parent, _)) => *parent == ROOT || created.contains_key(parent),
            None => node.created.is_none(),
        };
        let no_parent = node.shown && !has_parent;
        assert_eq!(snapshot.notices.contains(&Notice::NoCreate(*id)), no_create);
        assert_eq!(snapshot.notices.contains(&Notice::NoParent(*id)), no_parent);
    }
}

/// The nodes and logs that look different in the second snapshot.
fn different(
    before: &Snapshot,
    after: &Snapshot,
    entries: &[Entry],
) -> (BTreeSet<NodeId>, BTreeSet<LogId>) {
    let nodes = before.nodes.keys().chain(after.nodes.keys());
    let nodes = nodes.filter(|id| {
        before.nodes.get(id) != after.nodes.get(id) || before.pins.get(id) != after.pins.get(id)
    });
    let mut nodes: BTreeSet<NodeId> = nodes.copied().collect();
    let logs = before.logs.keys().chain(after.logs.keys());
    let logs = logs.filter(|id| before.logs.get(id) != after.logs.get(id));
    let mut logs: BTreeSet<LogId> = logs.copied().collect();
    for notice in before.notices.symmetric_difference(&after.notices) {
        match notice {
            Notice::NoCreate(id)
            | Notice::NoParent(id)
            | Notice::RenamedAndDeleted(id)
            | Notice::ExecDiffers(id) => {
                nodes.insert(*id);
            }
            Notice::MoveSkipped(id)
            | Notice::UnconfirmedDelete { delete: id, .. }
            | Notice::UnconfirmedUnpin { unpin: id, .. } => {
                nodes.insert(node_of(entries, *id));
            }
            Notice::Forked(id) => {
                logs.insert(*id);
            }
            Notice::Recoverable(end) => {
                logs.insert(end.entry.log());
            }
        }
    }
    (nodes, logs)
}

/// The node that this operation is about.
fn node_of(entries: &[Entry], id: OpId) -> NodeId {
    let entry = entries.iter().find(|entry| entry.hash == id.entry);
    match entry.map(|entry| &entry.content) {
        Some(Content::Opened(body)) => match &body.ops[usize::from(id.op)] {
            Op::Move { node, .. } | Op::Delete { node, .. } | Op::Unpin { node, .. } => *node,
            other => panic!("there is no message about {other:?}"),
        },
        _ => panic!("the entry cannot be read"),
    }
}

fn is_shown(snapshot: &Snapshot, id: NodeId) -> bool {
    let node = &snapshot.nodes[&id];
    let is_inside = |node: &&NodeView| node.place.as_ref().is_some_and(|(dir, _)| *dir == id);
    let mut inside = snapshot.nodes.values().filter(is_inside);
    !node.versions.is_empty()
        || (node.kind == Some(NodeKind::Dir) && inside.any(|node| is_shown(snapshot, node.id)))
}

/// If most steps were refused or had to wait, the tests above would say little.
#[test]
fn random_histories_reach_the_rules() {
    let mut runner = TestRunner::deterministic();
    let mut found: BTreeMap<&str, usize> = BTreeMap::new();
    let histories = 300;
    for _ in 0..histories {
        let choices = choices(30).new_tree(&mut runner).unwrap().current();
        let entries = entries(&random_story(&choices));
        let state = deliver(entries.clone());
        let Snapshot {
            logs,
            nodes,
            pins,
            notices,
            ..
        } = state.snapshot();
        let ops = acting_ops(&state, &entries);
        let written = ops.iter().filter(|(_, op)| matches!(op, Op::Put { .. }));
        let left: usize = nodes.values().map(|node| node.versions.len()).sum();
        let stops: Vec<&Stop> = logs.values().flat_map(|log| log.stops.values()).collect();
        let circle = |node: &NodeView| node.created.is_some() && node.place.is_none();
        let empty = |node: &NodeView| node.shown && node.versions.is_empty();
        let forks = logs.values().filter(|log| log.tips.len() > 1).count();
        let acting_hashes: BTreeSet<Hash32> = ops.iter().map(|(id, _)| id.entry).collect();
        let closes = |test: &dyn Fn(&OpId, OpId) -> bool| {
            ops.iter().any(|(by, op)| {
                let (Op::Put { base, .. } | Op::Delete { base, .. }) = op else {
                    return false;
                };
                base.iter().any(|version| match *version {
                    VersionId::SameEntry { .. } => false,
                    VersionId::OtherEntry { hash, op } => test(by, OpId { entry: hash, op }),
                })
            })
        };
        for (what, is_there) in [
            ("most entries act", acting(&state, &entries).len() > 15),
            ("many versions are closed", written.count() > left + 3),
            ("two branches act", forks > 0),
            ("three logs fork", forks > 2),
            (
                "conflict",
                nodes.values().any(|node| node.versions.len() > 1),
            ),
            ("deleted", nodes.values().any(|node| !node.shown)),
            (
                "folder is shown because of its contents",
                nodes.values().any(empty),
            ),
            ("circle", nodes.values().any(circle)),
            (
                "a move is skipped",
                notices.iter().any(|n| matches!(n, Notice::MoveSkipped(_))),
            ),
            (
                "a rename that nobody had seen",
                notices
                    .iter()
                    .any(|n| matches!(n, Notice::RenamedAndDeleted(_))),
            ),
            (
                "a renamed node is deleted without a message",
                ops.iter().any(|(_, op)| {
                    matches!(op, Op::Move { node, .. } if nodes[node].versions.is_empty()
                        && nodes[node].created.is_some()
                        && !notices.contains(&Notice::RenamedAndDeleted(*node)))
                }),
            ),
            ("pin", !pins.is_empty()),
            (
                "a version is closed without `deps`",
                closes(&|by, version| !state.covered(by.entry).contains(&version.entry)),
            ),
            (
                "a named version does not act",
                closes(&|_, version| !acting_hashes.contains(&version.entry)),
            ),
            (
                "exec",
                notices.iter().any(|n| matches!(n, Notice::ExecDiffers(_))),
            ),
            (
                "no parent",
                notices.iter().any(|n| matches!(n, Notice::NoParent(_))),
            ),
            (
                "no create",
                notices.iter().any(|n| matches!(n, Notice::NoCreate(_))),
            ),
            ("rejected", !state.rejected().is_empty()),
            (
                "gap",
                stops.iter().any(|stop| matches!(stop, Stop::Previous(_))),
            ),
            (
                "waits",
                stops
                    .iter()
                    .any(|stop| matches!(stop, Stop::Dependencies(_))),
            ),
        ] {
            *found.entry(what).or_default() += usize::from(is_there);
        }
    }
    println!("of {histories}: {found:#?}");
    for (what, count) in found {
        assert!(count * 20 >= histories, "{what}: only {count}");
    }
}

/// The same for the histories with cuts.
#[test]
fn random_cuts_reach_the_rules() {
    let mut runner = TestRunner::deterministic();
    let mut found: BTreeMap<&str, usize> = BTreeMap::new();
    let histories = 300;
    for seed in 0..histories {
        let choices = choices(30).new_tree(&mut runner).unwrap().current();
        let cuts = cut_choices().new_tree(&mut runner).unwrap().current();
        let (story, entries) = story_with_cuts(&choices, &cuts);
        let removed = story.removed();
        let mut state = new_state();
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut before: BTreeMap<LogId, LogView> = BTreeMap::new();
        for input in random_order(&story, seed) {
            let is_cut = matches!(input, Input::Cut(_));
            let changed = give(&mut state, input);
            let Snapshot { logs, notices, .. } = state.snapshot();
            // The end of a branch is the same, but its time is not.
            let old = before.iter().flat_map(|(id, log)| {
                let tips = log.tips.iter();
                tips.map(move |(tip, time)| (id, tip, time))
            });
            let mut times = old.filter_map(|(id, tip, old)| {
                let new = logs.get(id)?.tips.get(tip)?;
                Some((*old, *new))
            });
            let acting = acting(&state, &entries);
            let named = |entry: &Entry| match &entry.content {
                Content::Opened(body) => body.deps.clone(),
                _ => vec![],
            };
            for (what, is_there) in [
                (
                    "a removal ends entries",
                    is_cut && !changed.dropped.is_empty(),
                ),
                (
                    "a cut lets entries act",
                    is_cut && !changed.applied.is_empty(),
                ),
                (
                    "a cut changes the time of an entry that stays",
                    is_cut && times.clone().any(|(old, new)| old != new),
                ),
                (
                    "an entry changes the time of another one",
                    !is_cut && times.any(|(old, new)| old != new),
                ),
                (
                    "ends are missing",
                    logs.values().any(|log| !log.missing_ends.is_empty()),
                ),
                (
                    "a log waits for its end",
                    logs.values().any(|log| log.end == LogEnd::Waiting),
                ),
                (
                    "a closed log stops",
                    logs.values()
                        .any(|log| log.end == LogEnd::Closed && !log.stops.is_empty()),
                ),
                (
                    "an entry of a removed device acts",
                    acting
                        .iter()
                        .any(|head| removed.contains(&head.entry.device)),
                ),
                (
                    "an acting entry names one that does not",
                    entries
                        .iter()
                        .filter(|entry| acting.contains(&entry.head()))
                        .any(|entry| named(entry).iter().any(|name| !acting.contains(name))),
                ),
                (
                    "there is something to vouch for",
                    !state.to_vouch().is_empty(),
                ),
                (
                    "a deletion has to be confirmed",
                    notices
                        .iter()
                        .any(|n| matches!(n, Notice::UnconfirmedDelete { .. })),
                ),
                (
                    "an unpin has to be confirmed",
                    notices
                        .iter()
                        .any(|n| matches!(n, Notice::UnconfirmedUnpin { .. })),
                ),
            ] {
                found.entry(what).or_default();
                if is_there && seen.insert(what) {
                    *found.entry(what).or_default() += 1;
                }
            }
            before = logs;
        }
    }
    println!("of {histories}: {found:#?}");
    for (what, count) in found {
        assert!(count as u64 * 30 >= histories, "{what}: only {count}");
    }
}

#[test]
fn own_device_does_not_change_the_snapshot() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    let b1 = story.write(B, None, &[a1], vec![put(F, &[version(a1, 1)], 2)]);
    story.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], 3)]);
    let expected = state_of(&story).snapshot();
    let applied = [
        BTreeSet::new(),
        BTreeSet::from([head(&story, a1), head(&story, b1)]),
    ];
    for own in [A.0, B.0, X.0, C.0] {
        for applied in &applied {
            let mut state = FolderState::new(own, applied.clone(), []);
            state.insert(entries(&story));
            assert_eq!(state.snapshot(), expected);
        }
    }
}

// Entries in a wrong place

/// A change that applies nothing, but one of these logs looks different.
fn only_logs<const N: usize>(logs: [LogId; N]) -> Changed {
    Changed {
        logs: BTreeSet::from(logs),
        ..Changed::default()
    }
}

/// Four entries, each in a wrong place for another reason, and an entry after each of them.
#[test]
fn misplaced_entry_is_rejected() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    story.set_epoch(a1, epoch(5));
    let b1 = story.write(B, None, &[], vec![]);
    let edit = |content| vec![put(F, &[version(a1, 1)], content)];
    let first = story.write(A, None, &[], edit(2));
    story.set_number(first, 2);
    let second = story.write(A, Some(a1), &[], edit(3));
    story.set_number(second, 1);
    let other_log = story.write(A, Some(b1), &[], edit(4));
    let number = story.write(A, Some(a1), &[], edit(5));
    story.set_number(number, 3);
    let older_epoch = story.write(A, Some(a1), &[], edit(6));
    story.set_epoch(older_epoch, epoch(4));

    for (step, reason) in [
        (first, Misplaced::FirstEntry),
        (second, Misplaced::FirstEntry),
        (other_log, Misplaced::OtherLog),
        (number, Misplaced::Number),
        (older_epoch, Misplaced::OlderEpoch),
    ] {
        let mut story = story.clone();
        let next = story.write(A, Some(step), &[], vec![]);
        let wrong = entry(&story, step);
        let next = entry(&story, next);
        let good = [entry(&story, a1), entry(&story, b1)];
        let expected = deliver(good.clone());
        let is_known_at_once = reason == Misplaced::FirstEntry;

        // The entry before it is here already.
        let mut late = deliver(good.clone());
        let changed = late.insert([wrong.clone()]);
        assert_eq!(changed.rejected, [wrong.head()], "{reason:?}");
        assert_eq!((changed.applied, changed.nodes.len()), (vec![], 0));

        // The entry before it comes later.
        let mut early = new_state();
        let changed = early.insert([wrong.clone()]);
        assert_eq!(changed.rejected.len(), usize::from(is_known_at_once));
        let rejected = good.clone().map(|entry| early.insert([entry]).rejected);
        let rejected = rejected.concat();
        assert_eq!(rejected.len(), usize::from(!is_known_at_once));

        for state in [&mut late, &mut early] {
            assert_eq!(
                *state.rejected(),
                BTreeMap::from([(wrong.head(), reason)]),
                "{reason:?}"
            );
            assert_eq!(state.snapshot(), expected.snapshot(), "{reason:?}");
            assert_eq!(state.state_hash(), expected.state_hash());
            assert_eq!(state.missing(), []);
            assert_eq!(state.covered(wrong.hash), BTreeSet::new());
            // It is not asked for or taken again.
            assert_eq!(state.insert([wrong.clone()]), Changed::default());

            // For the next entry, the one before it is missing.
            assert_eq!(state.insert([next.clone()]), only_logs([A]));
            let before = LogHead {
                entry: EntryRef {
                    seq: next.at.seq - 1,
                    ..next.at
                },
                hash: wrong.hash,
            };
            let mut waiting = expected.snapshot();
            let log = waiting.logs.get_mut(&A).unwrap();
            log.stops.insert(next.head(), Stop::Previous(before));
            assert_eq!(state.snapshot(), waiting, "{reason:?}");
            assert_eq!(state.missing(), []);
            assert_eq!(state.state_hash(), expected.state_hash());
        }
    }
}

#[test]
fn first_reason_is_given() {
    let mut story = Story::default();
    let b1 = story.write(B, None, &[], vec![]);
    let a1 = story.write(A, None, &[], vec![]);
    for step in [b1, a1] {
        story.set_epoch(step, epoch(5));
    }
    // All of the reasons fit the first one.
    let wrong = [(b1, 1), (b1, 7), (a1, 7)].map(|(prev, seq)| {
        let step = story.write(A, Some(prev), &[], vec![]);
        story.set_number(step, seq);
        story.set_epoch(step, epoch(4));
        head(&story, step)
    });
    let state = state_of(&story);
    let reasons: Vec<Misplaced> = wrong.iter().map(|head| state.rejected()[head]).collect();
    assert_eq!(
        reasons,
        [
            Misplaced::FirstEntry,
            Misplaced::OtherLog,
            Misplaced::Number
        ]
    );
}

#[test]
fn epochs_are_compared_by_number_and_hash() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let epoch = |number, hash| EpochId {
        number,
        hash: Hash32([hash; 32]),
    };
    story.set_epoch(a1, epoch(2, 5));
    let mut next = |epoch| {
        let step = story.write(A, Some(a1), &[], vec![]);
        story.set_epoch(step, epoch);
        step
    };
    let good = [next(epoch(2, 5)), next(epoch(2, 6)), next(epoch(3, 1))];
    let wrong = [next(epoch(2, 4)), next(epoch(1, 9))];
    let state = state_of(&story);
    let tips = log(&state, A).tips;
    assert!(
        tips.keys()
            .copied()
            .eq(BTreeSet::from(good.map(|step| head(&story, step))))
    );
    let rejected = state.rejected().keys().copied();
    assert!(rejected.eq(BTreeSet::from(wrong.map(|step| head(&story, step)))));
}

// Waiting

/// The last one of 1001 entries that arrive in the opposite order.
#[test]
fn waiting_entries_are_applied_at_once() {
    // Each entry waits for the one before it in its log.
    let one_log = |no: u64| (A, (no > 1).then_some(1), None);
    // All entries are accepted at once, and each one waits for its `deps`.
    let many_logs = |no: u64| ((X.0, no), None, (no > 1).then_some(1));
    // Both at the same time.
    let two_logs = |no: u64| {
        let log = if no.is_multiple_of(2) { A } else { B };
        (log, (no > 2).then_some(2), (no > 1).then_some(1))
    };
    type Shape = dyn Fn(u64) -> (LogId, Option<usize>, Option<usize>);
    let shapes: [(&str, &Shape); 3] = [
        ("one log", &one_log),
        ("many logs", &many_logs),
        ("two logs", &two_logs),
    ];
    for (name, shape) in shapes {
        let mut story = Story::default();
        let mut steps: Vec<StepNo> = Vec::new();
        for no in 1..=1001 {
            let (log, prev, dep) = shape(no);
            let earlier = |back: usize| steps[steps.len() - back];
            let deps = Vec::from_iter(dep.map(earlier));
            let base = Vec::from_iter(steps.last().map(|step| version(*step, 0)));
            let ops = vec![put(F, &base, no as u8)];
            steps.push(story.write(log, prev.map(earlier), &deps, ops));
        }
        let mut entries = entries(&story);
        let last = entries[1000].head();
        let first = entries.remove(0);

        // One nested call for every entry would not fit into this stack.
        let test = move || {
            let mut state = new_state();
            for entry in entries.into_iter().rev() {
                let log = entry.at.log();
                assert_eq!(state.insert([entry]), only_logs([log]));
            }
            assert_eq!(state.missing(), [first.head()]);
            let changed = state.insert([first]);
            assert_eq!(changed.applied.len(), 1001);
            assert_eq!(changed.applied[1000], last);
            assert_eq!(changed.nodes, BTreeSet::from([F]));
            assert_eq!(log(&state, last.entry.log()).tips[&last], 1001);
            assert_eq!(state.missing(), []);
            assert_eq!(versions(&state, F).len(), 1);
        };
        let thread = thread::Builder::new()
            .name(name.to_owned())
            .stack_size(256 * 1024);
        thread.spawn(test).unwrap().join().unwrap();
    }
}

#[test]
fn best_known_content_stays() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    let a2 = story.write(A, Some(a1), &[], vec![put(F, &[version(a1, 1)], 2)]);
    let (first, second) = (entry(&story, a1), entry(&story, a2));
    let with = |content: &Content| Entry {
        content: content.clone(),
        ..first.clone()
    };
    let contents = [
        Content::Locked,
        Content::NewerFormat,
        Content::Damaged,
        first.content.clone(),
    ];
    let stops = [Stop::Locked, Stop::NewerFormat, Stop::Damaged];
    for one in 0..4 {
        for two in 0..4 {
            let mut state = new_state();
            state.insert([with(&contents[one]), second.clone()]);
            let changed = state.insert([with(&contents[two])]);
            let log = log(&state, A);
            match stops.get(one.max(two)) {
                Some(stop) => {
                    let is_better = two > one;
                    let expected = if is_better {
                        only_logs([A])
                    } else {
                        Changed::default()
                    };
                    assert_eq!(changed, expected);
                    assert_eq!(log.stops, BTreeMap::from([(first.head(), stop.clone())]));
                    assert!(log.tips.is_empty());
                }
                None => {
                    assert_eq!(changed.applied.is_empty(), one == 3);
                    assert_eq!(log.tips, BTreeMap::from([(second.head(), 2)]));
                    assert!(log.stops.is_empty());
                }
            }
        }
    }
}

/// A:2 arrives before A:1, first without the secret. It can be read before A:1 is here.
#[test]
fn early_entry_can_be_read_later() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    let a2 = story.write(A, Some(a1), &[], vec![put(F, &[version(a1, 1)], 2)]);
    let (first, second) = (entry(&story, a1), entry(&story, a2));
    let locked = Entry {
        content: Content::Locked,
        ..second.clone()
    };
    for early in [[&locked, &second], [&second, &locked]] {
        let mut state = deliver(early.map(Entry::clone));
        let changed = state.insert([first.clone()]);
        assert_eq!(changed.applied, [first.head(), second.head()]);
        assert_eq!(versions(&state, F), [op_id(&story, a2, 0)]);
        assert!(log(&state, A).stops.is_empty());
    }
}

#[test]
fn missing_names_the_exact_branch() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let x2a = story.write(X, Some(x1), &[], vec![]);
    let x2b = story.write(X, Some(x1), &[], vec![]);
    let x3b = story.write(X, Some(x2b), &[], vec![]);
    let b1 = story.write(B, None, &[x2a], vec![]);
    let c1 = story.write(C, None, &[x2b, b1], vec![]);
    let steps = [x1, x2a, x2b, x3b, b1, c1];
    let [x1, x2a, x2b, x3b, b1, c1] = steps.map(|step| entry(&story, step));

    let mut state = deliver([x1.clone(), x3b, c1]);
    assert_eq!(state.missing(), [b1.head(), x2b.head()]);
    state.insert([b1]);
    let mut missing = vec![x2a.head(), x2b.head()];
    missing.sort();
    assert_eq!(state.missing(), missing);
    state.insert([x2b]);
    assert_eq!(state.missing(), [x2a.head()]);
    state.insert([x2a]);
    assert_eq!(state.missing(), []);

    // What an entry names is asked for even before the entry itself is accepted.
    let mut story = Story::default();
    let lost = story.write(A, None, &[], vec![]);
    let x1 = story.write(X, None, &[], vec![]);
    story.write(X, Some(x1), &[lost], vec![]);
    story.lose(lost);
    story.lose(x1);
    let names = [head(&story, lost), head(&story, x1)];
    assert_eq!(state_of(&story).missing(), names);

    // An entry with this hash is here, so there can be none with another number.
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let b1 = story.write(B, None, &[a1], vec![]);
    story.misnumber(b1, a1, 2);
    assert_eq!(state_of(&story).missing(), []);

    // An entry that was refused is not asked for, even if others name it.
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let refused = story.write(A, Some(a1), &[], vec![]);
    story.set_number(refused, 5);
    let lost = story.write(C, None, &[], vec![]);
    let b1 = story.write(B, None, &[refused, lost], vec![]);
    story.lose(lost);
    let state = state_of(&story);
    assert_eq!(state.missing(), [head(&story, lost)]);
    let names = BTreeSet::from([head(&story, refused), head(&story, lost)]);
    assert_eq!(
        log(&state, B).stops,
        BTreeMap::from([(head(&story, b1), Stop::Dependencies(names))])
    );
}

/// Only the first entry without the one before it is shown.
#[test]
fn gap_is_shown_once() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let a2 = story.write(A, Some(a1), &[], vec![]);
    let a3 = story.write(A, Some(a2), &[], vec![]);
    story.write(A, Some(a3), &[], vec![]);
    story.lose(a2);
    let state = state_of(&story);
    let log = log(&state, A);
    let stop = Stop::Previous(head(&story, a2));
    assert_eq!(log.stops, BTreeMap::from([(head(&story, a3), stop)]));
    assert_eq!(log.tips, BTreeMap::from([(head(&story, a1), 1)]));
    assert!(!state.can_continue(A));
}

/// X:3 names an entry of another log as the one before it. That entry waits itself, but it is
/// not on the branch of X:3, so it does not hide the stop.
#[test]
fn stop_is_shown_even_if_an_entry_of_another_log_is_before_it() {
    let mut story = Story::default();
    let b1 = story.write(B, None, &[], vec![]);
    let b2 = story.write(B, Some(b1), &[], vec![]);
    let b3 = story.write(B, Some(b2), &[], vec![]);
    let x3 = story.write(X, Some(b2), &[], vec![]);
    let x4 = story.write(X, Some(x3), &[], vec![]);
    let all = entries(&story);
    let before = |step, prev| LogHead {
        entry: EntryRef {
            seq: entry(&story, step).at.seq - 1,
            ..entry(&story, step).at
        },
        hash: entry(&story, prev).hash,
    };
    let stop = |step, prev| {
        let stop = Stop::Previous(before(step, prev));
        BTreeMap::from([(head(&story, step), stop)])
    };
    for seed in 0..24 {
        let state = deliver(shuffled(all[1..].to_vec(), seed));
        assert_eq!(log(&state, B).stops, stop(b2, b1));
        assert_eq!(log(&state, X).stops, stop(x3, b2));
        assert!(!state.can_continue(X));
        assert_eq!(state.missing(), [head(&story, b1)]);

        // Now X:3 turns out to be in a wrong place, and X:4 has none before it.
        let mut state = state;
        let changed = state.insert([all[0].clone()]);
        assert_eq!(changed.rejected, [head(&story, x3)]);
        assert_eq!(changed.logs, BTreeSet::from([B, X]));
        assert_eq!(log(&state, B).tips.len(), 1);
        assert!(log(&state, B).tips.contains_key(&head(&story, b3)));
        assert_eq!(log(&state, X).stops, stop(x4, x3));
    }
}

/// The numbers go up to the largest one, and nothing overflows.
#[test]
fn extreme_numbers_are_refused_quietly() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let last = story.write(A, Some(a1), &[], vec![]);
    story.set_number(last, u64::MAX);
    let after = story.write(A, Some(last), &[], vec![]);
    story.set_number(after, 1);
    let zero = story.write(A, Some(a1), &[], vec![]);
    let mut entries = entries(&story);
    // No entry has the number 0, but the type allows it.
    entries
        .iter_mut()
        .find(|e| e.hash == head(&story, zero).hash)
        .unwrap()
        .at
        .seq = 0;
    for seed in 0..24 {
        let state = deliver(shuffled(entries.clone(), seed));
        assert_eq!(state.rejected().len(), 3);
        assert_eq!(log(&state, A).tips.len(), 1);
    }
}

// Writing the next entry

#[test]
fn deps_for_names_only_logs_that_moved() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let x1 = story.write(X, None, &[], vec![]);
    let state = state_of(&story);
    assert_eq!(state.deps_for(B), [head(&story, a1), head(&story, x1)]);
    assert!(state.can_continue(B));

    let b1 = story.write(B, None, &[a1, x1], vec![]);
    assert_eq!(state_of(&story).deps_for(B), []);
    let b2 = story.write(B, Some(b1), &[], vec![]);
    assert_eq!(state_of(&story).deps_for(B), []);

    let a2 = story.write(A, Some(a1), &[], vec![]);
    let state = state_of(&story);
    assert_eq!(state.deps_for(B), [head(&story, a2)]);
    assert!(state.can_continue(B));
    story.write(B, Some(b2), &[a2], vec![]);
    assert_eq!(state_of(&story).deps_for(B), []);
    // A log that has seen nothing gets everything, also from other logs of its device.
    assert_eq!(state_of(&story).deps_for(X_NEW).len(), 3);
}

/// What another author had seen does not count: B named C:1, but not A:1.
#[test]
fn deps_for_does_not_look_through_other_logs() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let c1 = story.write(C, None, &[a1], vec![]);
    story.write(B, None, &[c1], vec![]);
    assert_eq!(state_of(&story).deps_for(B), [head(&story, a1)]);
}

#[test]
fn deps_for_names_every_branch() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let x2a = story.write(X, Some(x1), &[], vec![]);
    let x2b = story.write(X, Some(x1), &[], vec![]);
    let b1 = story.write(B, None, &[], vec![]);
    let both = BTreeSet::from([head(&story, x2a), head(&story, x2b)]);
    let deps = state_of(&story).deps_for(B);
    assert_eq!(deps.len(), 2);
    assert_eq!(BTreeSet::from_iter(deps), both);

    // B names one of them, and then only the other one is left.
    let b2 = story.write(B, Some(b1), &[x2a], vec![]);
    assert_eq!(state_of(&story).deps_for(B), [head(&story, x2b)]);
    let x3a = story.write(X, Some(x2a), &[], vec![]);
    story.write(B, Some(b2), &[x2b], vec![]);
    assert_eq!(state_of(&story).deps_for(B), [head(&story, x3a)]);

    // The log of B has a fork now and cannot go on. So nothing is left out, although one of
    // its ends covers x2b.
    let mut b = b1;
    for _ in 0..3 {
        b = story.write(B, Some(b), &[], vec![]);
    }
    let both = BTreeSet::from([head(&story, x3a), head(&story, x2b)]);
    assert_eq!(BTreeSet::from_iter(state_of(&story).deps_for(B)), both);
}

#[test]
fn deps_for_names_only_applied_entries() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let damaged = story.unreadable(A, Some(a1), Content::Damaged);
    story.write(A, Some(damaged), &[], vec![]);
    let x1 = story.write(X, None, &[], vec![]);
    let lost = story.write(C, None, &[], vec![]);
    story.write(X, Some(x1), &[lost], vec![]);
    let wrong = story.write(X, Some(x1), &[], vec![]);
    story.set_number(wrong, 9);
    story.lose(lost);
    let state = state_of(&story);
    assert_eq!(state.deps_for(B), [head(&story, a1), head(&story, x1)]);
}

#[test]
fn deps_for_fits_into_an_entry() {
    let mut story = Story::default();
    // The longest names: the number takes as many bytes as it can.
    let logs = 3000;
    for incarnation in 1..=logs {
        story.write((X.0, incarnation), None, &[], vec![]);
    }
    let mut state = state_of(&story);
    let mut named = BTreeSet::new();
    let mut prev: Option<Entry> = None;
    let mut written = 0;
    loop {
        let deps = state.deps_for(B);
        if deps.is_empty() {
            break;
        }
        let mut longest = deps.clone();
        longest.iter_mut().for_each(|dep| dep.entry.seq = u64::MAX);
        let body = |deps, wall_time_ms| EntryBody {
            deps,
            wall_time_ms,
            ops: vec![],
        };
        let bytes = encode_body(&body(longest, i64::MIN));
        assert!(decode_body(&bytes).is_ok(), "{} bytes", bytes.len());

        named.extend(deps.iter().copied());
        written += 1;
        let next = Entry {
            at: EntryRef {
                device: B.0,
                incarnation: B.1,
                seq: written,
            },
            hash: Hash32([written as u8; 32]),
            prev_hash: prev.as_ref().map_or(Hash32([0; 32]), |prev| prev.hash),
            epoch: epoch(1),
            content: Content::Opened(body(deps, 0)),
        };
        assert_eq!(state.insert([next.clone()]).applied, [next.head()]);
        prev = Some(next);
    }
    assert_eq!((named.len() as u64, written), (logs, 2));
}

#[test]
fn forked_log_cannot_continue() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let x1 = story.write(X, None, &[a1], vec![]);
    let x2a = story.write(X, Some(x1), &[], vec![]);
    let mut state = state_of(&story);
    assert!(state.can_continue(X));
    let x2b = story.write(X, Some(x1), &[], vec![]);
    state.insert([entry(&story, x2b)]);
    assert!(!state.can_continue(X));
    assert!(state.can_continue(X_NEW));
    let deps = BTreeSet::from_iter(state.deps_for(X_NEW));
    let expected = [a1, x2a, x2b].map(|step| head(&story, step));
    assert_eq!(deps, BTreeSet::from(expected));
    assert_eq!(notices(&state), [Notice::Forked(X)]);
}

#[test]
fn stopped_log_cannot_continue() {
    for content in [Content::Damaged, Content::NewerFormat, Content::Locked] {
        let mut story = Story::default();
        let x1 = story.write(X, None, &[], vec![]);
        story.unreadable(X, Some(x1), content);
        assert!(!state_of(&story).can_continue(X));
    }
    let mut story = Story::default();
    let lost = story.write(A, None, &[], vec![]);
    story.write(X, None, &[lost], vec![]);
    story.lose(lost);
    assert!(!state_of(&story).can_continue(X));

    // A refused entry does not exist, so the log goes on.
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let wrong = story.write(X, Some(x1), &[], vec![]);
    story.set_number(wrong, 5);
    assert!(state_of(&story).can_continue(X));
}

/// Two first entries are a fork too, even if one of them cannot be read.
#[test]
fn log_can_fork_at_its_first_entry() {
    let mut story = Story::default();
    let one = story.write(X, None, &[], vec![]);
    let two = story.unreadable(X, None, Content::Damaged);
    let state = state_of(&story);
    assert_eq!(notices(&state), [Notice::Forked(X)]);
    let log = log(&state, X);
    assert_eq!(log.tips, BTreeMap::from([(head(&story, one), 1)]));
    assert_eq!(
        log.stops,
        BTreeMap::from([(head(&story, two), Stop::Damaged)])
    );
}

// What the author had seen

#[test]
fn covered_entries_are_on_the_branch_or_named_there() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let c1 = story.write(C, None, &[a1], vec![]);
    let x1 = story.write(X, None, &[], vec![]);
    let x2a = story.write(X, Some(x1), &[], vec![]);
    let x2b = story.write(X, Some(x1), &[c1], vec![]);
    let b1 = story.write(B, None, &[x2b], vec![]);
    let b2 = story.write(B, Some(b1), &[], vec![]);
    let state = state_of(&story);
    let covered = |step| state.covered(entry(&story, step).hash);
    let hashes =
        |steps: &[StepNo]| BTreeSet::from_iter(steps.iter().map(|s| entry(&story, *s).hash));
    // C:1 is named only by X:2b, so B had not seen it for sure.
    assert_eq!(covered(b2), hashes(&[b2, b1, x2b, x1]));
    assert_eq!(covered(x2b), hashes(&[x2b, x1, c1]));
    assert_eq!(covered(x2a), hashes(&[x2a, x1]));
    assert_eq!(covered(c1), hashes(&[c1, a1]));
    assert_eq!(state.covered(Hash32([7; 32])), BTreeSet::new());

    // Only an acting entry covers something, even itself.
    let lost = story.write(A, Some(a1), &[], vec![]);
    let b3 = story.write(B, Some(b2), &[lost], vec![]);
    let b4 = story.write(B, Some(b3), &[], vec![]);
    let c2 = story.unreadable(C, Some(c1), Content::Damaged);
    story.lose(lost);
    let state = state_of(&story);
    for step in [b3, b4, c2, lost] {
        assert_eq!(state.covered(entry(&story, step).hash), BTreeSet::new());
    }
}

/// A fork in the middle of a branch, and more forks on both sides.
#[test]
fn branches_of_branches_are_kept_apart() {
    let mut story = Story::default();
    let mut ends = vec![story.write(X, None, &[], vec![])];
    let mut parents = BTreeMap::new();
    for _ in 0..4 {
        ends = ends
            .into_iter()
            .flat_map(|end| {
                let two = [(); 2].map(|()| story.write(X, Some(end), &[], vec![]));
                parents.extend(two.map(|step| (step, end)));
                two
            })
            .collect();
    }
    let branch = |end| std::iter::successors(Some(end), |step| parents.get(step).copied());
    for (no, end) in ends.iter().enumerate() {
        // B names one end, and in the next entry another one. They meet somewhere.
        let other = ends[no * 7 % ends.len()];
        let mut story = story.clone();
        let b1 = story.write(B, None, &[*end], vec![]);
        let b2 = story.write(B, Some(b1), &[other], vec![]);
        for seed in 0..3 {
            let state = deliver(shuffled(entries(&story), seed));
            let expected = |own: &[StepNo], ends: &[StepNo]| {
                let named = ends.iter().flat_map(|end| branch(*end));
                let steps = own.iter().copied().chain(named);
                BTreeSet::from_iter(steps.map(|step| entry(&story, step).hash))
            };
            let covered = |step| state.covered(entry(&story, step).hash);
            assert_eq!(covered(b1), expected(&[b1], &[*end]));
            assert_eq!(covered(b2), expected(&[b1, b2], &[*end, other]));
        }
    }
}

// Versions

#[test]
fn version_of_the_other_branch_is_closed() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    let v1 = version(x1, 1);
    let x2a = story.write(X, Some(x1), &[], vec![put(F, &[v1], 2)]);
    let x2b = story.write(X, Some(x1), &[], vec![put(F, &[v1, version(x2a, 0)], 3)]);
    for seed in 0..12 {
        let state = deliver(shuffled(entries(&story), seed));
        assert_eq!(versions(&state, F), [op_id(&story, x2b, 0)]);
    }
}

/// All orders of a few entries.
fn orders<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    let Some((first, rest)) = items.split_first() else {
        return vec![vec![]];
    };
    let mut all = Vec::new();
    for order in orders(rest) {
        for place in 0..=order.len() {
            let mut order = order.clone();
            order.insert(place, first.clone());
            all.push(order);
        }
    }
    all
}

/// B and C name operations of A:1, but neither has it in `deps`. A:1 can come last, without the
/// secret at first, or wait for something itself.
#[test]
fn reference_waits_for_its_entry() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let pin = Op::Pin {
        node: F,
        version: VersionId::SameEntry { op: 1 },
    };
    let ops = [file(F), vec![pin], file(G)].concat();
    let a1 = story.write(A, None, &[x1], ops);
    let ops = vec![
        put(F, &[version(a1, 1)], 2),
        Op::Pin {
            node: G,
            version: version(a1, 4),
        },
        // This one is of another node.
        delete(G, &[version(a1, 1)]),
    ];
    let b1 = story.write(B, None, &[], ops);
    let unpin = Op::Unpin {
        node: F,
        pins: vec![version(a1, 2)],
    };
    story.write(C, None, &[], vec![unpin]);

    let mut all = entries(&story);
    let first = entry(&story, a1);
    for content in [Content::Locked, Content::Damaged] {
        all.push(Entry {
            content,
            ..first.clone()
        });
    }
    let pin_of_g = (op_id(&story, b1, 1), op_id(&story, a1, 4));
    for order in orders(&all) {
        let mut state = new_state();
        for entry in order {
            let was_acting = state.log(A).is_some_and(|log| !log.tips.is_empty());
            let changed = state.insert([entry]);
            let acts = state.log(A).is_some_and(|log| !log.tips.is_empty());
            // Until A:1 acts, there is nothing to pin.
            let is_pinned = state.snapshot().pins.contains_key(&G);
            assert_eq!(is_pinned, acts && state.log(B).is_some());
            if acts && !was_acting {
                assert!(changed.nodes.is_superset(&BTreeSet::from([F, G])));
            }
        }
        assert_eq!(versions(&state, F), [op_id(&story, b1, 0)]);
        assert_eq!(versions(&state, G), [op_id(&story, a1, 4)]);
        let pins = BTreeMap::from([(G, BTreeSet::from([pin_of_g]))]);
        assert_eq!(state.snapshot().pins, pins);
    }
}

/// A deletion of what nobody has seen yet does not create the file.
#[test]
fn deletion_alone_makes_no_node() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    story.write(
        B,
        None,
        &[],
        vec![delete(F, &[version(a1, 1)]), delete(G, &[])],
    );
    let mut state = new_state();
    let [a1, b1] = [0, 1].map(|no| entries(&story)[no].clone());
    let changed = state.insert([b1]);
    assert_eq!(changed.nodes, BTreeSet::new());
    assert!(state.snapshot().nodes.is_empty());
    state.insert([a1]);
    let snapshot = state.snapshot();
    assert_eq!(snapshot.nodes.keys().copied().collect::<Vec<_>>(), [F]);
    assert!(!snapshot.nodes[&F].shown);
}

#[test]
fn node_gives_every_equal_version() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    let base = [version(a1, 1)];
    let b1 = story.write(B, None, &[a1], vec![put(F, &base, 2)]);
    let c1 = story.write(C, None, &[a1], vec![put(F, &base, 2)]);
    let state = state_of(&story);
    let both = [op_id(&story, c1, 0), op_id(&story, b1, 0)];
    assert_eq!(versions(&state, F), both);

    // An edit that names both of them leaves nothing behind.
    let base = both.map(VersionId::from);
    let x1 = story.write(X, None, &[b1, c1], vec![put(F, &base, 3)]);
    assert_eq!(versions(&state_of(&story), F), [op_id(&story, x1, 0)]);
}

#[test]
fn deletion_closes_only_what_it_names() {
    let mut story = Story::default();
    let mut ops = file(F);
    ops.push(put(F, &[], 2));
    let a1 = story.write(A, None, &[], ops);
    story.write(A, Some(a1), &[], vec![delete(F, &[version(a1, 1)])]);
    let state = state_of(&story);
    assert_eq!(versions(&state, F), [op_id(&story, a1, 2)]);
}

/// A version is an operation of the right kind on the same node.
#[test]
fn only_versions_can_be_named() {
    let mut story = Story::default();
    let ops = [file(F), file(G), vec![create(D, ROOT), create(E, ROOT)]].concat();
    let a1 = story.write(A, None, &[], ops);
    let a2 = story.write(A, Some(a1), &[], vec![delete(G, &[]), create(F, ROOT)]);
    let mut ops = Vec::new();
    for (node, names) in [
        // Its `Create` operations, a version of another file, a deletion, and no operation at all.
        (
            F,
            vec![
                version(a1, 0),
                version(a2, 1),
                version(a1, 3),
                version(a2, 0),
                version(a1, 9),
            ],
        ),
        (D, vec![version(a1, 5), version(a1, 1)]),
    ] {
        ops.push(delete(node, &names));
        ops.push(Op::Unpin {
            node,
            pins: names.clone(),
        });
        let pins = names.into_iter().map(|version| Op::Pin { node, version });
        ops.extend(pins);
    }
    let c1 = story.write(C, None, &[a1, a2], ops);
    let state = state_of(&story);
    assert_eq!(versions(&state, F), [op_id(&story, a1, 1)]);
    assert_eq!(versions(&state, D), [op_id(&story, a1, 4)]);
    assert!(state.snapshot().pins.is_empty());

    // A pin is not a version, and a version is not a pin.
    let ops = vec![
        Op::Pin {
            node: F,
            version: version(a1, 1),
        },
        delete(F, &[VersionId::SameEntry { op: 0 }]),
        Op::Unpin {
            node: F,
            pins: vec![version(a1, 1)],
        },
        Op::Unpin {
            node: G,
            pins: vec![VersionId::SameEntry { op: 0 }],
        },
    ];
    let c2 = story.write(C, Some(c1), &[], ops);
    let state = state_of(&story);
    assert_eq!(versions(&state, F), [op_id(&story, a1, 1)]);
    let pin = (op_id(&story, c2, 0), op_id(&story, a1, 1));
    assert_eq!(
        state.snapshot().pins,
        BTreeMap::from([(F, BTreeSet::from([pin]))])
    );
}

/// The versions and pins of entries that the author did not name in `deps` count too.
#[test]
fn pins_do_not_need_deps() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    let a2 = story.write(A, Some(a1), &[], vec![put(F, &[version(a1, 1)], 2)]);
    let pin = |step, op| Op::Pin {
        node: F,
        version: version(step, op),
    };
    let b1 = story.write(B, None, &[], vec![pin(a1, 1), pin(a2, 0)]);
    let expected = [
        (op_id(&story, b1, 0), op_id(&story, a1, 1)),
        (op_id(&story, b1, 1), op_id(&story, a2, 0)),
    ];
    let pins = |story: &Story| state_of(story).snapshot().pins[&F].clone();
    assert_eq!(pins(&story), BTreeSet::from(expected));
    let unpin = Op::Unpin {
        node: F,
        pins: vec![version(b1, 0)],
    };
    story.write(X, None, &[], vec![unpin]);
    assert_eq!(pins(&story), BTreeSet::from([expected[1]]));
}

#[test]
fn different_exec_of_different_contents_is_fine() {
    let with_exec = |content| match put(F, &[], content) {
        Op::Put {
            node,
            base,
            manifest,
            mtime,
            ..
        } => Op::Put {
            node,
            base,
            manifest,
            mtime,
            exec: true,
        },
        op => op,
    };
    let mut story = Story::default();
    let mut ops = file(F);
    ops.push(with_exec(2));
    let a1 = story.write(A, None, &[], ops);
    assert_eq!(notices(&state_of(&story)), []);
    // The equal ones do not stand next to each other.
    story.write(A, Some(a1), &[], vec![with_exec(1)]);
    assert_eq!(notices(&state_of(&story)), [Notice::ExecDiffers(F)]);
}

// Places

#[test]
fn node_without_create_is_shown_if_it_has_a_version() {
    let mut story = Story::default();
    let moved = Op::Move {
        node: G,
        parent: ROOT,
        name: "g".to_owned(),
    };
    let ops = vec![put(F, &[], 1), moved, delete(D, &[])];
    let a1 = story.write(A, None, &[], ops);
    let state = state_of(&story);
    let view = node(&state, F);
    assert_eq!((view.kind, view.created, view.place), (None, None, None));
    assert!(view.shown);
    assert!(!node(&state, G).shown);
    // Only a deletion names this one.
    assert_eq!(state.node(D), None);
    assert_eq!(notices(&state), [Notice::NoCreate(F)]);

    // Nothing is said about a node that is not shown.
    story.write(A, Some(a1), &[], vec![delete(F, &[version(a1, 0)])]);
    assert_eq!(notices(&state_of(&story)), []);
}

/// Nothing creates P, so F is shown as if it had no parent. P comes later, and then F is in it.
#[test]
fn folder_without_a_create_holds_nothing() {
    let mut story = Story::default();
    let ops = [vec![create(D, ROOT), create(F, P)], vec![put(F, &[], 1)]].concat();
    let a1 = story.write(A, None, &[], ops);
    let ops = vec![create(P, D), delete(P, &[VersionId::SameEntry { op: 0 }])];
    story.write(
        A,
        Some(a1),
        &[],
        [ops, vec![delete(D, &[version(a1, 0)])]].concat(),
    );
    let [a1, a2] = [0, 1].map(|no| entries(&story)[no].clone());
    let mut state = deliver([a1]);
    assert_eq!(state.node(P), None);
    assert_eq!(state.children(P), [F]);
    assert_eq!(notices(&state), [Notice::NoParent(F)]);

    // Both folders are deleted, but F keeps them.
    state.insert([a2]);
    assert_eq!([D, P, F].map(|id| node(&state, id).shown), [true; 3]);
    assert_eq!(notices(&state), []);
}

/// Each folder is created in the other one. The larger `Create` would close the circle.
#[test]
fn create_that_closes_a_circle_gives_no_place() {
    let folder = |node, parent| vec![create(node, parent)];
    let mut story = Story::default();
    story.write(A, None, &[], folder(D, E));
    story.write(B, None, &[], folder(E, P));
    story.write(C, None, &[], folder(P, D));
    for seed in 0..12 {
        let state = deliver(shuffled(entries(&story), seed));
        let place = |id| node(&state, id).place.map(|(parent, _)| parent);
        assert_eq!([D, E, P].map(place), [Some(E), Some(P), None]);
        assert_eq!(notices(&state), [Notice::NoParent(P)]);
        assert_eq!(state.children(D), []);
        assert_eq!(state.children(P), [E]);
    }

    // Another `Create` with a larger order does not help.
    let mut second = story.clone();
    second.write(X, None, &[], folder(P, ROOT));
    assert_eq!(node(&state_of(&second), P).place, None);

    // A smaller one opens the circle, and all three have a place.
    let smaller = second.write((DeviceId([1; 32]), 1), None, &[], folder(E, ROOT));
    for seed in 0..12 {
        let state = deliver(shuffled(entries(&second), seed));
        let place = |id| node(&state, id).place.map(|(parent, _)| parent);
        assert_eq!([D, E, P].map(place), [Some(E), Some(ROOT), Some(D)]);
        assert_eq!(notices(&state), []);
    }
    let mut state = state_of(&story);
    let changed = state.insert([entry(&second, smaller)]);
    assert!(changed.nodes.is_superset(&BTreeSet::from([E, P])));
}

/// A deleted folder comes back with the first node inside it, and goes with the last one.
#[test]
fn change_names_the_folders_around_it() {
    let mut story = Story::default();
    let same = |op| VersionId::SameEntry { op };
    let ops = vec![
        create(D, ROOT),
        create(E, D),
        delete(D, &[same(0)]),
        delete(E, &[same(1)]),
    ];
    let a1 = story.write(A, None, &[], ops);
    let ops = vec![create(F, E), put(F, &[], 1)];
    let a2 = story.write(A, Some(a1), &[], ops);
    let a3 = story.write(A, Some(a2), &[], vec![delete(F, &[version(a2, 1)])]);
    let mut state = new_state();
    let mut insert = |step| {
        let changed = state.insert([entry(&story, step)]);
        let shown = [D, E, F].map(|id| state.node(id).is_some_and(|node| node.shown));
        (changed.nodes, shown)
    };
    assert_eq!(insert(a1), (BTreeSet::from([D, E]), [false; 3]));
    assert_eq!(insert(a2), (BTreeSet::from([D, E, F]), [true; 3]));
    assert_eq!(insert(a3), (BTreeSet::from([D, E, F]), [false; 3]));
}

/// The answer names everything that the caller has to read again, even if the entry itself says
/// nothing about it.
#[test]
fn changed_tells_what_to_read_again() {
    // The folder comes after the file in it.
    let mut story = Story::default();
    story.write(A, None, &[], vec![create(F, P), put(F, &[], 1)]);
    story.write(B, None, &[], vec![create(P, ROOT)]);
    let all = entries(&story);
    let mut state = deliver([all[0].clone()]);
    assert_eq!(notices(&state), [Notice::NoParent(F)]);
    let changed = state.insert([all[1].clone()]);
    assert_eq!(notices(&state), []);
    assert_eq!(changed.nodes, BTreeSet::from([F, P]));
    assert_eq!(changed.logs, BTreeSet::from([B]));

    // A second branch that cannot be read.
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    story.write(X, Some(x1), &[], vec![]);
    story.unreadable(X, Some(x1), Content::Damaged);
    let all = entries(&story);
    let mut state = deliver(all[..2].to_vec());
    assert_eq!(state.insert([all[2].clone()]), only_logs([X]));
    assert_eq!(notices(&state), [Notice::Forked(X)]);

    // B waits for two entries. The first one makes its stop shorter.
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let c1 = story.write(C, None, &[], vec![]);
    story.write(B, None, &[a1, c1], vec![]);
    let all = entries(&story);
    let mut state = deliver([all[2].clone()]);
    let changed = state.insert([all[0].clone()]);
    assert_eq!(changed.logs, BTreeSet::from([A, B]));

    // The entry before it is lost, and then it arrives.
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    story.write(A, Some(a1), &[], vec![]);
    let all = entries(&story);
    let mut state = new_state();
    assert_eq!(state.insert([all[1].clone()]), only_logs([A]));
    assert_eq!(state.insert([all[0].clone()]).logs, BTreeSet::from([A]));
}

/// The file itself looks the same, but its pin is gone.
#[test]
fn cancelled_pin_is_named_in_the_answer() {
    let mut story = Story::default();
    let pin = Op::Pin {
        node: F,
        version: VersionId::SameEntry { op: 1 },
    };
    let a1 = story.write(A, None, &[], [file(F), vec![pin]].concat());
    let unpin = Op::Unpin {
        node: F,
        pins: vec![version(a1, 2)],
    };
    story.write(B, None, &[], vec![unpin]);
    let all = entries(&story);
    let mut state = deliver([all[0].clone()]);
    let before = node(&state, F);
    assert_eq!(state.snapshot().pins.len(), 1);
    let changed = state.insert([all[1].clone()]);
    assert_eq!(state.snapshot().pins.len(), 0);
    assert_eq!(node(&state, F), before);
    assert_eq!(changed.nodes, BTreeSet::from([F]));
}

/// The pins of a version that does not act are not shown, so nothing changes when one comes or goes.
#[test]
fn pin_of_a_waiting_version_is_not_named() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let b1 = story.write(B, None, &[a1], file(F));
    let pin = Op::Pin {
        node: F,
        version: version(b1, 1),
    };
    let c1 = story.write(C, None, &[], vec![pin]);
    let unpin = Op::Unpin {
        node: F,
        pins: vec![version(c1, 0)],
    };
    story.write(X, None, &[], vec![unpin]);
    let mut all = entries(&story);
    let first = all.remove(0);
    let mut state = new_state();
    for entry in &all {
        assert_eq!(state.insert([entry.clone()]).nodes, BTreeSet::new());
    }
    let mut at_once = new_state();
    assert_eq!(at_once.insert(all).nodes, BTreeSet::new());
    assert_eq!(state.insert([first]).nodes, BTreeSet::from([F]));
}

/// One file disappears and another one appears in the same folder. The folder does not go away
/// in between.
#[test]
fn folder_does_not_flicker() {
    let mut story = Story::default();
    let ops = [
        vec![
            create(D, ROOT),
            delete(D, &[VersionId::SameEntry { op: 0 }]),
        ],
        vec![create(F, D), put(F, &[], 1), create(G, D)],
    ];
    let a1 = story.write(A, None, &[], ops.concat());
    let ops = vec![delete(F, &[version(a1, 3)]), put(G, &[], 1)];
    let swapped = [ops[1].clone(), ops[0].clone()];
    for ops in [ops, swapped.to_vec()] {
        let mut story = story.clone();
        story.write(A, Some(a1), &[], ops);
        let all = entries(&story);
        let mut state = deliver([all[0].clone()]);
        let changed = state.insert([all[1].clone()]);
        assert_eq!(changed.nodes, BTreeSet::from([F, G]));
        assert_eq!(
            [D, F, G].map(|id| node(&state, id).shown),
            [true, false, true]
        );
    }
}

/// In one call, the last file of P disappears, and then P gets its place in D. Both folders are
/// deleted, so D was never shown, and nothing has to be read again.
#[test]
fn folder_that_stays_hidden_is_not_named() {
    let mut story = Story::default();
    let same = |op| VersionId::SameEntry { op };
    let ops = [
        vec![create(D, ROOT), delete(D, &[same(0)])],
        vec![create(F, P), put(F, &[], 1)],
    ];
    let a1 = story.write(A, None, &[], ops.concat());
    let a2 = story.write(A, Some(a1), &[], vec![delete(F, &[version(a1, 3)])]);
    story.write(A, Some(a2), &[], vec![create(P, D), delete(P, &[same(0)])]);
    let mut all = entries(&story);
    let mut state = deliver([all.remove(0)]);
    let changed = state.insert(all);
    assert_eq!(changed.nodes, BTreeSet::from([F, P]));
    assert_eq!([D, P, F].map(|id| node(&state, id).shown), [false; 3]);
}

/// A smaller `Create` arrives later and puts the file into another folder. Both folders are
/// deleted, so only the one with the file is shown.
#[test]
fn smaller_create_takes_the_file_to_another_folder() {
    let mut story = Story::default();
    let same = |op| VersionId::SameEntry { op };
    let folder = |id, op| vec![create(id, ROOT), delete(id, &[same(op)])];
    let c1 = story.write(C, None, &[], [folder(D, 0), folder(E, 2)].concat());
    let ops = vec![create(F, D), put(F, &[], 1)];
    story.write(C, Some(c1), &[], ops);
    story.write(A, None, &[], vec![create(F, E)]);
    let mut all = entries(&story);
    let last = all.pop().unwrap();
    let mut state = deliver(all);
    assert_eq!([D, E].map(|id| node(&state, id).shown), [true, false]);
    let changed = state.insert([last]);
    assert_eq!([D, E].map(|id| node(&state, id).shown), [false, true]);
    assert_eq!(changed.nodes, BTreeSet::from([D, E, F]));
    assert_eq!((state.children(D), state.children(E)), (vec![], vec![F]));
}

/// `depth` deleted folders, each in the one before it, and the last one of them.
fn deleted_folders(story: &mut Story, log: LogId, depth: u32) -> (StepNo, NodeId) {
    let mut last = None;
    for start in (0..depth).step_by(500) {
        let numbers = start + 1..=depth.min(start + 500);
        let creates = numbers.clone().map(|no| create(folder(no), folder(no - 1)));
        let deletes = (0..).zip(numbers).map(|(op, no)| {
            let created = VersionId::SameEntry { op };
            delete(folder(no), &[created])
        });
        let ops = creates.chain(deletes).collect();
        last = Some(story.write(log, last, &[], ops));
    }
    (last.expect("there are folders"), folder(depth))
}

/// Builds a state from the first entries and lets `run` go on with it. Together, this has to take
/// less than five times as long as creating as many folders side by side.
///
/// How fast or how busy the machine is does not matter, because then both take longer. The load
/// can change in between, so the test fails only if this happens every time.
fn assert_fast<T>(
    what: &str,
    before: &[Entry],
    run: impl Fn(&mut FolderState) -> T,
) -> (FolderState, T) {
    let ops = before.iter().map(|entry| match &entry.content {
        Content::Opened(body) => body.ops.len() as u32,
        _ => 0,
    });
    let mut flat = Story::default();
    let mut last = None;
    let count = ops.sum();
    for start in (0..count).step_by(1000) {
        let numbers = start + 1..=count.min(start + 1000);
        let creates = numbers.map(|no| create(folder(no), ROOT));
        last = Some(flat.write(A, last, &[], creates.collect()));
    }
    let flat = entries(&flat);

    let mut usual = Duration::MAX;
    let mut times = Vec::new();
    for _ in 0..5 {
        let start = Instant::now();
        deliver(flat.clone());
        usual = usual.min(start.elapsed());
        let start = Instant::now();
        let mut state = deliver(before.to_vec());
        let answer = run(&mut state);
        let time = start.elapsed();
        println!("{what}: {time:?} instead of {usual:?}");
        if time < 5 * usual {
            return (state, answer);
        }
        times.push(time);
    }
    panic!("{what} takes too long: {times:?} instead of {usual:?}");
}

/// One entry in which a file appears and disappears again and again.
#[test]
fn files_deep_inside_come_and_go() {
    let mut story = Story::default();
    let (last, dir) = deleted_folders(&mut story, A, 64_000);
    let mut ops = vec![create(F, dir)];
    for _ in 0..499 {
        let created = ops.len() as u16;
        ops.push(put(F, &[], 1));
        ops.push(delete(F, &[VersionId::SameEntry { op: created }]));
    }
    let toggles = story.write(A, Some(last), &[], ops);
    story.write(A, Some(toggles), &[], vec![put(F, &[], 2)]);
    let mut entries = entries(&story);
    let shows = entries.pop().unwrap();
    let toggles = entries.pop().unwrap();
    let toggle = |state: &mut FolderState| state.insert([toggles.clone()]);
    let (mut state, changed) = assert_fast("a file comes and goes", &entries, toggle);
    assert_eq!(changed.nodes, BTreeSet::from([F]));
    assert!(!node(&state, dir).shown);

    let changed = state.insert([shows]);
    assert_eq!(changed.nodes.len(), 64_001);
    assert!(node(&state, dir).shown);
}

/// Every entry replaces one file by another one. All folders stay as they are.
#[test]
fn replacing_a_file_deep_inside_is_fast() {
    let mut story = Story::default();
    let (mut last, dir) = deleted_folders(&mut story, A, 64_000);
    last = story.write(A, Some(last), &[], vec![create(F, dir), create(G, dir)]);
    last = story.write(A, Some(last), &[], vec![delete(G, &[]), put(F, &[], 1)]);
    let files = [F, G];
    let before = entries(&story).len();
    for no in 0..500 {
        let ops = vec![
            delete(files[no % 2], &[version(last, 1)]),
            put(files[(no + 1) % 2], &[], 1),
        ];
        last = story.write(A, Some(last), &[], ops);
    }
    let mut all = entries(&story);
    let edits = all.split_off(before);
    let replace = |state: &mut FolderState| {
        for edit in edits.clone() {
            assert_eq!(state.insert([edit]).nodes, BTreeSet::from([F, G]));
        }
    };
    let (state, ()) = assert_fast("a file replaces another one", &all, replace);
    assert_eq!(
        [F, G, dir].map(|id| node(&state, id).shown),
        [true, false, true]
    );
}

// Moves

/// The nodes from this one upwards. Panics if the way does not end.
fn way_up(state: &FolderState, id: NodeId) -> Vec<NodeId> {
    let up = |id: &NodeId| Some(state.node(*id)?.place?.0);
    let way: Vec<NodeId> = std::iter::successors(Some(id), up).take(100).collect();
    assert!(way.len() < 100, "{id:?} lies in a circle: {way:?}");
    way
}

/// Another device for every number. They are ordered as the numbers are, and all come before A.
fn device(no: usize) -> LogId {
    let mut id = [0x01; 32];
    id[1..3].copy_from_slice(&(no as u16).to_be_bytes());
    (DeviceId(id), 1)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// Some folders are never created, and two of the writers are the branches of one log.
    #[test]
    fn tree_never_has_cycles(
        created in prop::collection::vec(any::<bool>(), 8),
        moves in prop::collection::vec(
            (0..5usize, 1..9u32, 0..9u32, any::<bool>(), 0..usize::MAX), 60),
        seed: u64,
    ) {
        let mut story = Story::default();
        let creates = (1..).zip(created).filter(|(_, is_created)| *is_created);
        let creates = creates.map(|(no, _)| create(folder(no), ROOT)).collect();
        let first = story.write(A, None, &[], creates);
        let fork = story.write(X, None, &[first], vec![]);
        let writers = [A, B, C, X, X];
        let mut last = [Some(first), None, None, Some(fork), Some(fork)];
        for (no, (writer, node, parent, with_dep, dep)) in moves.into_iter().enumerate() {
            if node == parent {
                continue;
            }
            let others = (0..5).filter(|other| writers[*other] != writers[writer]);
            let others: Vec<StepNo> = others.filter_map(|other| last[other]).collect();
            let dep = pick(&others, dep).filter(|_| with_dep);
            let deps: Vec<StepNo> = dep.into_iter().collect();
            let ops = vec![rename(folder(node), folder(parent), &format!("{no}"))];
            last[writer] = Some(story.write(writers[writer], last[writer], &deps, ops));
        }
        let entries = entries(&story);
        let mut state = new_state();
        for entry in shuffled(entries.clone(), seed) {
            state.insert([entry]);
            for no in 1..9 {
                way_up(&state, folder(no));
            }
        }
        check_places_and_times(&state, &entries);
        let mut at_once = new_state();
        at_once.insert(entries);
        prop_assert_eq!(state.snapshot(), at_once.snapshot());
    }

    /// Every move comes from another device, so it does not hold up the others.
    #[test]
    fn late_move_gives_the_same_tree(
        moves in prop::collection::vec((1..7u32, 0..7u32), 20),
    ) {
        let mut story = Story::default();
        // Nothing creates the last folder.
        let creates = (1..6).map(|no| create(folder(no), folder(no / 2)));
        let first = story.write(A, None, &[], creates.collect());
        for (writer, (node, parent)) in moves.into_iter().enumerate() {
            if node != parent {
                let ops = vec![rename(folder(node), folder(parent), &format!("{writer}"))];
                story.write(device(writer), None, &[first], ops);
            }
        }
        let entries = entries(&story);
        // Here, no move has to be undone.
        let expected = deliver(entries.clone()).snapshot();
        for late in 1..entries.len() {
            let mut rest = entries.clone();
            let late = rest.remove(late);
            let mut state = deliver(rest);
            let before = state.snapshot();
            let changed = state.insert([late]);
            prop_assert_eq!(&state.snapshot(), &expected);
            let (nodes, _) = different(&before, &expected, &entries);
            prop_assert!(changed.nodes.is_superset(&nodes), "{:?}, {:?}", nodes, changed.nodes);
        }
    }
}

/// E lies in D, so C cannot move D into E. Then an earlier move of B arrives that takes E out.
#[test]
fn skipped_move_works_when_room_appears() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![create(D, ROOT), create(E, D)]);
    let b1 = story.write(B, None, &[a1], vec![rename(E, ROOT, "e")]);
    let c1 = story.write(C, None, &[a1], vec![rename(D, E, "d")]);
    let mut state = deliver([entry(&story, a1), entry(&story, c1)]);
    let skipped = Notice::MoveSkipped(op_id(&story, c1, 0));
    assert_eq!(notices(&state), [skipped]);
    assert_eq!(place(&state, D), at(ROOT, "name"));

    // B says nothing about D, but D has another place now.
    let changed = state.insert([entry(&story, b1)]);
    assert_eq!(notices(&state), []);
    assert_eq!(
        [D, E].map(|id| place(&state, id)),
        [at(E, "d"), at(ROOT, "e")]
    );
    assert_eq!(changed.nodes, BTreeSet::from([D, E]));
}

/// The same, but C has moved D once more. So D stays where it is, and only the message ends.
#[test]
fn node_is_named_when_its_move_is_not_skipped_any_more() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![create(D, ROOT), create(E, D)]);
    let b1 = story.write(B, None, &[a1], vec![rename(E, ROOT, "e")]);
    let moves = vec![rename(D, E, "skipped"), rename(D, ROOT, "d")];
    let c1 = story.write(C, None, &[a1], moves);
    let mut state = deliver([entry(&story, a1), entry(&story, c1)]);
    let before = node(&state, D);
    assert_eq!(notices(&state), [Notice::MoveSkipped(op_id(&story, c1, 0))]);
    let changed = state.insert([entry(&story, b1)]);
    assert_eq!(notices(&state), []);
    assert_eq!(node(&state, D), before);
    assert_eq!(changed.nodes, BTreeSet::from([D, E]));
}

/// The other way round: the earlier move closes the circle, so the later one is skipped now.
#[test]
fn earlier_move_takes_the_place_away() {
    let mut story = Story::default();
    let ops = vec![create(D, ROOT), create(E, ROOT), create(G, E)];
    let a1 = story.write(A, None, &[], ops);
    let b1 = story.write(B, None, &[a1], vec![rename(D, E, "d")]);
    let c1 = story.write(C, None, &[a1], vec![rename(E, D, "e")]);
    let mut state = deliver([entry(&story, a1), entry(&story, c1)]);
    assert_eq!(place(&state, E), at(D, "e"));
    let changed = state.insert([entry(&story, b1)]);
    assert_eq!(
        [D, E].map(|id| place(&state, id)),
        [at(E, "d"), at(ROOT, "name")]
    );
    assert_eq!(notices(&state), [Notice::MoveSkipped(op_id(&story, c1, 0))]);
    // The file in E stays where it is.
    assert_eq!(changed.nodes, BTreeSet::from([D, E]));
}

/// Only the folder that is far above closes the circle.
#[test]
fn circle_is_found_at_any_depth() {
    let mut story = Story::default();
    let folders = (1..10).map(|no| create(folder(no), folder(no - 1)));
    let a1 = story.write(A, None, &[], folders.collect());
    let into = |no| vec![rename(folder(1), folder(no), "moved")];
    let mut last = a1;
    let mut skipped = Vec::new();
    for no in 2..10 {
        last = story.write(A, Some(last), &[], into(no));
        skipped.push(Notice::MoveSkipped(op_id(&story, last, 0)));
    }
    let state = state_of(&story);
    assert_eq!(state.snapshot().notices, BTreeSet::from_iter(skipped));
    assert_eq!(place(&state, folder(1)), at(ROOT, "name"));
}

/// Whether the folders have a `Create`, and whether it comes before the moves or after them, does
/// not matter.
#[test]
fn circle_is_found_whatever_is_known_about_the_folders() {
    for (d, e) in (0..9).map(|no| (no / 3, no % 3)) {
        let created = |when| {
            let creates = [(D, d), (E, e)].into_iter();
            let creates = creates.filter(move |(_, choice)| *choice == when);
            creates.map(|(id, _)| create(id, ROOT)).collect()
        };
        let mut story = Story::default();
        let a1 = story.write(A, None, &[], created(0));
        let b1 = story.write(B, None, &[a1], vec![rename(D, E, "d")]);
        let c1 = story.write(C, None, &[b1], vec![rename(E, D, "e")]);
        story.write(A, Some(a1), &[c1], created(1));
        let skipped = Notice::MoveSkipped(op_id(&story, c1, 0));
        for entries in orders(&entries(&story)) {
            let state = deliver(entries);
            assert_eq!(place(&state, D), at(E, "d"), "{d}, {e}");
            assert_ne!(place(&state, E), at(D, "e"), "{d}, {e}");
            assert!(notices(&state).contains(&skipped), "{d}, {e}");
        }
    }
}

/// The larger hash wins, whichever branch arrives first.
#[test]
fn moves_of_two_branches_are_ordered_by_hash() {
    for node in [F, D] {
        let mut story = Story::default();
        let x1 = story.write(X, None, &[], vec![create(node, ROOT)]);
        let names = ["a", "b"];
        let moves = names.map(|name| {
            let step = story.write(X, Some(x1), &[], vec![rename(node, ROOT, name)]);
            (entry(&story, step).hash, name)
        });
        let (_, last) = moves.into_iter().max().unwrap();
        for entries in orders(&entries(&story)) {
            assert_eq!(place(&deliver(entries), node), at(ROOT, last));
        }
    }
}

#[test]
fn create_after_move_keeps_the_name() {
    for node in [F, D] {
        let mut story = Story::default();
        let b1 = story.write(B, None, &[], vec![rename(node, P, "moved")]);
        let c1 = story.write(C, None, &[b1], vec![create(node, ROOT)]);
        let created = entry(&story, c1).at;
        for entries in orders(&entries(&story)) {
            let state = deliver(entries);
            assert_eq!(place(&state, node), at(P, "moved"));
            assert_eq!(created_at(&state, node), (2, created));
        }
        // The same in one entry.
        let mut story = Story::default();
        let ops = vec![rename(node, P, "moved"), create(node, ROOT)];
        story.write(B, None, &[], ops);
        assert_eq!(place(&state_of(&story), node), at(P, "moved"));
    }
}

/// The logical time and the entry of the smallest `Create`.
fn created_at(state: &FolderState, id: NodeId) -> (u64, EntryRef) {
    let created = node(state, id).created.expect("the node is created");
    (created.time, created.at)
}

/// D lies in E, so the `Create` of E gives no place in D, and no later one gives a place either.
/// Only a move does.
#[test]
fn create_cannot_close_a_cycle() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![create(D, ROOT)]);
    let a2 = story.write(A, Some(a1), &[], vec![rename(D, E, "d")]);
    let a3 = story.write(A, Some(a2), &[], vec![create(E, D)]);
    let check = |story: &Story, expected: Option<(NodeId, String)>, messages: &[Notice]| {
        for entries in orders(&entries(story)) {
            let state = deliver(entries);
            assert_eq!(place(&state, D), at(E, "d"));
            assert_eq!(place(&state, E), expected);
            assert_eq!(notices(&state), messages);
            assert_eq!(
                node(&state, E).versions.len(),
                entries_that_create(story, E)
            );
        }
    };
    check(&story, None, &[Notice::NoParent(E)]);
    let b1 = story.write(B, None, &[a3], vec![create(E, ROOT)]);
    check(&story, None, &[Notice::NoParent(E)]);
    story.write(C, None, &[b1], vec![rename(E, ROOT, "e")]);
    check(&story, at(ROOT, "e"), &[]);
}

fn entries_that_create(story: &Story, id: NodeId) -> usize {
    let is_create = |op: &Op| matches!(op, Op::Create { node, .. } if *node == id);
    let creates = |entry: &Entry| match &entry.content {
        Content::Opened(body) => body.ops.iter().any(is_create),
        _ => false,
    };
    entries(story).iter().filter(|entry| creates(entry)).count()
}

/// D was named only as the parent of E. Its own `Create` comes later and has the smaller order,
/// so E loses its place.
#[test]
fn parent_that_was_only_named_can_close_a_circle() {
    let mut story = Story::default();
    story.write(A, None, &[], vec![create(D, E)]);
    story.write(B, None, &[], vec![create(E, D)]);
    let [first, second] = [0, 1].map(|no| entries(&story)[no].clone());
    let mut state = deliver([second]);
    assert_eq!(place(&state, E), at(D, "name"));
    let changed = state.insert([first]);
    assert_eq!(place(&state, D), at(E, "name"));
    assert_eq!(place(&state, E), None);
    assert_eq!(notices(&state), [Notice::NoParent(E)]);
    assert_eq!(changed.nodes, BTreeSet::from([D, E]));

    // The same for a move, and with a folder in between.
    let mut story = Story::default();
    story.write(A, None, &[], vec![rename(D, P, "d")]);
    let ops = vec![rename(P, E, "p"), rename(E, D, "e")];
    let b1 = story.write(B, None, &[], ops);
    let [first, second] = [0, 1].map(|no| entries(&story)[no].clone());
    let mut state = deliver([second]);
    assert_eq!(place(&state, E), at(D, "e"));
    state.insert([first]);
    let places = [D, P, E].map(|id| place(&state, id));
    assert_eq!(places, [at(P, "d"), at(E, "p"), None]);
    assert_eq!(notices(&state), [Notice::MoveSkipped(op_id(&story, b1, 1))]);
}

/// A new folder arrives before older moves. Its place has to survive when they are done again.
#[test]
fn new_folder_stays_when_older_moves_are_repeated() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![create(D, ROOT)]);
    let c1 = story.write(C, None, &[a1], vec![rename(D, ROOT, "last")]);
    // Neither has been named before, and both come before C:1 in the order.
    let new = vec![create(E, D), create(P, E), create(G, P)];
    let a2 = story.write(A, Some(a1), &[], new);
    let b1 = story.write(B, None, &[a1], vec![rename(D, P, "first")]);
    let mut state = deliver([a1, c1, a2].map(|step| entry(&story, step)));
    let expected = [at(ROOT, "last"), at(D, "name"), at(E, "name")];
    assert_eq!([D, E, P].map(|id| place(&state, id)), expected);
    let changed = state.insert([entry(&story, b1)]);
    assert_eq!([D, E, P].map(|id| place(&state, id)), expected);
    assert_eq!(notices(&state), [Notice::MoveSkipped(op_id(&story, b1, 0))]);
    // Everything else only moved in between.
    assert_eq!(changed.nodes, BTreeSet::from([D]));
}

/// A deleted folder is shown as long as it holds a shown file, wherever the file was before.
#[test]
fn move_shows_and_hides_folders() {
    let mut story = Story::default();
    let same = |op| VersionId::SameEntry { op };
    let ops = [
        vec![create(D, ROOT), delete(D, &[same(0)])],
        vec![create(E, ROOT), delete(E, &[same(2)])],
        vec![create(P, D), delete(P, &[same(4)])],
        vec![create(F, P), put(F, &[], 1)],
    ];
    let a1 = story.write(A, None, &[], ops.concat());
    let a2 = story.write(A, Some(a1), &[], vec![rename(P, E, "p")]);
    let a3 = story.write(A, Some(a2), &[], vec![rename(F, ROOT, "f")]);
    let mut state = new_state();
    let mut insert = |step| {
        let changed = state.insert([entry(&story, step)]);
        let shown = [D, E, P, F].map(|id| node(&state, id).shown);
        let inside = [D, E, P].map(|id| state.children(id));
        (changed.nodes, shown, inside)
    };
    let (_, shown, inside) = insert(a1);
    assert_eq!(shown, [true, false, true, true]);
    assert_eq!(inside, [vec![P], vec![], vec![F]]);
    let (changed, shown, inside) = insert(a2);
    assert_eq!(changed, BTreeSet::from([D, E, P]));
    assert_eq!(shown, [false, true, true, true]);
    assert_eq!(inside, [vec![], vec![P], vec![F]]);
    let (changed, shown, inside) = insert(a3);
    assert_eq!(changed, BTreeSet::from([E, P, F]));
    assert_eq!(shown, [false, false, false, true]);
    assert_eq!(inside, [vec![], vec![P], vec![]]);
}

/// F and G want the same name in D, and F was there first. Then F moves to E, where another node
/// has this name already, but was created later.
#[test]
fn move_changes_the_names_in_both_folders() {
    let mut story = Story::default();
    let ops = vec![
        rename(D, ROOT, "d"),
        create(D, ROOT),
        rename(E, ROOT, "e"),
        create(E, ROOT),
        create(F, D),
        put(F, &[], 1),
        create(G, D),
        put(G, &[], 2),
        create(L, E),
        put(L, &[], 3),
    ];
    let a1 = story.write(A, None, &[], ops);
    let b1 = story.write(B, None, &[a1], vec![rename(F, E, "name")]);
    let b2 = story.write(B, Some(b1), &[], vec![rename(F, E, "other")]);
    let b3 = story.write(B, Some(b2), &[], vec![rename(F, D, "name")]);

    let mut state = deliver([entry(&story, a1)]);
    let in_d = ["name", "name.~f2f2f2f2"];
    assert_eq!(names_in(&state, &[ROOT]), ["d", "e"]);
    assert_eq!(names_in(&state, &[D]), in_d);
    assert_eq!(names_in(&state, &[E]), ["name"]);
    let moves: [(_, &[&str], &[&str]); 3] = [
        (b1, &["name"], &["name", "name.~f3f3f3f3"]),
        (b2, &["name"], &["name", "other"]),
        (b3, &in_d, &["name"]),
    ];
    for (step, in_d, in_e) in moves {
        // The size of the folders does not matter: only F has to be read again.
        let changed = state.insert([entry(&story, step)]);
        assert_eq!(changed.nodes, BTreeSet::from([F]));
        assert_eq!(names_in(&state, &[D]), in_d);
        assert_eq!(names_in(&state, &[E]), in_e);
    }
}

/// A move is skipped until an earlier one arrives, or works until then.
#[test]
fn names_follow_a_move_that_begins_or_ends_to_work() {
    let names = |state: &FolderState| [ROOT, D, E].map(|dir| names_in(state, &[dir]));

    // E lies in D, so D cannot move into it until E is out.
    let mut story = Story::default();
    let ops = vec![create(D, ROOT), rename(E, D, "e"), create(E, D)];
    let a1 = story.write(A, None, &[], ops);
    let b1 = story.write(B, None, &[a1], vec![rename(E, ROOT, "out")]);
    let c1 = story.write(C, None, &[a1], vec![rename(D, E, "d")]);
    let mut state = deliver([entry(&story, a1), entry(&story, c1)]);
    assert_eq!(names(&state), [vec!["name"], vec!["e"], vec![]]);
    state.insert([entry(&story, b1)]);
    assert_eq!(names(&state), [vec!["out"], vec![], vec!["d"]]);

    // Both move into the other one, and the earlier move arrives last.
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![create(D, ROOT), create(E, ROOT)]);
    let b1 = story.write(B, None, &[a1], vec![rename(D, E, "d")]);
    let c1 = story.write(C, None, &[a1], vec![rename(E, D, "e")]);
    let mut state = deliver([entry(&story, a1), entry(&story, c1)]);
    assert_eq!(names(&state), [vec!["name"], vec!["e"], vec![]]);
    state.insert([entry(&story, b1)]);
    assert_eq!(names(&state), [vec!["name"], vec![], vec!["d"]]);
    assert_eq!(place(&state, E), at(ROOT, "name"));
}

/// Nothing creates P at first, so what is moved there is shown in the root. The same is true for a
/// folder whose `Create` would close a circle, until something moves it.
#[test]
fn nodes_without_a_parent_are_listed_in_the_root() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    let a2 = story.write(A, Some(a1), &[], vec![rename(F, P, "f")]);
    let b1 = story.write(B, None, &[a2], vec![rename(P, ROOT, "p")]);
    let b2 = story.write(B, Some(b1), &[], vec![create(P, ROOT)]);
    let mut state = new_state();
    for (step, in_root, in_p) in [
        (a1, "name", None),
        (a2, "f.~f1f1f1f1", None),
        (b1, "f.~f1f1f1f1", None),
        (b2, "p", Some("f")),
    ] {
        state.insert([entry(&story, step)]);
        assert_eq!(names_in(&state, &[ROOT]), [in_root]);
        assert_eq!(names_in(&state, &[P]), Vec::from_iter(in_p));
    }

    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![create(D, E)]);
    let b1 = story.write(B, None, &[], vec![rename(E, D, "e"), create(E, D)]);
    let c1 = story.write(C, None, &[a1, b1], vec![rename(E, ROOT, "moved")]);
    let mut state = deliver([entry(&story, a1), entry(&story, b1)]);
    assert_eq!(notices(&state).len(), 2);
    assert_eq!(names_in(&state, &[ROOT]), ["name.~d2d2d2d2"]);
    assert_eq!(
        [D, E].map(|id| names_in(&state, &[id])),
        [vec![], vec!["name"]]
    );
    state.insert([entry(&story, c1)]);
    assert_eq!(names_in(&state, &[ROOT]), ["moved"]);
    assert_eq!(
        [D, E].map(|id| names_in(&state, &[id])),
        [vec![], vec!["name"]]
    );
}

/// Delivers the entries in every order, and says whether the message is there.
fn is_reported(story: &Story, id: NodeId) -> bool {
    let answers = orders(&entries(story)).into_iter().map(|entries| {
        let state = deliver(entries);
        assert_eq!(node(&state, id).versions, []);
        notices(&state).contains(&Notice::RenamedAndDeleted(id))
    });
    let answers: BTreeSet<bool> = answers.collect();
    assert_eq!(answers.len(), 1, "the order of arrival matters");
    answers.contains(&true)
}

/// A creates the node. The last operation of this entry is its version.
fn new_node(story: &mut Story, id: NodeId) -> (StepNo, VersionId) {
    let ops = if id == F {
        file(F)
    } else {
        vec![create(id, ROOT)]
    };
    let last = ops.len() as u16 - 1;
    let step = story.write(A, None, &[], ops);
    (step, version(step, last))
}

#[test]
fn every_unseen_rename_is_reported() {
    for id in [F, D] {
        let mut story = Story::default();
        let (a1, only) = new_node(&mut story, id);
        let b1 = story.write(B, None, &[a1], vec![rename(id, ROOT, "1")]);
        let b2 = story.write(B, Some(b1), &[], vec![rename(id, ROOT, "2")]);
        for (seen, expected) in [(a1, true), (b1, true), (b2, false)] {
            let mut story = story.clone();
            story.write(C, None, &[seen], vec![delete(id, &[only])]);
            assert_eq!(is_reported(&story, id), expected, "{id:?}, {seen:?}");
        }

        // Each of them had seen one of the renames.
        let mut story = Story::default();
        let (a1, only) = new_node(&mut story, id);
        let b1 = story.write(B, None, &[a1], vec![rename(id, ROOT, "1")]);
        let c1 = story.write(C, None, &[a1], vec![rename(id, ROOT, "2")]);
        story.write(X, None, &[b1], vec![delete(id, &[only])]);
        assert!(is_reported(&story, id));
        story.write(X_NEW, None, &[c1], vec![delete(id, &[only])]);
        assert!(!is_reported(&story, id));
    }
}

/// The names in `deps` are sorted. The log with the rename is the first, the second or the last.
#[test]
fn every_name_of_the_deletion_counts() {
    for renamer in [device(1), device(3), device(5)] {
        let mut story = Story::default();
        let (a1, only) = new_node(&mut story, F);
        let renamed = story.write(renamer, None, &[a1], vec![rename(F, ROOT, "f")]);
        let mut deps = vec![renamed];
        deps.extend([2, 4].map(|no| story.write(device(no), None, &[], vec![])));
        deps.sort_by_key(|step| head(&story, *step));
        story.write(X, None, &deps, vec![delete(F, &[only])]);
        assert!(!is_reported(&story, F), "{renamer:?}");
    }
}

/// The branches of the log with the rename are not told apart, those of the other log are.
#[test]
fn only_the_branch_of_the_deletion_counts() {
    let mut story = Story::default();
    let (a1, only) = new_node(&mut story, F);
    let x1 = story.write(X, None, &[a1], vec![]);
    story.write(X, Some(x1), &[], vec![rename(F, ROOT, "x")]);
    let other = story.write(X, Some(x1), &[], vec![]);

    // The entry with the same number is on the other branch.
    let mut same_number = story.clone();
    same_number.write(C, None, &[other], vec![delete(F, &[only])]);
    assert!(!is_reported(&same_number, F));
    let mut own_number = story.clone();
    own_number.write(X, Some(other), &[], vec![delete(F, &[only])]);
    assert!(!is_reported(&own_number, F));
    let mut smaller_number = story.clone();
    smaller_number.write(C, None, &[x1], vec![delete(F, &[only])]);
    assert!(is_reported(&smaller_number, F));

    // C names the rename only on the branch without the deletion.
    let mut story = Story::default();
    let (a1, only) = new_node(&mut story, F);
    let b1 = story.write(B, None, &[a1], vec![rename(F, ROOT, "b")]);
    let c1 = story.write(C, None, &[a1], vec![]);
    let seen = story.write(C, Some(c1), &[b1], vec![]);
    let not_seen = story.write(C, Some(c1), &[], vec![]);
    for (last, expected) in [(seen, false), (not_seen, true)] {
        let mut story = story.clone();
        story.write(C, Some(last), &[], vec![delete(F, &[only])]);
        assert_eq!(is_reported(&story, F), expected);
    }
}

/// C deletes the file on many branches of its log. Only one of them had seen the rename.
#[test]
fn every_branch_of_the_deletions_counts() {
    const BRANCHES: usize = 9;
    for seen_on in 0..=BRANCHES {
        let mut story = Story::default();
        let (a1, only) = new_node(&mut story, F);
        let b1 = story.write(B, None, &[a1], vec![rename(F, ROOT, "b")]);
        let c1 = story.write(C, None, &[a1], vec![]);
        for branch in 0..BRANCHES {
            let deps: &[StepNo] = if branch == seen_on { &[b1] } else { &[] };
            story.write(C, Some(c1), deps, vec![delete(F, &[only])]);
        }
        for seed in 0..10 {
            let state = deliver(shuffled(entries(&story), seed));
            let mut expected = vec![Notice::Forked(C)];
            expected.extend((seen_on == BRANCHES).then_some(Notice::RenamedAndDeleted(F)));
            assert_eq!(state.snapshot().notices, BTreeSet::from_iter(expected));
        }
    }
}

/// B moves D three times, but the last move would close a circle. X had seen the first one or two.
#[test]
fn move_before_a_skipped_one_counts() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![create(D, ROOT), create(E, ROOT)]);
    story.write(C, None, &[a1], vec![rename(E, D, "e")]);
    let b1 = story.write(B, None, &[a1], vec![rename(D, ROOT, "1")]);
    let b2 = story.write(B, Some(b1), &[], vec![rename(D, ROOT, "2")]);
    story.write(B, Some(b2), &[], vec![rename(D, E, "3")]);
    for (seen, expected) in [(b1, true), (b2, false)] {
        let mut story = story.clone();
        story.write(X, None, &[seen], vec![delete(D, &[version(a1, 0)])]);
        for seed in 0..100 {
            let state = deliver(shuffled(entries(&story), seed));
            let notice = Notice::RenamedAndDeleted(D);
            assert_eq!(notices(&state).contains(&notice), expected, "{seed}");
        }
    }
}

#[test]
fn only_what_counts_is_reported() {
    // A skipped move does not count, and one that works after all does.
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![create(D, ROOT), create(E, D)]);
    story.write(C, None, &[a1], vec![rename(D, E, "d")]);
    story.write(X, None, &[a1], vec![delete(D, &[version(a1, 0)])]);
    assert!(!is_reported(&story, D));
    story.write(B, None, &[a1], vec![rename(E, ROOT, "e")]);
    assert!(is_reported(&story, D));

    // C had seen the rename, but its deletion closes nothing.
    let mut story = Story::default();
    let (a1, only) = new_node(&mut story, F);
    let b1 = story.write(B, None, &[a1], vec![rename(F, ROOT, "b")]);
    story.write(C, None, &[b1], vec![delete(F, &[])]);
    story.write(X, None, &[a1], vec![delete(F, &[only])]);
    assert!(is_reported(&story, F));

    // As long as there is a version, the file is not deleted.
    let mut story = Story::default();
    let (a1, only) = new_node(&mut story, F);
    story.write(B, None, &[a1], vec![rename(F, ROOT, "b")]);
    let x1 = story.write(X, None, &[a1], vec![delete(F, &[only])]);
    let c1 = story.write(C, None, &[a1], vec![put(F, &[only], 2)]);
    for entries in orders(&entries(&story)) {
        assert_eq!(notices(&deliver(entries)), []);
    }
    // The author of this deletion had not seen the rename either.
    story.write(X, Some(x1), &[c1], vec![delete(F, &[version(c1, 0)])]);
    assert!(is_reported(&story, F));
}

/// C had seen the rename. But the version that it deletes waits for a missing entry, so for now it
/// has closed nothing.
#[test]
fn deletion_counts_once_the_version_acts() {
    let mut story = Story::default();
    let (a1, only) = new_node(&mut story, F);
    let missing = story.write(A, Some(a1), &[], vec![]);
    let b1 = story.write(B, None, &[a1], vec![rename(F, ROOT, "b")]);
    let waits = story.write(X_NEW, None, &[missing], vec![put(F, &[], 2)]);
    story.write(C, None, &[b1], vec![delete(F, &[version(waits, 0)])]);
    story.write(X, None, &[a1], vec![delete(F, &[only])]);
    let late = entry(&story, missing);
    let rest: Vec<Entry> = entries(&story)
        .into_iter()
        .filter(|entry| *entry != late)
        .collect();
    for seed in 0..12 {
        let mut state = deliver(shuffled(rest.clone(), seed));
        assert_eq!(notices(&state), [Notice::RenamedAndDeleted(F)]);
        let changed = state.insert([late.clone()]);
        assert_eq!(node(&state, F).versions, []);
        assert_eq!(notices(&state), []);
        assert_eq!(changed.nodes, BTreeSet::from([F]));
    }
}

/// C had seen the rename and closed a version, but by an edit. X deletes the edited file and had
/// not seen the rename.
#[test]
fn edit_is_no_deletion() {
    let mut story = Story::default();
    let (a1, only) = new_node(&mut story, F);
    let b1 = story.write(B, None, &[a1], vec![rename(F, ROOT, "b")]);
    let c1 = story.write(C, None, &[b1], vec![put(F, &[only], 2)]);
    story.write(X, None, &[c1], vec![delete(F, &[version(c1, 0)])]);
    assert!(is_reported(&story, F));
}

/// The rename was seen, but the answer names the node anyway: the message is gone.
#[test]
fn ended_message_is_named_in_the_answer() {
    let mut story = Story::default();
    let (a1, only) = new_node(&mut story, F);
    let b1 = story.write(B, None, &[a1], vec![rename(F, ROOT, "b")]);
    story.write(C, None, &[a1], vec![delete(F, &[only])]);
    story.write(X, None, &[b1], vec![delete(F, &[only])]);
    let mut all = entries(&story);
    let last = all.pop().unwrap();
    let mut state = deliver(all);
    assert_eq!(notices(&state), [Notice::RenamedAndDeleted(F)]);
    let changed = state.insert([last]);
    assert_eq!(notices(&state), []);
    assert_eq!(changed.nodes, BTreeSet::from([F]));
}

/// `depth` folders, each in the one before it, and the last entry.
fn nested_folders(story: &mut Story, log: LogId, depth: u32) -> StepNo {
    let mut last = None;
    for start in (0..depth).step_by(1000) {
        let numbers = start + 1..=depth.min(start + 1000);
        let creates = numbers.map(|no| create(folder(no), folder(no - 1)));
        last = Some(story.write(log, last, &[], creates.collect()));
    }
    last.expect("there are folders")
}

#[test]
fn deep_tree_does_not_overflow_the_stack() {
    const DEPTH: u32 = 100_000;
    let mut story = Story::default();
    let last = nested_folders(&mut story, A, DEPTH);
    let into_itself = rename(folder(1), folder(DEPTH), "moved");
    let last = story.write(A, Some(last), &[], vec![into_itself]);
    let mut state = new_state();
    state.insert(entries(&story));
    let snapshot = state.snapshot();
    assert_eq!(snapshot.nodes.len(), DEPTH as usize);
    assert!(snapshot.nodes.values().all(|node| node.shown));
    let skipped = Notice::MoveSkipped(op_id(&story, last, 0));
    assert_eq!(snapshot.notices, BTreeSet::from([skipped]));
    assert_eq!(state.clone().state_hash(), state.state_hash());
}

/// The entries of a story, and those that come after the first `len`.
fn split(story: &Story, len: usize) -> (Vec<Entry>, Vec<Entry>) {
    let mut all = entries(story);
    let late = all.split_off(len);
    (all, late)
}

const DEPTH: u32 = 64_000;

/// One entry with a smaller `Create` for each of the folders at the bottom.
fn smaller_creates() -> (Vec<Entry>, Vec<Entry>) {
    let mut story = Story::default();
    nested_folders(&mut story, C, DEPTH);
    let before = entries(&story).len();
    let creates = (DEPTH - 998..=DEPTH).map(|no| create(folder(no), folder(no - 1)));
    story.write(A, None, &[], creates.collect());
    split(&story, before)
}

/// One entry that moves a folder with another one in it to the bottom and back.
fn moves_to_the_bottom() -> (Vec<Entry>, Vec<Entry>) {
    let mut story = Story::default();
    let last = nested_folders(&mut story, C, DEPTH);
    let last = story.write(C, Some(last), &[], vec![create(E, ROOT), create(P, E)]);
    let before = entries(&story).len();
    let moves = (0..1000).map(|no| rename(E, folder(DEPTH - no % 2), "moved"));
    story.write(C, Some(last), &[], moves.collect());
    split(&story, before)
}

/// A single move that comes before `len` others.
fn move_before_others(len: u32) -> (Vec<Entry>, Vec<Entry>) {
    let mut story = Story::default();
    let last = nested_folders(&mut story, C, DEPTH);
    let others = DEPTH + 1..DEPTH + 501;
    let creates = others.flat_map(|no| {
        let inside = create(folder(no + 500), folder(no));
        [create(folder(no), ROOT), inside]
    });
    let last = story.write(C, Some(last), &[], creates.collect());
    let mut end = last;
    for start in (0..len).step_by(1000) {
        let moves = (start..start + 1000).map(|no| {
            let node = folder(DEPTH + 1 + no % 500);
            rename(node, folder(DEPTH - no * 7919 % DEPTH), "moved")
        });
        end = story.write(C, Some(end), &[], moves.collect());
    }
    let before = entries(&story).len();
    // It has the same logical time as the first of the others, and the smaller device.
    let late = rename(folder(DEPTH + 1), folder(DEPTH + 2), "late");
    story.write(A, None, &[last], vec![late]);
    split(&story, before)
}

/// If every operation went up to the root, each of these would take far longer.
#[test]
fn deep_circles_are_found_fast() {
    for (what, (before, late)) in [
        ("smaller creates", smaller_creates()),
        ("moves to the bottom", moves_to_the_bottom()),
        ("late move", move_before_others(100_000)),
    ] {
        let insert = |state: &mut FolderState| state.insert(late.clone());
        let (state, changed) = assert_fast(what, &before, insert);
        assert_eq!(changed.applied.len(), 1);
        assert_eq!(notices(&state), []);
    }
}

// The hash of the state

#[test]
fn state_hash_covers_only_what_survives() {
    let mut story = Story::default();
    let mut ops = file(F);
    ops.extend(file(G));
    ops.extend([
        create(D, ROOT),
        create(E, D),
        Op::Pin {
            node: F,
            version: VersionId::SameEntry { op: 1 },
        },
    ]);
    let a1 = story.write(A, None, &[], ops);
    let ops = vec![
        delete(G, &[version(a1, 3)]),
        delete(D, &[version(a1, 4)]),
        create(L, P),
    ];
    let a2 = story.write(A, Some(a1), &[], ops);
    story.unreadable(A, Some(a2), Content::Damaged);
    let state = state_of(&story);
    let snapshot = state.snapshot();
    let hash = snapshot.state_hash();
    assert_eq!(state.state_hash(), hash);

    // Closed versions and stops do not outlive the log.
    let mut same = snapshot.clone();
    assert!(!same.nodes[&G].shown);
    same.nodes.retain(|_, node| node.shown);
    assert_eq!(same.nodes.len(), 3);
    same.notices.clear();
    let log = same.logs.get_mut(&A).unwrap();
    assert_eq!(log.stops.len(), 1);
    log.stops.clear();
    assert_eq!(same.state_hash(), hash);

    let change = |change: &dyn Fn(&mut Snapshot)| {
        let mut other = snapshot.clone();
        change(&mut other);
        assert_ne!(other, snapshot);
        other.state_hash()
    };
    let hashes = [
        change(&|s| s.nodes.retain(|id, _| *id != F)),
        // The deleted folder is shown because of the one inside it.
        change(&|s| s.nodes.retain(|id, _| *id != D)),
        change(&|s| s.nodes.retain(|id, _| *id != E)),
        change(&|s| s.pins.clear()),
        change(&|s| s.logs.clear()),
        change(&|s| {
            *s.logs
                .get_mut(&A)
                .unwrap()
                .tips
                .values_mut()
                .next()
                .unwrap() += 1
        }),
        change(&|s| s.nodes.get_mut(&F).unwrap().versions.clear()),
        change(&|s| s.nodes.get_mut(&F).unwrap().created = None),
        change(&|s| s.nodes.get_mut(&F).unwrap().place = None),
        change(&|s| {
            s.nodes
                .get_mut(&F)
                .unwrap()
                .place
                .as_mut()
                .unwrap()
                .1
                .push('x')
        }),
        change(&|s| {
            let version = &mut s.nodes.get_mut(&F).unwrap().versions[0];
            version.file.as_mut().unwrap().exec = true;
        }),
        change(&|s| {
            let version = &mut s.nodes.get_mut(&F).unwrap().versions[0];
            version.file.as_mut().unwrap().mtime.secs = -1;
        }),
        change(&|s| {
            let version = &mut s.nodes.get_mut(&F).unwrap().versions[0];
            version.file.as_mut().unwrap().manifest = Manifest::Inline(vec![]);
        }),
    ];
    assert!(!hashes.contains(&hash));
    assert_eq!(BTreeSet::from(hashes).len(), hashes.len());
}

// Speed

/// Two devices that take turns with small entries, and a third one that writes alone for long.
fn busy_folder(len: usize) -> Vec<Entry> {
    let mut story = Story::default();
    let mut last: [Option<StepNo>; 3] = [None; 3];
    let mut versions: Vec<(NodeId, StepNo, u16)> = Vec::new();
    for no in 0..len {
        let writer = match no / 100 % 2 {
            0 => no % 2,
            _ => 2,
        };
        let deps: Vec<StepNo> = (0..3)
            .filter(|other| *other != writer)
            .filter_map(|other| last[other])
            .collect();
        let known = versions.len();
        let (ops, version_at) = if no % 4 == 0 || known == 0 {
            let mut id = F;
            id.0[..8].copy_from_slice(&(no as u64).to_be_bytes());
            (file(id), (id, 1))
        } else {
            let (node, step, op) = versions[no * 7919 % known];
            (vec![put(node, &[version(step, op)], no as u8)], (node, 0))
        };
        let log = [A, B, X][writer];
        let step = story.write(log, last[writer], &deps, ops);
        versions.push((version_at.0, step, version_at.1));
        last[writer] = Some(step);
    }
    entries(&story)
}

/// Run it with `cargo test --release -p hikae-sim --test model -- --ignored --nocapture`.
#[test]
#[ignore = "measures time, so it needs a quiet machine"]
fn time_per_entry_hardly_grows() {
    let measure = |len: usize| {
        let entries = busy_folder(len);
        let mut state = new_state();
        let start = Instant::now();
        for entry in entries {
            state.insert([entry]);
        }
        let per_entry = start.elapsed() / len as u32;
        assert_eq!(state.missing(), []);
        println!("{len} entries: {per_entry:?} for each");
        per_entry
    };
    let few = (0..20).map(|_| measure(10_000)).min().unwrap();
    let many = (0..5).map(|_| measure(100_000)).min().unwrap();
    assert!(many < 2 * few, "{few:?}, {many:?}");
}

// Cuts

/// Everything but the messages about lost entries.
fn without_lost(mut snapshot: Snapshot) -> Snapshot {
    let is_lost = |notice: &Notice| matches!(notice, Notice::Recoverable(_));
    snapshot.notices.retain(|notice| !is_lost(notice));
    snapshot
}

#[test]
fn all_scenarios() {
    for scenario in scenarios::all() {
        let expected = scenario.expected;
        let few = scenario.inputs.len() < 7;
        let every = if few {
            orders(&scenario.inputs)
        } else {
            vec![]
        };
        let some = (0..100).map(|seed| shuffled(scenario.inputs.clone(), seed));
        for order in every.into_iter().chain(some) {
            let mut state = new_state();
            for input in order.iter().cloned() {
                give(&mut state, input);
            }
            assert_eq!(state.snapshot(), expected, "{}, {order:#?}", scenario.name);
            // With certain calls, this is only the answer for them.
            if let (Some(vouch), None) = (&scenario.vouch, &scenario.calls) {
                assert_eq!(state.to_vouch(), *vouch, "{}, {order:#?}", scenario.name);
            }
        }
    }
}

#[test]
fn all_scenarios_in_calls() {
    let all = scenarios::all();
    let names: BTreeSet<&str> = all.iter().map(|scenario| scenario.name).collect();
    let names: Vec<&str> = names.into_iter().collect();
    scenarios::check(&names, |calls| {
        let mut state = new_state();
        for call in calls {
            give_together(&mut state, call);
        }
        (state.snapshot(), state.to_vouch())
    });
}

/// X:2a and X:2b edit the file that X:1 creates. `removals` says which of X:2a and X:2b each
/// removal of X names.
fn fork_and_removals(removals: &[&[usize]]) -> (Story, [StepNo; 3], Vec<StepNo>) {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    let base = [version(x1, 1)];
    let a = story.write(X, Some(x1), &[], vec![put(F, &base, 2)]);
    let b = story.write(X, Some(x1), &[], vec![put(F, &base, 3)]);
    let ends = |named: &&[usize]| named.iter().map(|no| [a, b][*no]).collect::<Vec<_>>();
    let cuts = removals
        .iter()
        .map(|named| story.cut_device(X.0, &ends(named)));
    let cuts = cuts.collect();
    (story, [x1, a, b], cuts)
}

#[test]
fn removals_intersect_in_any_order() {
    // Which removals there are, and which versions act then.
    let cases: [(&[&[usize]], &[usize]); 7] = [
        (&[&[0]], &[1]),
        (&[&[1]], &[2]),
        (&[&[0], &[1]], &[0]),
        (&[&[0, 1]], &[1, 2]),
        (&[&[0, 1], &[0]], &[1]),
        (&[&[0, 1], &[1], &[0]], &[0]),
        (&[&[0, 1], &[]], &[]),
    ];
    for (removals, left) in cases {
        let (story, steps, _) = fork_and_removals(removals);
        let expected: BTreeSet<OpId> = left
            .iter()
            .map(|no| op_id(&story, steps[*no], u16::from(*no == 0)))
            .collect();
        for order in orders(&story.build()) {
            let mut state = new_state();
            for input in order {
                give(&mut state, input);
            }
            let found = state.node(F).map_or(vec![], |node| node.versions);
            let found: BTreeSet<OpId> = found.iter().map(|version| version.id).collect();
            assert_eq!(found, expected, "{removals:?}");
        }
    }

    // An end that has not arrived keeps nothing, not even the entries before it.
    let (story, [x1, a, b], cuts) = fork_and_removals(&[&[0]]);
    let mut state = new_state();
    for step in [x1, b, cuts[0]] {
        give(&mut state, input(&story, step));
    }
    assert_eq!(state.node(F), None);
    let view = log(&state, X);
    assert_eq!(view.end, LogEnd::Waiting);
    assert_eq!(view.missing_ends, [head(&story, a)].into());
    assert_eq!((view.tips.len(), view.stops.len()), (0, 0));
    assert_eq!(state.missing(), [head(&story, a)]);
    let changed = give(&mut state, input(&story, a));
    assert_eq!(changed.applied, [head(&story, x1), head(&story, a)]);
    assert_eq!(versions(&state, F), [op_id(&story, a, 0)]);
    assert_eq!(log(&state, X).end, LogEnd::Closed);
    assert_eq!(state.missing(), []);
}

/// B:1 waits for X:2, which is lost. It goes on once the log of X is closed.
#[test]
fn closing_drops_nothing() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let x3 = story.write(X, Some(x2), &[], file(G));
    let b1 = story.write(B, None, &[x3], file(L));
    story.lose(x2);
    let mut state = state_of(&story);
    assert_eq!(log(&state, B).tips, BTreeMap::new());
    assert_eq!(log(&state, X).stops.len(), 1);

    let end = story.cut_log(X, Some(x1));
    let changed = give(&mut state, input(&story, end));
    assert_eq!(changed.applied, [head(&story, b1)]);
    assert_eq!(changed.dropped, []);
    assert_eq!(changed.logs, [B, X].into());
    assert_eq!(changed.nodes, [L].into());
    let view = log(&state, X);
    assert_eq!(view.end, LogEnd::Closed);
    assert_eq!((view.tips.len(), view.stops.len()), (1, 0));
    // The same cut again says nothing new.
    let again = give(&mut state, input(&story, end));
    assert_eq!(again, Changed::default());

    // Even if the log ends before its first entry, all of it still counts.
    let end = story.cut_log(X, None);
    let changed = give(&mut state, input(&story, end));
    assert_eq!((changed.applied, changed.dropped), (vec![], vec![]));
    assert!(node(&state, F).shown);
}

/// The removal of X closes both logs at once. X_NEW:1 waits for the one, and A:1 for the other.
#[test]
fn removal_ends_the_waiting_in_a_chain() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let new = story.write(X_NEW, None, &[x1], file(F));
    let a1 = story.write(A, None, &[new], file(G));
    story.lose(x1);
    let mut state = state_of(&story);
    let removal = story.cut_device(X.0, &[new]);
    let changed = give(&mut state, input(&story, removal));
    assert_eq!(changed.applied, [head(&story, new), head(&story, a1)]);
}

#[test]
fn closed_log_takes_late_entries() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    story.cut_log(X, Some(x1));
    let mut state = state_of(&story);
    assert!(!state.can_continue(X));
    let x2 = story.write(X, Some(x1), &[], file(G));
    let changed = give(&mut state, input(&story, x2));
    assert_eq!(changed.applied, [head(&story, x2)]);
    assert!(node(&state, G).shown);
}

/// The removal of X takes back all that X did, and what waited for it in another log.
#[test]
fn removal_takes_everything_back() {
    let mut story = Story::default();
    let mut ops = file(F);
    ops.extend([create(D, ROOT), create(E, ROOT)]);
    let a1 = story.write(A, None, &[], ops);
    let pin = Op::Pin {
        node: F,
        version: version(a1, 1),
    };
    let a2 = story.write(A, Some(a1), &[], vec![pin]);
    let before = state_of(&story).snapshot();

    // X moves folders into each other, so that a later move of its own is skipped.
    let mut ops = vec![
        rename(D, E, "d"),
        rename(E, D, "skipped"),
        rename(F, D, "f"),
        put(F, &[version(a1, 1)], 2),
        create(P, D),
        delete(E, &[version(a1, 3)]),
        Op::Unpin {
            node: F,
            pins: vec![version(a2, 0)],
        },
    ];
    ops.extend(file(G));
    let x1 = story.write(X, None, &[a2], ops);
    let again = Op::Pin {
        node: F,
        version: version(x1, 3),
    };
    let x2 = story.write(X, Some(x1), &[], vec![delete(D, &[version(a1, 2)]), again]);
    let mut state = state_of(&story);
    let skipped = Notice::MoveSkipped(op_id(&story, x1, 1));
    assert_eq!(notices(&state), [skipped]);
    let with_x = state.snapshot();

    let removal = story.cut_device(X.0, &[]);
    let changed = give(&mut state, input(&story, removal));
    let dropped = [head(&story, x1), head(&story, x2)];
    assert_eq!(
        (&changed.applied, &changed.dropped),
        (&vec![], &dropped.to_vec())
    );
    assert_eq!(changed.logs, [X].into());
    let after = state.snapshot();
    assert_eq!(after.nodes, before.nodes);
    assert_eq!(after.pins, before.pins);
    assert_eq!(after.logs, before.logs);
    let (nodes, _) = different(&with_x, &after, &entries(&story.without(removal)));
    assert!(changed.nodes.is_superset(&nodes), "{nodes:?}, {changed:?}");
    // The names on a disk are those from before, too.
    assert_eq!(
        names_in(&state, &[ROOT]),
        names_in(&state_of(&story), &[ROOT])
    );
}

/// After Y is removed, its entry still acts, but earlier than before: it does not vouch for X any
/// more. The last removal has to find its operations where they are now.
#[test]
fn removals_one_after_another_take_everything_back() {
    let mut story = Story::default();
    let ops = [file(F), vec![create(D, ROOT), create(E, ROOT)]].concat();
    let a1 = story.write(A, None, &[], ops);
    let x1 = story.write(X, None, &[a1], vec![]);
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let ops = vec![rename(D, E, "d"), rename(F, E, "f"), create(P, ROOT)];
    let y1 = story.write(Y, None, &[a1, x2], ops);
    let before = deliver([entry(&story, a1)]).snapshot();
    let mut state = state_of(&story);

    let removal = story.cut_device(X.0, &[]);
    let changed = give(&mut state, input(&story, removal));
    assert_eq!(changed.dropped, []);
    let removal = story.cut_device(Y.0, &[y1]);
    let changed = give(&mut state, input(&story, removal));
    assert_eq!(changed.dropped, [head(&story, x1), head(&story, x2)]);
    assert_eq!(log(&state, Y).tips, [(head(&story, y1), 2)].into());
    assert_eq!(changed.logs, [X, Y].into());
    assert_eq!(place(&state, D), at(E, "d"));
    let removal = story.cut_device(Y.0, &[]);
    let changed = give(&mut state, input(&story, removal));
    assert_eq!(changed.dropped, [head(&story, y1)]);
    assert_eq!(lost(&state), heads(&story, &[y1]));
    assert_eq!(without_lost(state.snapshot()), before);
}

/// The removals make Y:1 earlier than C:2. Both still act, but now the moves of C:2 are the last
/// ones, and the `Create` in Y:1 is the first one.
#[test]
fn removal_changes_the_order_of_what_stays() {
    let mut story = Story::default();
    let ops = [file(F), vec![create(E, ROOT)]].concat();
    let a1 = story.write(A, None, &[], ops);
    let x1 = story.write(X, None, &[a1], vec![]);
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let ops = |name: &str| {
        vec![
            rename(F, ROOT, name),
            rename(E, ROOT, name),
            create(D, ROOT),
        ]
    };
    let y1 = story.write(Y, None, &[a1, x2], [ops("y"), file(G)].concat());
    let c1 = story.write(C, None, &[a1], vec![]);
    let c2 = story.write(C, Some(c1), &[], ops("c"));
    let removal = story.cut_device(Y.0, &[y1]);
    let mut state = state_of(&story);
    for id in [F, E] {
        assert_eq!(place(&state, id), at(ROOT, "y"));
    }
    assert_eq!(node(&state, D).created.unwrap().at, head(&story, c2).entry);
    let before = state.snapshot();

    let last = story.cut_device(X.0, &[]);
    let changed = give(&mut state, input(&story, last));
    for id in [F, E] {
        assert_eq!(place(&state, id), at(ROOT, "c"));
    }
    assert_eq!(node(&state, D).created.unwrap().at, head(&story, y1).entry);
    assert_eq!(node(&state, G).versions[0].order.time, 2);
    assert_eq!(changed.nodes, [F, E, D, G].into());
    assert_eq!(changed.logs, [X, Y].into());
    let after = state.snapshot();
    let entries = entries(&story.without(removal).without(last));
    let (nodes, logs) = different(&before, &after, &entries);
    assert_eq!((nodes, logs), (changed.nodes, changed.logs));

    // The same if the removals come first.
    let mut other = new_state();
    give(&mut other, input(&story, removal));
    give(&mut other, input(&story, last));
    for entry in entries {
        other.insert([entry]);
    }
    assert_eq!(after, other.snapshot());
}

/// B:1 settles X:3, which arrives last. Until then X:1 stands for it, and then B:1 is later than C:3.
/// So everything that B:1 does moves in the order, without any cut.
#[test]
fn settled_entry_that_arrives_changes_the_order() {
    let mut story = Story::default();
    let ops = |name: &str| {
        vec![
            rename(F, ROOT, name),
            rename(E, ROOT, name),
            create(D, ROOT),
        ]
    };
    let ops_before = [file(F), vec![create(E, ROOT)]].concat();
    let x1 = story.write(X, None, &[], ops_before);
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let x3 = story.write(X, Some(x2), &[], vec![]);
    let own = [ops("b"), file(G), vec![settle(x3)]].concat();
    let b1 = story.write(B, None, &[], own);
    let c1 = story.write(C, None, &[x1], vec![]);
    let c2 = story.write(C, Some(c1), &[], ops("c"));
    let mut state = new_state();
    for step in [x1, b1, c1, c2] {
        give(&mut state, input(&story, step));
    }
    let time = |state: &FolderState| node(state, G).versions[0].order.time;
    assert_eq!((time(&state), place(&state, F)), (2, at(ROOT, "c")));
    assert_eq!(state.missing(), []);

    // X:3 does not act yet, so it does not matter that it is here.
    let before = state.snapshot();
    let mut early = state.clone();
    give(&mut early, input(&story, x3));
    assert_eq!(early.snapshot().nodes, before.nodes);

    // X:2 can stand for it too.
    let changed = give(&mut state, input(&story, x2));
    assert_eq!((changed.applied.len(), time(&state)), (1, 3));
    assert_eq!(changed.logs, [X, B].into());
    let changed = give(&mut state, input(&story, x3));
    assert_eq!((changed.applied.len(), time(&state)), (1, 4));
    for id in [F, E] {
        assert_eq!(place(&state, id), at(ROOT, "b"));
    }
    assert_eq!(node(&state, D).created.unwrap().at, head(&story, c2).entry);
    assert_eq!(changed.nodes, [F, E, D, G].into());
    assert_eq!(state.snapshot(), state_of(&story).snapshot());
}

/// An entry comes after the one that it settles, also in a closed log.
#[test]
fn settle_sets_the_order() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    let x1 = story.write(X, None, &[a1], vec![]);
    let x2 = story.write(X, Some(x1), &[], vec![rename(F, ROOT, "b.txt")]);
    let ops = vec![rename(F, ROOT, "c.txt"), settle(x2)];
    let new = story.write(X_NEW, None, &[a1], ops);
    story.cut_log(X, None);
    for (lost, time) in [(None, 4), (Some(x1), 2)] {
        let mut state = new_state();
        for (step, input) in story.numbered() {
            if Some(step) != lost {
                give(&mut state, input);
            }
        }
        assert_eq!(place(&state, F), at(ROOT, "c.txt"));
        let tips = log(&state, X_NEW).tips;
        assert_eq!(tips, [(head(&story, new), time)].into());
    }
}

/// Random histories are small. Here many entries name one that never arrives, and its log has many
/// branches. Each branch goes on after one of these entries, so there are circles too.
#[test]
fn many_names_and_many_branches() {
    const NAMES: usize = 70;
    const BRANCHES: usize = 270;
    let mut story = Story::default();
    let mut lost = vec![story.write(X, None, &[], vec![])];
    for no in 0..7 {
        lost.push(story.write(X, Some(lost[no]), &[], vec![]));
    }
    let mut names = Vec::new();
    for log in [B, C] {
        let mut last = None;
        for _ in 0..NAMES {
            let ops = vec![put(F, &[], 1), settle(lost[names.len() % 7 + 1])];
            last = Some(story.write(log, last, &[], ops));
            names.extend(last);
        }
    }
    for no in 0..BRANCHES {
        let mut last = story.write(X, None, &[], vec![]);
        for _ in 0..(no + 5).saturating_sub(BRANCHES) {
            last = story.write(X, Some(last), &[], vec![]);
        }
        story.write(X, Some(last), &[names[no * 3 % names.len()]], vec![]);
    }
    let entries = entries(&story).split_off(lost.len());

    let mut state = new_state();
    state.insert(entries.clone());
    let times = logical_times(&acting(&state, &entries), &entries);
    assert_eq!(times.len(), entries.len());
    let versions = node(&state, F).versions;
    assert_eq!(versions.len(), 2 * NAMES);
    for order in versions.iter().map(|version| version.order) {
        assert_eq!(order.time, times[&order.entry], "{order:?}");
    }
    let tips = log(&state, X).tips;
    assert_eq!(tips.len(), BRANCHES);
    for (tip, time) in tips {
        assert_eq!(time, times[&tip.hash], "{tip:?}");
    }
    let mut other = new_state();
    other.insert(entries.into_iter().rev());
    assert_eq!(other.snapshot(), state.snapshot());
}

/// All three parts of the name have to fit. Otherwise the entries before the number stand for it.
#[test]
fn settle_with_a_wrong_number_names_another_entry() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let b1 = story.write(B, None, &[], vec![settle(x2)]);
    let time = |seq| {
        let mut entries = entries(&story);
        let Content::Opened(body) = &mut entries[2].content else {
            unreachable!()
        };
        let Op::Settle { entry: last } = &mut body.ops[0] else {
            unreachable!()
        };
        last.entry.seq = seq;
        log(&deliver(entries), B).tips[&head(&story, b1)]
    };
    assert_eq!([1, 2, 3, u64::MAX].map(time), [1, 3, 3, 3]);
}

/// The rename and the deletion of a file, and the rename of a folder, all count for the message.
/// A removal takes them away one after another.
#[test]
fn removed_renames_and_deletions_are_not_reported() {
    for (id, removed, is_reported) in [
        (F, None, true),
        (F, Some(X), false),
        (F, Some(C), false),
        (D, None, true),
        (D, Some(X), false),
        (D, Some(C), false),
    ] {
        let mut story = Story::default();
        let ops = if id == F {
            file(F)
        } else {
            vec![create(D, ROOT)]
        };
        let is_file = u16::from(id == F);
        let a1 = story.write(A, None, &[], ops);
        story.write(X, None, &[a1], vec![rename(id, ROOT, "x")]);
        story.write(C, None, &[a1], vec![delete(id, &[version(a1, is_file)])]);
        if let Some(log) = removed {
            story.cut_device(log.0, &[]);
        }
        let mut state = state_of(&story);
        let expected = Notice::RenamedAndDeleted(id);
        let found = notices(&state).contains(&expected);
        assert_eq!(found, is_reported, "{id:?}, {removed:?}");
        assert_eq!(
            node(&state, id).versions.len(),
            usize::from(removed == Some(C))
        );

        // What the deletion was compared with is not kept.
        if removed == Some(C) {
            let b1 = story.write(B, None, &[a1], vec![delete(id, &[version(a1, is_file)])]);
            let changed = give(&mut state, input(&story, b1));
            assert_eq!(changed.nodes, [id].into());
            assert!(notices(&state).contains(&expected));
        }
    }
}

/// What one random cut does: its kind, a log, and entries of it.
type CutChoice = (u8, usize, Vec<usize>);

fn cut_choices() -> impl Strategy<Value = Vec<CutChoice>> {
    let ends = prop::collection::vec(0..usize::MAX, 0..5);
    prop::collection::vec((0..16u8, 0..usize::MAX, ends), 1..5)
}

/// A random history with closed logs and removed devices, and its entries. Some ends are lost.
fn story_with_cuts(choices: &[Choice], cuts: &[CutChoice]) -> (Story, Vec<Entry>) {
    let mut story = random_story(choices);
    let entries = story.numbered().into_iter();
    let entries = entries.filter_map(|(step, input)| match input {
        Input::Entry(entry) => Some((step, entry.at.log())),
        Input::Cut(_) => None,
    });
    let entries: Vec<(StepNo, LogId)> = entries.collect();
    for (kind, log, ends) in cuts {
        let log = [A, B, X, X_NEW][log % 4];
        let is_device = *kind >= 8;
        let is_own = |(_, other): &&(StepNo, LogId)| match is_device {
            true => other.0 == log.0,
            false => *other == log,
        };
        let own: Vec<StepNo> = entries
            .iter()
            .filter(is_own)
            .map(|(step, _)| *step)
            .collect();
        let late = &own[own.len() / 2..];
        let from = |end: &usize| if end.is_multiple_of(4) { &own } else { late };
        let ends = ends.iter().filter_map(|end| pick(from(end), end / 4));
        let ends: Vec<StepNo> = ends.collect::<BTreeSet<_>>().into_iter().collect();
        let cut = if is_device {
            story.cut_device(log.0, &ends)
        } else {
            story.cut_log(log, ends.first().copied())
        };
        match (kind % 8, ends.first()) {
            (0, Some(end)) => story.lose(*end),
            (1, Some(end)) => story.misnumber(cut, *end, 1),
            _ => {}
        }
    }
    let inputs = story.build().into_iter();
    let entries = inputs.filter_map(|input| match input {
        Input::Entry(entry) => Some(entry),
        Input::Cut(_) => None,
    });
    let entries = entries.collect();
    (story, entries)
}

/// Half of the time, the cuts come after all entries. Otherwise they end only a few of them.
fn random_order(story: &Story, seed: u64) -> Vec<Input> {
    let mut inputs = shuffled(story.build(), seed);
    if seed.is_multiple_of(2) {
        inputs.sort_by_key(|input| matches!(input, Input::Cut(_)));
    }
    inputs
}

/// Some entries come once or twice more, each time at another place before the last one, and cannot be
/// read then.
fn with_unreadable(inputs: Vec<Input>, seed: u64) -> Vec<Input> {
    let contents = [Content::Locked, Content::NewerFormat, Content::Damaged];
    let mut random = seed;
    let mut below = |end: usize| {
        // Good enough to choose from a few.
        random = random.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        (random >> 33) as usize % end
    };
    let mut all: Vec<Input> = Vec::new();
    for input in inputs {
        if let Input::Entry(entry) = &input {
            for _ in 0..below(4).saturating_sub(1) {
                let content = contents[below(3)].clone();
                let unreadable = Entry {
                    content,
                    ..entry.clone()
                };
                all.insert(below(all.len() + 1), Input::Entry(unreadable));
            }
        }
        all.push(input);
    }
    all
}

/// The entries that somebody vouches for, as [`FolderState::to_vouch`] explains it.
fn vouched(
    state: &FolderState,
    entries: &[Entry],
    removed: &BTreeSet<DeviceId>,
) -> BTreeSet<LogHead> {
    let entries = entries.iter().map(|entry| (entry.hash, entry));
    let entries: BTreeMap<Hash32, &Entry> = entries.collect();
    // An entry in a wrong place does not belong to a branch, and the ones after it wait forever.
    let branch = |last: &LogHead| {
        let last = entries
            .get(&last.hash)
            .filter(|entry| entry.head() == *last);
        let branch = std::iter::successors(last, |entry| entries.get(&entry.prev_hash));
        let branch = branch.take_while(|entry| !state.rejected().contains_key(&entry.head()));
        branch.copied().collect::<Vec<&Entry>>()
    };
    let can_vouch = |entry: &Entry| {
        let branch = branch(&entry.head());
        let mut all = branch.iter();
        !removed.contains(&entry.at.device)
            && branch.last().is_some_and(|first| first.at.seq == 1)
            && all.all(|entry| matches!(entry.content, Content::Opened(_)))
    };
    let vouching = entries.values().filter(|entry| can_vouch(entry));
    let names = vouching.flat_map(|entry| match &entry.content {
        Content::Opened(body) => &body.deps[..],
        _ => &[],
    });
    names.flat_map(branch).map(Entry::head).collect()
}

/// Everything that a device can be asked. What it has to vouch for depends on the order in which it
/// got the entries, and so do their names in `deps_for`.
fn answers(state: &FolderState, entries: &[Entry]) -> impl PartialEq + std::fmt::Debug + use<> {
    let logs = [A, B, C, X, X_NEW];
    let covered = entries.iter().map(|entry| state.covered(entry.hash));
    let vouch = state.to_vouch();
    let deps_for = |log| {
        let mut deps = state.deps_for(log);
        deps.retain(|name| !vouch.contains(name));
        deps
    };
    (
        (state.snapshot(), state.state_hash(), state.missing()),
        state.rejected().clone(),
        logs.map(|log| (deps_for(log), state.can_continue(log))),
        covered.collect::<Vec<_>>(),
    )
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    #[test]
    fn cut_before_and_after_gives_one_hash(
        choices in choices(30),
        cuts in cut_choices(),
        seed: u64,
    ) {
        let (story, entries) = story_with_cuts(&choices, &cuts);
        let expected = answers(&state_of(&story), &entries);
        for order in 0..20 {
            let mut inputs = story.build();
            // Some entries come first without the secret, or damaged on the way.
            for (no, entry) in entries.iter().enumerate() {
                let content = [Content::Locked, Content::NewerFormat, Content::Damaged];
                if let Some(content) = content.get((seed as usize ^ no ^ order) % 8)
                    && matches!(entry.content, Content::Opened(_))
                {
                    let entry = Entry { content: content.clone(), ..entry.clone() };
                    inputs.push(Input::Entry(entry));
                }
            }
            let mut state = new_state();
            for input in shuffled(inputs, seed.wrapping_add(order as u64)) {
                give(&mut state, input);
            }
            prop_assert_eq!(&answers(&state, &entries), &expected);
        }
    }

    /// The program starts again and again, and each time the entries arrive in another order. What it
    /// has applied stays known.
    #[test]
    fn applied_entries_are_never_forgotten(
        choices in choices(30),
        cuts in cut_choices(),
        seed: u64,
    ) {
        let (story, entries) = story_with_cuts(&choices, &cuts);
        let removed = story.removed();
        let before: BTreeMap<LogHead, Hash32> =
            entries.iter().map(|entry| (entry.head(), entry.prev_hash)).collect();
        let mut ever: BTreeSet<LogHead> = BTreeSet::new();
        let mut applied = BTreeSet::new();
        for start in 0..4 {
            let mut state = FolderState::new(B.0, applied, []);
            let inputs = random_order(&story, seed.wrapping_add(start));
            // The first time, only some of them arrive.
            let len = if start == 0 { inputs.len() / 2 } else { inputs.len() };
            for input in inputs.into_iter().take(len) {
                ever.extend(give(&mut state, input).applied);
            }
            let followed: BTreeSet<Hash32> = ever.iter().map(|head| before[head]).collect();
            let ends = ever.iter().filter(|head| !followed.contains(&head.hash));
            let ends: BTreeSet<LogHead> = ends.copied().collect();
            prop_assert_eq!(state.applied(), &ends);
            if start > 0 && !removed.contains(&B.0) {
                let acting = acting(&state, &entries);
                let mut vouch = &ends - &vouched(&state, &entries, &removed);
                vouch.retain(|end| removed.contains(&end.entry.device) && !acting.contains(end));
                prop_assert_eq!(state.to_vouch(), vouch);
            }
            applied = ends;
        }
    }

    /// The program starts again at any time, and gets the entries in another order. For the user and for
    /// other devices, nothing has happened.
    #[test]
    fn restart_changes_nothing(
        choices in choices(30),
        cuts in cut_choices(),
        seed: u64,
        size in 1..12usize,
    ) {
        let (story, _) = story_with_cuts(&choices, &cuts);
        let inputs = with_unreadable(random_order(&story, seed), seed);
        for own in [A.0, B.0, X.0] {
            let mut state = FolderState::new(own, BTreeSet::new(), []);
            for no in 0..inputs.len() {
                give(&mut state, inputs[no].clone());
                if !(no as u64 ^ seed).is_multiple_of(4) {
                    continue;
                }
                let (mut cuts, mut entries) = (vec![], vec![]);
                for input in shuffled(inputs[..=no].to_vec(), seed ^ no as u64) {
                    match input {
                        Input::Cut(cut) => cuts.push(cut),
                        Input::Entry(entry) => entries.push(entry),
                    }
                }
                let mut again = FolderState::new(own, state.applied().clone(), cuts);
                for part in entries.chunks(size) {
                    again.insert(part.to_vec());
                }
                prop_assert_eq!(again.to_vouch(), state.to_vouch());
                prop_assert_eq!(again.applied(), state.applied());
                prop_assert_eq!(again.snapshot(), state.snapshot());
                state = again;
            }
        }
    }

    /// Every answer says what changed, and only a cut ends what an entry did.
    #[test]
    fn insert_cancels_nothing_after_a_cut(
        choices in choices(30),
        cuts in cut_choices(),
        seed: u64,
    ) {
        let (story, entries) = story_with_cuts(&choices, &cuts);
        let mut state = new_state();
        let mut applied = BTreeSet::new();
        let mut before = Snapshot::default();
        for input in random_order(&story, seed) {
            let changed = give(&mut state, input.clone());
            for head in &changed.dropped {
                prop_assert!(applied.remove(head), "dropped, but did not act");
            }
            for head in &changed.applied {
                prop_assert!(applied.insert(*head), "applied twice");
            }
            prop_assert_eq!(&acting(&state, &entries), &applied);
            check_order(&changed, &state, &entries);
            if matches!(input, Input::Entry(_)) {
                prop_assert_eq!(&changed.dropped, &[]);
            }
            check_places_and_times(&state, &entries);
            let after = state.snapshot();
            let (nodes, logs) = different(&before, &after, &entries);
            prop_assert!(changed.nodes.is_superset(&nodes), "{:?}, {:?}", nodes, changed);
            prop_assert!(changed.logs.is_superset(&logs), "{:?}, {:?}", logs, changed);
            before = after;
            prop_assert_eq!(give(&mut state, input), Changed::default());
        }
    }

    /// There is no state between the cuts of one call. So nothing acts only for a moment, and nobody
    /// has to vouch for it later.
    #[cfg(feature = "reference")]
    #[test]
    fn cuts_of_one_call_are_like_in_the_reference(
        choices in choices(30),
        cuts in cut_choices(),
        place in 0..40usize,
        seed: u64,
    ) {
        use hikae_sim::reference;

        let (story, entries) = story_with_cuts(&choices, &cuts);
        let inputs = with_unreadable(random_order(&story, seed), seed).into_iter();
        let (cuts, others): (Vec<Input>, Vec<Input>) =
            inputs.partition(|input| matches!(input, Input::Cut(_)));
        let (early, late) = others.split_at(place.min(others.len()));
        for own in [A.0, B.0, X.0] {
            let mut state = FolderState::new(own, BTreeSet::new(), []);
            let mut before = Snapshot::default();
            let (mut arrived, mut now, mut ever) = (vec![], BTreeSet::new(), BTreeSet::new());
            for call in [early, &cuts, late] {
                let changed = give_together(&mut state, call);
                // The cuts first, because then no entry stops to act when others come.
                arrived.extend_from_slice(call);
                arrived.sort_by_key(|input| matches!(input, Input::Entry(_)));
                for head in &changed.dropped {
                    prop_assert!(now.remove(head), "dropped, but did not act");
                }
                for head in &changed.applied {
                    prop_assert!(now.insert(*head), "applied twice");
                }
                prop_assert_eq!(&acting(&state, &entries), &now);
                ever.extend(now.iter().copied());
                check_order(&changed, &state, &entries);
                let after = reference::run(&arrived);
                prop_assert_eq!(&state.snapshot(), &after);
                let (nodes, logs) = different(&before, &after, &entries);
                prop_assert!(changed.nodes.is_superset(&nodes), "{:?}, {:?}", nodes, changed);
                prop_assert!(changed.logs.is_superset(&logs), "{:?}, {:?}", logs, changed);
                let vouch = reference::to_vouch_after(&ever, &arrived, own);
                prop_assert_eq!(state.to_vouch(), vouch);
                prop_assert_eq!(give_together(&mut state, call), Changed::default());
                before = after;
            }
        }
    }

    /// After every step. What has to be vouched for also depends on the order. Some entries come first
    /// without the secret, or damaged on the way.
    #[cfg(feature = "reference")]
    #[test]
    fn random_cuts_are_like_in_the_reference(
        choices in choices(30),
        cuts in cut_choices(),
        seed: u64,
    ) {
        use hikae_sim::reference;

        let (story, entries) = story_with_cuts(&choices, &cuts);
        let inputs = with_unreadable(random_order(&story, seed), seed);
        let devices = [A.0, B.0, X.0];
        let mut states = devices.map(|own| FolderState::new(own, BTreeSet::new(), []));
        let mut before = Snapshot::default();
        for (no, input) in inputs.iter().enumerate() {
            let inputs = &inputs[..=no];
            let after = reference::run(inputs);
            let (nodes, logs) = different(&before, &after, &entries);
            for (own, state) in devices.into_iter().zip(&mut states) {
                let changed = give(state, input.clone());
                prop_assert_eq!(&state.snapshot(), &after);
                prop_assert!(changed.nodes.is_superset(&nodes), "{:?}, {:?}", nodes, changed);
                prop_assert!(changed.logs.is_superset(&logs), "{:?}, {:?}", logs, changed);
                prop_assert_eq!(state.to_vouch(), reference::to_vouch(inputs, own));
            }
            before = after;
        }
    }

    /// The program starts again, and some entries are lost everywhere. Whatever the device has applied
    /// before, it vouches for the same entries as the reference, and it comes to an end.
    #[cfg(feature = "reference")]
    #[test]
    fn random_vouching_is_like_in_the_reference(
        choices in choices(30),
        cuts in cut_choices(),
        lost in prop::collection::vec(0..usize::MAX, 0..5),
        seed: u64,
    ) {
        use hikae_sim::reference;

        let (story, entries) = story_with_cuts(&choices, &cuts);
        let before = random_order(&story, seed);
        let hashes: Vec<Hash32> = entries.iter().map(|entry| entry.hash).collect();
        let lost = lost.into_iter().filter_map(|number| pick(&hashes, number));
        let lost: BTreeSet<Hash32> = lost.collect();
        let mut after = with_unreadable(random_order(&story, seed.rotate_left(32)), seed);
        after.retain(|input| match input {
            Input::Entry(entry) => !lost.contains(&entry.hash),
            Input::Cut(_) => true,
        });
        for own in [A.0, B.0, X.0] {
            let mut state = FolderState::new(own, BTreeSet::new(), []);
            let mut ever = BTreeSet::new();
            for input in &before {
                ever.extend(give(&mut state, input.clone()).applied);
            }
            // The caller keeps only the ends of the branches.
            for applied in [state.applied().clone(), ever] {
                let mut state = FolderState::new(own, applied.clone(), []);
                for (no, input) in after.iter().enumerate() {
                    give(&mut state, input.clone());
                    let vouch = reference::to_vouch_after(&applied, &after[..=no], own);
                    prop_assert_eq!(state.to_vouch(), vouch, "{}", no);
                }
                let left = state.to_vouch();
                let new = (own, 9);
                let named = state.deps_for(new);
                prop_assert!(left.iter().all(|name| named.contains(name)));
                prop_assert_eq!(vouch(&mut state, new), u8::from(!left.is_empty()));
            }
        }
    }

    /// The program starts again, and some entries are lost here. Those that the device has applied
    /// before are asked for, and their logs cannot go on. Nothing else changes. If another device
    /// answers, all of them are here in the end.
    #[test]
    fn random_lost_entries_are_asked_for(
        choices in choices(30),
        cuts in cut_choices(),
        lost in prop::collection::vec(0..usize::MAX, 0..8),
        seed: u64,
    ) {
        let (story, entries) = story_with_cuts(&choices, &cuts);
        let hashes: Vec<Hash32> = entries.iter().map(|entry| entry.hash).collect();
        let lost = lost.into_iter().filter_map(|number| pick(&hashes, number));
        let lost: BTreeSet<Hash32> = lost.collect();
        let mut after = with_unreadable(random_order(&story, seed.rotate_left(32)), seed);
        after.retain(|input| match input {
            Input::Entry(entry) => !lost.contains(&entry.hash),
            Input::Cut(_) => true,
        });
        let mut state = new_state();
        let mut ever = BTreeSet::new();
        for input in random_order(&story, seed) {
            ever.extend(give(&mut state, input).applied);
        }
        for applied in [state.applied().clone(), ever] {
            let mut state = FolderState::new(C.0, applied.clone(), []);
            let mut other = new_state();
            let mut here = BTreeMap::new();
            for input in &after {
                give(&mut state, input.clone());
                give(&mut other, input.clone());
                if let Input::Entry(entry) = input {
                    here.insert(entry.hash, entry.clone());
                }
                let mut missing: BTreeSet<LogHead> = other.missing().into_iter().collect();
                missing.extend(applied.iter().filter_map(|name| first_lost(*name, &here)));
                prop_assert_eq!(state.missing(), Vec::from_iter(missing));
                for log in [A, B, X, X_NEW] {
                    let own = applied.iter().filter(|name| name.entry.log() == log);
                    let is_complete = own.copied().all(|name| first_lost(name, &here).is_none());
                    let can_continue = other.can_continue(log) && is_complete;
                    prop_assert_eq!(state.can_continue(log), can_continue);
                }
                prop_assert_eq!(state.snapshot(), other.snapshot());
            }
            loop {
                let asked = state.missing();
                let found = entries.iter().filter(|entry| asked.contains(&entry.head()));
                let found: Vec<Entry> = found.cloned().collect();
                if found.is_empty() {
                    break;
                }
                here.extend(found.iter().map(|entry| (entry.hash, entry.clone())));
                state.insert(found);
            }
            let is_here = |name: &LogHead| first_lost(*name, &here).is_none();
            prop_assert!(applied.iter().all(is_here));
        }
    }
}

/// The last entry that is not here, of this one and those before it.
fn first_lost(mut name: LogHead, here: &BTreeMap<Hash32, Entry>) -> Option<LogHead> {
    while let Some(entry) = here.get(&name.hash) {
        if entry.at.seq == 1 {
            return None;
        }
        name = LogHead {
            entry: EntryRef {
                seq: entry.at.seq - 1,
                ..entry.at
            },
            hash: entry.prev_hash,
        };
    }
    Some(name)
}

// Lost entries

/// The last entry of every chain that the user is told about.
fn lost(state: &FolderState) -> BTreeSet<LogHead> {
    let notices = state.snapshot().notices.into_iter();
    let ends = notices.filter_map(|notice| match notice {
        Notice::Recoverable(end) => Some(end),
        _ => None,
    });
    ends.collect()
}

fn heads(story: &Story, steps: &[StepNo]) -> BTreeSet<LogHead> {
    steps.iter().map(|step| head(story, *step)).collect()
}

/// X:1 to X:6. X was removed at X:1, so all others are lost. X:3 has no operations on files.
fn lost_chain() -> (Story, [StepNo; 6]) {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    let x2 = story.write(X, Some(x1), &[], vec![put(F, &[version(x1, 1)], 2)]);
    let x3 = story.write(X, Some(x2), &[], vec![settle(x1)]);
    let x4 = story.write(X, Some(x3), &[], vec![create(D, ROOT)]);
    let x5 = story.write(X, Some(x4), &[], vec![rename(F, D, "f")]);
    let x6 = story.write(X, Some(x5), &[], vec![delete(F, &[version(x2, 0)])]);
    story.cut_device(X.0, &[x1]);
    (story, [x1, x2, x3, x4, x5, x6])
}

#[test]
#[ignore = "a Settle names one entry, so there is nothing to count"]
fn settle_counts_back_on_the_branch() {
    let (story, [.., x2, x3, x4, x5, x6]) = lost_chain();
    // What B settles, and the ends of the chains that are left.
    let cases = [
        (vec![], vec![x6]),
        (vec![(x6, 0)], vec![x6]),
        (vec![(x6, 1)], vec![x5]),
        (vec![(x5, 5)], vec![x6]),
        (vec![(x6, 2)], vec![x4]),
        // X:3 is not reported, but it is counted.
        (vec![(x6, 3)], vec![x2]),
        (vec![(x6, 4)], vec![x2]),
        (vec![(x6, 5)], vec![]),
        (vec![(x6, u32::MAX)], vec![]),
        (vec![(x6, 1), (x5, 1), (x4, 1)], vec![x2]),
        (vec![(x6, 1), (x6, 3), (x5, 1)], vec![x2]),
        (vec![(x6, 3), (x6, 1)], vec![x2]),
        (vec![(x6, 1), (x3, 2)], vec![x5]),
    ];
    for (settled, expected) in cases {
        let mut story = story.clone();
        let mut last = None;
        for (step, count) in &settled {
            last = Some(story.write(B, last, &[], vec![settle_row(*step, *count)]));
        }
        for seed in 0..20 {
            let mut state = new_state();
            for input in shuffled(story.build(), seed) {
                give(&mut state, input);
            }
            assert_eq!(lost(&state), heads(&story, &expected), "{settled:?}");
        }
        // The same names in one entry.
        let ops = settled
            .iter()
            .map(|(step, count)| settle_row(*step, *count));
        let (mut story, _) = lost_chain();
        story.write(B, None, &[], ops.collect());
        assert_eq!(lost(&state_of(&story)), heads(&story, &expected));
    }
}

/// Entries can be read too late, not at all, or only the ones after them are here.
#[test]
#[ignore = "a Settle names one entry, so there is nothing to count"]
fn settle_counts_what_is_here() {
    let (mut story, [x1, x2, _, x4, x5, x6]) = lost_chain();
    let b1 = story.write(B, None, &[], vec![settle_row(x6, 3)]);
    let mut state = new_state();
    let mut give_and_look = |step: StepNo, expected: &[StepNo]| {
        let before = lost(&state);
        let changed = give(&mut state, input(&story, step));
        assert_eq!(lost(&state), heads(&story, expected), "{step:?}");
        assert!(before == lost(&state) || changed.logs.contains(&X));
    };
    let removal = StepNo(6);
    give_and_look(removal, &[]);
    give_and_look(x5, &[x5]);
    give_and_look(b1, &[x5]);
    give_and_look(x2, &[x2, x5]);
    // Now B:1 has found its entries.
    give_and_look(x6, &[x2]);
    give_and_look(x1, &[x2]);
    give_and_look(StepNo(2), &[x2]);
    give_and_look(x4, &[x2]);

    // A damaged entry is counted too.
    for content in [Content::Damaged, Content::Locked, Content::NewerFormat] {
        let mut state = new_state();
        for (step, mut input) in story.numbered() {
            if step == x5
                && let Input::Entry(entry) = &mut input
            {
                entry.content = content.clone();
            }
            give(&mut state, input);
        }
        assert_eq!(lost(&state), heads(&story, &[x2]), "{content:?}");
    }
}

/// The log, the number and the hash of a name have to belong together. Otherwise the answer is about
/// an entry that is not here, and the message stays.
#[test]
fn answer_with_a_wrong_name_ends_no_message() {
    let (mut story, [.., x5, x6]) = lost_chain();
    let b1 = story.write(B, None, &[], vec![settle(x6)]);
    let state_after = |inputs: &[Input]| {
        let mut state = new_state();
        for input in inputs {
            give(&mut state, input.clone());
        }
        state
    };
    let lost_with = |change: &dyn Fn(&mut LogHead)| {
        let mut entry = entry(&story, b1);
        let Content::Opened(body) = &mut entry.content else {
            unreachable!()
        };
        let Op::Settle { entry: name } = &mut body.ops[0] else {
            unreachable!()
        };
        change(name);
        let others = story.without(b1).build().into_iter();
        let mut inputs: Vec<Input> = others.chain([Input::Entry(entry)]).collect();
        let last = lost(&state_after(&inputs));
        inputs.rotate_right(1);
        assert_eq!(lost(&state_after(&inputs)), last, "the answer comes first");
        last
    };
    assert_eq!(lost_with(&|_| {}), heads(&story, &[x5]));
    let stays = heads(&story, &[x6]);
    assert_eq!(lost_with(&|name| name.entry.seq = 5), stays);
    assert_eq!(lost_with(&|name| name.entry.incarnation = 2), stays);
    assert_eq!(lost_with(&|name| name.entry.device = Y.0), stays);
    assert_eq!(lost_with(&|name| name.hash = Hash32([9; 32])), stays);
}

/// The entry before X:2 is missing. When X:2 can be read better than before, the message can begin, end
/// or name another entry, and the log has to be named.
#[test]
fn better_contents_of_a_waiting_entry_change_the_message() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let x2 = story.write(X, Some(x1), &[], file(F));
    let x3 = story.write(X, Some(x2), &[], vec![]);
    let x4 = story.write(X, Some(x3), &[], file(G));
    let removal = story.cut_device(X.0, &[]);
    let unreadable = [Content::Locked, Content::NewerFormat, Content::Damaged];
    for first in &unreadable {
        // X:2 comes in one form after the other, and then so does X:4.
        let forms = |step: StepNo| {
            let forms = [first.clone(), Content::Damaged, entry(&story, step).content];
            forms.map(|content| {
                let entry = entry(&story, step);
                Entry { content, ..entry }
            })
        };
        let mut state = new_state();
        give(&mut state, input(&story, removal));
        give(&mut state, input(&story, x3));
        for (step, expected) in [(x2, x2), (x4, x4)] {
            for entry in forms(step) {
                let is_readable = matches!(entry.content, Content::Opened(_));
                let before = lost(&state);
                let changed = state.insert([entry]);
                let after = lost(&state);
                assert!(before == after || changed.logs.contains(&X), "{changed:?}");
                assert_eq!(before != after, is_readable);
                assert!(!is_readable || after == heads(&story, &[expected]));
            }
        }
    }
}

/// A `Settle` ends the message only as long as its entry acts and its device is not removed.
#[test]
fn settle_of_a_removed_device_ends_nothing() {
    let (mut story, [_, x2, _, x4, x5, x6]) = lost_chain();
    let y1 = story.write(Y, None, &[], vec![]);
    let ops = [x6, x5, x4, x2].map(settle).to_vec();
    let b1 = story.write(B, None, &[y1], ops);
    let removal = story.cut_device(B.0, &[b1]);
    let mut state = new_state();
    let not_yet = [y1, b1, removal];
    for step in story.numbers() {
        if !not_yet.contains(&step) {
            give(&mut state, input(&story, step));
        }
    }
    let reported = heads(&story, &[x6]);
    for (step, expected) in [
        (b1, &reported),
        (y1, &BTreeSet::new()),
        (removal, &reported),
    ] {
        let before = lost(&state);
        let changed = give(&mut state, input(&story, step));
        assert_eq!(lost(&state), *expected, "{step:?}");
        assert!(before == lost(&state) || changed.logs.contains(&X));
    }
    assert_eq!(state.log(B).unwrap().tips.len(), 1);
}

/// The log of X is closed, but X is not removed. When B is removed, the message about X:2 comes back,
/// whether B:1 still acts or not.
#[test]
fn message_comes_back_in_a_closed_log() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let x2 = story.write(X, Some(x1), &[], file(F));
    let closing = story.cut_log(X, None);
    let b1 = story.write(B, None, &[], vec![settle(x2)]);
    let removals = [&[][..], &[b1]].map(|ends| story.cut_device(B.0, ends));
    for removal in removals {
        let mut state = new_state();
        for step in [x2, closing, b1] {
            give(&mut state, input(&story, step));
        }
        assert_eq!(lost(&state), BTreeSet::new());
        let changed = give(&mut state, input(&story, removal));
        assert_eq!(lost(&state), heads(&story, &[x2]));
        assert!(changed.logs.contains(&X), "{changed:?}");
        assert_eq!(changed.dropped.is_empty(), removal == removals[1]);
    }
}

/// B:1 stops to act, although B is not removed: it needs C:1, and that one needs Y:1. C is removed, so
/// it vouches for nothing. The ends of both logs are missing, so the others wait for them.
#[test]
fn message_comes_back_if_the_answer_waits_again() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let x2 = story.write(X, Some(x1), &[], file(F));
    let closing = story.cut_log(X, None);
    let y1 = story.write(Y, None, &[], vec![]);
    let y2 = story.write(Y, Some(y1), &[], vec![]);
    let c1 = story.write(C, None, &[y1], vec![]);
    let c2 = story.write(C, Some(c1), &[], vec![]);
    let b1 = story.write(B, None, &[c1], vec![settle(x2)]);
    let removals = [story.cut_device(C.0, &[c2]), story.cut_device(Y.0, &[y2])];
    let mut state = new_state();
    for step in [x2, closing, y1, c1, b1, removals[0]] {
        give(&mut state, input(&story, step));
    }
    assert_eq!(lost(&state), BTreeSet::new());
    let changed = give(&mut state, input(&story, removals[1]));
    assert!(changed.dropped.contains(&head(&story, b1)));
    assert_eq!(lost(&state), heads(&story, &[x2]));
    assert!(changed.logs.contains(&X), "{changed:?}");
}

/// There is one message for each branch, and one for each part between missing entries. An entry that
/// cannot be read does not divide a chain.
#[test]
fn chains_of_lost_entries() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    let x2 = story.write(X, Some(x1), &[], file(G));
    let a3 = story.write(X, Some(x2), &[], vec![rename(G, ROOT, "a")]);
    let a4 = story.unreadable(X, Some(a3), Content::Damaged);
    let a5 = story.write(X, Some(a4), &[], vec![rename(G, ROOT, "a")]);
    let b3 = story.write(X, Some(x2), &[], vec![rename(G, ROOT, "b")]);
    let b4 = story.write(X, Some(b3), &[], vec![]);
    let b5 = story.write(X, Some(b4), &[], vec![rename(G, ROOT, "b")]);
    // Nothing on files comes after it.
    story.write(X, Some(x2), &[], vec![]);
    let removal = story.cut_device(X.0, &[x1]);
    assert_eq!(lost(&state_of(&story)), heads(&story, &[a5, b5]));

    let mut missing = story.clone();
    missing.lose(b4);
    assert_eq!(lost(&state_of(&missing)), heads(&story, &[a5, b3, b5]));
    let mut missing = story.clone();
    for step in [a3, a5, b3, b4, b5] {
        missing.lose(step);
    }
    assert_eq!(lost(&state_of(&missing)), heads(&story, &[x2]));
    missing.lose(x2);
    assert_eq!(lost(&state_of(&missing)), BTreeSet::new());

    // Without the removal, everything that does not follow A:4 acts, and A:4 is a stop.
    let mut open = story.without(removal);
    assert_eq!(lost(&state_of(&open)), BTreeSet::new());
    open.cut_log(X, Some(a3));
    let state = state_of(&open);
    assert_eq!(lost(&state), heads(&story, &[a5]));
    // If the end of the cut has not arrived, the log is not closed yet.
    open.lose(a3);
    assert_eq!(lost(&state_of(&open)), BTreeSet::new());
    let mut state = state_of(&open);
    let changed = give(&mut state, input(&open, a3));
    assert_eq!(lost(&state), heads(&story, &[a5]));
    assert!(changed.logs.contains(&X));
}

/// What waits can still act, so it is not lost. What comes after a lost entry is lost with it.
#[test]
fn waiting_is_not_lost() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let x1 = story.write(X, None, &[a1], file(F));
    let x2 = story.unreadable(X, Some(x1), Content::Locked);
    let x3 = story.write(X, Some(x2), &[], file(G));
    story.cut_log(X, Some(x1));
    story.lose(a1);
    assert_eq!(lost(&state_of(&story)), BTreeSet::new());
    // The same log, but X is removed at X:1.
    let removal = story.cut_device(X.0, &[x1]);
    assert_eq!(lost(&state_of(&story)), heads(&story, &[x3]));
    let story = story.without(removal);
    let mut missing = story.clone();
    missing.lose(x2);
    assert_eq!(lost(&state_of(&missing)), heads(&story, &[x3]));
}

/// The end of a chain can come from a thief, so only a `Settle` ends the message.
#[test]
fn nothing_else_ends_the_message() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    let base = [version(a1, 1)];
    let x1 = story.write(X, None, &[a1], vec![put(F, &base, 2)]);
    let same = [version(x1, 0)];
    // Later in the same chain.
    let ends = [
        vec![put(F, &same, 3)],
        vec![delete(F, &same)],
        vec![create(D, ROOT)],
        vec![Op::Pin {
            node: F,
            version: same[0],
        }],
        vec![Op::Unpin {
            node: F,
            pins: vec![version(a1, 1)],
        }],
    ];
    for end in ends {
        let mut story = story.clone();
        let x2 = story.write(X, Some(x1), &[], end);
        story.cut_device(X.0, &[]);
        // The same contents, and a name in `base`.
        let ops = vec![put(F, &base, 2), delete(F, &same), put(F, &same, 3)];
        story.write(B, None, &[a1], ops);
        assert_eq!(lost(&state_of(&story)), heads(&story, &[x2]));
    }
}

/// Whoever names a missing entry in `deps` has not seen those that stand for it in the order. And a
/// name in `base` does not need one in `deps`.
#[test]
fn replacement_is_not_an_acknowledgement() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let ops = vec![put(F, &[version(x1, 1)], 2)];
    let b1 = story.write(B, None, &[x2], ops);
    story.cut_log(X, Some(x1));
    story.lose(x2);
    let state = state_of(&story);
    assert_eq!(log(&state, B).tips, [(head(&story, b1), 2)].into());
    let hash = head(&story, b1).hash;
    assert_eq!(state.covered(hash), [hash].into());
    assert_eq!(versions(&state, F), [op_id(&story, b1, 0)]);
}

/// The entries of removed devices that do not count, without the ones that a cut, `deps` or the
/// `prev_hash` of an entry of another device names and those before these: they can be missing, and
/// somebody can ask for them.
fn uncounted(inputs: &[Input]) -> BTreeSet<Hash32> {
    let mut removed: BTreeSet<DeviceId> = BTreeSet::new();
    let mut names: Vec<Hash32> = Vec::new();
    let mut before: BTreeMap<Hash32, Hash32> = BTreeMap::new();
    for input in inputs {
        match input {
            Input::Entry(entry) => {
                before.insert(entry.hash, entry.prev_hash);
                if let Content::Opened(body) = &entry.content {
                    names.extend(body.deps.iter().map(|name| name.hash));
                }
            }
            Input::Cut(cut @ Cut::Device { device, .. }) => {
                removed.insert(*device);
                names.extend(cut.ends().iter().map(|end| end.hash));
            }
            Input::Cut(Cut::Log { end, .. }) => names.extend(end.map(|end| end.hash)),
        }
    }
    // An entry that counts can wrongly have one of these before it. What the user is told about it
    // depends on whether that one is here.
    for input in inputs {
        if let Input::Entry(entry) = input
            && !removed.contains(&entry.at.device)
        {
            names.push(entry.prev_hash);
        }
    }
    let mut named = BTreeSet::new();
    while let Some(hash) = names.pop() {
        if named.insert(hash) {
            names.extend(before.get(&hash));
        }
    }
    let entries = inputs.iter().filter_map(|input| match input {
        Input::Entry(entry) if removed.contains(&entry.at.device) => Some(entry.hash),
        _ => None,
    });
    entries.filter(|hash| !named.contains(hash)).collect()
}

/// They only cause messages.
fn check_without_uncounted(inputs: &[Input]) -> usize {
    let uncounted = uncounted(inputs);
    let is_counted = |input: &&Input| match input {
        Input::Entry(entry) => !uncounted.contains(&entry.hash),
        Input::Cut(_) => true,
    };
    let state = |inputs: &mut dyn Iterator<Item = &Input>| {
        let mut state = new_state();
        for input in inputs {
            give(&mut state, input.clone());
        }
        state.snapshot()
    };
    let all = state(&mut inputs.iter());
    let without = state(&mut inputs.iter().filter(is_counted));
    assert_eq!(without_lost(all), without_lost(without));
    uncounted.len()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    #[test]
    fn uncounted_entries_change_nothing(
        choices in choices(30),
        cuts in cut_choices(),
        seed: u64,
    ) {
        let (story, _) = story_with_cuts(&choices, &cuts);
        check_without_uncounted(&random_order(&story, seed));
    }
}

#[test]
fn scenarios_without_uncounted_entries() {
    let found = scenarios::all().into_iter();
    let found: usize = found.map(|s| check_without_uncounted(&s.inputs)).sum();
    assert!(found > 20, "{found}");
}

// Vouching

/// A:1 creates a file and a folder, and X:1 to X:3 change them. X is removed at X:1. So X:2 and X:3
/// only act if somebody vouches for them.
fn removed_in_the_middle() -> (Story, [StepNo; 4], StepNo) {
    let mut story = Story::default();
    let mut ops = file(F);
    ops.push(create(D, ROOT));
    let a1 = story.write(A, None, &[], ops);
    let ops = vec![put(F, &[version(a1, 1)], 2)];
    let x1 = story.write(X, None, &[a1], ops);
    let ops = vec![put(F, &[version(x1, 0)], 3), rename(F, D, "f")];
    let x2 = story.write(X, Some(x1), &[], ops);
    let x3 = story.write(X, Some(x2), &[], file(G));
    let removal = story.cut_device(X.0, &[x1]);
    (story, [a1, x1, x2, x3], removal)
}

fn sorted<const N: usize>(mut names: [LogHead; N]) -> [LogHead; N] {
    names.sort_unstable();
    names
}

/// Writes what a device has to vouch for into a new log until nothing is left. Returns how many
/// entries this took.
fn vouch(state: &mut FolderState, log: LogId) -> u8 {
    let mut prev_hash = Hash32([0; 32]);
    let mut written = 0;
    while !state.to_vouch().is_empty() {
        written += 1;
        assert!(written < 10, "it never ends");
        let body = EntryBody {
            deps: state.deps_for(log),
            wall_time_ms: 0,
            ops: vec![],
        };
        assert_eq!(decode_body(&encode_body(&body)).as_ref(), Ok(&body));
        let hash = Hash32([0xe0 + written; 32]);
        state.insert([Entry {
            at: EntryRef {
                device: log.0,
                incarnation: log.1,
                seq: written.into(),
            },
            hash,
            prev_hash,
            epoch: epoch(1),
            content: Content::Opened(body),
        }]);
        prev_hash = hash;
    }
    written
}

#[test]
fn vouching_restores_the_tree() {
    let (story, [.., x3], removal) = removed_in_the_middle();
    let mut state = deliver(entries(&story.without(removal)));
    assert_eq!(state.to_vouch(), BTreeSet::new());
    let before = state.snapshot();
    give(&mut state, input(&story, removal));
    assert_eq!(state.to_vouch(), [head(&story, x3)].into());
    assert_eq!(state.node(G), None);

    assert_eq!(vouch(&mut state, B), 1);
    assert_eq!(state.snapshot().nodes, before.nodes);
    assert_eq!(state.to_vouch(), BTreeSet::new());
}

/// If the entry needs one that is lost, vouching does not make it act, however often it is repeated.
#[test]
fn vouching_is_not_repeated() {
    scenarios::check_vouching(|applied, inputs, own| {
        let mut state = FolderState::new(own, applied.clone(), []);
        for input in inputs {
            give(&mut state, input.clone());
        }
        state.to_vouch()
    });
}

/// B has applied X:1 to X:3, X was removed, and some of these entries are lost. B vouches once for the
/// last ones that are here, whether they wait for a lost one or not. If B has kept only the end, X:3,
/// it does not know of those before a lost one.
#[test]
fn lost_entries_need_one_vouching() {
    let (story, [a1, x1, x2, x3], removal) = removed_in_the_middle();
    let mut story = story.without(removal);
    let complete = story.clone();
    story.cut_device(X.0, &[]);
    let all = heads(&story, &[a1, x1, x2, x3]);
    let ends = state_of(&complete).applied().clone();
    assert_eq!(ends, heads(&story, &[a1, x3]));
    for (applied, lost, last) in [
        (&all, &[x1][..], &[x3][..]),
        (&all, &[x2], &[x1, x3]),
        (&all, &[x3], &[x2]),
        (&all, &[x1, x2], &[x3]),
        (&all, &[x2, x3], &[x1]),
        (&all, &[x1, x2, x3], &[]),
        (&ends, &[x1], &[x3]),
        (&ends, &[x2], &[x3]),
        (&ends, &[x3], &[]),
        (&ends, &[x1, x2], &[x3]),
        (&ends, &[x2, x3], &[]),
        (&ends, &[x1, x2, x3], &[]),
    ] {
        let mut story = story.clone();
        lost.iter().for_each(|step| story.lose(*step));
        for mut order in orders(&story.build()) {
            if *applied == ends {
                // The program knows the removal when it starts. Otherwise X:1 could act before it.
                order.sort_by_key(|input| matches!(input, Input::Entry(_)));
            }
            let mut state = FolderState::new(B.0, applied.clone(), []);
            for input in order {
                give(&mut state, input);
            }
            let last = heads(&story, last);
            assert_eq!(state.to_vouch(), last, "{lost:?}");
            assert_eq!(vouch(&mut state, B), u8::from(!last.is_empty()));
            assert_eq!(state.node(G), None);

            // They arrive after all. B can have to vouch for X:3 only now.
            state.insert(lost.iter().map(|step| entry(&complete, *step)));
            let last = lost.iter().filter(|step| **step == x3).copied();
            let last: Vec<StepNo> = last.collect();
            assert_eq!(state.to_vouch(), heads(&story, &last));
            assert!(state.applied().contains(&head(&story, x3)));
        }
    }
}

/// X:1 is lost. C vouches for X:4, and so for X:2, which is the last one that B has applied. If C is
/// removed, B has to do it.
#[test]
fn vouching_covers_the_waiting_entries_before() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    let x2 = story.write(X, Some(x1), &[], file(G));
    let x3 = story.write(X, Some(x2), &[], vec![]);
    let x4 = story.write(X, Some(x3), &[], vec![]);
    let c1 = story.write(C, None, &[x4], vec![]);
    story.cut_device(X.0, &[]);
    story.lose(x1);
    let applied = heads(&story, &[x2]);
    let delivered = orders(&story.build());
    let removal = story.cut_device(C.0, &[c1]);
    for order in delivered {
        let mut state = FolderState::new(B.0, applied.clone(), []);
        for input in order {
            give(&mut state, input);
        }
        assert_eq!(state.to_vouch(), BTreeSet::new());
        give(&mut state, input(&story, removal));
        assert_eq!(state.to_vouch(), applied);
        assert_eq!(vouch(&mut state, B), 1);
        assert_eq!(state.missing(), [head(&story, x1)]);
    }
}

/// Y:1 is lost, so Y:2 and Y:3 wait. X:4 names Y:3 as the one before it, but a branch does not leave its
/// log. So C vouches for X:4 and not for the entries of Y.
#[test]
fn vouching_does_not_leave_the_log() {
    let mut story = Story::default();
    let y1 = story.write(Y, None, &[], file(F));
    let y2 = story.write(Y, Some(y1), &[], file(G));
    let y3 = story.write(Y, Some(y2), &[], vec![]);
    let x4 = story.write(X, Some(y3), &[], vec![]);
    let c1 = story.write(C, None, &[x4], vec![]);
    let [without_x, without_y] = [X, Y].map(|log| story.cut_device(log.0, &[]));
    for last in [y2, y3] {
        let applied = heads(&story, &[last]);
        for order in orders(&[y2, y3, x4, c1, without_x, without_y]) {
            let mut state = FolderState::new(B.0, applied.clone(), []);
            for step in order {
                give(&mut state, input(&story, step));
            }
            assert_eq!(state.to_vouch(), applied);
            give(&mut state, input(&story, y1));
            assert_eq!(state.to_vouch(), applied);
            assert_eq!(vouch(&mut state, B), 1);
            assert!(node(&state, G).shown);
        }
    }
}

/// B has applied X:1 and X:2. After the program was started again, one of them is here but cannot be
/// read. B still vouches for them, so they act as soon as it can.
#[test]
fn unreadable_entries_are_vouched_for() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    let x2 = story.write(X, Some(x1), &[], file(G));
    let applied = state_of(&story).applied().clone();
    assert_eq!(applied, heads(&story, &[x2]));
    let removal = story.cut_device(X.0, &[]);
    for content in [Content::Locked, Content::Damaged, Content::NewerFormat] {
        for unreadable in [x1, x2] {
            for order in orders(&[x1, x2, removal]) {
                let mut state = FolderState::new(B.0, applied.clone(), []);
                for step in order {
                    let mut input = input(&story, step);
                    if let Input::Entry(entry) = &mut input
                        && step == unreadable
                    {
                        entry.content = content.clone();
                    }
                    give(&mut state, input);
                }
                assert_eq!(state.to_vouch(), applied);
                assert_eq!(vouch(&mut state, B), 1);
                assert_eq!(state.node(G), None);
                give(&mut state, input(&story, unreadable));
                assert!(node(&state, G).shown);
                assert_eq!(state.to_vouch(), BTreeSet::new());
            }
        }
    }
}

/// X:1 is lost, so all entries after it wait. Only the last one that B has applied is named.
#[test]
fn only_the_last_waiting_entry_is_vouched_for() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    let x2 = story.write(X, Some(x1), &[], file(G));
    let x3 = story.write(X, Some(x2), &[], vec![]);
    let x4 = story.write(X, Some(x3), &[], vec![]);
    story.cut_device(X.0, &[]);
    story.lose(x1);
    for applied in [&[x4][..], &[x2, x4], &[x1, x4], &[x1, x2, x3, x4]] {
        for order in orders(&story.build()) {
            let mut state = FolderState::new(B.0, heads(&story, applied), []);
            for input in order {
                give(&mut state, input);
            }
            assert_eq!(state.to_vouch(), heads(&story, &[x4]));
            assert_eq!(state.applied(), &heads(&story, &[x4]));
        }
    }
}

/// C:2 names X:1, but nobody knows for sure what C:1 says. So C:2 does not count, and A has to vouch.
#[test]
fn vouching_after_a_broken_entry_does_not_count() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    let c1 = story.write(C, None, &[], vec![]);
    story.write(C, Some(c1), &[x1], vec![]);
    story.cut_device(X.0, &[]);
    let applied = heads(&story, &[x1]);
    let contents = [Content::Locked, Content::Damaged, Content::NewerFormat];
    for content in contents.into_iter().map(Some).chain([None]) {
        let mut inputs = story.numbered();
        match (inputs.remove(&c1), content) {
            (Some(Input::Entry(entry)), Some(content)) => {
                inputs.insert(c1, Input::Entry(Entry { content, ..entry }));
            }
            (_, None) => {}
            (other, _) => panic!("this is no entry: {other:?}"),
        }
        let inputs: Vec<Input> = inputs.into_values().collect();
        for order in orders(&inputs) {
            let mut state = FolderState::new(A.0, applied.clone(), []);
            for input in order {
                give(&mut state, input);
            }
            assert_eq!(state.to_vouch(), applied);
            // Once C:1 can be read, A does not have to vouch any more.
            let mut complete = state.clone();
            give(&mut complete, input(&story, c1));
            assert_eq!(complete.to_vouch(), BTreeSet::new());

            assert_eq!(vouch(&mut state, A), 1);
            for state in [complete, state] {
                assert!(node(&state, F).shown);
            }
        }
    }
}

/// C and Y vouch for X:1. A has to do it if both are removed, whatever comes first. This does not
/// depend on whether X:1 waits for a lost entry.
#[test]
fn removed_vouchers_do_not_count_in_any_order() {
    for is_waiting in [false, true] {
        let mut story = Story::default();
        let b1 = story.write(B, None, &[], vec![]);
        let deps = if is_waiting { vec![b1] } else { vec![] };
        let x1 = story.write(X, None, &deps, file(F));
        let c1 = story.write(C, None, &[x1], vec![]);
        let y1 = story.write(Y, None, &[x1], vec![]);
        let removals = [(X, None), (C, Some(c1)), (Y, Some(y1))]
            .map(|(log, end)| story.cut_device(log.0, end.as_slice()));
        let [without_x, without_c, without_y] = removals;
        let applied = heads(&story, &[x1]);
        for order in orders(&[x1, c1, y1, without_x, without_c, without_y]) {
            let mut state = FolderState::new(A.0, applied.clone(), []);
            for (no, step) in order.iter().enumerate() {
                give(&mut state, input(&story, *step));
                let is_here = |step| order[..=no].contains(&step);
                let vouches = |entry, removal| is_here(entry) && !is_here(removal);
                let is_vouched = vouches(c1, without_c) || vouches(y1, without_y);
                let is_left = is_here(x1) && is_here(without_x) && !is_vouched;
                let expected = if is_left { &applied } else { &BTreeSet::new() };
                assert_eq!(&state.to_vouch(), expected, "{:?}", &order[..=no]);
            }
            assert_eq!(state.to_vouch(), applied);
            assert_eq!(vouch(&mut state, A), 1);
            assert_eq!(state.node(F).is_some(), !is_waiting);
        }
    }
}

/// X:1 is lost, so X:2 and X:3 wait. C has a wrong number for X:3, so it vouches for nothing.
#[test]
fn wrong_number_does_not_vouch() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let x3 = story.write(X, Some(x2), &[], vec![]);
    let c1 = story.write(C, None, &[x3], vec![]);
    story.misnumber(c1, x3, 4);
    story.cut_device(X.0, &[]);
    story.lose(x1);
    for order in orders(&story.build()) {
        let mut state = FolderState::new(B.0, heads(&story, &[x2]), []);
        for input in order {
            give(&mut state, input);
        }
        assert_eq!(state.to_vouch(), heads(&story, &[x2]));
    }
}

/// C names X:3, but X:2 turns out to be in a wrong place. So nobody vouches for X:1.
#[test]
fn vouching_does_not_go_past_a_misplaced_entry() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let x3 = story.write(X, Some(x2), &[], vec![]);
    story.set_epoch(x1, epoch(2));
    story.set_epoch(x2, epoch(1));
    story.write(C, None, &[x3], vec![]);
    story.cut_device(X.0, &[]);
    for order in orders(&story.build()) {
        let mut state = FolderState::new(B.0, heads(&story, &[x1]), []);
        for input in order {
            give(&mut state, input);
        }
        assert_eq!(state.node(F), None);
        assert_eq!(state.rejected().len(), 1);
        assert_eq!(state.to_vouch(), heads(&story, &[x1]));
    }
}

/// X:1 of a thief waits for Y:1, which nobody has. The end of the log of Y and the removal of X arrive
/// together. If the end counted first, X:1 would act for a moment, and then this device would bring it
/// back.
#[test]
fn entry_does_not_act_between_two_cuts() {
    let mut story = Story::default();
    let y1 = story.write(Y, None, &[], vec![]);
    let x1 = story.write(X, None, &[y1], file(F));
    let closing = story.cut_log(Y, None);
    let removal = story.cut_device(X.0, &[]);
    let waiting = || {
        let mut state = new_state();
        give(&mut state, input(&story, x1));
        state
    };
    for order in [[closing, removal], [removal, closing]] {
        let mut state = waiting();
        let changed = give_together(&mut state, &order.map(|step| input(&story, step)));
        assert_eq!((changed.applied, changed.dropped), (vec![], vec![]));
        assert_eq!(state.applied(), &BTreeSet::new());
        assert_eq!(state.to_vouch(), BTreeSet::new());
        assert_eq!(notices(&state), [Notice::Recoverable(head(&story, x1))]);
    }
    // One after the other, X:1 has acted.
    let mut state = waiting();
    let changed = give(&mut state, input(&story, closing));
    assert_eq!(changed.applied, [head(&story, x1)]);
    let changed = give(&mut state, input(&story, removal));
    assert_eq!(changed.dropped, [head(&story, x1)]);
    assert_eq!(state.to_vouch(), heads(&story, &[x1]));
}

/// Whoever has not applied an entry of a removed device before the removal never vouches for it.
#[test]
fn late_entry_of_a_removed_device_is_only_reported() {
    let (story, [a1, x1, x2, x3], removal) = removed_in_the_middle();
    let mut state = new_state();
    for step in [a1, x1, removal, x2, x3] {
        let changed = give(&mut state, input(&story, step));
        assert_eq!(changed.applied.is_empty(), step >= x2);
    }
    assert_eq!(state.to_vouch(), BTreeSet::new());
    let acting = sorted([head(&story, a1), head(&story, x1)]);
    assert_eq!(state.deps_for(B), acting);
    assert_eq!(state.applied(), &BTreeSet::from(acting));
    assert_eq!(notices(&state), [Notice::Recoverable(head(&story, x3))]);
}

/// Some entries here do not count. `deps_for` leaves them out, because to name an entry is to vouch
/// for it.
#[test]
fn deps_for_never_names_an_uncounted_entry() {
    for (name, uncounted) in [
        ("removed_device_cannot_vouch_for_itself", 1),
        ("two_removed_devices_cannot_help_each_other", 1),
        ("forged_entry_cannot_use_a_missing_end", 1),
        ("removals_of_two_branches_keep_the_common_part", 2),
    ] {
        let mut scenarios = scenarios::all().into_iter();
        let scenario = scenarios.find(|s| s.name == name).expect("it is there");
        // First the cuts, so that nothing acts that does not count.
        let (cuts, entries): (Vec<_>, Vec<_>) = scenario
            .inputs
            .into_iter()
            .partition(|input| matches!(input, Input::Cut(_)));
        let mut state = new_state();
        for input in cuts.into_iter().chain(entries.iter().cloned()) {
            give(&mut state, input);
        }
        let entries = entries.into_iter().map(|input| match input {
            Input::Entry(entry) => entry,
            Input::Cut(_) => unreachable!(),
        });
        let entries: Vec<Entry> = entries.collect();
        let acting = acting(&state, &entries);
        assert_eq!(entries.len() - acting.len(), uncounted, "{name}");
        let named = state.deps_for((DeviceId([0x1d; 32]), 1));
        assert!(!named.is_empty());
        assert!(named.iter().all(|name| acting.contains(name)), "{name}");
        assert_eq!(state.to_vouch(), BTreeSet::new(), "{name}");
    }
}

/// X:2 deletes, and B vouches for it. While the end of the removal has not arrived, a smaller number
/// is enough for a deletion. Then it turns out that the end is on another branch.
#[test]
fn deletion_may_stop_acting() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], [file(F), file(G)].concat());
    let pin = Op::Pin {
        node: G,
        version: version(a1, 3),
    };
    let a2 = story.write(A, Some(a1), &[], vec![pin]);
    let unpin = Op::Unpin {
        node: G,
        pins: vec![version(a2, 0)],
    };
    let ops = vec![delete(F, &[version(a1, 1)]), unpin];
    let x1 = story.write(X, None, &[a2], vec![]);
    let x2 = story.write(X, Some(x1), &[], ops.clone());
    let b1 = story.write(B, None, &[x2], vec![]);
    let x2b = story.write(X, Some(x1), &[], vec![]);
    let x3b = story.write(X, Some(x2b), &[], vec![]);
    let removal = story.cut_device(X.0, &[x3b]);

    let mut state = new_state();
    for step in [a1, a2, x1, x2, b1, removal, x2b] {
        let changed = give(&mut state, input(&story, step));
        assert_eq!(changed.dropped, []);
    }
    assert!(!node(&state, F).shown);
    assert_eq!(state.snapshot().pins, BTreeMap::new());
    assert_eq!(notices(&state), []);

    // Only the deletion stops, not the entry.
    let changed = give(&mut state, input(&story, x3b));
    assert_eq!(changed.applied, [head(&story, x2b), head(&story, x3b)]);
    assert_eq!(changed.dropped, []);
    assert_eq!(changed.nodes, [F, G].into());
    assert!(node(&state, F).shown);
    assert_eq!(state.snapshot().pins.len(), 1);
    let unconfirmed = [
        asks_to_delete(&story, (x2, 0), &[(a1, 1)]),
        asks_to_unpin(&story, (x2, 1), &[(a2, 0)]),
    ];
    assert_eq!(notices(&state), unconfirmed);

    // Another removal can confirm it. X:3b does not count then, and nobody vouches for it.
    let confirmed = story.cut_device(X.0, &[x2]);
    let mut again = state.clone();
    let changed = give(&mut again, input(&story, confirmed));
    assert_eq!(changed.dropped, [head(&story, x2b), head(&story, x3b)]);
    assert_eq!(changed.nodes, [F, G].into());
    assert!(!node(&again, F).shown);
    assert_eq!(notices(&again), []);

    // Once somebody else has done the same, there is nothing left to ask.
    let c1 = story.write(C, None, &[a2], ops);
    let changed = give(&mut state, input(&story, c1));
    assert_eq!(changed.nodes, [F, G].into());
    assert_eq!(notices(&state), []);
}

/// The number of a deletion helps only if it is smaller than that of an end that has not arrived, and
/// only until the first removal is here.
#[test]
fn deletion_before_a_missing_end() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    let x1 = story.write(X, None, &[a1], vec![]);
    let x2 = story.write(X, Some(x1), &[], vec![delete(F, &[version(a1, 1)])]);
    let b1 = story.write(B, None, &[x2], vec![]);
    let other_x2 = story.write(X, Some(x1), &[], vec![]);
    let other_x3 = story.write(X, Some(other_x2), &[], vec![]);
    let same_number = story.cut_device(X.0, &[other_x2]);
    let larger_number = story.cut_device(X.0, &[other_x3]);
    let is_here = story.cut_device(X.0, &[x1]);
    let names_no_log = story.cut_device(X.0, &[]);

    let cases = [
        (vec![larger_number], true),
        (vec![same_number], false),
        (vec![same_number, larger_number], true),
        (vec![larger_number, is_here], false),
        (vec![larger_number, names_no_log], false),
    ];
    for (cuts, acts) in cases {
        let mut state = new_state();
        for step in [a1, x1, x2, b1].iter().chain(&cuts) {
            give(&mut state, input(&story, *step));
        }
        assert_eq!(node(&state, F).shown, !acts, "{cuts:?}");
        let mut notices = notices(&state);
        notices.retain(|notice| matches!(notice, Notice::UnconfirmedDelete { .. }));
        let question = asks_to_delete(&story, (x2, 0), &[(a1, 1)]);
        let expected = if acts { vec![] } else { vec![question] };
        assert_eq!(notices, expected, "{cuts:?}");
    }
}

/// There is nothing to ask if a pin keeps a version that does not act.
#[test]
fn unpin_of_a_pin_without_effect_is_not_reported() {
    let mut story = Story::default();
    let y1 = story.write(Y, None, &[], file(F));
    let pin = Op::Pin {
        node: F,
        version: version(y1, 1),
    };
    let a1 = story.write(A, None, &[], vec![pin]);
    let unpin = Op::Unpin {
        node: F,
        pins: vec![version(a1, 0)],
    };
    let x1 = story.write(X, None, &[a1], vec![unpin]);
    let b1 = story.write(B, None, &[x1], vec![]);
    story.cut_device(X.0, &[]);
    let mut state = state_of(&story);
    let unconfirmed = asks_to_unpin(&story, (x1, 0), &[(a1, 0)]);
    assert_eq!(notices(&state), std::slice::from_ref(&unconfirmed));
    let removal = story.cut_device(Y.0, &[]);
    let changed = give(&mut state, input(&story, removal));
    assert_eq!(changed.nodes, [F].into());
    assert_eq!(notices(&state), [Notice::Recoverable(head(&story, y1))]);
    // Somebody vouches for the version, so it is back, and so is the question.
    let b2 = story.write(B, Some(b1), &[y1], vec![]);
    let changed = give(&mut state, input(&story, b2));
    assert_eq!(changed.nodes, [F].into());
    assert_eq!(notices(&state), [unconfirmed]);
}

#[test]
fn applied_ends_survive_a_restart() {
    let (story, [a1, x1, _, x3], removal) = removed_in_the_middle();
    let mut state = deliver(entries(&story.without(removal)));
    let ends = BTreeSet::from([head(&story, a1), head(&story, x3)]);
    assert_eq!(state.applied(), &ends);
    give(&mut state, input(&story, removal));
    assert_eq!(state.to_vouch(), [head(&story, x3)].into());
    assert_eq!(state.applied(), &ends);

    for seed in 0..50 {
        // The entries before an applied one were applied too, so they change nothing.
        let more = ends.iter().copied().chain([head(&story, x1)]).collect();
        for applied in [ends.clone(), more] {
            let mut again = FolderState::new(B.0, applied, []);
            for input in random_order(&story, seed) {
                give(&mut again, input);
            }
            assert_eq!(again.to_vouch(), state.to_vouch());
            assert_eq!(again.applied(), &ends);
        }
    }
    // Without them, nothing tells that X:3 acted once.
    let mut forgetful = new_state();
    give(&mut forgetful, input(&story, removal));
    for entry in entries(&story.without(removal)) {
        forgetful.insert([entry]);
    }
    assert_eq!(forgetful.to_vouch(), BTreeSet::new());

    // X:3 stays after the vouching too: whoever else vouches for it can be removed as well.
    vouch(&mut state, B);
    assert!(state.applied().contains(&head(&story, x3)));
}

/// Y vouches for X:1. If Y is removed too, B has to do it. If B is removed, nobody asks it to.
#[test]
fn removed_device_vouches_for_nothing() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    let y1 = story.write(Y, None, &[x1], vec![]);
    story.cut_device(X.0, &[]);
    let mut state = state_of(&story);
    assert!(node(&state, F).shown);
    let removal = story.cut_device(Y.0, &[y1]);
    let changed = give(&mut state, input(&story, removal));
    assert_eq!(changed.dropped, [head(&story, x1)]);
    assert_eq!(state.to_vouch(), [head(&story, x1)].into());
    // The entry of Y still counts.
    assert_eq!(log(&state, Y).tips.len(), 1);

    let removal = story.cut_device(B.0, &[]);
    give(&mut state, input(&story, removal));
    assert_eq!(state.to_vouch(), BTreeSet::new());
}

/// An entry can only vouch if it can be read, together with all before it. But it does not have to
/// act.
#[test]
fn waiting_entry_vouches_and_an_unreadable_one_does_not() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    let c1 = story.write(C, None, &[], vec![]);
    let b1 = story.write(B, None, &[], vec![]);
    let b2 = story.write(B, Some(b1), &[x1, c1], vec![]);
    story.cut_device(X.0, &[]);
    let state = state_of(&story.without(c1));
    assert!(node(&state, F).shown);
    let mut lost = story.clone();
    lost.lose(c1);
    let state = state_of(&lost);
    assert!(node(&state, F).shown);
    assert_eq!(log(&state, B).stops.len(), 1);

    for content in [Content::Locked, Content::Damaged, Content::NewerFormat] {
        for unreadable in [b1, b2] {
            let mut state = new_state();
            for input in story.build() {
                let input = match input {
                    Input::Entry(entry) if entry.hash == head(&story, unreadable).hash => {
                        let content = content.clone();
                        Input::Entry(Entry { content, ..entry })
                    }
                    other => other,
                };
                give(&mut state, input);
            }
            assert_eq!(state.node(F), None);
            // Later the entry can be read.
            let changed = give(&mut state, input(&story, unreadable));
            assert!(changed.applied.contains(&head(&story, x1)));
            assert!(node(&state, F).shown);
        }
    }
}

/// The entry that somebody vouches for can arrive later, and the one before it even later.
#[test]
fn vouched_entry_is_asked_for() {
    let (mut story, [a1, x1, x2, x3], removal) = removed_in_the_middle();
    let b1 = story.write(B, None, &[a1, x3], vec![]);
    let mut state = new_state();
    for step in [a1, removal, b1] {
        give(&mut state, input(&story, step));
    }
    let [x1, x2, x3] = [x1, x2, x3].map(|step| (step, head(&story, step)));
    assert_eq!(state.missing(), sorted([x1.1, x3.1]));
    give(&mut state, input(&story, x3.0));
    assert_eq!(state.missing(), sorted([x1.1, x2.1]));
    give(&mut state, input(&story, x2.0));
    assert_eq!(state.missing(), [x1.1]);
    let changed = give(&mut state, input(&story, x1.0));
    assert!(changed.applied.contains(&x3.1));
    assert_eq!(state.missing(), []);
}

/// The program was started again, and some of A:1 to A:3 are not here any more. Every device that has
/// applied them asks for them, also A itself.
#[test]
fn applied_entries_that_are_lost_are_asked_for() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    let a2 = story.write(A, Some(a1), &[], vec![put(F, &[version(a1, 1)], 2)]);
    let a3 = story.write(A, Some(a2), &[], file(G));
    story.write(B, None, &[a1], file(L));
    let complete = state_of(&story);
    // What is asked for at first, and after each answer.
    let steps: &[(&[StepNo], &[StepNo])] = &[
        (&[], &[]),
        (&[a3], &[a3]),
        (&[a2], &[a2]),
        (&[a2, a3], &[a3, a2]),
        (&[a1, a3], &[a3, a1]),
        (&[a1, a2, a3], &[a3, a2, a1]),
    ];
    for (lost, asked) in steps {
        for own in [A, C] {
            let mut state = FolderState::new(own.0, complete.applied().clone(), []);
            let mut left = story.clone();
            lost.iter().for_each(|step| left.lose(*step));
            state.insert(entries(&left));
            for step in *asked {
                let mut missing = heads(&story, &[*step]);
                // A:1 is asked for anyway, because B has it in `deps`.
                if lost.contains(&a1) {
                    missing.insert(head(&story, a1));
                }
                assert_eq!(state.missing(), Vec::from_iter(missing), "{lost:?}");
                give(&mut state, input(&story, *step));
            }
            assert_eq!(state.missing(), []);
            assert_eq!(state.snapshot(), complete.snapshot());
            assert_eq!(state.applied(), complete.applied());
        }
    }
}

/// A has lost its last entries. Nothing that is here tells about them, but if A went on after the one
/// before them, its log would have a fork.
#[test]
fn log_cannot_go_on_without_its_last_entry() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    let a2 = story.write(A, Some(a1), &[], file(G));
    let a3 = story.write(A, Some(a2), &[], vec![]);
    let b1 = story.write(B, None, &[], file(L));
    let closing = story.cut_log(A, Some(a3));
    let applied = state_of(&story.without(closing)).applied().clone();
    let mut state = FolderState::new(A.0, applied, []);
    assert!(!state.can_continue(A));
    give(&mut state, input(&story, a1));
    // It is not forgotten if the program is started again before they arrive.
    let mut again = FolderState::new(A.0, state.applied().clone(), []);
    give(&mut again, input(&story, a1));
    for state in [state, again] {
        // What arrives, and what A asks for before that. With A:2 alone, A still knows of A:3.
        for order in [[(a2, a3), (a3, a3)], [(a3, a3), (a2, a2)]] {
            let mut state = state.clone();
            for (step, asked) in order {
                let missing = heads(&story, &[asked, b1]);
                assert_eq!(state.missing(), Vec::from_iter(missing));
                assert!(!state.can_continue(A));
                // A new log does not have to wait.
                assert!(state.can_continue((A.0, 2)));
                give(&mut state, input(&story, step));
            }
            // The entry of B is still missing, but that is another log.
            assert_eq!(state.missing(), [head(&story, b1)]);
            assert!(state.can_continue(A));
            assert!(!state.can_continue(B));
            give(&mut state, input(&story, closing));
            assert!(!state.can_continue(A));
        }
    }
}

/// X was removed. The entries that B has applied are asked for, wherever the removal ends the log. Then
/// B vouches for those that do not count.
#[test]
fn lost_entry_of_a_removed_device_is_asked_for() {
    let (story, [a1, x1, x2, x3], removal) = removed_in_the_middle();
    let story = story.without(removal);
    let applied = state_of(&story).applied().clone();
    let [n1, n2, n3] = [x1, x2, x3].map(|step| head(&story, step));
    for (end, is_vouching_needed) in [(None, true), (Some(x1), true), (Some(x3), false)] {
        let mut story = story.clone();
        let removal = story.cut_device(X.0, end.as_slice());
        for is_first in [true, false] {
            let mut state = FolderState::new(B.0, applied.clone(), []);
            let mut steps = vec![a1, x1];
            steps.insert(if is_first { 0 } else { 2 }, removal);
            for step in steps {
                give(&mut state, input(&story, step));
            }
            // Only what is here can be vouched for. If X:1 has acted before the removal came, it stops,
            // unless it is the end itself: nobody knows yet that it comes before X:3.
            let has_stopped = !is_first && end != Some(x1);
            assert_eq!(state.to_vouch().contains(&n1), has_stopped);
            assert_eq!(state.to_vouch().len(), usize::from(has_stopped));
            assert_eq!(state.missing(), [n3]);
            give(&mut state, input(&story, x3));
            assert_eq!(state.missing(), [n2]);
            // X:3 waits, so nobody knows yet that it counts.
            assert!(state.to_vouch().contains(&n3));
            give(&mut state, input(&story, x2));
            assert_eq!(state.missing(), []);
            assert_eq!(!state.to_vouch().is_empty(), is_vouching_needed);
            vouch(&mut state, B);
            assert!(node(&state, G).shown);
        }
    }
}

/// The log of A was closed at A:1, but nobody has removed A. So A:2 and A:3 still count, and they are
/// asked for although they come after the end.
#[test]
fn lost_entry_after_the_end_of_a_closed_log_is_asked_for() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    let a2 = story.write(A, Some(a1), &[], vec![put(F, &[version(a1, 1)], 2)]);
    let a3 = story.write(A, Some(a2), &[], file(G));
    let complete = state_of(&story);
    for end in [None, Some(a1), Some(a2), Some(a3)] {
        let mut story = story.clone();
        let closing = story.cut_log(A, end);
        let mut state = FolderState::new(C.0, complete.applied().clone(), []);
        for step in [closing, a1] {
            give(&mut state, input(&story, step));
        }
        assert!(state.missing().contains(&head(&story, a3)));
        give(&mut state, input(&story, a3));
        assert_eq!(state.missing(), [head(&story, a2)]);
        give(&mut state, input(&story, a2));
        assert_eq!(state.missing(), []);
        assert_eq!(state.snapshot().nodes, complete.snapshot().nodes);
    }
}

/// The user does not want X:2 back, but others may have it and let it act. So the device that has applied
/// it still asks for it.
#[test]
fn settled_entry_that_is_lost_is_asked_for() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], file(F));
    let x2 = story.write(X, Some(x1), &[], file(G));
    let c1 = story.write(C, None, &[], vec![settle(x2)]);
    let applied = heads(&story, &[x2]);
    for is_removed in [true, false] {
        let mut story = story.clone();
        let closing = match is_removed {
            true => story.cut_device(X.0, &[x1]),
            false => story.cut_log(X, Some(x1)),
        };
        for order in orders(&[x1, c1, closing]) {
            let mut state = FolderState::new(B.0, applied.clone(), []);
            for step in order {
                give(&mut state, input(&story, step));
                assert!(state.missing().contains(&head(&story, x2)));
            }
            give(&mut state, input(&story, x2));
            assert_eq!(state.missing(), []);
            let uncounted = if is_removed {
                applied.clone()
            } else {
                BTreeSet::new()
            };
            assert_eq!(state.to_vouch(), uncounted);
            vouch(&mut state, B);
            assert!(node(&state, G).shown);
        }
    }
}

/// A thief can write names that nobody knows. Once its device is removed, nobody asks for them, unless
/// somebody vouches for the entry.
#[test]
fn names_in_uncounted_entries_are_not_asked_for() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let c1 = story.write(C, None, &[], vec![]);
    let x1 = story.write(X, None, &[], vec![]);
    let x2 = story.write(X, Some(x1), &[a1], vec![]);
    let x3 = story.write(X, Some(x2), &[], vec![]);
    let x4 = story.write(X, Some(x3), &[c1], vec![]);
    let b1 = story.write(B, None, &[x2], vec![]);
    let removal = story.cut_device(X.0, &[x1]);
    let mut state = new_state();
    for step in [x1, x2, x4] {
        give(&mut state, input(&story, step));
    }
    let [a1, c1, x3] = [a1, c1, x3].map(|step| head(&story, step));
    assert_eq!(state.missing(), sorted([a1, c1, x3]));
    give(&mut state, input(&story, removal));
    assert_eq!(state.missing(), []);
    give(&mut state, input(&story, b1));
    assert_eq!(state.missing(), [a1]);
}

/// The log of B was closed before its last entry. All of it still acts. A new log has to go on, and
/// it names the end of the old one.
#[test]
fn new_log_names_the_closed_one() {
    let mut story = Story::default();
    let b1 = story.write(B, None, &[], file(F));
    let b2 = story.write(B, Some(b1), &[], file(G));
    story.cut_log(B, Some(b1));
    let state = state_of(&story);
    assert!(node(&state, G).shown);
    assert!(!state.can_continue(B));
    let new = (B.0, 2);
    assert!(state.can_continue(new));
    assert_eq!(state.deps_for(new), [head(&story, b2)]);

    // What is written after an end that has not arrived could be lost.
    let mut waiting = Story::default();
    let b1 = waiting.write(B, None, &[], file(F));
    let b2 = waiting.write(B, Some(b1), &[], file(G));
    waiting.cut_log(B, Some(b2));
    waiting.lose(b2);
    let state = state_of(&waiting);
    assert_eq!(log(&state, B).end, LogEnd::Waiting);
    assert!(!state.can_continue(B));
}

/// The log of B has stopped at a damaged entry, so nothing in it can vouch any more.
#[test]
fn vouch_goes_into_a_readable_branch() {
    let (mut story, [a1, .., x3], removal) = removed_in_the_middle();
    let b1 = story.write(B, None, &[a1], vec![]);
    let b2 = story.unreadable(B, Some(b1), Content::Damaged);
    story.write(B, Some(b2), &[x3], vec![]);
    let mut state = deliver(entries(&story.without(removal)));
    give(&mut state, input(&story, removal));
    assert!(!state.can_continue(B));
    assert_eq!(state.to_vouch(), [head(&story, x3)].into());
    let new = (B.0, 2);
    assert!(state.can_continue(new));
    assert_eq!(vouch(&mut state, new), 1);
    assert!(node(&state, G).shown);
}

/// So many branches of a removed device do not fit into one entry. Most of them wait for the last
/// one, so they act only when that one is named too.
#[test]
fn large_vouch_fits_into_entries() {
    const MANY: u32 = 4000;
    let mut story = Story::default();
    let last = story.write((X.0, 3), None, &[], file(F));
    let mut entries = entries(&story);
    let other = Entry {
        at: EntryRef {
            device: X.0,
            incarnation: 1,
            seq: 1,
        },
        content: Content::Opened(EntryBody {
            deps: vec![head(&story, last)],
            wall_time_ms: 0,
            ops: vec![],
        }),
        ..entries[0].clone()
    };
    entries.extend((0..MANY).map(|no| {
        let mut hash = [1; 32];
        hash[..4].copy_from_slice(&no.to_be_bytes());
        let hash = Hash32(hash);
        Entry {
            hash,
            ..other.clone()
        }
    }));
    let mut state = new_state();
    state.insert(entries);
    // The end has not arrived. So the log is not closed yet, and the names of its entries wait.
    let lost = story.write((X.0, 3), Some(last), &[], vec![]);
    let removal = story.cut_device(X.0, &[lost]);
    let changed = give(&mut state, input(&story, removal));
    assert_eq!(changed.dropped.len(), MANY as usize + 1);
    assert_eq!(state.to_vouch().len(), MANY as usize + 1);
    assert_eq!(vouch(&mut state, B), 2);
    assert!(node(&state, F).shown);
}

// Answers

/// Writes entries into a log, as a device does after an answer of its user. Every one names what
/// `deps_for` says.
fn publish(state: &mut FolderState, log: LogId, lists: Vec<Vec<Op>>) -> Vec<Entry> {
    let mut written = Vec::new();
    for ops in lists {
        let tips = state.log(log).map(|log| log.tips).unwrap_or_default();
        assert!(tips.len() < 2, "the log has a fork");
        let last = tips.into_keys().next();
        let seq = last.map_or(1, |last| last.entry.seq + 1);
        let mut hash = [0xab; 32];
        hash[0] = log.0.0[0];
        hash[1..9].copy_from_slice(&log.1.to_be_bytes());
        hash[9..17].copy_from_slice(&seq.to_be_bytes());
        let body = EntryBody {
            deps: state.deps_for(log),
            wall_time_ms: 0,
            ops,
        };
        assert_eq!(decode_body(&encode_body(&body)).as_ref(), Ok(&body));
        let entry = Entry {
            at: EntryRef {
                device: log.0,
                incarnation: log.1,
                seq,
            },
            hash: Hash32(hash),
            prev_hash: last.map_or(Hash32([0; 32]), |last| last.hash),
            epoch: epoch(1),
            content: Content::Opened(body),
        };
        let changed = state.insert([entry.clone()]);
        assert_eq!(changed.applied.last(), Some(&entry.head()));
        written.push(entry);
    }
    written
}

/// The contents of a file, the largest order first.
fn contents(state: &FolderState, id: NodeId) -> Vec<Manifest> {
    let versions = node(state, id).versions.into_iter();
    let files = versions.map(|version| version.file.expect("this is not a folder"));
    files.map(|file| file.manifest).collect()
}

fn inline(contents: &[u8]) -> Vec<Manifest> {
    let manifests = contents
        .iter()
        .map(|id| Manifest::Inline(vec![chunk(*id, 1)]));
    manifests.collect()
}

/// A:1 makes F with the contents 1, 2 and 2, and a folder, and pins the versions of F. X:1 deletes
/// everything but the first version, and unpins. B vouches for it, but the removal of X does not cover
/// it. All of this is in the state of C.
fn unconfirmed() -> (Story, FolderState, [StepNo; 2]) {
    let mut story = Story::default();
    let ops = vec![
        create(F, ROOT),
        put(F, &[], 1),
        put(F, &[], 2),
        put(F, &[], 2),
        create(D, ROOT),
        create(D, ROOT),
    ];
    let a1 = story.write(A, None, &[], ops);
    let pin = |op| Op::Pin {
        node: F,
        version: version(a1, op),
    };
    let a2 = story.write(A, Some(a1), &[], vec![pin(1), pin(2), pin(1)]);
    let unpin = Op::Unpin {
        node: F,
        pins: (0..3).map(|op| version(a2, op)).collect(),
    };
    let ops = vec![
        delete(F, &[version(a1, 2), version(a1, 3)]),
        delete(D, &[version(a1, 4), version(a1, 5)]),
        unpin,
    ];
    let x1 = story.write(X, None, &[a2], ops);
    story.write(B, None, &[x1], vec![]);
    story.cut_device(X.0, &[]);
    let mut state = FolderState::new(C.0, BTreeSet::new(), []);
    for input in story.build() {
        give(&mut state, input);
    }
    let asked = [
        asks_to_delete(&story, (x1, 0), &[(a1, 2), (a1, 3)]),
        asks_to_delete(&story, (x1, 1), &[(a1, 4), (a1, 5)]),
        asks_to_unpin(&story, (x1, 2), &[(a2, 0), (a2, 1), (a2, 2)]),
    ];
    assert_eq!(notices(&state), asked);
    (story, state, [a1, x1])
}

/// What is closed or cancelled already is not named, and there is no answer if nothing is left.
#[test]
fn confirm_names_only_active_versions() {
    let (story, mut state, [a1, x1]) = unconfirmed();
    let [of_file, of_dir, of_pins] = [0, 1, 2].map(|op| op_id(&story, x1, op));
    let named = |step, op| VersionId::from(op_id(&story, step, op));
    let a2 = StepNo(1);
    let expected = delete(F, &[named(a1, 2), named(a1, 3)]);
    assert_eq!(state.confirm_delete(of_file), Some(expected));
    let unpin = |pins: &[VersionId]| Op::Unpin {
        node: F,
        pins: pins.to_vec(),
    };
    let pins = [0, 1, 2].map(|op| named(a2, op));
    assert_eq!(state.confirm_unpin(of_pins), Some(unpin(&pins)));

    // Another device has done a part of it.
    let ops = vec![put(F, &[named(a1, 2)], 3), unpin(&[pins[0], pins[1]])];
    publish(&mut state, A, vec![ops]);
    let asked = [
        asks_to_delete(&story, (x1, 0), &[(a1, 3)]),
        asks_to_delete(&story, (x1, 1), &[(a1, 4), (a1, 5)]),
        asks_to_unpin(&story, (x1, 2), &[(a2, 2)]),
    ];
    assert_eq!(notices(&state), asked);
    let expected = delete(F, &[named(a1, 3)]);
    assert_eq!(state.confirm_delete(of_file), Some(expected.clone()));
    assert_eq!(state.confirm_unpin(of_pins), Some(unpin(&pins[2..])));
    let expected_dir = delete(D, &[named(a1, 4), named(a1, 5)]);
    assert_eq!(state.confirm_delete(of_dir), Some(expected_dir.clone()));

    // These are not the operations that somebody asked about.
    for other in [of_pins, op_id(&story, a1, 1), op_id(&story, x1, 9)] {
        assert_eq!(state.confirm_delete(other), None);
        assert_eq!(state.keep_deleted(other), []);
    }
    for other in [of_file, op_id(&story, a2, 0), op_id(&story, x1, 9)] {
        assert_eq!(state.confirm_unpin(other), None);
        assert_eq!(state.keep_pinned(other), []);
    }

    publish(
        &mut state,
        C,
        vec![vec![expected, expected_dir, unpin(&pins[2..])]],
    );
    assert_eq!(notices(&state), []);
    assert_eq!(contents(&state, F), inline(&[3, 1]));
    assert!(!node(&state, D).shown);
    assert_eq!(state.snapshot().pins, BTreeMap::new());
    for op in [of_file, of_dir, of_pins] {
        assert_eq!(state.confirm_delete(op), None);
        assert_eq!(state.confirm_unpin(op), None);
        assert_eq!(state.keep_deleted(op), []);
        assert_eq!(state.keep_pinned(op), []);
    }
    // A deletion that has an effect is not asked about.
    let last = *state.log(C).unwrap().tips.keys().next().unwrap();
    let last = OpId {
        entry: last.hash,
        op: 0,
    };
    assert_eq!(state.confirm_delete(last), None);
}

/// What the user keeps does not depend on the deletion any more, so a later removal that confirms it
/// changes nothing.
#[test]
fn what_is_kept_stays() {
    let (mut story, mut state, [a1, x1]) = unconfirmed();
    let [of_file, of_dir, of_pins] = [0, 1, 2].map(|op| op_id(&story, x1, op));
    publish(
        &mut state,
        A,
        vec![vec![create(E, ROOT), rename(D, E, "d")]],
    );
    let before = state.snapshot();

    let file = state.keep_deleted(of_file);
    let dir = state.keep_deleted(of_dir);
    let pins = state.keep_pinned(of_pins);
    // Equal contents need only one version.
    let named = |step, op| VersionId::from(op_id(&story, step, op));
    assert_eq!(file, [put(F, &[named(a1, 2), named(a1, 3)], 2)]);
    let created = Op::Create {
        node: D,
        parent: E,
        name: "d".to_owned(),
    };
    assert_eq!(dir, [created, delete(D, &[named(a1, 4), named(a1, 5)])]);
    let a2 = StepNo(1);
    let pin = |op| Op::Pin {
        node: F,
        version: named(a1, op),
    };
    let unpin = Op::Unpin {
        node: F,
        pins: [0, 1, 2].map(|op| named(a2, op)).to_vec(),
    };
    assert_eq!(pins, [pin(1), pin(2), unpin]);

    // First the pins: the version that one of them keeps is replaced after that.
    publish(&mut state, C, vec![pins, file, dir]);
    let kept = state.snapshot();
    assert_eq!(kept.notices, BTreeSet::new());
    assert_eq!(contents(&state, F), inline(&[2, 1]));
    assert_eq!(kept.nodes[&D].place, before.nodes[&D].place);
    assert!(kept.nodes[&D].shown);
    assert_eq!(kept.nodes[&D].versions.len(), 1);
    let versions = |pins: &BTreeSet<(OpId, OpId)>| {
        let versions = pins.iter().map(|(_, version)| *version);
        versions.collect::<BTreeSet<_>>()
    };
    assert_eq!(kept.pins[&F].len(), 2);
    assert_eq!(versions(&kept.pins[&F]), versions(&before.pins[&F]));

    let confirmed = story.cut_device(X.0, &[x1]);
    give(&mut state, input(&story, confirmed));
    let after = state.snapshot();
    assert_eq!((after.nodes, after.pins), (kept.nodes, kept.pins));
    assert_eq!(after.notices, BTreeSet::new());
}

/// Several versions with different contents stay different, and the last one stays the last one.
#[test]
fn different_contents_are_kept_apart() {
    // The versions arrive in their order, or the last one comes first.
    for (is_reversed, equal) in [(false, 2), (true, 3)] {
        let mut story = Story::default();
        let a1 = story.write(A, None, &[], vec![create(F, ROOT)]);
        let mut versions = Vec::new();
        for (no, content) in [3, 1, 2, 1].into_iter().enumerate() {
            let ops = vec![Op::Put {
                node: F,
                base: vec![],
                manifest: Manifest::Inline(vec![chunk(content, 1)]),
                mtime: Mtime {
                    secs: no as i64,
                    nanos: 0,
                },
                exec: no == 3,
            }];
            let log = device(if is_reversed { 4 - no } else { no });
            versions.push(version(story.write(log, None, &[a1], ops), 0));
        }
        let x1 = story.write(X, None, &[StepNo(4)], vec![delete(F, &versions)]);
        story.write(B, None, &[x1], vec![]);
        story.cut_device(X.0, &[]);
        let mut state = state_of(&story);
        let before = node(&state, F);
        let ops = state.keep_deleted(op_id(&story, x1, 0));
        assert_eq!(ops.len(), 3);
        publish(&mut state, C, vec![ops]);
        let files = |view: &NodeView| {
            let files = view.versions.iter().map(|version| version.file.clone());
            files.collect::<Vec<_>>()
        };
        // The earlier one of the equal versions is gone.
        let mut expected = files(&before);
        expected.remove(equal);
        assert_eq!(files(&node(&state, F)), expected);
        assert_eq!(notices(&state), []);
    }
}

/// X:1 deletes F and cancels its pin, but it waits, or is lost, or all of it has an effect.
#[test]
fn answers_need_a_message() {
    let mut story = Story::default();
    let keep = Op::Pin {
        node: F,
        version: VersionId::SameEntry { op: 1 },
    };
    let a1 = story.write(A, None, &[], [file(F), vec![keep]].concat());
    let a2 = story.write(A, Some(a1), &[], vec![]);
    let cancel = Op::Unpin {
        node: F,
        pins: vec![version(a1, 2)],
    };
    let x1 = story.write(X, None, &[a2], vec![delete(F, &[version(a1, 1)]), cancel]);
    let removal = story.cut_device(X.0, &[]);
    for steps in [&[a1, x1][..], &[a1, x1, removal], &[a1, x1, a2]] {
        let mut state = new_state();
        for step in steps {
            give(&mut state, input(&story, *step));
        }
        let [deleted, cancelled] = [0, 1].map(|op| op_id(&story, x1, op));
        assert_eq!(state.confirm_delete(deleted), None);
        assert_eq!(state.keep_deleted(deleted), []);
        assert_eq!(state.confirm_unpin(cancelled), None);
        assert_eq!(state.keep_pinned(cancelled), []);
    }
}

proptest! {
    /// Whatever is lost, the user can give up on it. The answer is an entry that the format allows, and
    /// it ends exactly the message that the user has answered.
    #[test]
    fn every_message_can_be_dismissed(
        choices in choices(30),
        cuts in cut_choices(),
        seed: u64,
    ) {
        let (story, _) = story_with_cuts(&choices, &cuts);
        let (cuts, entries): (Vec<Input>, Vec<Input>) = random_order(&story, seed)
            .into_iter()
            .partition(|input| matches!(input, Input::Cut(_)));
        let inputs: Vec<Input> = cuts.into_iter().chain(with_unreadable(entries, seed)).collect();
        let mut state = new_state();
        for input in &inputs {
            give(&mut state, input.clone());
        }
        prop_assert_eq!(state.to_vouch(), BTreeSet::new());
        let before = state.snapshot();
        for end in lost(&state) {
            let mut left = lost(&state);
            left.remove(&end);
            let mut answered = state.clone();
            let ops = answered.dismiss(end);
            let _written = publish(&mut answered, C, vec![ops]);
            prop_assert_eq!(lost(&answered), left);
            let after = answered.snapshot();
            prop_assert_eq!((&after.nodes, &after.pins), (&before.nodes, &before.pins));
            #[cfg(feature = "reference")]
            {
                let written = _written.into_iter().map(Input::Entry);
                let inputs: Vec<Input> = inputs.iter().cloned().chain(written).collect();
                prop_assert_eq!(after, hikae_sim::reference::run(&inputs));
            }
        }
    }
}

/// X:1 to X:5 are lost, and B has settled X:2 already. The answers name only the others. An entry
/// without operations on files does not divide them.
#[test]
fn answer_names_only_what_was_asked() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], file(F));
    let x1 = story.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], 2)]);
    let x2 = story.write(X, Some(x1), &[], vec![create(D, ROOT)]);
    let x3 = story.write(X, Some(x2), &[], vec![rename(F, ROOT, "x")]);
    let x4 = story.write(X, Some(x3), &[], vec![]);
    let x5 = story.write(X, Some(x4), &[], vec![rename(F, ROOT, "y")]);
    let x6 = story.write(X, Some(x5), &[], vec![]);
    let b1 = story.write(B, None, &[a1], vec![settle(x2)]);
    let removal = story.cut_device(X.0, &[]);
    let removal_of_b = story.cut_device(B.0, &[b1]);

    let mut state = FolderState::new(C.0, BTreeSet::new(), []);
    for step in [removal, a1, x1, x2, x3, x4, x5, x6, b1] {
        give(&mut state, input(&story, step));
    }
    let settle = |step| Op::Settle {
        entry: head(&story, step),
    };
    assert_eq!(lost(&state), heads(&story, &[x5]));
    let all = state.dismiss(head(&story, x5));
    assert_eq!(all, [x5, x3, x1].map(settle));
    assert_eq!(state.dismiss(head(&story, x3)), [settle(x3), settle(x1)]);
    assert_eq!(state.dismiss(head(&story, x1)), [settle(x1)]);
    for step in [a1, x2, x4, x6, b1] {
        assert_eq!(state.dismiss(head(&story, step)), []);
    }

    publish(&mut state, C, vec![all]);
    assert_eq!(notices(&state), []);
    give(&mut state, input(&story, removal_of_b));
    assert_eq!(lost(&state), heads(&story, &[x2]));
    assert_eq!(state.dismiss(head(&story, x2)), [settle(x2)]);
}

/// B has settled X:3, which is empty, and X:5. So the answer does not name them.
#[test]
fn answer_leaves_out_what_is_settled() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], [file(F), file(G)].concat());
    let x1 = story.write(X, None, &[a1], vec![]);
    let x2 = story.write(X, Some(x1), &[], vec![put(F, &[version(a1, 1)], 2)]);
    let x3 = story.write(X, Some(x2), &[], vec![]);
    let x4 = story.write(X, Some(x3), &[], vec![put(F, &[version(x2, 0)], 3)]);
    let x5 = story.write(X, Some(x4), &[], vec![rename(G, ROOT, "g")]);
    let x6 = story.write(X, Some(x5), &[], vec![rename(F, ROOT, "f")]);
    let b1 = story.write(B, None, &[a1], vec![settle(x3), settle(x5)]);
    let closing = story.cut_log(X, None);
    let mut state = new_state();
    for step in [a1, x2, x3, x4, x5, x6, b1, closing] {
        give(&mut state, input(&story, step));
    }
    let settles = [x6, x4, x2].map(|step| Op::Settle {
        entry: head(&story, step),
    });
    assert_eq!(state.dismiss(head(&story, x6)), settles);
}

/// Somebody may still read X:2. The user can give up on X:3 all the same.
#[test]
fn chain_with_an_unreadable_entry_can_be_dismissed() {
    for content in [Content::Locked, Content::NewerFormat] {
        let mut story = Story::default();
        let x1 = story.write(X, None, &[], file(F));
        let x2 = story.unreadable(X, Some(x1), content);
        let x3 = story.write(X, Some(x2), &[], file(G));
        story.cut_device(X.0, &[]);
        let mut state = state_of(&story);
        assert_eq!(lost(&state), heads(&story, &[x3]));
        let settles = [x3, x1].map(|step| Op::Settle {
            entry: head(&story, step),
        });
        assert_eq!(state.dismiss(head(&story, x3)), settles);
        publish(&mut state, B, vec![settles.to_vec()]);
        assert_eq!(notices(&state), []);
    }
}
