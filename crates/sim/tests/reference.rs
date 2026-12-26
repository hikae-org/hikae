//! Checks the reference implementation of the synchronization rules.

use std::collections::{BTreeMap, BTreeSet};

use hikae_sim::reference::{covered, rejected, run, to_vouch, to_vouch_after};
use hikae_sim::scenarios;
use hikae_sim::story::{StepNo, Story, settle, settle_row, version};
use hikae_sim::switched_off::SCENARIOS;
use model::input::{Content, Entry, Input, LogId};
use model::snapshot::{LogEnd, Misplaced, Notice, OpId, Snapshot, Stop};
use wire::{
    ChunkRef, DeviceId, EntryRef, EpochId, Hash32, LogHead, Manifest, Mtime, NodeId, NodeKind, Op,
    VersionId,
};

// The order of the devices is A < B < C < X < Y.
const A: LogId = (DeviceId([0x0a; 32]), 1);
const B: LogId = (DeviceId([0x0b; 32]), 1);
const C: LogId = (DeviceId([0x0c; 32]), 1);
const X: LogId = (DeviceId([0x0f; 32]), 1);
const Y: LogId = (DeviceId([0x10; 32]), 1);
/// Another log of device X.
const X_NEW: LogId = (DeviceId([0x0f; 32]), 2);

const ROOT: NodeId = NodeId::ROOT;
// Files.
const F: NodeId = node_id(0xf1, 1);
const G: NodeId = node_id(0xf2, 1);
const H: NodeId = node_id(0xf3, 1);
// Folders.
const D: NodeId = node_id(0xd1, 2);
const E: NodeId = node_id(0xd2, 2);
const P: NodeId = node_id(0xd3, 2);
/// A symbolic link.
const L: NodeId = node_id(0xe1, 3);

/// The last byte of an ID is the kind of the node.
const fn node_id(byte: u8, kind: u8) -> NodeId {
    let mut id = [byte; 16];
    id[15] = kind;
    NodeId(id)
}

fn create(node: NodeId, parent: NodeId, name: &str) -> Op {
    Op::Create {
        node,
        parent,
        name: name.to_owned(),
    }
}

/// A new file in the root. Its first version is the second operation.
fn file(node: NodeId, content: u8) -> Vec<Op> {
    vec![create(node, ROOT, "file"), put(node, &[], content)]
}

fn put(node: NodeId, base: &[VersionId], content: u8) -> Op {
    Op::Put {
        node,
        base: base.to_vec(),
        manifest: Manifest::Inline(vec![ChunkRef {
            id: Hash32([content; 32]),
            len: 1,
        }]),
        mtime: Mtime { secs: 0, nanos: 0 },
        exec: false,
    }
}

fn rename(node: NodeId, parent: NodeId, name: &str) -> Op {
    Op::Move {
        node,
        parent,
        name: name.to_owned(),
    }
}

fn delete(node: NodeId, base: &[VersionId]) -> Op {
    Op::Delete {
        node,
        base: base.to_vec(),
    }
}

fn pin(node: NodeId, version: VersionId) -> Op {
    Op::Pin { node, version }
}

fn unpin(node: NodeId, pins: &[VersionId]) -> Op {
    Op::Unpin {
        node,
        pins: pins.to_vec(),
    }
}

/// A:1 creates the file f with one version, the contents 1.
fn start() -> (Story, StepNo) {
    let mut s = Story::default();
    let a1 = s.write(A, None, &[], file(F, 1));
    (s, a1)
}

/// X:1 and X:2 edit f one after another. The contents are 2 and 3.
fn two_edits() -> (Story, [StepNo; 3]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], 2)]);
    let x2 = s.write(X, Some(x1), &[], vec![put(F, &[version(x1, 0)], 3)]);
    (s, [a1, x1, x2])
}

fn entry(s: &Story, step: StepNo) -> Entry {
    match &s.numbered()[&step] {
        Input::Entry(entry) => entry.clone(),
        Input::Cut(cut) => panic!("{step:?} is a cut: {cut:?}"),
    }
}

fn head(s: &Story, step: StepNo) -> LogHead {
    entry(s, step).head()
}

fn heads(s: &Story, steps: &[StepNo]) -> BTreeSet<LogHead> {
    steps.iter().map(|step| head(s, *step)).collect()
}

fn hashes(s: &Story, steps: &[StepNo]) -> BTreeSet<Hash32> {
    steps.iter().map(|step| head(s, *step).hash).collect()
}

fn id(s: &Story, step: StepNo, op: u16) -> OpId {
    OpId {
        entry: head(s, step).hash,
        op,
    }
}

/// Everything that has arrived, but `last` comes at the end.
fn with_last(s: &Story, last: StepNo) -> Vec<Input> {
    let last = s.numbered()[&last].clone();
    let mut inputs = s.build();
    inputs.retain(|input| *input != last);
    inputs.push(last);
    inputs
}

fn permutations(inputs: &[Input]) -> Vec<Vec<Input>> {
    if inputs.is_empty() {
        return vec![vec![]];
    }
    let mut all = Vec::new();
    for i in 0..inputs.len() {
        let mut rest = inputs.to_vec();
        let first = rest.remove(i);
        for mut order in permutations(&rest) {
            order.insert(0, first.clone());
            all.push(order);
        }
    }
    all
}

/// The state in the end. It has to be the same in any order: all orders of up to 5 inputs are
/// tried, and a few orders of more.
fn state(inputs: &[Input]) -> Snapshot {
    let state = run(inputs);
    if inputs.len() <= 5 {
        for order in permutations(inputs) {
            assert_eq!(run(&order), state);
        }
    } else {
        let mut order = inputs.to_vec();
        order.reverse();
        for _ in 0..order.len() {
            order.rotate_left(1);
            assert_eq!(run(&order), state);
        }
    }
    state
}

fn state_of(s: &Story) -> Snapshot {
    state(&s.build())
}

fn versions(state: &Snapshot, node: NodeId) -> Vec<OpId> {
    let versions = &state.nodes[&node].versions;
    versions.iter().map(|version| version.id).collect()
}

/// The question whether this `Delete` closes one version.
fn asks_to_delete(delete: OpId, version: OpId) -> Notice {
    Notice::UnconfirmedDelete {
        delete,
        versions: [version].into(),
    }
}

/// The question whether this `Unpin` cancels one pin.
fn asks_to_unpin(unpin: OpId, pin: OpId) -> Notice {
    Notice::UnconfirmedUnpin {
        unpin,
        pins: [pin].into(),
    }
}

fn parent(state: &Snapshot, node: NodeId) -> Option<NodeId> {
    let place = state.nodes[&node].place.as_ref();
    place.map(|(parent, _)| *parent)
}

/// The entries that act, as the ends of their branches show them.
fn tips(state: &Snapshot) -> BTreeSet<LogHead> {
    let logs = state.logs.values();
    logs.flat_map(|log| log.tips.keys().copied()).collect()
}

fn times(state: &Snapshot) -> BTreeMap<LogHead, u64> {
    let logs = state.logs.values();
    logs.flat_map(|log| log.tips.clone()).collect()
}

fn stops(state: &Snapshot) -> BTreeMap<LogHead, Stop> {
    let logs = state.logs.values();
    logs.flat_map(|log| log.stops.clone()).collect()
}

fn recoverable(state: &Snapshot) -> BTreeSet<LogHead> {
    let ends = state.notices.iter().filter_map(|notice| match notice {
        Notice::Recoverable(end) => Some(*end),
        _ => None,
    });
    ends.collect()
}

#[test]
fn scenarios() {
    let names: BTreeSet<&str> = scenarios::all().iter().map(|s| s.name).collect();
    let off = SCENARIOS.iter().map(|(_, name, _)| *name);
    let off: BTreeSet<&str> = off.filter(|name| !names.contains(name)).collect();
    assert_eq!(names.len() + off.len(), 130);
    let names: Vec<&str> = names.into_iter().collect();
    scenarios::check(&names, |calls| {
        let inputs = calls.concat();
        let vouch = to_vouch_in_calls(calls, B.0);
        if calls.len() == inputs.len() {
            assert_eq!(vouch, to_vouch(&inputs, B.0));
        }
        (run(&inputs), vouch)
    });
}

/// The same as [`to_vouch`] if the inputs of each call arrive together, with no state between them.
fn to_vouch_in_calls(calls: &[Vec<Input>], own: DeviceId) -> BTreeSet<LogHead> {
    let (mut received, mut applied) = (vec![], BTreeSet::new());
    for call in calls {
        received.extend_from_slice(call);
        applied.extend(tips(&run(&received)));
    }
    // The cuts first, because then no entry stops to act when others come.
    received.sort_by_key(|input| matches!(input, Input::Entry(_)));
    to_vouch_after(&applied, &received, own)
}

#[test]
fn repeated_delivery_changes_nothing() {
    for scenario in scenarios::all() {
        let once = &scenario.inputs;
        let in_a_row: Vec<Input> = once.iter().flat_map(|i| [i.clone(), i.clone()]).collect();
        let again = [once.clone(), once.clone()].concat();
        for twice in [in_a_row, again] {
            assert_eq!(run(&twice), scenario.expected, "{}", scenario.name);
            assert_eq!(rejected(&twice), rejected(once), "{}", scenario.name);
            assert_eq!(
                to_vouch(&twice, B.0),
                to_vouch(once, B.0),
                "{}",
                scenario.name
            );
        }
    }
}

#[test]
fn wall_clock_does_not_matter() {
    let clocks: [fn(usize) -> i64; 4] = [
        |_| i64::MIN,
        |_| i64::MAX,
        |i| {
            if i.is_multiple_of(2) {
                i64::MIN
            } else {
                i64::MAX
            }
        },
        |i| 1000 - i as i64,
    ];
    for scenario in scenarios::all() {
        for clock in clocks {
            let mut inputs = scenario.inputs.clone();
            for (i, input) in inputs.iter_mut().enumerate() {
                if let Input::Entry(entry) = input
                    && let Content::Opened(body) = &mut entry.content
                {
                    body.wall_time_ms = clock(i);
                }
            }
            assert_eq!(run(&inputs), scenario.expected, "{}", scenario.name);
        }
    }
}

mod corners_without_a_scenario {
    use super::*;

    /// C deletes f without having seen the rename. A `Delete` of A had seen it, but closed
    /// nothing, so it does not count.
    #[test]
    fn deletion_that_closes_nothing_had_not_seen_the_rename() {
        let (mut s, a1) = start();
        let b1 = s.write(B, None, &[a1], vec![rename(F, ROOT, "b")]);
        s.write(C, None, &[a1], vec![delete(F, &[version(a1, 1)])]);
        s.write(A, Some(a1), &[b1], vec![delete(F, &[])]);
        let state = state_of(&s);
        assert_eq!(
            state.notices,
            BTreeSet::from([Notice::RenamedAndDeleted(F)])
        );

        // If it does close the version, then someone who had seen the rename deleted the file.
        let (mut s, a1) = start();
        let b1 = s.write(B, None, &[a1], vec![rename(F, ROOT, "b")]);
        s.write(C, None, &[a1], vec![delete(F, &[version(a1, 1)])]);
        s.write(A, Some(a1), &[b1], vec![delete(F, &[version(a1, 1)])]);
        assert_eq!(state_of(&s).notices, BTreeSet::new());
    }

    /// X edits f after seeing the rename, so the edit closes a version too. But C deletes f, and C
    /// had not seen the rename.
    #[test]
    fn edit_is_not_a_deletion() {
        let (mut s, a1) = start();
        let b1 = s.write(B, None, &[a1], vec![rename(F, ROOT, "b")]);
        let x1 = s.write(X, None, &[b1], vec![put(F, &[version(a1, 1)], 2)]);
        s.write(C, None, &[a1, x1], vec![delete(F, &[version(x1, 0)])]);
        let state = state_of(&s);
        assert!(!state.nodes[&F].shown);
        assert_eq!(
            state.notices,
            BTreeSet::from([Notice::RenamedAndDeleted(F)])
        );
    }

    /// X:2 renames f, and C deletes it. C had seen the rename if it names X:2 or a later entry of X.
    #[test]
    fn number_shows_whether_a_rename_was_seen() {
        /// Writes the deletion of f with the given operations. The steps are those of A and X.
        type Delete = fn(&mut Story, [StepNo; 4], Vec<Op>);
        let cases: [(&str, bool, Delete); 11] = [
            ("the entry before it", false, |s, [a1, x1, ..], ops| {
                s.write(C, None, &[a1, x1], ops);
            }),
            ("the rename", true, |s, [a1, _, x2, _], ops| {
                s.write(C, None, &[a1, x2], ops);
            }),
            ("a later entry", true, |s, [a1, .., x3], ops| {
                s.write(C, None, &[a1, x3], ops);
            }),
            (
                "a later entry that is missing",
                true,
                |s, [a1, .., x2, x3], ops| {
                    s.write(C, None, &[a1, x3], ops);
                    s.cut_log(X, Some(x2));
                    s.lose(x3);
                },
            ),
            ("in an earlier entry", true, |s, [a1, _, x2, _], ops| {
                let c1 = s.write(C, None, &[a1, x2], vec![]);
                s.write(C, Some(c1), &[], ops);
            }),
            (
                "in an entry that it names",
                false,
                |s, [a1, _, x2, _], ops| {
                    let b1 = s.write(B, None, &[a1, x2], vec![]);
                    s.write(C, None, &[a1, b1], ops);
                },
            ),
            (
                "another branch, same number",
                true,
                |s, [a1, x1, ..], ops| {
                    let x2b = s.write(X, Some(x1), &[], vec![]);
                    s.write(C, None, &[a1, x2b], ops);
                },
            ),
            (
                "another branch, smaller number",
                false,
                |s, [a1, ..], ops| {
                    let x1b = s.write(X, None, &[], vec![]);
                    s.write(C, None, &[a1, x1b], ops);
                },
            ),
            ("its own branch", true, |s, [_, x1, ..], ops| {
                s.write(X, Some(x1), &[], ops);
            }),
            ("its own log, smaller number", false, |s, [a1, ..], ops| {
                s.write(X, None, &[a1], ops);
            }),
            ("another log of the device", false, |s, [a1, ..], ops| {
                let new1 = s.write(X_NEW, None, &[a1], vec![]);
                s.write(X_NEW, Some(new1), &[], ops);
            }),
        ];
        for (name, was_seen, write) in cases {
            let (mut s, a1) = start();
            let x1 = s.write(X, None, &[a1], vec![]);
            let x2 = s.write(X, Some(x1), &[], vec![rename(F, ROOT, "x")]);
            let x3 = s.write(X, Some(x2), &[], vec![]);
            let deletion = vec![delete(F, &[version(a1, 1)])];
            write(&mut s, [a1, x1, x2, x3], deletion);
            let state = state_of(&s);
            assert!(!state.nodes[&F].shown, "{name}");
            let reported = state.notices.contains(&Notice::RenamedAndDeleted(F));
            assert_eq!(reported, !was_seen, "{name}");
        }
    }

    /// C had not seen the `Move` of d, but that one would have put d into itself.
    #[test]
    fn skipped_move_is_not_a_rename() {
        let mut s = Story::default();
        let a1 = s.write(A, None, &[], vec![create(D, ROOT, "d"), create(E, D, "e")]);
        let b1 = s.write(B, None, &[a1], vec![rename(D, E, "d")]);
        let deletions = vec![delete(D, &[version(a1, 0)]), delete(E, &[version(a1, 1)])];
        s.write(C, None, &[a1], deletions);
        let state = state_of(&s);
        assert_eq!(
            state.notices,
            BTreeSet::from([Notice::MoveSkipped(id(&s, b1, 0))])
        );
        assert!(!state.nodes[&D].shown);
    }

    /// Each entry of the log of X renames f. X was removed, and none of them counts.
    fn lost_renames(count: usize) -> (Story, StepNo, Vec<StepNo>) {
        let (mut s, a1) = start();
        let mut renames: Vec<StepNo> = Vec::new();
        for _ in 0..count {
            let last = renames.last().copied();
            renames.push(s.write(X, last, &[], vec![rename(F, ROOT, "x")]));
        }
        s.cut_device(X.0, &[]);
        (s, a1, renames)
    }

    /// B writes everything again that X:2 and X:3 did, and names their versions. But it does not
    /// settle the entries.
    #[test]
    fn only_a_settle_ends_the_message() {
        let (mut s, a1) = start();
        let x1 = s.unreadable(X, None, Content::Damaged);
        let ops = vec![put(F, &[version(a1, 1)], 2), create(D, ROOT, "d")];
        let x2 = s.write(X, Some(x1), &[], ops);
        let ops = vec![put(F, &[version(x2, 0)], 3), rename(F, D, "f")];
        let x3 = s.write(X, Some(x2), &[], ops);
        s.cut_log(X, None);

        let lost = [version(x2, 0), version(x3, 0)];
        let again = [
            create(D, ROOT, "d"),
            put(F, &[version(a1, 1)], 3),
            put(F, &lost, 3),
            rename(F, D, "f"),
            pin(F, lost[1]),
            delete(D, &[version(x2, 1)]),
            delete(F, &lost),
        ];
        let mut b = None;
        for op in again {
            b = Some(s.write(B, b, &[], vec![op]));
            assert_eq!(recoverable(&state_of(&s)), heads(&s, &[x3]));
        }
        b = Some(s.write(B, b, &[], vec![settle(x3)]));
        assert_eq!(recoverable(&state_of(&s)), heads(&s, &[x2]));
        s.write(B, b, &[], vec![settle(x2)]);
        assert_eq!(recoverable(&state_of(&s)), BTreeSet::new());
    }

    /// X:3 is missing, so there are two chains. The count does not get over the gap, but once X:3
    /// is here, it does.
    #[test]
    #[ignore = "a Settle names one entry, so there is nothing to count"]
    fn missing_entry_ends_the_count() {
        let (mut s, _, x) = lost_renames(5);
        let b1 = s.write(B, None, &[], vec![]);
        s.lose(x[2]);
        assert_eq!(recoverable(&state_of(&s)), heads(&s, &[x[1], x[4]]));

        for (count, left) in [
            (1, vec![x[1], x[3]]),
            (2, vec![x[1]]),
            (u32::MAX, vec![x[1]]),
        ] {
            let mut s = s.clone();
            s.write(B, Some(b1), &[], vec![settle_row(x[4], count)]);
            assert_eq!(recoverable(&state_of(&s)), heads(&s, &left), "{count}");
        }

        let (mut s, _, x) = lost_renames(5);
        s.write(B, None, &[], vec![settle_row(x[4], u32::MAX)]);
        assert_eq!(recoverable(&state_of(&s)), BTreeSet::new());
        s.lose(x[2]);
        assert_eq!(recoverable(&state_of(&s)), heads(&s, &[x[1]]));
    }

    /// Nobody can read the two entries in the middle, but they are counted.
    #[test]
    #[ignore = "a Settle names one entry, so there is nothing to count"]
    fn count_includes_unreadable_entries() {
        for content in [Content::Damaged, Content::Locked, Content::NewerFormat] {
            let (mut s, _) = start();
            let x1 = s.write(X, None, &[], vec![rename(F, ROOT, "x")]);
            let x2 = s.unreadable(X, Some(x1), content.clone());
            let x3 = s.unreadable(X, Some(x2), content);
            let x4 = s.write(X, Some(x3), &[], vec![rename(F, ROOT, "x")]);
            s.cut_device(X.0, &[]);
            for (count, left) in [(1, vec![x1]), (3, vec![x1]), (4, vec![])] {
                let mut s = s.clone();
                s.write(B, None, &[], vec![settle_row(x4, count)]);
                assert_eq!(recoverable(&state_of(&s)), heads(&s, &left), "{count}");
            }
        }
    }

    /// X:2a and X:2b come after X:1. Counting back from X:2a never gets to X:2b.
    #[test]
    #[ignore = "a Settle names one entry, so there is nothing to count"]
    fn count_follows_one_branch() {
        let (mut s, _, x) = lost_renames(2);
        let x2b = s.write(X, Some(x[0]), &[], vec![rename(F, ROOT, "x")]);
        assert_eq!(recoverable(&state_of(&s)), heads(&s, &[x[1], x2b]));
        s.write(B, None, &[], vec![settle_row(x[1], 9)]);
        assert_eq!(recoverable(&state_of(&s)), heads(&s, &[x2b]));
    }

    /// Two devices settle X:2 to X:4, and both name X:3. The entries around them are still one
    /// chain.
    #[test]
    fn settled_parts_may_overlap() {
        let (mut s, _, x) = lost_renames(5);
        let b1 = s.write(B, None, &[], vec![settle(x[2]), settle(x[1])]);
        let c1 = s.write(C, None, &[], vec![settle(x[3]), settle(x[2])]);
        assert_eq!(recoverable(&state_of(&s)), heads(&s, &[x[4]]));
        s.write(B, Some(b1), &[], vec![settle(x[4])]);
        assert_eq!(recoverable(&state_of(&s)), heads(&s, &[x[0]]));
        // Without C, nobody settles X:4 any more, but X:3 still is.
        s.cut_device(C.0, &[c1]);
        assert_eq!(recoverable(&state_of(&s)), heads(&s, &[x[3]]));
    }

    /// X:2 is lost behind a damaged entry, and some other entry settles it.
    #[test]
    fn only_an_acting_entry_of_a_device_in_the_group_settles() {
        /// Writes the entry that settles X:2. The step is an entry that is missing.
        type Write = fn(&mut Story, StepNo, Op);
        let cases: [(&str, bool, Write); 9] = [
            ("acts", true, |s, _, op| {
                s.write(C, None, &[], vec![op]);
            }),
            ("on another branch of the log of X", true, |s, _, op| {
                s.write(X, None, &[], vec![op]);
            }),
            ("past the end of its log", true, |s, _, op| {
                s.write(C, None, &[], vec![op]);
                s.cut_log(C, None);
            }),
            ("waits", false, |s, missing, op| {
                s.write(C, None, &[missing], vec![op]);
            }),
            ("after a missing entry", false, |s, _, op| {
                let c1 = s.write(C, None, &[], vec![]);
                s.write(C, Some(c1), &[], vec![op]);
                s.lose(c1);
            }),
            ("after a damaged entry", false, |s, _, op| {
                let c1 = s.unreadable(C, None, Content::Damaged);
                s.write(C, Some(c1), &[], vec![op]);
            }),
            ("removed after it", false, |s, _, op| {
                let c1 = s.write(C, None, &[], vec![op]);
                s.cut_device(C.0, &[c1]);
            }),
            ("removed, but vouched for", false, |s, _, op| {
                let c1 = s.write(C, None, &[], vec![op]);
                s.cut_device(C.0, &[]);
                s.write(B, None, &[c1], vec![]);
            }),
            ("removed, but the end is missing", false, |s, _, op| {
                let c1 = s.write(C, None, &[], vec![op]);
                let c1b = s.write(C, None, &[], vec![]);
                s.cut_device(C.0, &[c1, c1b]);
                s.lose(c1b);
            }),
        ];
        for (name, settles, write) in cases {
            let (mut s, _) = start();
            let missing = s.write(Y, None, &[], vec![]);
            s.lose(missing);
            let x1 = s.unreadable(X, None, Content::Damaged);
            let x2 = s.write(X, Some(x1), &[], vec![rename(F, ROOT, "x")]);
            s.cut_log(X, None);
            write(&mut s, missing, settle(x2));
            let left = if settles { vec![] } else { vec![x2] };
            assert_eq!(recoverable(&state_of(&s)), heads(&s, &left), "{name}");
        }
    }

    /// B:1 settles X:2 as soon as both can be used: once the secret of B:1 is here, and once X:2 is.
    #[test]
    fn settle_works_in_any_order() {
        let (mut s, a1, x) = lost_renames(2);
        let b1 = s.write(B, None, &[a1], vec![settle(x[1])]);
        let arrived = s.build();
        let mut locked = entry(&s, b1);
        locked.content = Content::Locked;
        let mut inputs = arrived.clone();
        inputs.retain(|input| *input != Input::Entry(entry(&s, b1)));
        inputs.push(Input::Entry(locked));
        assert_eq!(recoverable(&state(&inputs)), heads(&s, &[x[1]]));
        inputs.push(Input::Entry(entry(&s, b1)));
        assert_eq!(state(&inputs), state(&arrived));
        assert_eq!(recoverable(&state(&arrived)), heads(&s, &[x[0]]));

        s.lose(x[1]);
        assert_eq!(recoverable(&state_of(&s)), heads(&s, &[x[0]]));
    }

    /// The log of X is open, and X:1 is missing. B:1 names it only to settle it, so B:1 acts.
    #[test]
    fn nothing_waits_for_a_settled_entry() {
        let (mut s, a1) = start();
        let x1 = s.write(X, None, &[], vec![rename(F, ROOT, "x")]);
        let b1 = s.write(B, None, &[], vec![settle(x1)]);
        s.lose(x1);
        let state = state_of(&s);
        assert_eq!(tips(&state), heads(&s, &[a1, b1]));
        assert_eq!(stops(&state), BTreeMap::new());
    }

    #[test]
    fn settle_needs_the_whole_name() {
        let changes: [fn(&mut LogHead); 5] = [
            |_| {},
            |last| last.entry.device = Y.0,
            |last| last.entry.incarnation = 2,
            |last| last.entry.seq = 1,
            |last| last.hash = Hash32([7; 32]),
        ];
        for (i, change) in changes.into_iter().enumerate() {
            let (mut s, _, x) = lost_renames(2);
            let mut last = head(&s, x[1]);
            change(&mut last);
            let ops = vec![Op::Settle { entry: last }, settle(x[0])];
            s.write(B, None, &[], ops);
            let left = if i == 0 { vec![] } else { vec![x[1]] };
            assert_eq!(recoverable(&state_of(&s)), heads(&s, &left), "{i}");
        }

        // An entry in a wrong place does not exist, so it settles nothing.
        let (mut s, _, x) = lost_renames(1);
        let misplaced = s.write(X, Some(x[0]), &[], vec![]);
        s.set_number(misplaced, 3);
        s.write(B, None, &[], vec![settle(misplaced)]);
        assert_eq!(rejected(&s.build()).len(), 1);
        assert_eq!(recoverable(&state_of(&s)), heads(&s, &[x[0]]));
    }

    /// C:1 names an entry of X only to settle it. If there is no such entry, all entries of X with
    /// smaller numbers stand in for it, as for a name in `deps`. It does not matter whether X is
    /// closed.
    #[test]
    fn settle_makes_later_without_the_whole_name() {
        type Change = fn(&mut LogHead, x1: Hash32);
        let changes: [(u64, Change); 8] = [
            // X:3 is missing.
            (4, |_, _| {}),
            (4, |last, _| last.hash = Hash32([7; 32])),
            (4, |last, x1| last.hash = x1),
            (4, |last, _| last.entry.seq = 9),
            // Only X:1 has a smaller number, or none has.
            (3, |last, _| last.entry.seq = 2),
            (2, |last, _| last.entry.seq = 1),
            // Nothing in these logs acts.
            (2, |last, _| last.entry.device = Y.0),
            (2, |last, _| last.entry.incarnation = 2),
        ];
        for (i, (time, change)) in changes.into_iter().enumerate() {
            for closed in [false, true] {
                let (mut s, [a1, x1, x2]) = two_edits();
                let x3 = s.write(X, Some(x2), &[], vec![]);
                s.lose(x3);
                if closed {
                    s.cut_log(X, None);
                }
                let mut last = head(&s, x3);
                change(&mut last, head(&s, x1).hash);
                let c1 = s.write(C, None, &[a1], vec![Op::Settle { entry: last }]);
                assert_eq!(times(&state_of(&s))[&head(&s, c1)], time, "{i}");
            }
        }

        // An entry in a wrong place does not exist.
        let (mut s, [a1, _, x2]) = two_edits();
        let misplaced = s.write(X, Some(x2), &[], vec![]);
        s.set_number(misplaced, 4);
        let c1 = s.write(C, None, &[a1], vec![settle(misplaced)]);
        assert_eq!(rejected(&s.build()).len(), 1);
        assert_eq!(times(&state_of(&s))[&head(&s, c1)], 4);
    }

    /// The names are made up. All entries here would stand in for them, B:2 itself and those after
    /// it too. Only B:1 is left, and B:2 follows it anyway. Without the names, all times are the same.
    #[test]
    fn made_up_name_does_not_make_an_entry_follow_itself() {
        let history = |made_up: bool| {
            let mut s = Story::default();
            let b1 = s.write(B, None, &[], vec![]);
            let settles = [B, C].map(|(device, incarnation)| Op::Settle {
                entry: LogHead {
                    entry: EntryRef {
                        device,
                        incarnation,
                        seq: 9,
                    },
                    hash: Hash32([7; 32]),
                },
            });
            let ops = if made_up { settles.to_vec() } else { vec![] };
            let b2 = s.write(B, Some(b1), &[], ops);
            let b3 = s.write(B, Some(b2), &[], vec![]);
            let c1 = s.write(C, None, &[b3], vec![]);
            let expected = [(b3, 3), (c1, 4)].map(|(step, time)| (head(&s, step), time));
            assert_eq!(times(&state_of(&s)), BTreeMap::from(expected));
        };
        history(false);
        history(true);
    }

    /// C was removed, so nothing is settled. But C:1 still acts, and it is later than X:2.
    #[test]
    fn settle_of_a_removed_device_is_later_too() {
        let (mut s, [a1, _, x2]) = two_edits();
        let c1 = s.write(C, None, &[a1], vec![settle(x2)]);
        s.cut_device(C.0, &[c1]);
        assert_eq!(times(&state_of(&s))[&head(&s, c1)], 4);
    }

    #[test]
    fn every_settle_of_an_entry_makes_it_later() {
        let (s, [a1, x1, x2]) = two_edits();
        for both in [[x1, x2], [x2, x1]] {
            let mut s = s.clone();
            let c1 = s.write(C, None, &[a1], both.map(settle).to_vec());
            assert_eq!(times(&state_of(&s))[&head(&s, c1)], 4);
        }
    }

    /// An `Ack` in C:1 would say nothing about X:2, although C:1 is later.
    #[test]
    fn settled_entry_is_not_covered() {
        let (mut s, [a1, x1, x2]) = two_edits();
        let c1 = s.write(C, None, &[a1], vec![settle(x2), settle(x1)]);
        let head = head(&s, c1);
        assert_eq!(times(&state_of(&s))[&head], 4);
        assert_eq!(covered(&s.build(), head.hash), hashes(&s, &[a1, c1]));
    }

    /// B:2 stands in for no entry that Y:1 has made up, because it follows Y:1 through C:1 and B:1. So
    /// B:2 is still later than X:1, which stands in for the missing X:2. The same with a made-up name
    /// in `deps`: it does not make Y:1 wait, because the log of B is closed.
    #[test]
    fn entry_that_follows_does_not_stand_in() {
        for in_deps in [false, true] {
            let mut s = Story::default();
            let missing = s.write(B, None, &[], vec![]);
            s.set_number(missing, 9);
            s.lose(missing);
            let y1 = if in_deps {
                s.write(Y, None, &[missing], vec![])
            } else {
                s.write(Y, None, &[], vec![settle(missing)])
            };
            let c1 = s.write(C, None, &[y1], vec![]);
            let b1 = s.write(B, None, &[c1], vec![]);
            let x1 = s.write(X, None, &[y1, b1], vec![]);
            let x2 = s.write(X, Some(x1), &[], vec![]);
            let b2 = s.write(B, Some(b1), &[], vec![settle(x2)]);
            s.lose(x2);
            s.cut_log(B, None);
            let expected = [(y1, 1), (c1, 2), (x1, 4), (b2, 5)];
            let expected = expected.map(|(step, time)| (head(&s, step), time));
            assert_eq!(times(&state_of(&s)), BTreeMap::from(expected));
        }
    }

    /// X has a fork. X:3a cannot act, and all entries of X with smaller numbers would stand in for
    /// it. But X:1b follows B:1, and so does X:2b. That leaves only X:1a.
    #[test]
    fn settle_cannot_make_a_circle() {
        let mut s = Story::default();
        let x1a = s.write(X, None, &[], vec![]);
        let x2a = s.unreadable(X, Some(x1a), Content::Damaged);
        let x3a = s.write(X, Some(x2a), &[], vec![rename(F, ROOT, "x")]);
        let b1 = s.write(B, None, &[], vec![settle(x3a)]);
        let x1b = s.write(X, None, &[b1], vec![]);
        let x2b = s.write(X, Some(x1b), &[], vec![]);
        let expected = [(x1a, 1), (b1, 2), (x2b, 4)].map(|(step, time)| (head(&s, step), time));
        assert_eq!(times(&state_of(&s)), BTreeMap::from(expected));

        // Here the entry with the `Settle` has such a number itself.
        let mut s = Story::default();
        let x1a = s.write(X, None, &[], vec![]);
        let x2a = s.unreadable(X, Some(x1a), Content::Damaged);
        let x3a = s.write(X, Some(x2a), &[], vec![rename(F, ROOT, "x")]);
        let x1b = s.write(X, None, &[], vec![settle(x3a)]);
        let expected = [(x1a, 1), (x1b, 2)].map(|(step, time)| (head(&s, step), time));
        assert_eq!(times(&state_of(&s)), BTreeMap::from(expected));
    }

    /// X:2 acts after the end of the log, so the user sees that X:3 is damaged. That X:4 is settled
    /// does not repair the log.
    #[test]
    fn settle_does_not_hide_a_stop() {
        let (mut s, [_, x1, x2]) = two_edits();
        let x3 = s.unreadable(X, Some(x2), Content::Damaged);
        let x4 = s.write(X, Some(x3), &[], vec![rename(F, ROOT, "x")]);
        s.cut_log(X, Some(x1));
        let stop = BTreeMap::from([(head(&s, x3), Stop::Damaged)]);
        let state = state_of(&s);
        assert_eq!(stops(&state), stop);
        assert_eq!(recoverable(&state), heads(&s, &[x4]));

        s.write(B, None, &[], vec![settle(x4), settle(x3)]);
        let state = state_of(&s);
        assert_eq!(stops(&state), stop);
        assert_eq!(state.notices, BTreeSet::new());
    }

    /// X:1 acts, because C vouches for it. X:2 is lost. The `Settle` in B:1 names both, but it only
    /// ends the message about X:2.
    #[test]
    fn settle_ends_only_the_message_about_a_loss() {
        let history = |settles: bool| {
            let mut s = Story::default();
            let mut ops = file(F, 1);
            ops.push(pin(F, VersionId::SameEntry { op: 1 }));
            let a1 = s.write(A, None, &[], ops);
            let ops = vec![
                rename(F, ROOT, "x"),
                delete(F, &[version(a1, 1)]),
                unpin(F, &[version(a1, 2)]),
            ];
            let x1 = s.write(X, None, &[a1], ops);
            let x2 = s.write(X, Some(x1), &[], vec![put(F, &[version(a1, 1)], 2)]);
            s.write(C, None, &[x1], vec![]);
            let ops = match settles {
                true => vec![settle(x2), settle(x1)],
                false => vec![],
            };
            let b1 = s.write(B, None, &[a1], ops);
            let removal = s.cut_device(X.0, &[]);
            let mut state = state_of(&s);
            state.logs.remove(&B);
            let vouch = to_vouch(&with_last(&s, removal), B.0);
            assert_eq!(vouch, heads(&s, &[x2]));
            assert_eq!(
                covered(&s.build(), head(&s, b1).hash),
                hashes(&s, &[a1, b1])
            );
            let questions = BTreeSet::from([
                asks_to_delete(id(&s, x1, 1), id(&s, a1, 1)),
                asks_to_unpin(id(&s, x1, 2), id(&s, a1, 2)),
            ]);
            (state, questions, Notice::Recoverable(head(&s, x2)))
        };
        let (mut reported, questions, loss) = history(false);
        let (settled, ..) = history(true);
        assert_eq!(settled.notices, questions);
        assert_eq!(settled.nodes[&F].place, Some((ROOT, "x".to_owned())));
        assert!(reported.notices.remove(&loss));
        assert_eq!(settled, reported);
    }

    /// A:1 creates f and pins its version. It also creates the folder d.
    fn pinned_file_and_folder() -> (Story, StepNo) {
        let mut s = Story::default();
        let mut ops = file(F, 1);
        ops.push(pin(F, VersionId::SameEntry { op: 1 }));
        ops.push(create(D, ROOT, "d"));
        let a1 = s.write(A, None, &[], ops);
        (s, a1)
    }

    /// What X does in X:1, and how C keeps what is there. All names are from A:1.
    struct Question {
        change: fn(StepNo) -> Op,
        keep: fn(StepNo) -> Vec<Op>,
        notice: fn(OpId, OpId) -> Notice,
        /// The operation of A:1 that X would undo.
        about: u16,
    }

    const QUESTIONS: [Question; 3] = [
        Question {
            change: |a1| delete(F, &[version(a1, 1)]),
            keep: |a1| vec![put(F, &[version(a1, 1)], 1)],
            notice: asks_to_delete,
            about: 1,
        },
        Question {
            change: |a1| delete(D, &[version(a1, 3)]),
            keep: |a1| vec![create(D, ROOT, "d"), delete(D, &[version(a1, 3)])],
            notice: asks_to_delete,
            about: 3,
        },
        Question {
            change: |a1| unpin(F, &[version(a1, 2)]),
            keep: |a1| vec![pin(F, version(a1, 1)), unpin(F, &[version(a1, 2)])],
            notice: asks_to_unpin,
            about: 2,
        },
    ];

    /// The version of f, the version of d and the pin of f.
    fn what_is_there(state: &Snapshot) -> [Vec<OpId>; 3] {
        let pins = state.pins.get(&F).into_iter().flatten();
        let pins = pins.map(|(pin, _)| *pin).collect();
        [versions(state, F), versions(state, D), pins]
    }

    /// B settles X:1 while it is lost. Then C vouches for it, so it acts after all, and the user has
    /// to be asked. Another `Settle` does not change this.
    #[test]
    fn settle_does_not_hide_a_question() {
        for Question {
            change,
            notice,
            about,
            ..
        } in QUESTIONS
        {
            let (mut s, a1) = pinned_file_and_folder();
            let x1 = s.write(X, None, &[a1], vec![change(a1)]);
            s.cut_device(X.0, &[]);
            let b1 = s.write(B, None, &[a1], vec![settle(x1)]);
            assert_eq!(state_of(&s).notices, BTreeSet::new());

            s.write(C, None, &[a1, x1], vec![]);
            let question = BTreeSet::from([notice(id(&s, x1, 0), id(&s, a1, about))]);
            assert_eq!(state_of(&s).notices, question);
            s.write(B, Some(b1), &[x1], vec![settle(x1)]);
            let state = state_of(&s);
            assert_eq!(state.notices, question);
            let kept = [1, 3, 2].map(|op| vec![id(&s, a1, op)]);
            assert_eq!(what_is_there(&state), kept);
        }
    }

    /// C:1 keeps what X:1 would take away. Later removals of X and of C can cover X:1 and C:1 or not.
    /// Whatever arrives, and in any order, the answer stays, and nobody asks again.
    #[test]
    fn answer_outlives_all_removals() {
        for (i, Question { change, keep, .. }) in QUESTIONS.into_iter().enumerate() {
            let (mut s, a1) = pinned_file_and_folder();
            let x1 = s.write(X, None, &[a1], vec![change(a1)]);
            let b1 = s.write(B, None, &[a1, x1], vec![]);
            let c1 = s.write(C, None, &[a1, b1], keep(a1));
            let entries = s.build();
            let mut kept = [1, 3, 2].map(|op| vec![id(&s, a1, op)]);
            kept[i] = vec![id(&s, c1, 0)];

            let first = s.cut_device(X.0, &[]);
            let later = [
                s.cut_device(X.0, &[x1]),
                s.cut_device(X.0, &[]),
                s.cut_device(C.0, &[c1]),
            ];
            for some in 0..8_usize {
                let chosen = (0..3).filter(|k| some & (1 << k) != 0).map(|k| later[k]);
                let cuts: Vec<Input> = std::iter::once(first)
                    .chain(chosen)
                    .map(|step| s.numbered()[&step].clone())
                    .collect();
                for order in permutations(&cuts) {
                    for inputs in [
                        [entries.clone(), order.clone()].concat(),
                        [order, entries.clone()].concat(),
                    ] {
                        let state = run(&inputs);
                        assert_eq!(what_is_there(&state), kept, "{i}, {some}");
                        assert_eq!(state.notices, BTreeSet::new(), "{i}, {some}");
                    }
                }
            }
        }
    }

    /// C was removed, and C:1 does not count. So its answer is lost, and the user sees this. If B
    /// vouches for C:1, everything is kept. But a `Delete` or an `Unpin` of C needs the user too.
    #[test]
    fn answer_past_a_removal_is_not_lost_silently() {
        for (i, question) in QUESTIONS.into_iter().enumerate() {
            let (mut s, a1) = pinned_file_and_folder();
            let x1 = s.write(X, None, &[a1], vec![(question.change)(a1)]);
            let b1 = s.write(B, None, &[a1, x1], vec![]);
            let c1 = s.write(C, None, &[a1, b1], (question.keep)(a1));
            s.cut_device(X.0, &[]);
            s.cut_device(C.0, &[]);
            let lost = Notice::Recoverable(head(&s, c1));
            let about = id(&s, a1, question.about);
            let asked = (question.notice)(id(&s, x1, 0), about);
            let both = BTreeSet::from([asked.clone(), lost.clone()]);
            assert_eq!(state_of(&s).notices, both);

            // Now the change of X:1 has an effect, but there is still a message.
            let mut covered = s.clone();
            covered.cut_device(X.0, &[x1]);
            let state = state_of(&covered);
            assert_eq!(state.notices, BTreeSet::from([lost]));
            assert_eq!(what_is_there(&state)[i], []);

            s.write(B, Some(b1), &[c1], vec![]);
            let state = state_of(&s);
            assert!(what_is_there(&state)[i].contains(&id(&s, c1, 0)));
            let questions = if i == 0 {
                BTreeSet::new()
            } else {
                BTreeSet::from([asked, (question.notice)(id(&s, c1, 1), about)])
            };
            assert_eq!(state.notices, questions);
        }
    }

    /// X:2 and X:3 change no files. Nobody has to restore them.
    #[test]
    fn only_changes_of_files_are_reported() {
        let (mut s, _, x) = lost_renames(1);
        let others = vec![
            Op::PackAdded {
                storage_node: Y.0,
                pack_id: Hash32([1; 32]),
                chunks: vec![],
            },
            Op::PackRetired {
                storage_node: Y.0,
                pack_id: Hash32([1; 32]),
            },
            Op::Ack {
                group: Hash32([2; 32]),
            },
            settle(x[0]),
        ];
        let x2 = s.write(X, Some(x[0]), &[], others);
        s.write(X, Some(x2), &[], vec![]);
        assert_eq!(recoverable(&state_of(&s)), heads(&s, &[x[0]]));
        s.write(B, None, &[], vec![settle(x[0])]);
        assert_eq!(state_of(&s).notices, BTreeSet::new());
    }

    /// X:1 can still act, but X:2 is damaged. So X:3 is lost, and both are shown.
    #[test]
    fn waiting_entry_does_not_hide_a_loss() {
        for is_locked in [true, false] {
            let (mut s, _) = start();
            let c1 = s.write(C, None, &[], vec![]);
            s.lose(c1);
            let (x1, stop) = if is_locked {
                (s.unreadable(X, None, Content::Locked), Stop::Locked)
            } else {
                let x1 = s.write(X, None, &[c1], vec![rename(F, ROOT, "x")]);
                (x1, Stop::Dependencies(heads(&s, &[c1])))
            };
            let x2 = s.unreadable(X, Some(x1), Content::Damaged);
            let x3 = s.write(X, Some(x2), &[], vec![rename(F, ROOT, "x")]);
            let stop = BTreeMap::from([(head(&s, x1), stop)]);
            let open = state_of(&s);
            assert_eq!(stops(&open), stop);
            assert_eq!(open.notices, BTreeSet::new());

            s.cut_log(X, None);
            let closed = state_of(&s);
            assert_eq!(stops(&closed), stop);
            assert_eq!(recoverable(&closed), heads(&s, &[x3]));
        }
    }

    #[test]
    fn best_copy_of_an_entry_stays() {
        let (s, [_, x1, _]) = two_edits();
        let place = s
            .build()
            .iter()
            .position(|input| matches!(input, Input::Entry(e) if e.hash == head(&s, x1).hash))
            .expect("X:1 has arrived");
        let with = |content: Content| {
            let mut entry = entry(&s, x1);
            entry.content = content;
            Input::Entry(entry)
        };
        let opened = entry(&s, x1).content;
        // From the least that can be known to the most.
        let ranks = [
            Content::Locked,
            Content::NewerFormat,
            Content::Damaged,
            opened,
        ];
        let stops_of = |content: &Content| match content {
            Content::Locked => Some(Stop::Locked),
            Content::NewerFormat => Some(Stop::NewerFormat),
            Content::Damaged => Some(Stop::Damaged),
            Content::Opened(_) => None,
        };
        let mut seen = 0;
        for some in 1..16_usize {
            let copies: Vec<&Content> = (0..4)
                .filter(|i| some & (1 << i) != 0)
                .map(|i| &ranks[i])
                .collect();
            let mut inputs = s.build();
            inputs.remove(place);
            inputs.extend(copies.iter().map(|content| with((*content).clone())));
            let state = state(&inputs);
            let best = copies.last().expect("one copy at least");
            assert_eq!(
                state.logs[&X].stops.values().next(),
                stops_of(best).as_ref()
            );
            assert_eq!(state.logs[&X].tips.is_empty(), stops_of(best).is_some());
            seen += 1;
        }
        assert_eq!(seen, 15);
    }
}

// Which entries are accepted

/// B:2 names an entry that comes before the one that B:1 names.
#[test]
fn lower_number_in_deps_is_allowed() {
    let (mut s, a1) = start();
    let a2 = s.write(A, Some(a1), &[], vec![]);
    let b1 = s.write(B, None, &[a2], vec![]);
    let b2 = s.write(B, Some(b1), &[a1], vec![put(F, &[version(a1, 1)], 2)]);
    let state = state_of(&s);
    assert_eq!(
        times(&state),
        BTreeMap::from([(head(&s, a2), 2), (head(&s, b2), 4)])
    );
    assert_eq!(versions(&state, F), [id(&s, b2, 0)]);
    assert_eq!(stops(&state), BTreeMap::new());

    let (mut s, a1) = start();
    let a2 = s.write(A, Some(a1), &[], vec![]);
    let b1 = s.write(B, None, &[a1, a2], vec![put(F, &[version(a1, 1)], 2)]);
    let state = state_of(&s);
    assert_eq!(
        times(&state),
        BTreeMap::from([(head(&s, a2), 2), (head(&s, b1), 3)])
    );
    assert_eq!(versions(&state, F), [id(&s, b1, 0)]);
}

#[test]
fn another_hash_is_another_branch() {
    let (mut s, a1) = start();
    let other = s.write(A, None, &[], vec![]);
    s.lose(other);
    let b1 = s.write(B, None, &[other], file(G, 2));
    let state = state_of(&s);
    assert_eq!(head(&s, a1).entry, head(&s, other).entry);
    assert_eq!(tips(&state), heads(&s, &[a1]));
    let named = heads(&s, &[other]);
    assert_eq!(
        stops(&state),
        BTreeMap::from([(head(&s, b1), Stop::Dependencies(named))])
    );
    assert!(!state.nodes.contains_key(&G));
}

fn epoch(number: u32, hash: u8) -> EpochId {
    EpochId {
        number,
        hash: Hash32([hash; 32]),
    }
}

/// Each history has an entry in a wrong place and an entry of the same log after it.
#[test]
fn misplaced_entry_is_not_accepted() {
    let edit = |a1| vec![put(F, &[version(a1, 1)], 9)];
    type Misplace = fn(&mut Story, StepNo, StepNo, StepNo);
    // Log and previous entry of the wrong one, then what else is wrong with it.
    let cases: [(&str, Misplaced, bool, Misplace); 8] = [
        (
            "older epoch",
            Misplaced::OlderEpoch,
            true,
            |s, x1, bad, _| {
                s.set_epoch(x1, epoch(2, 5));
                s.set_epoch(bad, epoch(1, 9));
            },
        ),
        (
            "smaller hash",
            Misplaced::OlderEpoch,
            true,
            |s, x1, bad, _| {
                s.set_epoch(x1, epoch(2, 5));
                s.set_epoch(bad, epoch(2, 4));
            },
        ),
        (
            "number left out",
            Misplaced::Number,
            true,
            |s, _, bad, _| {
                s.set_number(bad, 3);
            },
        ),
        (
            "number repeated",
            Misplaced::Number,
            true,
            |s, x1, bad, _| {
                s.set_epoch(x1, epoch(2, 5));
                s.set_epoch(bad, epoch(1, 9));
                s.set_number(bad, 5);
            },
        ),
        ("other log", Misplaced::OtherLog, false, |_, _, _, _| {}),
        (
            "other log and everything else",
            Misplaced::OtherLog,
            false,
            |s, _, bad, a1| {
                s.set_epoch(a1, epoch(3, 5));
                s.set_epoch(bad, epoch(1, 9));
                s.set_number(bad, 7);
            },
        ),
        (
            "first number",
            Misplaced::FirstEntry,
            true,
            |s, _, bad, _| {
                s.set_number(bad, 1);
            },
        ),
        (
            "first number in another log",
            Misplaced::FirstEntry,
            false,
            |s, _, bad, _| s.set_number(bad, 1),
        ),
    ];
    for (name, why, in_its_log, misplace) in cases {
        let (mut s, a1) = start();
        let x1 = s.write(X, None, &[a1], file(G, 2));
        let prev = if in_its_log { x1 } else { a1 };
        let bad = s.write(X, Some(prev), &[], edit(a1));
        misplace(&mut s, x1, bad, a1);
        let refused = head(&s, bad);

        let inputs = s.build();
        assert_eq!(
            rejected(&inputs),
            BTreeMap::from([(refused, why)]),
            "{name}"
        );
        let mut without = inputs.clone();
        without.retain(|input| *input != Input::Entry(entry(&s, bad)));
        assert_eq!(state(&inputs), state(&without), "{name}");
        assert_eq!(tips(&run(&inputs)), heads(&s, &[a1, x1]), "{name}");

        // Nobody can name it either, and what comes after it waits. The name of what is missing
        // comes from the entry that waits.
        let after = s.write(X, Some(bad), &[], edit(a1));
        s.set_number(after, 9);
        let b1 = s.write(B, None, &[a1, bad], file(H, 3));
        let mut missing = refused;
        missing.entry.seq = 8;
        let inputs = s.build();
        assert_eq!(
            rejected(&inputs),
            BTreeMap::from([(refused, why)]),
            "{name}"
        );
        assert_eq!(
            stops(&state(&inputs)),
            BTreeMap::from([
                (head(&s, after), Stop::Previous(missing)),
                (head(&s, b1), Stop::Dependencies(BTreeSet::from([refused]))),
            ]),
            "{name}"
        );
    }

    // Without an entry before it, only the first one is right.
    let (mut s, a1) = start();
    let second = s.write(X, None, &[], edit(a1));
    s.set_number(second, 2);
    let inputs = s.build();
    assert_eq!(
        rejected(&inputs),
        BTreeMap::from([(head(&s, second), Misplaced::FirstEntry)])
    );
    assert_eq!(state(&inputs), run(&inputs[..1]));
}

#[test]
fn entry_without_a_previous_one_waits() {
    for number in [2, 3] {
        let (mut s, a1) = start();
        let x1 = s.write(X, None, &[a1], file(G, 2));
        let x2 = s.write(X, Some(x1), &[], vec![put(G, &[version(x1, 1)], 3)]);
        s.set_number(x2, number);
        let after = s.write(X, Some(x2), &[], vec![]);
        let arrived = s.build();

        s.lose(x1);
        let mut missing = head(&s, x1);
        missing.entry.seq = number - 1;
        assert_eq!(rejected(&s.build()), BTreeMap::new());
        let waiting = state_of(&s);
        assert_eq!(tips(&waiting), heads(&s, &[a1]));
        // The entry after it waits as well, but only one of them is listed.
        assert_eq!(
            stops(&waiting),
            BTreeMap::from([(head(&s, x2), Stop::Previous(missing))])
        );

        if number == 2 {
            assert_eq!(rejected(&arrived), BTreeMap::new());
            assert_eq!(tips(&state(&arrived)), heads(&s, &[a1, after]));
        } else {
            assert_eq!(
                rejected(&arrived),
                BTreeMap::from([(head(&s, x2), Misplaced::Number)])
            );
            assert_eq!(tips(&state(&arrived)), heads(&s, &[a1, x1]));
        }
    }
}

/// C:7 names X:3 as the entry before it. As long as X:2 is missing, nobody can tell that this is
/// wrong. But C:7 is not on the branch of X:3, so neither of them hides the other.
#[test]
fn branch_stays_in_one_log() {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let x3 = s.write(X, Some(x2), &[], vec![put(F, &[version(a1, 1)], 2)]);
    let c7 = s.write(C, Some(x3), &[], vec![put(G, &[], 3)]);
    s.set_number(c7, 7);
    let arrived = s.build();
    s.lose(x2);
    let mut missing = head(&s, x3);
    missing.entry = head(&s, c7).entry;
    missing.entry.seq = 6;
    assert_eq!(rejected(&s.build()), BTreeMap::new());
    assert_eq!(
        stops(&state_of(&s)),
        BTreeMap::from([
            (head(&s, x3), Stop::Previous(head(&s, x2))),
            (head(&s, c7), Stop::Previous(missing)),
        ])
    );
    let refused = BTreeMap::from([(head(&s, c7), Misplaced::OtherLog)]);
    assert_eq!(rejected(&arrived), refused);

    s.cut_log(X, Some(x1));
    s.cut_log(C, None);
    assert_eq!(recoverable(&state_of(&s)), heads(&s, &[x3, c7]));
}

#[test]
fn unlocked_entry_continues_the_log() {
    let (s, [a1, x1, x2]) = two_edits();
    let opened = s.build();
    let mut locked = opened.clone();
    for input in &mut locked {
        if let Input::Entry(entry) = input
            && entry.hash == head(&s, x1).hash
        {
            entry.content = Content::Locked;
        }
    }
    let waiting = state(&locked);
    assert_eq!(tips(&waiting), heads(&s, &[a1]));
    assert_eq!(
        stops(&waiting),
        BTreeMap::from([(head(&s, x1), Stop::Locked)])
    );

    locked.push(Input::Entry(entry(&s, x1)));
    let state = state(&locked);
    assert_eq!(state, run(&opened));
    assert_eq!(tips(&state), heads(&s, &[a1, x2]));
    assert_eq!(versions(&state, F), [id(&s, x2, 0)]);
}

// Vouching

/// X:2 is past the removal and nobody names it. It has to be vouched for only if it acted
/// before the removal arrived.
#[test]
fn applied_entries_have_to_be_vouched_for() {
    let (mut s, [a1, x1, x2]) = two_edits();
    let b1 = s.write(B, None, &[a1, x1], file(G, 4));
    let removal = s.cut_device(X.0, &[x1]);
    assert_eq!(
        to_vouch(&with_last(&s, removal), B.0),
        heads(&s, &[x2]),
        "X:2 came before the removal"
    );
    assert_eq!(
        to_vouch(&with_last(&s, x2), B.0),
        BTreeSet::new(),
        "X:2 came after the removal"
    );

    // Once its own entry names X:2, nothing is left.
    s.write(B, Some(b1), &[x2], vec![]);
    let mut inputs = with_last(&s, removal);
    inputs.swap(4, 5);
    assert_eq!(to_vouch(&inputs[..5], B.0), heads(&s, &[x2]));
    assert_eq!(to_vouch(&inputs, B.0), BTreeSet::new());
}

/// Only the last entry of each branch is named. The ones before it follow from it.
#[test]
fn last_entries_of_all_branches_are_vouched_for() {
    let (mut s, [_, x1, x2]) = two_edits();
    let x3 = s.write(X, Some(x2), &[], vec![]);
    let x2b = s.write(X, Some(x1), &[], vec![]);
    let new1 = s.write(X_NEW, None, &[], vec![]);
    let removal = s.cut_device(X.0, &[]);
    assert_eq!(
        to_vouch(&with_last(&s, removal), B.0),
        heads(&s, &[x3, x2b, new1])
    );
}

/// Both removals name entries that are missing. Nobody vouches for Y:1, so X:1 waits for it, and
/// B:1 waits for X:1. All three have acted before, but B was not removed. B:1 already vouches for
/// X:1, so for B and for A only Y:1 is left. Once somebody vouches for it too, all of them act.
#[test]
fn only_entries_of_removed_devices_are_vouched_for() {
    let mut s = Story::default();
    let y1 = s.write(Y, None, &[], vec![]);
    let y2 = s.write(Y, Some(y1), &[], vec![]);
    let x1 = s.write(X, None, &[y1], vec![]);
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let b1 = s.write(B, None, &[x1], vec![]);
    s.lose(y2);
    s.lose(x2);
    assert_eq!(tips(&state_of(&s)), heads(&s, &[y1, x1, b1]));

    let removals = [s.cut_device(X.0, &[x2]), s.cut_device(Y.0, &[y2])];
    for last in removals {
        let inputs = with_last(&s, last);
        assert_eq!(tips(&run(&inputs)), BTreeSet::new());
        for own in [A, B] {
            assert_eq!(to_vouch(&inputs, own.0), heads(&s, &[y1]));
        }

        let mut s = s.clone();
        let a1 = s.write(A, None, &[y1], vec![]);
        let inputs = with_last(&s, a1);
        assert_eq!(to_vouch(&inputs, A.0), BTreeSet::new());
        assert_eq!(tips(&run(&inputs)), heads(&s, &[a1, y1, x1, b1]));
    }
}

/// An entry that waits for a lost one does not act, whoever vouches for it. So a device must not go
/// on vouching until it acts: that would never end.
#[test]
fn vouching_is_not_repeated() {
    scenarios::check_vouching(to_vouch_after);
}

/// As long as nobody can read the entry before the one that names X:1, X:1 does not act. It acts
/// once A has vouched for it too.
#[test]
fn unreadable_branch_vouches_for_nothing() {
    let name = "voucher_after_an_unreadable_entry";
    let moments = scenarios::vouching().into_iter();
    let moments: Vec<_> = moments.filter(|moment| moment.name == name).collect();
    assert_eq!(moments.len(), 3);
    for moment in moments {
        let acts = tips(&run(&moment.inputs)).is_superset(&moment.applied);
        assert_eq!(acts, moment.vouch.is_empty(), "{}", moment.when);
    }
}

/// X was not removed, so its entries go on to act after the end of the log.
#[test]
fn closed_log_needs_no_vouching() {
    let (mut s, [a1, x1, x2]) = two_edits();
    let close = s.cut_log(X, Some(x1));
    for last in [close, x2] {
        let inputs = with_last(&s, last);
        assert_eq!(to_vouch(&inputs, B.0), BTreeSet::new());
        assert_eq!(tips(&run(&inputs)), heads(&s, &[a1, x2]));
    }
}

#[test]
fn removed_device_vouches_for_nothing() {
    let (mut s, [_, x1, x2]) = two_edits();
    let removal = s.cut_device(X.0, &[x1]);
    let inputs = with_last(&s, removal);
    assert_eq!(to_vouch(&inputs, A.0), heads(&s, &[x2]));
    assert_eq!(to_vouch(&inputs, X.0), BTreeSet::new());

    s.cut_device(A.0, &[]);
    assert_eq!(to_vouch(&s.build(), A.0), BTreeSet::new());
}

/// An entry vouches while it waits, but not after an entry that cannot be read.
#[test]
fn entry_vouches_if_everything_before_it_is_readable() {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], file(G, 2));
    let c1 = s.write(C, None, &[], vec![]);
    let b1 = s.write(B, None, &[c1, x1], vec![]);
    s.cut_device(X.0, &[]);
    s.lose(c1);
    let state = state_of(&s);
    assert_eq!(tips(&state), heads(&s, &[a1, x1]));
    let missing = heads(&s, &[c1]);
    assert_eq!(
        stops(&state),
        BTreeMap::from([(head(&s, b1), Stop::Dependencies(missing))])
    );

    for content in [Content::Damaged, Content::Locked, Content::NewerFormat] {
        let (mut s, a1) = start();
        let x1 = s.write(X, None, &[a1], file(G, 2));
        let b1 = s.unreadable(B, None, content);
        s.write(B, Some(b1), &[x1], vec![]);
        s.cut_device(X.0, &[]);
        let state = state_of(&s);
        assert_eq!(tips(&state), heads(&s, &[a1]));
        assert_eq!(recoverable(&state), heads(&s, &[x1]));
    }
}

/// B names only X:2, but X:1 comes before it.
#[test]
fn vouching_includes_the_entries_before() {
    let (mut s, [a1, _, x2]) = two_edits();
    let b1 = s.write(B, None, &[a1, x2], vec![]);
    s.cut_device(X.0, &[]);
    let state = state_of(&s);
    assert_eq!(tips(&state), heads(&s, &[a1, x2, b1]));
    assert_eq!(versions(&state, F), [id(&s, x2, 0)]);
}

// Closed logs

/// One cut closes the log and names a missing entry, the other one removes the device. The second
/// one is here, whatever it says about other logs.
#[test]
fn any_kind_of_cut_ends_the_waiting() {
    for removal_is_here in [true, false] {
        let (mut s, [a1, x1, x2]) = two_edits();
        let lost = s.write(X, Some(x2), &[], vec![]);
        let new1 = s.write(X_NEW, None, &[], vec![]);
        s.lose(lost);
        s.lose(new1);
        let b1 = s.write(B, None, &[a1, lost], vec![]);
        if removal_is_here {
            s.cut_log(X, Some(lost));
            s.cut_device(X.0, &[x2, new1]);
        } else {
            s.cut_log(X, Some(x1));
            s.cut_device(X.0, &[lost, new1]);
        }
        let state = state_of(&s);
        assert_eq!(state.logs[&X].end, LogEnd::Closed);
        assert_eq!(state.logs[&X].missing_ends, heads(&s, &[lost]));
        assert_eq!(state.logs[&X_NEW].end, LogEnd::Waiting);
        assert_eq!(state.logs[&X_NEW].missing_ends, heads(&s, &[new1]));
        assert!(tips(&state).contains(&head(&s, b1)));
        assert_eq!(stops(&state), BTreeMap::new());
    }
}

/// B:1 vouches for X:2, so the log goes past the removal. X:4 comes after a missing entry. For a
/// removed device, only the message tells this.
#[test]
fn removed_device_that_goes_on_has_no_missing_previous_entry() {
    let (mut s, [a1, x1, x2]) = two_edits();
    let x3 = s.write(X, Some(x2), &[], vec![]);
    let x4 = s.write(X, Some(x3), &[], vec![rename(F, ROOT, "x")]);
    let b1 = s.write(B, None, &[a1, x2], vec![]);
    s.cut_device(X.0, &[x1]);
    s.lose(x3);
    let state = state_of(&s);
    assert_eq!(tips(&state), heads(&s, &[a1, x2, b1]));
    assert_eq!(stops(&state), BTreeMap::new());
    assert_eq!(recoverable(&state), heads(&s, &[x4]));
}

/// The entry that the cut names is missing, so the cut is not here yet.
#[test]
fn cut_that_is_not_here_does_not_end_the_waiting() {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let x3 = s.write(X, Some(x2), &[], vec![]);
    let b1 = s.write(B, None, &[x2], vec![]);
    s.cut_log(X, Some(x3));
    s.lose(x2);
    s.lose(x3);
    let state = state_of(&s);
    assert_eq!(state.logs[&X].end, LogEnd::Waiting);
    assert_eq!(tips(&state), heads(&s, &[a1, x1]));
    let missing = heads(&s, &[x2]);
    assert_eq!(
        stops(&state),
        BTreeMap::from([(head(&s, b1), Stop::Dependencies(missing))])
    );
}

/// As long as the end of the log is missing, the user sees where the log has stopped.
#[test]
fn log_whose_end_is_missing_offers_nothing() {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2 = s.unreadable(X, Some(x1), Content::Damaged);
    let x3 = s.write(X, Some(x2), &[], vec![put(F, &[version(a1, 1)], 2)]);
    let x4 = s.write(X, Some(x3), &[], vec![]);
    s.cut_log(X, Some(x4));
    s.lose(x4);
    let state = state_of(&s);
    assert_eq!(state.logs[&X].end, LogEnd::Waiting);
    assert_eq!(
        stops(&state),
        BTreeMap::from([(head(&s, x2), Stop::Damaged)])
    );
    assert_eq!(state.notices, BTreeSet::new());
}

/// The log ends at X:2, which is missing, so it is not closed yet. Nothing in it acts, but the user
/// still has to see that X:1 is damaged. Once X:2 is here, the end explains it.
#[test]
fn log_whose_end_is_missing_shows_its_stop() {
    let (mut s, a1) = start();
    let x1 = s.unreadable(X, None, Content::Damaged);
    let x2 = s.write(X, Some(x1), &[], vec![]);
    s.cut_log(X, Some(x2));
    let closed = state_of(&s);
    assert_eq!(closed.logs[&X].end, LogEnd::Closed);
    assert_eq!(stops(&closed), BTreeMap::new());

    s.lose(x2);
    let state = state_of(&s);
    assert_eq!(state.logs[&X].end, LogEnd::Waiting);
    assert_eq!(state.logs[&X].missing_ends, heads(&s, &[x2]));
    assert_eq!(tips(&state), heads(&s, &[a1]));
    assert_eq!(
        stops(&state),
        BTreeMap::from([(head(&s, x1), Stop::Damaged)])
    );
}

/// What comes after a damaged or a missing entry is lost once the log is closed. After an entry in a
/// newer format, it is not: an update ends the waiting, whether the log is closed or not.
#[test]
fn closed_log_offers_what_comes_after_a_bad_entry() {
    for bad in [Some(Content::Damaged), Some(Content::NewerFormat), None] {
        let (mut s, a1) = start();
        let x1 = s.write(X, None, &[a1], vec![]);
        let x2 = match &bad {
            Some(content) => s.unreadable(X, Some(x1), content.clone()),
            None => s.write(X, Some(x1), &[], vec![]),
        };
        let x3 = s.write(X, Some(x2), &[], vec![put(F, &[version(a1, 1)], 2)]);
        if bad.is_none() {
            s.lose(x2);
        }
        let open = state_of(&s);
        assert_eq!(open.notices, BTreeSet::new());
        assert_eq!(open.logs[&X].stops.len(), 1);

        s.cut_log(X, Some(x1));
        let closed = state_of(&s);
        if bad == Some(Content::NewerFormat) {
            assert_eq!(closed.notices, BTreeSet::new());
            assert_eq!(closed.logs[&X].stops, open.logs[&X].stops);
        } else {
            assert_eq!(recoverable(&closed), heads(&s, &[x3]));
            assert_eq!(closed.logs[&X].stops, BTreeMap::new());
        }
    }
}

/// X:2 acts after the end of the log. So the end does not explain why the log stops after X:2, and
/// the user has to see it. Closing the log at X:2 ends this, but not the waiting for an update.
#[test]
fn closed_log_shows_every_later_stop() {
    for bad in [Some(Content::Damaged), Some(Content::NewerFormat), None] {
        let (mut s, a1) = start();
        let x1 = s.write(X, None, &[a1], file(G, 2));
        let x2 = s.write(X, Some(x1), &[], vec![put(G, &[version(x1, 1)], 3)]);
        s.cut_log(X, Some(x1));
        let (stop, offered) = match &bad {
            Some(content) => {
                let x3 = s.unreadable(X, Some(x2), content.clone());
                let stop = match content {
                    Content::Damaged => Stop::Damaged,
                    _ => Stop::NewerFormat,
                };
                ((head(&s, x3), stop), BTreeSet::new())
            }
            None => {
                let x3 = s.write(X, Some(x2), &[], vec![]);
                let x4 = s.write(X, Some(x3), &[], vec![put(G, &[version(x2, 0)], 4)]);
                s.lose(x3);
                let stop = Stop::Previous(head(&s, x3));
                ((head(&s, x4), stop), heads(&s, &[x4]))
            }
        };
        let state = state_of(&s);
        assert_eq!(state.logs[&X].end, LogEnd::Closed);
        assert_eq!(times(&state)[&head(&s, x2)], 3);
        assert_eq!(versions(&state, G), [id(&s, x2, 0)]);
        let stop = BTreeMap::from([stop]);
        assert_eq!(stops(&state), stop);
        assert_eq!(recoverable(&state), offered);

        s.cut_log(X, Some(x2));
        let state = state_of(&s);
        let left = if bad == Some(Content::NewerFormat) {
            stop
        } else {
            BTreeMap::new()
        };
        assert_eq!(stops(&state), left);
        assert_eq!(recoverable(&state), offered);
    }
}

/// X:2a is damaged, and the log is closed before it. But X:2b goes on, so that branch has to be
/// closed too.
#[test]
fn every_branch_has_to_be_closed() {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2a = s.unreadable(X, Some(x1), Content::Damaged);
    s.cut_log(X, Some(x1));
    assert_eq!(stops(&state_of(&s)), BTreeMap::new());
    let x2b = s.write(X, Some(x1), &[], vec![]);
    assert_eq!(
        stops(&state_of(&s)),
        BTreeMap::from([(head(&s, x2a), Stop::Damaged)])
    );
    s.cut_log(X, Some(x2b));
    assert_eq!(stops(&state_of(&s)), BTreeMap::new());
}

/// The removal also names a missing entry, so it is not here. But if it names X:2, it covers it.
/// B:1 names the damaged entry X:3.
#[test]
fn cut_that_is_not_here_covers_what_it_names() {
    for names_x2 in [true, false] {
        let (mut s, a1) = start();
        let x1 = s.write(X, None, &[a1], vec![]);
        let x2 = s.write(X, Some(x1), &[], vec![]);
        let x3 = s.unreadable(X, Some(x2), Content::Damaged);
        let x1b = s.write(X, None, &[], vec![]);
        let b1 = s.write(B, None, &[a1, x3], vec![]);
        s.cut_log(X, Some(x1));
        s.cut_device(X.0, &[if names_x2 { x2 } else { x1 }, x1b]);
        s.lose(x1b);
        let state = state_of(&s);
        assert_eq!(tips(&state), heads(&s, &[a1, x2, b1]));
        let shown = if names_x2 {
            BTreeMap::new()
        } else {
            BTreeMap::from([(head(&s, x3), Stop::Damaged)])
        };
        assert_eq!(stops(&state), shown);
    }
}

/// The secret of the epoch can still arrive, so X:3 is not lost.
#[test]
fn locked_entry_is_waited_for_in_a_closed_log() {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2 = s.unreadable(X, Some(x1), Content::Locked);
    s.write(X, Some(x2), &[], vec![put(F, &[version(a1, 1)], 2)]);
    s.cut_log(X, Some(x1));
    let state = state_of(&s);
    assert_eq!(state.notices, BTreeSet::new());
    assert_eq!(
        stops(&state),
        BTreeMap::from([(head(&s, x2), Stop::Locked)])
    );
}

/// The end of the log of X says nothing about C:1, which can still arrive.
#[test]
fn closed_log_shows_what_it_waits_for() {
    let (mut s, a1) = start();
    let c1 = s.write(C, None, &[], vec![]);
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2 = s.write(X, Some(x1), &[c1], vec![put(F, &[version(a1, 1)], 2)]);
    s.cut_log(X, Some(x1));
    s.lose(c1);
    let state = state_of(&s);
    assert_eq!(state.notices, BTreeSet::new());
    let named = heads(&s, &[c1]);
    assert_eq!(
        stops(&state),
        BTreeMap::from([(head(&s, x2), Stop::Dependencies(named))])
    );
}

/// The removal names an entry that is missing, so the log is not closed. X:3 comes after another
/// missing entry, and this is told by a message, not by a stop.
#[test]
fn log_of_a_removed_device_has_no_missing_previous_entry() {
    let (mut s, [a1, x1, x2]) = two_edits();
    let x3 = s.write(X, Some(x2), &[], vec![rename(F, ROOT, "x")]);
    let end = s.write(X, Some(x3), &[], vec![]);
    s.cut_device(X.0, &[end]);
    s.lose(x2);
    s.lose(end);
    let state = state_of(&s);
    assert_eq!(state.logs[&X].end, LogEnd::Waiting);
    assert_eq!(stops(&state), BTreeMap::new());
    assert_eq!(tips(&state), heads(&s, &[a1]));
    assert_eq!(recoverable(&state), heads(&s, &[x1, x3]));
}

// Deletions and pins of a removed device

/// The user confirms what X wanted to do. Then there is nothing left to ask.
#[test]
fn confirmed_deletion_is_not_reported() {
    let mut s = Story::default();
    let mut ops = file(F, 1);
    ops.push(pin(F, VersionId::SameEntry { op: 1 }));
    let a1 = s.write(A, None, &[], ops);
    let ops = || vec![delete(F, &[version(a1, 1)]), unpin(F, &[version(a1, 2)])];
    let x1 = s.write(X, None, &[a1], ops());
    let b1 = s.write(B, None, &[a1, x1], vec![]);
    s.cut_device(X.0, &[]);
    let deletion = asks_to_delete(id(&s, x1, 0), id(&s, a1, 1));
    let unpin = asks_to_unpin(id(&s, x1, 1), id(&s, a1, 2));
    let state = state_of(&s);
    assert_eq!(state.notices, BTreeSet::from([deletion, unpin.clone()]));
    assert!(state.nodes[&F].shown && state.pins.contains_key(&F));

    let b2 = s.write(B, Some(b1), &[], vec![ops().remove(0)]);
    assert_eq!(state_of(&s).notices, BTreeSet::from([unpin]));
    s.write(B, Some(b2), &[], vec![ops().remove(1)]);
    let state = state_of(&s);
    assert_eq!(state.notices, BTreeSet::new());
    assert!(!state.nodes[&F].shown && !state.pins.contains_key(&F));
}

/// The removal names X:3, which is missing. Until it arrives, a smaller number is enough.
#[test]
fn number_is_enough_for_a_deletion_while_the_end_is_missing() {
    // The number of the entry that the removal names.
    for (named, acts) in [(3, true), (2, true), (1, false)] {
        let (mut s, a1) = start();
        let x1 = s.write(X, None, &[a1], vec![delete(F, &[version(a1, 1)])]);
        s.write(B, None, &[a1, x1], vec![]);
        let end = s.write(X, None, &[], vec![]);
        s.set_number(end, named);
        s.cut_device(X.0, &[end]);
        s.lose(end);
        let state = state_of(&s);
        assert_eq!(state.logs[&X].end, LogEnd::Waiting);
        assert_eq!(state.nodes[&F].shown, !acts, "{named}");
        let mut questions = state.notices;
        questions.retain(|notice| matches!(notice, Notice::UnconfirmedDelete { .. }));
        let question = asks_to_delete(id(&s, x1, 0), id(&s, a1, 1));
        let expected = if acts { vec![] } else { vec![question] };
        assert_eq!(questions, BTreeSet::from_iter(expected), "{named}");

        // Closing the log is not a removal and changes nothing.
        s.cut_log(X, Some(x1));
        assert_eq!(state_of(&s).nodes[&F].shown, !acts, "{named}");

        // Another removal is here, so numbers do not matter any more.
        s.cut_device(X.0, &[]);
        assert!(state_of(&s).nodes[&F].shown, "{named}");
    }
}

/// The removal names X:2b, which is here, and an entry with a large number, which is missing.
/// The number of X:2b does not count: its branch does not have X:2a.
#[test]
fn number_of_an_end_that_is_here_does_not_count() {
    for (missing, acts) in [(3, true), (2, false)] {
        let (mut s, a1) = start();
        let x1 = s.write(X, None, &[a1], vec![]);
        let x2a = s.write(X, Some(x1), &[], vec![delete(F, &[version(a1, 1)])]);
        let x2b = s.write(X, Some(x1), &[], vec![]);
        let x3b = s.write(X, Some(x2b), &[], vec![]);
        let end = s.write(X, Some(x1), &[], vec![]);
        s.set_number(end, missing);
        s.write(B, None, &[a1, x2a], vec![]);
        s.cut_device(X.0, &[x3b, end]);
        s.lose(end);
        let state = state_of(&s);
        assert_eq!(state.logs[&X].end, LogEnd::Waiting);
        assert_eq!(!state.nodes[&F].shown, acts, "{missing}");
    }
}

/// `Unpin` names a `Pin` of its own node. Whether the entry of the `Pin` is in `deps` does not
/// matter: B:1 does not name C:1.
#[test]
fn unpin_names_pins_of_the_same_node() {
    let (mut s, a1) = start();
    let v1 = version(a1, 1);
    let a2 = s.write(A, Some(a1), &[], vec![pin(F, v1), pin(F, v1), pin(F, v1)]);
    let c1 = s.write(C, None, &[a1], vec![pin(F, v1)]);
    let pins = [version(a2, 0), version(c1, 0), version(a1, 1)];
    let ops = vec![unpin(F, &pins), unpin(G, &[version(a2, 1)])];
    s.write(B, None, &[a2], ops);
    let left = [1, 2].map(|op| (id(&s, a2, op), id(&s, a1, 1)));
    let state = state_of(&s);
    assert_eq!(state.pins, BTreeMap::from([(F, BTreeSet::from(left))]));
    assert_eq!(versions(&state, F), [id(&s, a1, 1)]);
}

/// The version has to be one of the same node, from an entry that acts. C:1 acts, but B:1 does not
/// name it. C:2 waits.
#[test]
fn pin_names_a_version_of_the_same_node() {
    let mut s = Story::default();
    let mut ops = file(F, 1);
    ops.extend([put(G, &[], 2), create(D, ROOT, "d")]);
    let a1 = s.write(A, None, &[], ops);
    let lost = s.write(X, None, &[], vec![]);
    s.lose(lost);
    let c1 = s.write(C, None, &[a1], vec![put(F, &[], 3)]);
    let c2 = s.write(C, Some(c1), &[lost], vec![put(F, &[], 5)]);
    let ops = vec![
        pin(F, version(a1, 1)),
        // A file is created without contents.
        pin(F, version(a1, 0)),
        pin(F, version(a1, 2)),
        pin(F, version(c1, 0)),
        pin(D, version(a1, 3)),
        put(G, &[], 4),
        pin(G, VersionId::SameEntry { op: 5 }),
        pin(G, version(a1, 9)),
        pin(F, version(c2, 0)),
    ];
    let b1 = s.write(B, None, &[a1], ops);
    let of_f = [
        (id(&s, b1, 0), id(&s, a1, 1)),
        (id(&s, b1, 3), id(&s, c1, 0)),
    ];
    assert_eq!(
        state_of(&s).pins,
        BTreeMap::from([
            (F, BTreeSet::from(of_f)),
            (D, BTreeSet::from([(id(&s, b1, 4), id(&s, a1, 3))])),
            (G, BTreeSet::from([(id(&s, b1, 6), id(&s, b1, 5))])),
        ])
    );
}

/// The entry that the removal names has arrived, but the one before it has not. So it is not
/// accepted, and its number still counts.
#[test]
fn end_after_a_missing_entry_is_missing_too() {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![delete(F, &[version(a1, 1)])]);
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let x3 = s.write(X, Some(x2), &[], vec![]);
    s.write(B, None, &[a1, x1], vec![]);
    s.cut_device(X.0, &[x3]);
    s.lose(x2);
    let state = state_of(&s);
    assert_eq!(state.logs[&X].end, LogEnd::Waiting);
    assert_eq!(state.logs[&X].missing_ends, heads(&s, &[x3]));
    assert!(!state.nodes[&F].shown);
}

// The order of operations

/// All of these renames have the logical time 2. The last one in the list wins.
#[test]
fn equal_times_are_decided_by_device_incarnation_and_number() {
    let mut s = Story::default();
    let a1 = s.write(A, None, &[], file(F, 1));
    let x1 = s.write(X, None, &[], vec![]);
    let name = |name| vec![rename(F, ROOT, name)];
    let b_new = (B.0, 9);
    let last = [
        s.write(B, None, &[a1], name("a small device")),
        s.write(b_new, None, &[a1], name("a large incarnation of it")),
        s.write(X, None, &[a1], name("a large device")),
        s.write(X, Some(x1), &[a1], name("a large number")),
        s.write(X_NEW, None, &[a1], name("a large incarnation")),
    ];
    let names = [
        "a small device",
        "a large incarnation of it",
        "a large device",
        "a large number",
        "a large incarnation",
    ];
    for i in (0..last.len()).rev() {
        let state = state_of(&s);
        assert_eq!(times(&state)[&head(&s, last[i])], 2);
        let place = state.nodes[&F].place.clone();
        assert_eq!(place, Some((ROOT, names[i].to_owned())));
        s.lose(last[i]);
    }
}

/// The hash of the entry comes before the place in it. Which hash is larger is a matter of luck,
/// so several histories are tried.
#[test]
fn larger_hash_wins_between_branches() {
    let mut later_place_wins = BTreeSet::new();
    for i in 0..10 {
        let (mut s, a1) = start();
        let first = format!("first {i}");
        let second = format!("second {i}");
        let one = s.write(X, None, &[a1], vec![rename(F, ROOT, &first)]);
        let ops = vec![create(D, ROOT, "d"), rename(F, ROOT, &second)];
        let two = s.write(X, None, &[a1], ops);
        let second_wins = head(&s, two).hash > head(&s, one).hash;
        later_place_wins.insert(second_wins);
        let name = if second_wins { second } else { first };
        assert_eq!(state_of(&s).nodes[&F].place, Some((ROOT, name)));
    }
    assert_eq!(later_place_wins.len(), 2);
}

// Folders, places and kinds

/// No two of the three folders are inside each other directly.
#[test]
fn long_circle_is_skipped() {
    let mut s = Story::default();
    let ops = vec![
        create(D, ROOT, "d"),
        create(E, ROOT, "e"),
        create(P, E, "p"),
    ];
    let a1 = s.write(A, None, &[], ops);
    let b1 = s.write(B, None, &[a1], vec![rename(D, P, "d")]);
    let c1 = s.write(C, None, &[a1], vec![rename(E, D, "e")]);
    let state = state_of(&s);
    let notices = BTreeSet::from([Notice::MoveSkipped(id(&s, c1, 0))]);
    assert_eq!(state.notices, notices);
    assert_eq!(parent(&state, D), Some(P));
    assert_eq!(parent(&state, E), Some(ROOT));
    assert_eq!(tips(&state), heads(&s, &[a1, b1, c1]));
}

/// A:1 puts e into d, and B:1 puts d into e. B:1 has the smallest `Create` of d, so the one of C:1
/// does not help.
#[test]
fn smallest_create_in_a_circle_gives_no_place() {
    let mut s = Story::default();
    let a1 = s.write(A, None, &[], vec![create(E, D, "e")]);
    let b1 = s.write(B, None, &[], vec![create(D, E, "d")]);
    let c1 = s.write(C, None, &[b1], vec![create(D, ROOT, "d")]);
    let state = state_of(&s);
    assert_eq!(times(&state).into_values().collect::<Vec<_>>(), [1, 1, 2]);
    assert_eq!(parent(&state, D), None);
    assert_eq!(parent(&state, E), Some(D));
    assert_eq!(versions(&state, D), [id(&s, c1, 0), id(&s, b1, 0)]);
    assert_eq!(versions(&state, E), [id(&s, a1, 0)]);
    assert_eq!(
        state.nodes[&D].created.map(|order| order.entry),
        Some(head(&s, b1).hash)
    );
    assert_eq!(state.notices, BTreeSet::from([Notice::NoParent(D)]));

    // A `Move` does give a place.
    s.write(X, None, &[b1], vec![rename(D, ROOT, "d")]);
    let state = state_of(&s);
    assert_eq!(parent(&state, D), Some(ROOT));
    assert_eq!(state.notices, BTreeSet::new());
}

/// Nothing creates p, so it is not shown. But d must not get into it, because its `Create` can still
/// arrive.
#[test]
fn circle_through_a_folder_without_create_is_skipped() {
    let (mut s, a1) = start();
    let a2 = s.write(A, Some(a1), &[], vec![create(D, ROOT, "d")]);
    let b1 = s.write(B, None, &[a2], vec![rename(P, D, "p")]);
    let c1 = s.write(C, None, &[b1], vec![rename(D, P, "d")]);
    let skipped = BTreeSet::from([Notice::MoveSkipped(id(&s, c1, 0))]);
    let state = state_of(&s);
    assert_eq!(state.notices, skipped);
    assert_eq!(parent(&state, D), Some(ROOT));
    assert_eq!(parent(&state, P), Some(D));
    assert!(state.nodes[&D].shown && !state.nodes[&P].shown);

    // The places stay the same when it arrives.
    s.write(X, None, &[], vec![create(P, ROOT, "p")]);
    let state = state_of(&s);
    assert_eq!(state.notices, skipped);
    assert_eq!(parent(&state, D), Some(ROOT));
    assert_eq!(parent(&state, P), Some(D));
    assert!(state.nodes[&P].shown);
}

/// The rename was made by a device that had not seen the `Create`, and it comes first.
#[test]
fn create_does_not_undo_an_earlier_move() {
    let mut s = Story::default();
    s.write(A, None, &[], vec![rename(F, ROOT, "a")]);
    s.write(B, None, &[], file(F, 1));
    let place = state_of(&s).nodes[&F].place.clone();
    assert_eq!(place, Some((ROOT, "a".to_owned())));
}

/// The kind comes from the ID, but only a `Create` makes it known.
#[test]
fn kind_comes_from_the_id() {
    let mut s = Story::default();
    let mut ops = file(F, 1);
    ops.extend([
        create(D, ROOT, "d"),
        create(L, ROOT, "l"),
        put(L, &[], 2),
        put(G, &[], 3),
        rename(P, ROOT, "p"),
    ]);
    let a1 = s.write(A, None, &[], ops);
    let state = state_of(&s);
    let kinds = [F, D, L, G, P].map(|node| state.nodes[&node].kind);
    let known = [NodeKind::File, NodeKind::Dir, NodeKind::Symlink].map(Some);
    assert_eq!(kinds, [known[0], known[1], known[2], None, None]);
    assert_eq!(versions(&state, F), [id(&s, a1, 1)]);
    assert_eq!(versions(&state, D), [id(&s, a1, 2)]);
    assert_eq!(versions(&state, L), [id(&s, a1, 4)]);
    assert_eq!(state.notices, BTreeSet::from([Notice::NoCreate(G)]));
}

/// Each `Create` of a folder is a version of it, and a deletion names them one by one. Only the
/// smallest one gives the name.
#[test]
fn every_create_of_a_folder_is_a_version() {
    let (mut s, a1) = start();
    let a2 = s.write(A, Some(a1), &[], vec![]);
    let b1 = s.write(B, None, &[], vec![create(D, ROOT, "b")]);
    let c1 = s.write(C, None, &[], vec![create(D, ROOT, "c")]);
    let c2 = s.write(C, Some(c1), &[a2], vec![delete(D, &[version(b1, 0)])]);
    let state = state_of(&s);
    assert_eq!(versions(&state, D), [id(&s, c1, 0)]);
    assert_eq!(state.nodes[&D].place, Some((ROOT, "b".to_owned())));
    assert_eq!(
        state.nodes[&D].created.map(|order| order.entry),
        Some(head(&s, b1).hash)
    );
    assert_eq!(state.notices, BTreeSet::new());
    s.write(C, Some(c2), &[], vec![delete(D, &[version(c1, 0)])]);
    assert!(!state_of(&s).nodes[&D].shown);
}

/// Different contents are a conflict anyway, so `exec` needs no message of its own.
#[test]
fn different_exec_of_different_contents_is_not_reported() {
    let (mut s, a1) = start();
    let mut script = put(F, &[version(a1, 1)], 2);
    if let Op::Put { exec, .. } = &mut script {
        *exec = true;
    }
    let b1 = s.write(B, None, &[a1], vec![script]);
    let c1 = s.write(C, None, &[a1], vec![put(F, &[version(a1, 1)], 3)]);
    let state = state_of(&s);
    assert_eq!(versions(&state, F), [id(&s, c1, 0), id(&s, b1, 0)]);
    let execs = state.nodes[&F].versions.iter().map(|version| {
        let file = version.file.as_ref().expect("f is a file");
        file.exec
    });
    assert_eq!(execs.collect::<Vec<_>>(), [false, true]);
    assert_eq!(state.notices, BTreeSet::new());
}

/// The deleted folder d holds p, and p holds g. Nothing creates p, so g is shown in the root. There
/// it does not keep d.
#[test]
fn node_shown_in_the_root_keeps_no_folder() {
    let mut s = Story::default();
    let mut ops = file(F, 1);
    ops.extend([
        create(D, ROOT, "d"),
        rename(P, D, "p"),
        create(G, P, "g"),
        put(G, &[], 2),
        delete(D, &[VersionId::SameEntry { op: 2 }]),
    ]);
    let a1 = s.write(A, None, &[], ops);
    let shown = |state: &Snapshot| [D, P, G].map(|node| state.nodes[&node].shown);
    let state = state_of(&s);
    assert_eq!(shown(&state), [false, false, true]);
    assert_eq!(state.notices, BTreeSet::from([Notice::NoParent(G)]));

    // Once p is created, everything is in its place again. This is so even if p is deleted.
    let b1 = s.write(B, None, &[a1], vec![create(P, ROOT, "p")]);
    s.write(B, Some(b1), &[], vec![delete(P, &[version(b1, 0)])]);
    let state = state_of(&s);
    assert_eq!(shown(&state), [true, true, true]);
    assert_eq!(state.notices, BTreeSet::new());
}

/// Nothing creates p. Once g is deleted, it is not shown in the root any more, so there is nothing to
/// report.
#[test]
fn deleted_node_needs_no_parent() {
    let mut s = Story::default();
    let a1 = s.write(A, None, &[], vec![create(G, P, "g"), put(G, &[], 2)]);
    let state = state_of(&s);
    assert_eq!(state.notices, BTreeSet::from([Notice::NoParent(G)]));
    s.write(A, Some(a1), &[], vec![delete(G, &[version(a1, 1)])]);
    let state = state_of(&s);
    assert_eq!(state.notices, BTreeSet::new());
    assert_eq!(parent(&state, G), Some(P));
}

/// C deletes a thousand folders, each inside of the one before it. B has put a file into the last
/// one.
#[test]
fn shown_node_keeps_the_folders_around_it_at_any_depth() {
    let folder = |i: u16| {
        let mut id = D.0;
        id[..2].copy_from_slice(&i.to_be_bytes());
        NodeId(id)
    };
    let all = || 1..=1000_u16;
    let parent = |i| if i == 1 { ROOT } else { folder(i - 1) };
    let mut s = Story::default();
    let creates = all().map(|i| create(folder(i), parent(i), "d")).collect();
    let a1 = s.write(A, None, &[], creates);
    let deletes = all().map(|i| delete(folder(i), &[version(a1, i - 1)]));
    s.write(C, None, &[a1], deletes.collect());
    let state = run(&s.build());
    assert!(all().all(|i| !state.nodes[&folder(i)].shown));

    s.write(
        B,
        None,
        &[a1],
        vec![put(G, &[], 1), rename(G, folder(1000), "g")],
    );
    let state = run(&s.build());
    assert!(all().all(|i| state.nodes[&folder(i)].shown));
    assert_eq!(state.notices, BTreeSet::from([Notice::NoCreate(G)]));
}

// What an entry covers

#[test]
fn covered_entries_are_the_named_ones_and_those_before_them() {
    let (mut s, a1) = start();
    let a2 = s.write(A, Some(a1), &[], vec![]);
    let b1 = s.write(B, None, &[a2], vec![]);
    let c1 = s.write(C, None, &[b1], vec![]);
    let c2a = s.write(C, Some(c1), &[a1], vec![]);
    let c2b = s.write(C, Some(c1), &[], vec![]);
    let of = |s: &Story, step| covered(&s.build(), head(s, step).hash);
    assert_eq!(of(&s, a2), hashes(&s, &[a1, a2]));
    assert_eq!(of(&s, b1), hashes(&s, &[a1, a2, b1]));
    // What B had seen says nothing about C.
    assert_eq!(of(&s, c1), hashes(&s, &[b1, c1]));
    assert_eq!(of(&s, c2a), hashes(&s, &[a1, b1, c1, c2a]));
    assert_eq!(of(&s, c2b), hashes(&s, &[b1, c1, c2b]));

    // An entry that waits covers nothing, and neither does one that has not arrived.
    s.lose(a1);
    assert_eq!(of(&s, a2), BTreeSet::new());
    assert_eq!(of(&s, a1), BTreeSet::new());
}

/// X:1 takes the place of X:2, but B did not say that it had seen it.
#[test]
fn replacement_is_not_covered() {
    let (mut s, [a1, x1, x2]) = two_edits();
    let b1 = s.write(B, None, &[a1, x2], vec![]);
    s.cut_log(X, Some(x1));
    s.lose(x2);
    assert_eq!(times(&state_of(&s))[&head(&s, b1)], 3);
    assert_eq!(
        covered(&s.build(), head(&s, b1).hash),
        hashes(&s, &[a1, b1])
    );
}

/// B:1 names X:3, and nothing waits for the closed log. X:2 is damaged, so X:3 does not act, but it
/// is accepted. If X:2 is missing, it is not.
#[test]
fn only_accepted_entries_are_covered() {
    for x2_is_missing in [false, true] {
        let (mut s, a1) = start();
        let x1 = s.write(X, None, &[a1], vec![]);
        let x2 = s.unreadable(X, Some(x1), Content::Damaged);
        let x3 = s.write(X, Some(x2), &[], vec![]);
        let b1 = s.write(B, None, &[a1, x3], vec![]);
        s.cut_log(X, Some(x1));
        let seen = if x2_is_missing {
            s.lose(x2);
            hashes(&s, &[a1, b1])
        } else {
            hashes(&s, &[a1, x1, x2, x3, b1])
        };
        assert_eq!(tips(&state_of(&s)), heads(&s, &[a1, x1, b1]));
        assert_eq!(covered(&s.build(), head(&s, b1).hash), seen);
        assert_eq!(covered(&s.build(), head(&s, x3).hash), BTreeSet::new());
    }
}

/// X:2a is missing. X:2b has the same number, so only X:1 takes its place. For `base`, this does not
/// matter.
#[test]
fn replacement_has_a_smaller_number() {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[], vec![]);
    let x2a = s.write(X, Some(x1), &[], vec![]);
    let x2b = s.write(X, Some(x1), &[], vec![put(F, &[], 2)]);
    let b1 = s.write(B, None, &[x2a], vec![put(F, &[version(x2b, 0)], 3)]);
    s.cut_log(X, Some(x1));
    s.lose(x2a);
    let state = state_of(&s);
    assert_eq!(
        times(&state),
        BTreeMap::from([(head(&s, a1), 1), (head(&s, x2b), 2), (head(&s, b1), 2)])
    );
    assert_eq!(versions(&state, F), [id(&s, b1, 0), id(&s, a1, 1)]);
}

/// X has another log, and its first entry has a large time. But it takes no place in this log.
#[test]
fn replacement_is_in_the_same_log() {
    let (mut s, a1) = start();
    let a2 = s.write(A, Some(a1), &[], vec![]);
    let new1 = s.write(X_NEW, None, &[a2], vec![]);
    let x1 = s.write(X, None, &[], vec![]);
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let b1 = s.write(B, None, &[x2], vec![]);
    s.cut_log(X, Some(x1));
    s.lose(x2);
    let expected = [(a2, 2), (new1, 3), (x1, 1), (b1, 2)];
    assert_eq!(
        times(&state_of(&s)),
        expected.map(|(step, time)| (head(&s, step), time)).into()
    );
}

/// B:1 names the versions of A:1 and X:1, but not the entry X:1. X:1 waits for C:1.
#[test]
fn name_has_an_effect_once_its_entry_acts() {
    let (mut s, a1) = start();
    let c1 = s.write(C, None, &[], vec![]);
    let x1 = s.write(X, None, &[a1, c1], vec![put(F, &[version(a1, 1)], 2)]);
    let base = [version(a1, 1), version(x1, 0)];
    let b1 = s.write(B, None, &[a1], vec![put(F, &base, 3)]);
    let arrived = s.build();
    s.lose(c1);
    for (inputs, acting) in [(s.build(), vec![a1, b1]), (arrived, vec![a1, b1, c1, x1])] {
        let state = state(&inputs);
        assert_eq!(tips(&state), heads(&s, &acting));
        assert_eq!(versions(&state, F), [id(&s, b1, 0)]);
    }
}
