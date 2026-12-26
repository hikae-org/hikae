//! Checks how histories are built, and the list of scenarios.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::panic::{AssertUnwindSafe, catch_unwind};

use crypto::rand_core::{TryCryptoRng, TryRng};
use crypto::{
    DeviceSecret, EpochSecret, SUITE_V1, Zeroizing, epoch_id, folder_key, open_entry, seal_entry,
    verify_entry,
};
use hikae_sim::scenarios::{self, Scenario};
use hikae_sim::story::{StepNo, Story, restate, restate_against, settle, version};
use hikae_sim::switched_off::SCENARIOS;
use model::input::{Content, Cut, End, Entry, Input, LastEntries, LogId};
use model::snapshot::{LogEnd, OpId, Order, Snapshot};
use wire::{
    ChunkRef, DeviceId, EntryBody, EntryHeader, EntryRef, EpochId, FolderId, Hash32, LogHead,
    Manifest, Mtime, NodeId, NodeKind, Op, VersionId, decode_body, encode_body,
};

const A: LogId = (DeviceId([0x0a; 32]), 1);
const B: LogId = (DeviceId([0x0b; 32]), 1);
const X: LogId = (DeviceId([0x0f; 32]), 1);
const X_NEW: LogId = (DeviceId([0x0f; 32]), 2);
const FILE: NodeId = NodeId([1; 16]);

fn create(name: &str) -> Op {
    Op::Create {
        node: FILE,
        parent: NodeId::ROOT,
        name: name.to_owned(),
    }
}

fn put(base: &[VersionId], content: u8) -> Op {
    Op::Put {
        node: FILE,
        base: base.to_vec(),
        manifest: Manifest::Inline(vec![ChunkRef {
            id: Hash32([content; 32]),
            len: 1,
        }]),
        mtime: Mtime { secs: 0, nanos: 0 },
        exec: false,
    }
}

fn delete(base: &[VersionId]) -> Op {
    Op::Delete {
        node: FILE,
        base: base.to_vec(),
    }
}

fn pin(version: VersionId) -> Op {
    Op::Pin {
        node: FILE,
        version,
    }
}

fn unpin(pins: &[VersionId]) -> Op {
    Op::Unpin {
        node: FILE,
        pins: pins.to_vec(),
    }
}

fn entry(story: &Story, step: StepNo) -> Entry {
    match &story.numbered()[&step] {
        Input::Entry(entry) => entry.clone(),
        Input::Cut(cut) => panic!("{step:?} is a cut: {cut:?}"),
    }
}

fn cut(story: &Story, step: StepNo) -> Cut {
    match &story.numbered()[&step] {
        Input::Cut(cut) => cut.clone(),
        Input::Entry(entry) => panic!("{step:?} is an entry: {entry:?}"),
    }
}

fn body(entry: &Entry) -> &EntryBody {
    match &entry.content {
        Content::Opened(body) => body,
        other => panic!("the entry is not readable: {other:?}"),
    }
}

fn other(hash: Hash32, op: u16) -> VersionId {
    VersionId::OtherEntry { hash, op }
}

#[test]
fn hashes_follow_the_content() {
    struct Parts {
        log: LogId,
        name: &'static str,
        second_prev: bool,
        dep: bool,
        seq: Option<u64>,
        epoch: u32,
    }
    const PARTS: Parts = Parts {
        log: A,
        name: "a",
        second_prev: false,
        dep: false,
        seq: None,
        epoch: 1,
    };
    // The entry in question is always the same step, so the step itself changes nothing.
    let hash = |parts: Parts| {
        let mut story = Story::default();
        let first = story.write(parts.log, None, &[], vec![create("first")]);
        let second = story.write(parts.log, None, &[], vec![create("second")]);
        let foreign = story.write(B, None, &[], vec![]);
        let prev = if parts.second_prev { second } else { first };
        let deps: &[StepNo] = if parts.dep { &[foreign] } else { &[] };
        let step = story.write(parts.log, Some(prev), deps, vec![create(parts.name)]);
        if let Some(seq) = parts.seq {
            story.set_number(step, seq);
        }
        let epoch = EpochId {
            number: parts.epoch,
            hash: Hash32([1; 32]),
        };
        story.set_epoch(step, epoch);
        assert_eq!(story.build(), story.build());
        entry(&story, step).hash
    };

    let usual = hash(PARTS);
    assert_eq!(hash(PARTS), usual, "a second history with the same steps");
    for (what, parts) in [
        ("body", Parts { name: "b", ..PARTS }),
        ("log", Parts { log: X, ..PARTS }),
        ("deps", Parts { dep: true, ..PARTS }),
        ("epoch", Parts { epoch: 2, ..PARTS }),
        (
            "prev",
            Parts {
                second_prev: true,
                ..PARTS
            },
        ),
        (
            "number",
            Parts {
                seq: Some(7),
                ..PARTS
            },
        ),
    ] {
        assert_ne!(hash(parts), usual, "another {what}");
    }
}

#[test]
fn entries_with_equal_contents_are_different() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let one = story.write(X, Some(x1), &[], vec![]);
    let two = story.write(X, Some(x1), &[], vec![]);
    let broken = [
        story.unreadable(X, Some(x1), Content::Damaged),
        story.unreadable(X, Some(x1), Content::Damaged),
    ];
    let hashes: BTreeSet<Hash32> = [one, two, broken[0], broken[1]]
        .into_iter()
        .map(|step| entry(&story, step).hash)
        .collect();
    assert_eq!(hashes.len(), 4);
}

#[test]
fn version_names_the_operation() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![create("a"), put(&[], 1), put(&[], 2)]);
    let b1 = story.write(
        B,
        None,
        &[a1],
        vec![
            pin(version(a1, 2)),
            put(&[version(a1, 1), VersionId::SameEntry { op: 0 }], 3),
        ],
    );
    let a1 = entry(&story, a1);
    assert_eq!(
        body(&entry(&story, b1)).ops,
        [
            pin(other(a1.hash, 2)),
            put(&[other(a1.hash, 1), VersionId::SameEntry { op: 0 }], 3),
        ]
    );
}

#[test]
fn removed_step_leaves_no_references() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![create("a"), put(&[], 1)]);
    let a2 = story.write(A, Some(a1), &[], vec![put(&[version(a1, 1)], 2)]);
    let a3 = story.write(A, Some(a2), &[], vec![put(&[version(a2, 0)], 3)]);
    let branch = story.write(A, Some(a2), &[], vec![]);
    let b1 = story.write(
        B,
        None,
        &[a1, a2],
        vec![
            pin(version(a2, 0)),
            pin(version(a1, 1)),
            unpin(&[VersionId::SameEntry { op: 0 }]),
            put(&[version(a1, 1), version(a2, 0)], 4),
            delete(&[VersionId::SameEntry { op: 3 }, version(a2, 0)]),
        ],
    );
    story.misnumber(b1, a2, 9);
    let b2 = story.write(
        B,
        Some(b1),
        &[],
        vec![
            unpin(&[version(b1, 0), version(b1, 1)]),
            put(&[version(b1, 3)], 5),
        ],
    );
    let close = story.cut_log(A, Some(a2));
    let removal = story.cut_device(A.0, &[a2, a3]);

    let old = entry(&story, a2).hash;
    let shorter = story.without(a2);
    assert!(!shorter.numbered().contains_key(&a2));
    assert_eq!(shorter.build().len(), story.build().len() - 1);
    let printed = format!("{:?}{:?}", shorter.build(), shorter);
    assert!(!printed.contains(&format!("{old:?}")));
    let placeholder = format!("{:?}", version(a2, 0));
    assert!(!printed.contains(&placeholder));

    // The other steps keep their numbers in the history.
    let first = entry(&shorter, a1);
    for step in [a3, branch] {
        let entry = entry(&shorter, step);
        assert_eq!((entry.at.seq, entry.prev_hash), (2, first.hash));
    }
    assert_eq!(body(&entry(&shorter, a3)).ops, [put(&[], 3)]);

    // A pin cannot do without a version, nor an unpin without pins, so both are gone, and
    // the names of the operations after them follow.
    let b1 = entry(&shorter, b1);
    assert_eq!(body(&b1).deps, [first.head()]);
    assert_eq!(
        body(&b1).ops,
        [
            pin(other(first.hash, 1)),
            put(&[other(first.hash, 1)], 4),
            delete(&[VersionId::SameEntry { op: 1 }]),
        ]
    );
    assert_eq!(
        body(&entry(&shorter, b2)).ops,
        [unpin(&[other(b1.hash, 0)]), put(&[other(b1.hash, 1)], 5)]
    );
    assert_eq!(cut(&shorter, close), Cut::Log { log: A, end: None });
    assert_eq!(
        cut(&shorter, removal),
        Cut::Device {
            device: A.0,
            list: LastEntries::from([a3, b2].map(|step| entry(&shorter, step).head())),
        }
    );

    // The first entry of a log can be removed as well, and so can a cut.
    let next = entry(&story.without(a1), a2);
    assert_eq!((next.at.seq, next.prev_hash), (1, Hash32([0; 32])));
    assert!(!story.without(removal).numbered().contains_key(&removal));
    assert_eq!(shorter.without(a2), shorter);
}

#[test]
fn lost_step_keeps_its_references() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![put(&[], 1)]);
    let a2 = story.write(A, Some(a1), &[], vec![put(&[], 2)]);
    let a3 = story.write(A, Some(a2), &[], vec![]);
    let b1 = story.write(B, None, &[a2], vec![put(&[version(a2, 0)], 3)]);
    let close = story.cut_log(A, Some(a2));
    let removal = story.cut_device(A.0, &[a2]);
    let before = story.numbered();
    let lost = entry(&story, a2);

    story.lose(a2);
    assert_eq!(story.numbered(), before);
    let arrived = story.build();
    assert_eq!(arrived.len(), before.len() - 1);
    assert!(!arrived.contains(&Input::Entry(lost.clone())));

    let named = End {
        seq: 2,
        hash: lost.hash,
    };
    assert_eq!(entry(&story, a3).prev_hash, lost.hash);
    assert_eq!(body(&entry(&story, b1)).deps, [lost.head()]);
    assert_eq!(
        body(&entry(&story, b1)).ops,
        [put(&[other(lost.hash, 0)], 3)]
    );
    assert_eq!(
        cut(&story, close),
        Cut::Log {
            log: A,
            end: Some(named)
        }
    );
    assert_eq!(
        cut(&story, removal),
        Cut::Device {
            device: A.0,
            list: LastEntries::from([lost.head(), entry(&story, b1).head()]),
        }
    );
}

#[test]
fn settle_names_the_entry_of_a_step() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![create("a")]);
    let x2 = story.write(X, Some(x1), &[], vec![put(&[], 1)]);
    let own = story.write(X, Some(x2), &[], vec![restate(x2, 2)]);
    let real = entry(&story, x1).head();
    let ops = vec![settle(x2), Op::Settle { entry: real }];
    let b1 = story.write(B, None, &[], ops);
    story.lose(x2);
    let last = |story: &Story| entry(story, x2).head();
    let settled = |story: &Story, step| body(&entry(story, step)).ops.clone();

    let again = |last| Op::Restate {
        last,
        count: 2,
        against: vec![],
    };
    assert_eq!(settled(&story, own), [again(last(&story))]);
    let both = |last| [last, real].map(|entry| Op::Settle { entry });
    assert_eq!(settled(&story, b1), both(last(&story)));

    // The name follows the entry of the step. A real hash stays.
    let before = last(&story);
    story.set_number(x2, 5);
    assert_eq!((last(&story).entry.seq, before.entry.seq), (5, 2));
    assert_eq!(settled(&story, own), [again(last(&story))]);
    assert_eq!(settled(&story, b1), both(last(&story)));
}

/// The other entries stay named, and no more than those.
#[test]
fn names_do_without_a_removed_step() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let x3 = story.write(X, Some(x2), &[], vec![]);
    let x4 = story.write(X, Some(x3), &[], vec![]);
    let branch = story.write(X, Some(x3), &[], vec![]);
    let ops = vec![restate(x4, 3), put(&[], 1), restate(x1, 1), restate(x2, 9)];
    let b1 = story.write(B, None, &[], ops);

    // The number of the last entry, then the count.
    let settled = |story: &Story| -> Vec<(u64, u32)> {
        let entry = entry(story, b1);
        let ops = body(&entry).ops.iter();
        ops.filter_map(|op| match op {
            Op::Restate { last, count, .. } => Some((last.entry.seq, *count)),
            _ => None,
        })
        .collect()
    };
    assert_eq!(settled(&story), [(4, 3), (1, 1), (2, 9)]);
    assert_eq!(settled(&story.without(branch)), settled(&story));
    // The entries after a removed one get smaller numbers.
    assert_eq!(settled(&story.without(x4)), [(3, 2), (1, 1), (2, 9)]);
    assert_eq!(settled(&story.without(x3)), [(3, 2), (1, 1), (2, 9)]);
    assert_eq!(settled(&story.without(x2)), [(3, 2), (1, 1), (1, 8)]);
    let shorter = story.without(x1);
    assert_eq!(settled(&shorter), [(3, 3), (1, 8)]);
    assert_eq!(settled(&shorter.without(x2)), [(2, 2)]);

    // The rows of `against` go one by one.
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let a1 = story.write(A, None, &[], vec![]);
    let a2 = story.write(A, Some(a1), &[], vec![]);
    let ops = vec![restate_against(x1, 1, &[a1, a2])];
    let b1 = story.write(B, None, &[], ops);
    let shorter = story.without(a1);
    let expected = Op::Restate {
        last: entry(&shorter, x1).head(),
        count: 1,
        against: vec![entry(&shorter, a2).head()],
    };
    assert_eq!(body(&entry(&shorter, b1)).ops, [expected]);
    assert_eq!(body(&entry(&story.without(x1), b1)).ops, []);

    // A Settle of nothing is gone, and the operations after it are named by their new places.
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let b1 = story.write(B, None, &[], vec![settle(x2), put(&[], 1)]);
    let b2 = story.write(B, Some(b1), &[], vec![put(&[version(b1, 1)], 2)]);
    let shorter = story.without(x2);
    let first = entry(&shorter, b1);
    assert_eq!(body(&first).ops, [put(&[], 1)]);
    let second = entry(&shorter, b2);
    assert_eq!(body(&second).ops, [put(&[other(first.hash, 0)], 2)]);
}

#[test]
fn fork_has_one_previous_entry() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let one = story.write(X, Some(x1), &[], vec![put(&[], 1)]);
    let two = story.write(X, Some(x1), &[], vec![put(&[], 2)]);
    let (x1, one, two) = (entry(&story, x1), entry(&story, one), entry(&story, two));
    assert_eq!((one.at, one.prev_hash), (two.at, two.prev_hash));
    assert_eq!((one.at.seq, one.prev_hash), (2, x1.hash));
    assert_ne!(one.hash, two.hash);
}

#[test]
fn removal_names_every_branch() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let one = story.write(X, Some(x1), &[], vec![]);
    let two = story.write(X, Some(x1), &[], vec![]);
    story.write(X_NEW, None, &[], vec![]);
    let removal = story.cut_device(X.0, &[one, two]);
    let ends = LastEntries::from([one, two].map(|step| entry(&story, step).head()));
    assert_eq!(ends.len(), 2);
    assert_eq!(
        cut(&story, removal),
        Cut::Device {
            device: X.0,
            list: ends,
        }
    );
    let nothing = story.cut_device(X.0, &[]);
    assert_eq!(
        cut(&story, nothing),
        Cut::Device {
            device: X.0,
            list: LastEntries::new(),
        }
    );
}

/// The administrator knows everything that was written before the removal. That is not everything
/// that acts.
#[test]
fn removal_lists_the_logs_of_all_devices() {
    let c = (DeviceId([0x0c; 32]), 1);
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let a1 = story.write(A, None, &[], vec![]);
    let one = story.write(A, Some(a1), &[], vec![]);
    let two = story.write(A, Some(a1), &[], vec![]);
    // Nothing goes on after these two.
    let unreadable = story.unreadable(A, Some(two), Content::Locked);
    story.write(A, Some(unreadable), &[], vec![]);
    let b1 = story.write(B, None, &[], vec![]);
    let misplaced = story.write(B, Some(b1), &[], vec![]);
    story.set_number(misplaced, 5);
    // C was removed before, and its second log has nothing left.
    let c1 = story.write(c, None, &[], vec![]);
    story.write(c, Some(c1), &[], vec![]);
    story.write((c.0, 2), None, &[], vec![]);
    story.cut_device(c.0, &[c1]);
    let removal = story.cut_device(X.0, &[x1]);
    let same_by_hand = story.cut_device_with_list(X.0, &[c1, x1, one, two, b1]);
    let seen_less = story.cut_device_with_list(X.0, &[x2, a1]);
    story.write(B, Some(b1), &[], vec![]);

    let list = |steps: &[StepNo]| {
        let list = steps.iter().map(|step| entry(&story, *step).head());
        Cut::Device {
            device: X.0,
            list: list.collect(),
        }
    };
    let everything = list(&[x1, one, two, b1, c1]);
    assert_eq!(cut(&story, removal), everything);
    assert_eq!(cut(&story, same_by_hand), everything);
    assert_eq!(cut(&story, seen_less), list(&[x2, a1]));

    // Only the list by itself follows the history.
    let shorter = story.without(one);
    let Cut::Device { list, .. } = cut(&shorter, removal) else {
        unreachable!()
    };
    let of_a = list.iter().filter(|name| name.entry.log() == A);
    assert_eq!(of_a.collect::<Vec<_>>(), [&entry(&shorter, two).head()]);
    let Cut::Device { list, .. } = cut(&story.without(a1), seen_less) else {
        unreachable!()
    };
    let logs = list.iter().map(|name| name.entry.log());
    assert_eq!(logs.collect::<Vec<_>>(), [X]);
}

/// An entry of another device in `at` is a slip of the pen.
#[test]
#[should_panic(expected = "another device")]
fn removal_keeps_only_entries_of_the_removed_device() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    story.cut_device(X.0, &[a1]);
}

#[test]
fn wrong_number_keeps_the_hash() {
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let x1 = story.write(X, None, &[], vec![]);
    let b1 = story.write(B, None, &[a1, x1], vec![]);
    story.misnumber(b1, a1, 2);
    let (first, foreign) = (entry(&story, a1), entry(&story, x1));
    let named = LogHead {
        entry: EntryRef { seq: 2, ..first.at },
        hash: first.hash,
    };
    assert_eq!(body(&entry(&story, b1)).deps, [named, foreign.head()]);

    story.set_number(a1, 5);
    let moved = entry(&story, a1);
    assert_eq!(moved.at.seq, 5);
    assert_ne!(moved.hash, first.hash);
    assert_eq!(moved.prev_hash, Hash32([0; 32]));
    assert_eq!(body(&entry(&story, b1)).deps[0].hash, moved.hash);
}

#[test]
fn cut_can_name_a_wrong_number() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let closing = story.cut_log(X, Some(x1));
    let removal = story.cut_device(X.0, &[x1, x2]);
    story.misnumber(closing, x1, 7);
    story.misnumber(removal, x2, 8);
    let [first, mut second] = [x1, x2].map(|step| entry(&story, step).head());
    let closed = Cut::Log {
        log: X,
        end: Some(End {
            seq: 7,
            hash: first.hash,
        }),
    };
    assert_eq!(cut(&story, closing), closed);
    second.entry.seq = 8;
    let removed = Cut::Device {
        device: X.0,
        list: LastEntries::from([first, second]),
    };
    assert_eq!(cut(&story, removal), removed);
    assert!(catch_unwind(AssertUnwindSafe(|| story.misnumber(closing, x2, 1))).is_err());
}

#[test]
fn epoch_and_clock_are_set() {
    let epoch = EpochId {
        number: 3,
        hash: Hash32([3; 32]),
    };
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let a2 = story.write(A, Some(a1), &[], vec![]);
    let a3 = story.write(A, Some(a2), &[], vec![]);
    let b1 = story.write(B, None, &[], vec![]);
    story.set_epoch(a2, epoch);
    story.set_wall_time(b1, -5);
    assert!(entry(&story, a1).epoch < epoch);
    assert_eq!(entry(&story, a2).epoch, epoch);
    assert_eq!(
        entry(&story, a3).epoch,
        epoch,
        "the branch stays in the epoch"
    );
    assert_eq!(entry(&story, b1).epoch, entry(&story, a1).epoch);
    assert_eq!(body(&entry(&story, b1)).wall_time_ms, -5);
    assert_eq!(body(&entry(&story, a1)).wall_time_ms, 0);
}

#[test]
fn order_follows_the_specification() {
    let order = |time, device, incarnation, seq, hash, op| Order {
        time,
        at: EntryRef {
            device: DeviceId([device; 32]),
            incarnation,
            seq,
        },
        entry: Hash32([hash; 32]),
        op,
    };
    // In each pair only one field decides, and all fields after it say the opposite.
    for (field, smaller, larger) in [
        ("time", order(1, 9, 9, 9, 9, 9), order(2, 1, 1, 1, 1, 1)),
        ("device", order(5, 1, 9, 9, 9, 9), order(5, 2, 1, 1, 1, 1)),
        (
            "incarnation",
            order(5, 5, 1, 9, 9, 9),
            order(5, 5, 2, 1, 1, 1),
        ),
        ("seq", order(5, 5, 5, 1, 9, 9), order(5, 5, 5, 2, 1, 1)),
        ("hash", order(5, 5, 5, 5, 1, 9), order(5, 5, 5, 5, 2, 1)),
        ("op", order(5, 5, 5, 5, 5, 1), order(5, 5, 5, 5, 5, 2)),
    ] {
        assert!(smaller < larger, "{field}");
    }
}

#[test]
fn operation_id_becomes_a_version_id() {
    let id = OpId {
        entry: Hash32([7; 32]),
        op: 3,
    };
    assert_eq!(VersionId::from(id), other(Hash32([7; 32]), 3));
}

/// Gives a repeated byte instead of random ones.
struct Repeat(u8);

impl TryRng for Repeat {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_ne_bytes([self.0; 4]))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from_ne_bytes([self.0; 8]))
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        out.fill(self.0);
        Ok(())
    }
}

impl TryCryptoRng for Repeat {}

#[test]
fn verified_entry_keeps_its_place_and_hash() {
    let secret = EpochSecret::from_bytes(Zeroizing::new([2; 32]));
    let folder = FolderId([3; 16]);
    let key = folder_key(4, &secret, &folder);
    let author = DeviceSecret::generate(&mut Repeat(5));
    let header = EntryHeader {
        suite: SUITE_V1,
        folder,
        entry: EntryRef {
            device: author.id(),
            incarnation: 6,
            seq: 7,
        },
        prev_hash: Hash32([8; 32]),
        epoch: epoch_id(4, &secret),
    };
    let written = EntryBody {
        deps: vec![],
        wall_time_ms: 9,
        ops: vec![create("a")],
    };
    let raw = seal_entry(&key, &author, &header, &written, [1; 24]).unwrap();
    let verified = verify_entry(&author.public(), raw).unwrap();
    let content = Content::Opened(open_entry(&key, &verified).unwrap());

    let entry = Entry::from_verified(&verified, content);
    assert_eq!(
        entry,
        Entry {
            at: header.entry,
            hash: verified.hash(),
            prev_hash: header.prev_hash,
            epoch: header.epoch,
            content: Content::Opened(written),
        }
    );
    let head = LogHead {
        entry: header.entry,
        hash: verified.hash(),
    };
    assert_eq!(entry.head(), head);
}

const NAMES: [&str; 130] = [
    "seen_version_is_replaced",
    "concurrent_edits_conflict",
    "edit_of_an_old_copy_conflicts",
    "equal_contents_do_not_conflict",
    "edit_survives_concurrent_delete",
    "folder_with_a_live_file_stays",
    "later_move_wins",
    "cycle_is_skipped",
    "earlier_move_makes_room",
    "rename_and_edit_both_apply",
    "rename_of_a_deleted_file_is_reported",
    "named_version_is_closed_without_deps",
    "smallest_create_counts",
    "unknown_parent_is_reported",
    "put_into_a_folder_is_damaged",
    "missing_dependency_waits",
    "broken_entry_stops_only_its_log",
    "broken_branch_does_not_stop_the_other",
    "closing_a_broken_log_frees_the_others",
    "both_branches_of_a_fork_act",
    "fork_does_not_make_two_devices_wait",
    "author_names_both_branches",
    "closed_fork_keeps_both_branches",
    "named_entry_past_a_cut_counts",
    "missing_entry_past_a_cut_is_replaced",
    "unnamed_entry_past_a_removal_is_offered",
    "base_on_a_missing_version_closes_nothing",
    "replaced_entries_keep_the_order",
    "replacement_cannot_make_a_circle",
    "one_present_cut_ends_the_waiting",
    "late_entry_of_a_closed_log_counts",
    "republished_content_ends_the_message",
    "later_rename_survives_a_removal",
    "two_vouches_make_no_conflict",
    "deletion_past_a_removal_waits_for_the_owner",
    "deletion_inside_another_removal_counts",
    "deletion_in_a_closed_log_counts",
    "different_exec_is_reported",
    "removed_device_cannot_vouch_for_itself",
    "two_removed_devices_cannot_help_each_other",
    "forged_entry_cannot_use_a_missing_end",
    "unreadable_end_ends_the_waiting",
    "removals_of_two_branches_keep_the_common_part",
    "one_removal_names_both_branches",
    "right_hash_with_a_wrong_number_is_another_entry",
    "unpin_past_a_removal_waits_for_the_owner",
    "new_folder_keeps_the_deleted_one",
    "pinned_version_stays_after_an_edit",
    "own_rename_before_a_deletion_is_not_reported",
    "circle_of_replacements_is_left_out",
    "only_a_missing_entry_splits_a_chain",
    "one_republished_version_is_not_enough",
    "entry_after_a_refused_one_waits",
    "every_unconfirmed_deletion_is_reported",
    "node_without_create_is_reported",
    "foreign_create_changes_only_the_place",
    "log_that_goes_past_its_end_stops_visibly",
    "lost_entry_has_to_be_settled",
    "node_without_a_create_keeps_its_folder",
    "folder_without_a_create_is_not_a_parent",
    "branch_stays_in_its_log",
    "deletion_before_an_unaccepted_end_counts",
    "every_create_of_a_folder_is_a_version",
    "smallest_create_in_a_circle_gives_no_place",
    "closed_log_shows_every_later_stop",
    "circle_through_a_folder_without_create_is_skipped",
    "chain_of_folders_keeps_its_message",
    "end_of_a_chain_cannot_end_the_message",
    "name_in_another_log_does_not_end_the_message",
    "lost_folder_is_reported_until_it_is_settled",
    "temporary_file_does_not_hide_a_lost_rename",
    "new_entry_after_a_settled_one_is_reported",
    "count_limits_what_is_settled",
    "removed_device_settles_nothing",
    "empty_chain_is_not_reported",
    "entry_in_a_newer_format_is_shown_in_a_closed_log",
    "settled_entry_may_act_later",
    "newer_format_does_not_hide_a_loss",
    "reader_counts_through_unreadable_entries",
    "settled_entries_are_crossed_out_first",
    "count_goes_back_along_the_branch",
    "waiting_entry_settles_nothing",
    "settle_needs_the_right_number",
    "every_kind_of_lost_change_is_reported",
    "message_names_the_last_change",
    "kept_deletion_is_not_asked_again",
    "kept_pin_is_not_asked_again",
    "settle_does_not_stop_an_entry",
    "count_ends_before_a_missing_entry",
    "settle_needs_the_right_log",
    "settle_leaves_the_stop",
    "answer_outlives_a_second_removal",
    "kept_folder_stays",
    "unread_entry_of_a_removed_device_stops_nothing",
    "circle_can_hide_who_was_later",
    "removed_voucher_is_replaced_by_another",
    "count_includes_entries_without_operations",
    "one_change_of_a_file_is_enough",
    "removal_closes_the_log_too",
    "everything_after_a_missing_entry_is_lost",
    "last_settled_entry_may_be_locked",
    "entry_without_operations_does_not_split_a_chain",
    "waiting_entry_is_not_lost",
    "question_stays_until_every_pin_is_gone",
    "renamed_folder_lives_again",
    "rename_before_a_confirmed_deletion_is_reported",
    "settled_rename_does_not_come_back",
    "settled_folder_and_pin_do_not_come_back",
    "settle_orders_after_what_acts",
    "settle_orders_without_its_last_entry",
    "made_up_name_does_not_undo_later_order",
    "moves_are_written_again_from_the_top",
    "pin_of_a_replaced_version_is_written_again",
    "made_up_name_wins_until_a_real_one_acts",
    "name_written_again_may_win",
    "declined_move_may_block_a_later_one",
    "order_passes_through_the_settling_entry",
    "settling_is_not_seeing_a_rename",
    "order_after_a_damaged_end",
    "count_zero_settles_nothing",
    "places_continue_in_the_next_entry",
    "answer_is_written_again",
    "restoring_does_not_answer_for_others",
    "pin_of_others_moves_to_the_new_version",
    "replaced_version_with_a_pin_of_others",
    "later_pin_names_a_settled_version",
    "waiting_pin_moves_too",
    "new_log_comes_after_an_entry_that_waits",
    "cuts_that_arrive_together",
    "cut_lets_an_entry_act_until_the_next_one",
];
/// Each of these stands for two histories.
const TWICE: [&str; 42] = [
    "new_folder_keeps_the_deleted_one",
    "only_a_missing_entry_splits_a_chain",
    "log_that_goes_past_its_end_stops_visibly",
    "lost_entry_has_to_be_settled",
    "closed_log_shows_every_later_stop",
    "end_of_a_chain_cannot_end_the_message",
    "lost_folder_is_reported_until_it_is_settled",
    "new_entry_after_a_settled_one_is_reported",
    "entry_in_a_newer_format_is_shown_in_a_closed_log",
    "settled_entry_may_act_later",
    "newer_format_does_not_hide_a_loss",
    "reader_counts_through_unreadable_entries",
    "settled_entries_are_crossed_out_first",
    "count_goes_back_along_the_branch",
    "waiting_entry_settles_nothing",
    "message_names_the_last_change",
    "kept_deletion_is_not_asked_again",
    "kept_pin_is_not_asked_again",
    "settle_leaves_the_stop",
    "answer_outlives_a_second_removal",
    "kept_folder_stays",
    "circle_can_hide_who_was_later",
    "renamed_folder_lives_again",
    "settled_rename_does_not_come_back",
    "settled_folder_and_pin_do_not_come_back",
    "settle_orders_after_what_acts",
    "settle_orders_without_its_last_entry",
    "pin_of_a_replaced_version_is_written_again",
    "made_up_name_wins_until_a_real_one_acts",
    "name_written_again_may_win",
    "declined_move_may_block_a_later_one",
    "order_passes_through_the_settling_entry",
    "settling_is_not_seeing_a_rename",
    "order_after_a_damaged_end",
    "count_zero_settles_nothing",
    "places_continue_in_the_next_entry",
    "answer_is_written_again",
    "restoring_does_not_answer_for_others",
    "replaced_version_with_a_pin_of_others",
    "later_pin_names_a_settled_version",
    "waiting_pin_moves_too",
    "new_log_comes_after_an_entry_that_waits",
];
/// Each of these stands for three.
const THRICE: [&str; 6] = [
    "every_kind_of_lost_change_is_reported",
    "unread_entry_of_a_removed_device_stops_nothing",
    "removed_voucher_is_replaced_by_another",
    "made_up_name_does_not_undo_later_order",
    "moves_are_written_again_from_the_top",
    "pin_of_others_moves_to_the_new_version",
];

#[test]
fn scenarios_are_listed() {
    let all = scenarios::all();
    let mut names: Vec<&str> = all.iter().map(|s| s.name).collect();
    names.dedup();
    let off = |name: &str| {
        let off = SCENARIOS.iter().filter(|(_, off, _)| *off == name);
        off.count()
    };
    let mut expected = NAMES.to_vec();
    expected.retain(|name| names.contains(name) || off(name) == 0);
    assert_eq!(names, expected);
    assert_eq!(BTreeSet::from(NAMES).len(), 130);
    for name in NAMES {
        let histories = match name {
            _ if THRICE.contains(&name) => 3,
            _ if TWICE.contains(&name) => 2,
            _ => 1,
        };
        let found = all.iter().filter(|scenario| scenario.name == name).count();
        assert_eq!(found + off(name), histories, "{name}");
    }
}

/// Does not check the rules, only slips of the pen that would make an expected state
/// impossible for any implementation.
#[test]
fn expected_states_are_well_formed() {
    for Scenario {
        name,
        inputs,
        calls,
        expected,
        ..
    } in scenarios::all()
    {
        if let Some(calls) = calls {
            for call in &calls {
                assert!(!call.is_empty(), "{name}");
                assert!(have_one_kind(call), "{name}: {call:?}");
            }
            let given = calls.concat();
            assert_eq!(given.len(), inputs.len(), "{name}");
            assert!(inputs.iter().all(|input| given.contains(input)), "{name}");
        }
        let mut heads = BTreeSet::new();
        let mut before = BTreeMap::new();
        for input in &inputs {
            let Input::Entry(entry) = input else { continue };
            assert!(heads.insert(entry.head()), "{name}: an entry twice");
            before.insert(entry.hash, entry.prev_hash);
            if let Content::Opened(body) = &entry.content {
                assert_eq!(decode_body(&encode_body(body)).as_ref(), Ok(body), "{name}");
            }
        }
        for (log, view) in &expected.logs {
            let has_entry = heads.iter().any(|head| head.entry.log() == *log);
            assert!(
                has_entry || !view.missing_ends.is_empty(),
                "{name}: nothing is known about {log:?}"
            );
            for head in view.tips.keys().chain(view.stops.keys()) {
                assert_eq!(head.entry.log(), *log, "{name}");
                assert!(heads.contains(head), "{name}: {head:?} has not arrived");
            }
            // If a named entry has arrived, one before it has not.
            for end in &view.missing_ends {
                let mut hash = end.hash;
                while let Some(prev) = before.get(&hash) {
                    hash = *prev;
                }
                assert_ne!(hash, Hash32([0; 32]), "{name}: {end:?} is not missing");
            }
            let has_cut = inputs.iter().any(|input| match input {
                Input::Entry(_) => false,
                Input::Cut(Cut::Device { device, .. }) => *device == log.0,
                Input::Cut(Cut::Log { log: closed, .. }) => closed == log,
            });
            assert_eq!(has_cut, view.end != LogEnd::Open, "{name}: {log:?}");
        }
        for (id, node) in &expected.nodes {
            assert_eq!(*id, node.id, "{name}");
            let kind = id.kind().expect("the ID of a node");
            assert_eq!(node.kind, node.created.map(|_| kind), "{name}");
            if let Some((parent, _)) = node.place {
                assert_eq!(parent.kind(), Some(NodeKind::Dir), "{name}");
            }
            assert!(
                node.versions.is_sorted_by(|a, b| a.order > b.order),
                "{name}: {id:?}"
            );
            for version in &node.versions {
                let id = OpId {
                    entry: version.order.entry,
                    op: version.order.op,
                };
                assert_eq!(version.id, id, "{name}");
                let is_folder = kind == NodeKind::Dir;
                assert_eq!(version.file.is_none(), is_folder, "{name}");
            }
        }
    }
}

fn scenario(name: &str) -> Scenario {
    let mut found = scenarios::all();
    found.retain(|scenario| scenario.name == name);
    assert_eq!(found.len(), 1);
    found.remove(0)
}

/// Only entries or only cuts.
fn have_one_kind(call: &[Input]) -> bool {
    let is_cut = |input: &Input| matches!(input, Input::Cut(_));
    call.iter().all(is_cut) || !call.iter().any(is_cut)
}

/// The calls in which `check` delivers a scenario, as places in its list.
fn checked_calls(scenario: &Scenario) -> Vec<Vec<Vec<usize>>> {
    let given = &scenario.inputs;
    let place = |input: &Input| given.iter().position(|other| other == input).unwrap();
    let arrivals = RefCell::new(vec![]);
    scenarios::check(&[scenario.name], |calls| {
        assert!(calls.iter().all(|call| have_one_kind(call)), "{calls:?}");
        let places = |call: &Vec<Input>| call.iter().map(place).collect();
        arrivals
            .borrow_mut()
            .push(calls.iter().map(places).collect());
        let vouch = scenario.vouch.clone();
        (scenario.expected.clone(), vouch.unwrap_or_default())
    });
    let arrivals: Vec<Vec<Vec<usize>>> = arrivals.into_inner();
    for calls in &arrivals {
        assert!(calls.iter().all(|call| !call.is_empty()), "{calls:?}");
        let mut places = calls.concat();
        places.sort_unstable();
        assert!(places.into_iter().eq(0..given.len()), "{calls:?}");
    }
    arrivals
}

/// The orders in which `check` delivers a scenario one by one.
fn checked_orders(scenario: &Scenario) -> Vec<Vec<usize>> {
    let mut arrivals = checked_calls(scenario);
    arrivals.retain(|calls| calls.iter().all(|call| call.len() == 1));
    arrivals.into_iter().map(|calls| calls.concat()).collect()
}

/// The short scenario has three entries and a cut. So in every order, two entries stand next to each
/// other.
#[test]
fn inputs_also_arrive_together() {
    let short = scenario("late_entry_of_a_closed_log_counts");
    let long = scenario("closing_a_broken_log_frees_the_others");
    for (scenario, orders) in [(&short, 24), (&long, 150)] {
        let arrivals = checked_calls(scenario);
        assert_eq!(
            arrivals,
            checked_calls(scenario),
            "a failure can be repeated"
        );
        let is_together = |calls: &&Vec<Vec<usize>>| calls.iter().any(|call| call.len() > 1);
        let together = arrivals.iter().filter(is_together);
        let found: BTreeSet<Vec<usize>> = together.map(|calls| calls.concat()).collect();
        assert!(found.len() >= orders, "{}", scenario.name);
    }
    // All that can be together, and also only some of it.
    let arrivals = checked_calls(&short);
    let sizes = arrivals.iter().map(|calls| {
        let sizes = calls.iter().map(Vec::len);
        sizes.collect::<Vec<_>>()
    });
    let sizes: BTreeSet<Vec<usize>> = sizes.collect();
    for some in [
        vec![1, 3],
        vec![3, 1],
        vec![1, 1, 2],
        vec![2, 1, 1],
        vec![1, 1, 1, 1],
    ] {
        assert!(sizes.contains(&some), "{some:?}");
    }
}

/// If a scenario says which calls there are, nothing moves from one to another.
#[test]
fn calls_of_a_scenario_are_kept() {
    for (name, expected) in [
        ("cuts_that_arrive_together", vec![vec![0, 1], vec![2, 3]]),
        (
            "cut_lets_an_entry_act_until_the_next_one",
            vec![vec![0, 1], vec![2], vec![3]],
        ),
    ] {
        let arrivals = checked_calls(&scenario(name));
        let found: BTreeSet<_> = arrivals.iter().cloned().collect();
        assert_eq!(found.len(), arrivals.len(), "{name}: the same calls twice");
        // Both orders in each call with two inputs.
        let pairs = expected.iter().filter(|call| call.len() == 2).count();
        assert_eq!(found.len(), 1 << pairs, "{name}");
        for mut calls in arrivals {
            for call in &mut calls {
                call.sort_unstable();
            }
            assert_eq!(calls, expected, "{name}");
        }
    }
}

#[test]
fn every_order_of_a_short_scenario_is_checked() {
    for (name, inputs, orders) in [
        ("seen_version_is_replaced", 2, 2),
        ("late_entry_of_a_closed_log_counts", 4, 24),
        ("one_present_cut_ends_the_waiting", 6, 720),
    ] {
        let scenario = scenario(name);
        assert_eq!(scenario.inputs.len(), inputs, "{name}");
        let seen = checked_orders(&scenario);
        assert_eq!(seen.len(), orders, "{name}");
        assert_eq!(BTreeSet::from_iter(seen).len(), orders, "{name}");
    }
}

#[test]
fn long_scenario_is_checked_in_many_orders() {
    let scenario = scenario("closing_a_broken_log_frees_the_others");
    assert_eq!(scenario.inputs.len(), 7);
    let seen = checked_orders(&scenario);
    assert_eq!(seen.len(), 200);
    assert_eq!(seen, checked_orders(&scenario), "a failure can be repeated");
    assert!(BTreeSet::from_iter(seen).len() > 150);
}

#[test]
fn wrong_answers_are_noticed() {
    let fails = |name: &str, answer: (Snapshot, BTreeSet<LogHead>)| {
        catch_unwind(AssertUnwindSafe(|| {
            scenarios::check(&[name], |_| answer.clone());
        }))
        .is_err()
    };
    let mut story = Story::default();
    let a1 = story.write(A, None, &[], vec![]);
    let head = entry(&story, a1).head();
    let entry_of = |scenario: &Scenario, seq: u64| {
        let heads = scenario.inputs.iter().filter_map(|input| match input {
            Input::Entry(entry) => Some(entry.head()),
            Input::Cut(_) => None,
        });
        let mut heads = heads.filter(|head| head.entry.device == X.0 && head.entry.seq == seq);
        heads.next().unwrap()
    };

    let strict = scenario("seen_version_is_replaced");
    let loose = scenario("unnamed_entry_past_a_removal_is_offered");
    assert_eq!(strict.vouch, Some(BTreeSet::new()));
    assert_eq!(loose.vouch, None);
    assert!(!fails(
        strict.name,
        (strict.expected.clone(), BTreeSet::new())
    ));
    assert!(fails(
        strict.name,
        (strict.expected, BTreeSet::from([head]))
    ));
    // Only an entry that does not act can be one to vouch for.
    for (vouched, wrong) in [
        (entry_of(&loose, 2), false),
        (entry_of(&loose, 1), true),
        (head, true),
    ] {
        let answer = (loose.expected.clone(), BTreeSet::from([vouched]));
        assert_eq!(fails(loose.name, answer), wrong, "{vouched:?}");
    }
    assert!(fails(loose.name, (Snapshot::default(), BTreeSet::new())));
    assert!(fails("no_such_scenario", (loose.expected, BTreeSet::new())));
}

#[test]
#[should_panic(expected = "no scenarios")]
fn empty_list_of_names_is_a_mistake() {
    scenarios::check(&[], |_| (Snapshot::default(), BTreeSet::new()));
}

/// The chain of X:4 also has X:2, before the damaged X:3. So X:2 can be one to vouch for,
/// although only X:4 is offered. X:1 acts, and X:3 is not readable.
#[test]
fn whole_chain_can_be_vouched_for() {
    let scenario = scenarios::all()
        .into_iter()
        .find(|scenario| scenario.name == "only_a_missing_entry_splits_a_chain")
        .unwrap();
    let checked = |seq: u64| {
        let vouched = scenario.inputs.iter().filter_map(|input| match input {
            Input::Entry(entry) if entry.at.device == X.0 && entry.at.seq == seq => {
                Some(entry.head())
            }
            _ => None,
        });
        let vouched: BTreeSet<LogHead> = vouched.collect();
        assert_eq!(vouched.len(), 1);
        // The second history of this name has another state, so it always fails.
        let seen = RefCell::new(0);
        let _ = catch_unwind(AssertUnwindSafe(|| {
            scenarios::check(&[scenario.name], |_| {
                *seen.borrow_mut() += 1;
                (scenario.expected.clone(), vouched.clone())
            });
        }));
        seen.into_inner()
    };
    assert_eq!(
        [1, 2, 3, 4].map(|seq| checked(seq) > 1),
        [false, true, false, true]
    );
}

/// The device may have applied X:1 before the removal. It has to vouch for it even if the user is not
/// told about X:1.
#[test]
fn settled_entry_can_be_vouched_for() {
    let scenario = scenarios::all()
        .into_iter()
        .find(|scenario| scenario.name == "new_entry_after_a_settled_one_is_reported")
        .unwrap();
    assert_eq!(scenario.expected.notices, BTreeSet::new());
    assert_eq!(scenario.vouch, None);
    let mut allowed = BTreeMap::new();
    for input in &scenario.inputs {
        let Input::Entry(entry) = input else { continue };
        let vouched = BTreeSet::from([entry.head()]);
        // The second history of this name has another state, so it always fails.
        let count = RefCell::new(0);
        let _ = catch_unwind(AssertUnwindSafe(|| {
            scenarios::check(&[scenario.name], |_| {
                *count.borrow_mut() += 1;
                (scenario.expected.clone(), vouched.clone())
            });
        }));
        allowed.insert(entry.at.device, count.into_inner() > 1);
    }
    let expected = BTreeMap::from([(A.0, false), (B.0, false), (X.0, true)]);
    assert_eq!(allowed, expected);
}

/// X:1 of a removed device and B:1 do not act. B has no need to vouch for its own entry.
#[test]
fn only_a_removed_device_needs_a_vouch() {
    let scenario = scenarios::all()
        .into_iter()
        .find(|scenario| scenario.name == "waiting_entry_settles_nothing")
        .unwrap();
    assert_eq!(scenario.vouch, None);
    let mut allowed = BTreeMap::new();
    for input in &scenario.inputs {
        let Input::Entry(entry) = input else { continue };
        let vouched = BTreeSet::from([entry.head()]);
        // The second history of this name has another state, so it always fails.
        let count = RefCell::new(0);
        let _ = catch_unwind(AssertUnwindSafe(|| {
            scenarios::check(&[scenario.name], |_| {
                *count.borrow_mut() += 1;
                (scenario.expected.clone(), vouched.clone())
            });
        }));
        allowed.insert(entry.at.device, count.into_inner() > 1);
    }
    let expected = BTreeMap::from([(A.0, false), (B.0, false), (X.0, true)]);
    assert_eq!(allowed, expected);
}

/// Both histories of a scenario are checked under its name.
#[test]
fn both_histories_of_a_scenario_are_checked() {
    let lengths = RefCell::new(BTreeSet::new());
    let name = TWICE[0];
    let parts: Vec<Scenario> = scenarios::all()
        .into_iter()
        .filter(|scenario| scenario.name == name)
        .collect();
    scenarios::check(&[name], |calls| {
        let inputs = calls.concat();
        lengths.borrow_mut().insert(inputs.len());
        let part = parts
            .iter()
            .find(|part| part.inputs.len() == inputs.len())
            .unwrap();
        (part.expected.clone(), BTreeSet::new())
    });
    assert_eq!(lengths.into_inner(), BTreeSet::from([3, 4]));
}
