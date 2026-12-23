//! Short histories, each with the state that a folder has to end in.
//!
//! No code computes the expected states. They were worked out by hand from the
//! synchronization rules, so they can be used to check any implementation of these rules.
//!
//! The comments call the entry number 2 of device B "B:2". "X:2a" and "X:2b" are two branches of
//! a log. A number in parentheses is a logical time.

use std::collections::{BTreeMap, BTreeSet};

use model::input::{Content, Entry, Input, LogId};
use model::snapshot::{
    FileVersion, LogEnd, LogView, NodeView, Notice, OpId, Order, Snapshot, Stop, VersionView,
};
use wire::{ChunkRef, DeviceId, Hash32, LogHead, Manifest, Mtime, NodeId, NodeKind, Op, VersionId};

use crate::story::{StepNo, Story, version};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scenario {
    pub name: &'static str,
    pub inputs: Vec<Input>,
    pub expected: Snapshot,
    /// What device B has to vouch for in the end. `None` if this depends on the order in which
    /// the inputs arrive. Then it can only be entries that the user is offered to restore.
    pub vouch: Option<BTreeSet<LogHead>>,
}

/// All scenarios. If two of them stand next to each other with the same name, they show two sides
/// of one rule.
pub fn all() -> Vec<Scenario> {
    vec![
        seen_version_is_replaced(),
        concurrent_edits_conflict(),
        edit_of_an_old_copy_conflicts(),
        equal_contents_do_not_conflict(),
        edit_survives_concurrent_delete(),
        folder_with_a_live_file_stays(),
        later_move_wins(),
        cycle_is_skipped(),
        earlier_move_makes_room(),
        rename_and_edit_both_apply(),
        rename_of_a_deleted_file_is_reported(),
        unseen_version_is_not_closed(),
        smallest_create_counts(),
        unknown_parent_is_reported(),
        put_into_a_folder_has_no_effect(),
        missing_dependency_waits(),
        broken_entry_stops_only_its_log(),
        broken_branch_does_not_stop_the_other(),
        closing_a_broken_log_frees_the_others(),
        both_branches_of_a_fork_act(),
        fork_does_not_make_two_devices_wait(),
        author_names_both_branches(),
        closed_fork_keeps_both_branches(),
        named_entry_past_a_cut_counts(),
        missing_entry_past_a_cut_is_replaced(),
        unnamed_entry_past_a_removal_is_offered(),
        base_on_a_missing_version_closes_nothing(),
        replaced_entries_keep_the_order(),
        replacement_cannot_make_a_circle(),
        one_present_cut_ends_the_waiting(),
        late_entry_of_a_closed_log_counts(),
        republished_content_ends_the_message(),
        later_rename_survives_a_removal(),
        two_vouches_make_no_conflict(),
        deletion_past_a_removal_waits_for_the_owner(),
        deletion_inside_another_removal_counts(),
        deletion_in_a_closed_log_counts(),
        different_exec_is_reported(),
        removed_device_cannot_vouch_for_itself(),
        two_removed_devices_cannot_help_each_other(),
        forged_entry_cannot_use_a_missing_end(),
        unreadable_end_ends_the_waiting(),
        removals_of_two_branches_keep_the_common_part(),
        one_removal_names_both_branches(),
        right_hash_with_a_wrong_number_is_another_entry(),
        unpin_past_a_removal_waits_for_the_owner(),
        new_folder_keeps_the_deleted_one(),
        new_folder_keeps_the_deleted_one_until_it_is_deleted(),
        pinned_version_stays_after_an_edit(),
        own_rename_before_a_deletion_is_not_reported(),
        circle_of_replacements_is_left_out(),
        damaged_entry_does_not_split_a_chain(),
        missing_entry_splits_a_chain(),
        one_republished_version_is_not_enough(),
        entry_after_a_refused_one_waits(),
        unconfirmed_deletion_counts_only_seen_versions(),
        node_without_create_is_reported(),
    ]
}

/// Checks the named scenarios with an implementation of the rules.
///
/// `run` gets the entries and cuts in the order in which they reach device B. It returns the
/// state of the folder and what B has to vouch for. Up to 6 inputs are delivered in every
/// possible order, more of them in 200 random orders, the same ones each time. Panics if an
/// answer is wrong, a name is unknown or there are no names.
pub fn check(names: &[&str], run: impl Fn(&[Input]) -> (Snapshot, BTreeSet<LogHead>)) {
    assert!(!names.is_empty(), "no scenarios to check");
    let all = all();
    for name in names {
        let found: Vec<&Scenario> = all.iter().filter(|s| s.name == *name).collect();
        assert!(!found.is_empty(), "there is no scenario {name}");
        for Scenario {
            inputs,
            expected,
            vouch,
            ..
        } in found
        {
            let offered = offered(inputs, expected);
            for order in orders(inputs.len()) {
                let delivered: Vec<Input> = order.iter().map(|i| inputs[*i].clone()).collect();
                let (state, vouched) = run(&delivered);
                assert!(
                    state == *expected,
                    "{name}, inputs delivered in the order {order:?}\n\
                     expected: {expected:#?}\ngot: {state:#?}\ninputs: {inputs:#?}"
                );
                let is_right = match vouch {
                    Some(vouch) => vouched == *vouch,
                    None => vouched.is_subset(&offered),
                };
                assert!(
                    is_right,
                    "{name}, inputs delivered in the order {order:?}\n\
                     expected to vouch for: {vouch:?} or a part of {offered:?}\n\
                     got: {vouched:?}"
                );
            }
        }
    }
}

/// The readable entries up to those in [`Notice::Recoverable`], back to the last acting one.
fn offered(inputs: &[Input], state: &Snapshot) -> BTreeSet<LogHead> {
    let entries: BTreeMap<Hash32, &Entry> = inputs
        .iter()
        .filter_map(|input| match input {
            Input::Entry(entry) => Some((entry.hash, entry)),
            Input::Cut(_) => None,
        })
        .collect();
    // An entry and those before it.
    let branch = |hash: Hash32| {
        std::iter::successors(entries.get(&hash), |entry| entries.get(&entry.prev_hash))
    };
    let tips = state.logs.values().flat_map(|log| log.tips.keys());
    let acting: BTreeSet<Hash32> = tips
        .flat_map(|tip| branch(tip.hash))
        .map(|entry| entry.hash)
        .collect();
    let ends = state.notices.iter().filter_map(|notice| match notice {
        Notice::Recoverable(end) => Some(end.hash),
        _ => None,
    });
    ends.flat_map(branch)
        .filter(|entry| matches!(entry.content, Content::Opened(_)))
        .filter(|entry| !acting.contains(&entry.hash))
        .map(|entry| entry.head())
        .collect()
}

fn orders(len: usize) -> Vec<Vec<usize>> {
    if len <= 6 {
        // The remainders of a number, divided by the length of what is left each time, are
        // different for every number below the factorial.
        (0..(1..=len).product())
            .map(|mut number: usize| {
                order(len, |left| {
                    let place = number % left;
                    number /= left;
                    place
                })
            })
            .collect()
    } else {
        let mut state = 0;
        (0..200)
            .map(|_| order(len, |left| (random(&mut state) % left as u64) as usize))
            .collect()
    }
}

/// `pick` chooses one of the places that are left, given their number.
fn order(len: usize, mut pick: impl FnMut(usize) -> usize) -> Vec<usize> {
    let mut left: Vec<usize> = (0..len).collect();
    (1..=len).rev().map(|len| left.remove(pick(len))).collect()
}

/// SplitMix64.
fn random(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

// The order of the devices is A < B < C < X < Y.
const A: LogId = (DeviceId([0x0a; 32]), 1);
const B: LogId = (DeviceId([0x0b; 32]), 1);
const C: LogId = (DeviceId([0x0c; 32]), 1);
const X: LogId = (DeviceId([0x0f; 32]), 1);
const Y: LogId = (DeviceId([0x10; 32]), 1);
/// Another log of device X.
const X_NEW: LogId = (DeviceId([0x0f; 32]), 2);

const ROOT: NodeId = NodeId::ROOT;
const F: NodeId = NodeId([0xf1; 16]);
const G: NodeId = NodeId([0xf2; 16]);
const H: NodeId = NodeId([0xf3; 16]);
const K: NodeId = NodeId([0xf4; 16]);
const D: NodeId = NodeId([0xd1; 16]);
const E: NodeId = NodeId([0xd2; 16]);
const P: NodeId = NodeId([0xd3; 16]);

fn create(node: NodeId, parent: NodeId, name: &str, kind: NodeKind) -> Op {
    Op::Create {
        node,
        parent,
        name: name.to_owned(),
        kind,
    }
}

fn folder(node: NodeId, parent: NodeId, name: &str) -> Op {
    create(node, parent, name, NodeKind::Dir)
}

/// A new file in the root. Its first version is the second operation.
fn file(node: NodeId, name: &str, content: &str) -> Vec<Op> {
    vec![
        create(node, ROOT, name, NodeKind::File),
        put(node, &[], content),
    ]
}

fn put(node: NodeId, base: &[VersionId], content: &str) -> Op {
    put_with(node, base, content, 0, false)
}

fn put_with(node: NodeId, base: &[VersionId], content: &str, secs: i64, exec: bool) -> Op {
    let mut id = [0; 32];
    id[..content.len()].copy_from_slice(content.as_bytes());
    Op::Put {
        node,
        base: base.to_vec(),
        manifest: Manifest::Inline(vec![ChunkRef {
            id: Hash32(id),
            len: 1,
        }]),
        mtime: Mtime { secs, nanos: 0 },
        exec,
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

/// Most scenarios begin with A:1, which creates the file f with the version v1.
fn start() -> (Story, StepNo) {
    let mut s = Story::default();
    let a1 = s.write(A, None, &[], file(F, "a.txt", "v1"));
    (s, a1)
}

/// A state that is put together piece by piece. Nothing is worked out here except that an
/// operation is looked up by its step.
struct Expected {
    inputs: BTreeMap<StepNo, Input>,
    arrived: Vec<Input>,
    times: BTreeMap<StepNo, u64>,
    state: Snapshot,
}

impl Expected {
    /// `times` has the logical time of every acting entry.
    fn new(story: &Story, times: &[(StepNo, u64)]) -> Self {
        Self {
            inputs: story.numbered(),
            arrived: story.build(),
            times: times.iter().copied().collect(),
            state: Snapshot::default(),
        }
    }

    fn head(&self, step: StepNo) -> LogHead {
        match &self.inputs[&step] {
            Input::Entry(entry) => entry.head(),
            Input::Cut(cut) => panic!("not an entry: {cut:?}"),
        }
    }

    fn id(&self, step: StepNo, op: u16) -> OpId {
        OpId {
            entry: self.head(step).hash,
            op,
        }
    }

    fn order(&self, (step, op): (StepNo, u16)) -> Order {
        let LogHead { entry, hash } = self.head(step);
        Order {
            time: self.times[&step],
            at: entry,
            entry: hash,
            op,
        }
    }

    /// The larger hash first.
    fn by_hash(&self, one: StepNo, two: StepNo) -> [StepNo; 2] {
        if self.head(one).hash > self.head(two).hash {
            [one, two]
        } else {
            [two, one]
        }
    }

    /// A log without cuts.
    fn log(&mut self, log: LogId, tips: &[StepNo]) -> &mut LogView {
        let tips = tips
            .iter()
            .map(|step| (self.head(*step), self.times[step]))
            .collect();
        self.state.logs.entry(log).or_insert(LogView {
            tips,
            stops: BTreeMap::new(),
            end: LogEnd::Open,
            missing_ends: BTreeSet::new(),
        })
    }

    fn closed(&mut self, log: LogId, tips: &[StepNo]) {
        self.log(log, tips).end = LogEnd::Closed;
    }

    fn stop(&mut self, step: StepNo, stop: Stop) {
        let head = self.head(step);
        let log = self.state.logs.get_mut(&head.entry.log());
        log.expect("the log is added first")
            .stops
            .insert(head, stop);
    }

    fn missing_end(&mut self, step: StepNo) {
        let head = self.head(step);
        let log = self.state.logs.get_mut(&head.entry.log());
        log.expect("the log is added first")
            .missing_ends
            .insert(head);
    }

    /// A shown node. `created` and `versions` name operations by step and number.
    fn node(
        &mut self,
        id: NodeId,
        kind: NodeKind,
        created: (StepNo, u16),
        place: (NodeId, &str),
        versions: &[(StepNo, u16)],
    ) {
        let versions = self.versions(versions);
        let node = NodeView {
            id,
            kind: Some(kind),
            created: Some(self.order(created)),
            place: Some((place.0, place.1.to_owned())),
            versions,
            shown: true,
        };
        assert!(self.state.nodes.insert(id, node).is_none());
    }

    /// A shown node that nothing creates.
    fn uncreated(&mut self, id: NodeId, place: Option<(NodeId, &str)>, versions: &[(StepNo, u16)]) {
        let node = NodeView {
            id,
            kind: None,
            created: None,
            place: place.map(|(parent, name)| (parent, name.to_owned())),
            versions: self.versions(versions),
            shown: true,
        };
        assert!(self.state.nodes.insert(id, node).is_none());
    }

    fn versions(&self, versions: &[(StepNo, u16)]) -> Vec<VersionView> {
        versions
            .iter()
            .map(|(step, op)| VersionView {
                id: self.id(*step, *op),
                order: self.order((*step, *op)),
                file: self.file_version(*step, *op),
            })
            .collect()
    }

    /// A shown file in the root.
    fn file(&mut self, id: NodeId, created: (StepNo, u16), name: &str, versions: &[(StepNo, u16)]) {
        self.node(id, NodeKind::File, created, (ROOT, name), versions);
    }

    /// A shown folder with one version, the operation that creates it.
    fn folder(&mut self, id: NodeId, created: (StepNo, u16), place: (NodeId, &str)) {
        self.node(id, NodeKind::Dir, created, place, &[created]);
    }

    /// The node has no versions and is not shown.
    fn hidden(&mut self, id: NodeId) {
        let node = self.state.nodes.get_mut(&id).expect("the node is there");
        node.versions.clear();
        node.shown = false;
    }

    fn file_version(&self, step: StepNo, op: u16) -> Option<FileVersion> {
        let Input::Entry(entry) = &self.inputs[&step] else {
            panic!("{step:?} is not an entry");
        };
        let Content::Opened(body) = &entry.content else {
            panic!("{step:?} is not readable");
        };
        match &body.ops[usize::from(op)] {
            Op::Put {
                manifest,
                mtime,
                exec,
                ..
            } => Some(FileVersion {
                manifest: manifest.clone(),
                mtime: *mtime,
                exec: *exec,
            }),
            Op::Create { .. } => None,
            other => panic!("not a version: {other:?}"),
        }
    }

    fn notice(&mut self, notice: Notice) {
        self.state.notices.insert(notice);
    }

    /// B has nothing to vouch for.
    fn done(self, name: &'static str) -> Scenario {
        Scenario {
            name,
            inputs: self.arrived,
            expected: self.state,
            vouch: Some(BTreeSet::new()),
        }
    }

    /// B has to vouch for something only if it arrived early enough to act for a while.
    fn done_in_any_order(self, name: &'static str) -> Scenario {
        Scenario {
            vouch: None,
            ..self.done(name)
        }
    }
}

// Entries, versions and moves

fn seen_version_is_replaced() -> Scenario {
    let (mut s, a1) = start();
    let b1 = s.write(B, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.file(F, (a1, 0), "a.txt", &[(b1, 0)]);
    e.done("seen_version_is_replaced")
}

/// The times are equal, so the device decides: C is larger than B.
fn concurrent_edits_conflict() -> Scenario {
    let (mut s, a1) = start();
    let b1 = s.write(B, None, &[a1], vec![put(F, &[version(a1, 1)], "vB")]);
    let c1 = s.write(C, None, &[a1], vec![put(F, &[version(a1, 1)], "vC")]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.file(F, (a1, 0), "a.txt", &[(c1, 0), (b1, 0)]);
    e.done("concurrent_edits_conflict")
}

/// B has seen A:2, but it edited the version that was there before.
fn edit_of_an_old_copy_conflicts() -> Scenario {
    let (mut s, a1) = start();
    let a2 = s.write(A, Some(a1), &[], vec![put(F, &[version(a1, 1)], "v2")]);
    let b1 = s.write(B, None, &[a2], vec![put(F, &[version(a1, 1)], "vB")]);

    let mut e = Expected::new(&s, &[(a1, 1), (a2, 2), (b1, 3)]);
    e.log(A, &[a2]);
    e.log(B, &[b1]);
    e.file(F, (a1, 0), "a.txt", &[(b1, 0), (a2, 0)]);
    e.done("edit_of_an_old_copy_conflicts")
}

/// Both versions stay, but this is not a conflict: only the times of the files differ.
fn equal_contents_do_not_conflict() -> Scenario {
    let (mut s, a1) = start();
    let base = [version(a1, 1)];
    let b1 = s.write(B, None, &[a1], vec![put_with(F, &base, "same", 5, false)]);
    let c1 = s.write(C, None, &[a1], vec![put_with(F, &base, "same", 6, false)]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.file(F, (a1, 0), "a.txt", &[(c1, 0), (b1, 0)]);
    e.done("equal_contents_do_not_conflict")
}

fn different_exec_is_reported() -> Scenario {
    let (mut s, a1) = start();
    let base = [version(a1, 1)];
    let b1 = s.write(B, None, &[a1], vec![put_with(F, &base, "same", 5, true)]);
    let c1 = s.write(C, None, &[a1], vec![put_with(F, &base, "same", 6, false)]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.file(F, (a1, 0), "a.txt", &[(c1, 0), (b1, 0)]);
    e.notice(Notice::ExecDiffers(F));
    e.done("different_exec_is_reported")
}

fn edit_survives_concurrent_delete() -> Scenario {
    let (mut s, a1) = start();
    let b1 = s.write(B, None, &[a1], vec![delete(F, &[version(a1, 1)])]);
    let c1 = s.write(C, None, &[a1], vec![put(F, &[version(a1, 1)], "vC")]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.file(F, (a1, 0), "a.txt", &[(c1, 0)]);
    e.done("edit_survives_concurrent_delete")
}

/// The folder is deleted, but it has to be shown because of the file.
fn folder_with_a_live_file_stays() -> Scenario {
    let mut s = Story::default();
    let a1 = s.write(
        A,
        None,
        &[],
        vec![
            folder(D, ROOT, "d"),
            create(F, D, "a.txt", NodeKind::File),
            put(F, &[], "v1"),
        ],
    );
    let b1 = s.write(
        B,
        None,
        &[a1],
        vec![delete(F, &[version(a1, 2)]), delete(D, &[version(a1, 0)])],
    );
    let c1 = s.write(C, None, &[a1], vec![put(F, &[version(a1, 2)], "vC")]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.node(D, NodeKind::Dir, (a1, 0), (ROOT, "d"), &[]);
    e.node(F, NodeKind::File, (a1, 1), (D, "a.txt"), &[(c1, 0)]);
    e.done("folder_with_a_live_file_stays")
}

/// B moves later, even though C is the larger device.
fn later_move_wins() -> Scenario {
    let (mut s, a1) = start();
    let b1 = s.write(B, None, &[a1], file(G, "g.txt", "w1"));
    let b2 = s.write(B, Some(b1), &[], vec![rename(F, ROOT, "b.txt")]);
    let c1 = s.write(C, None, &[a1], vec![rename(F, ROOT, "c.txt")]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (b2, 3), (c1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b2]);
    e.log(C, &[c1]);
    e.file(F, (a1, 0), "b.txt", &[(a1, 1)]);
    e.file(G, (b1, 0), "g.txt", &[(b1, 1)]);
    e.done("later_move_wins")
}

/// B:1 comes first, so C:1 is the move that would close the circle.
fn cycle_is_skipped() -> Scenario {
    let mut s = Story::default();
    let a1 = s.write(
        A,
        None,
        &[],
        vec![folder(D, ROOT, "d"), folder(E, ROOT, "e")],
    );
    let b1 = s.write(B, None, &[a1], vec![rename(D, E, "d")]);
    let c1 = s.write(C, None, &[a1], vec![rename(E, D, "e")]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.folder(D, (a1, 0), (E, "d"));
    e.folder(E, (a1, 1), (ROOT, "e"));
    let skipped = e.id(c1, 0);
    e.notice(Notice::MoveSkipped(skipped));
    e.done("cycle_is_skipped")
}

fn earlier_move_makes_room() -> Scenario {
    let mut s = Story::default();
    let a1 = s.write(A, None, &[], vec![folder(D, ROOT, "d"), folder(E, D, "e")]);
    let b1 = s.write(B, None, &[a1], vec![rename(E, ROOT, "e")]);
    let c1 = s.write(C, None, &[a1], vec![rename(D, E, "d")]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.folder(D, (a1, 0), (E, "d"));
    e.folder(E, (a1, 1), (ROOT, "e"));
    e.done("earlier_move_makes_room")
}

fn rename_and_edit_both_apply() -> Scenario {
    let (mut s, a1) = start();
    let b1 = s.write(B, None, &[a1], vec![rename(F, ROOT, "b.txt")]);
    let c1 = s.write(C, None, &[a1], vec![put(F, &[version(a1, 1)], "vC")]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.file(F, (a1, 0), "b.txt", &[(c1, 0)]);
    e.done("rename_and_edit_both_apply")
}

/// C had not seen the rename.
fn rename_of_a_deleted_file_is_reported() -> Scenario {
    let (mut s, a1) = start();
    let b1 = s.write(B, None, &[a1], vec![rename(F, ROOT, "b.txt")]);
    let c1 = s.write(C, None, &[a1], vec![delete(F, &[version(a1, 1)])]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.file(F, (a1, 0), "b.txt", &[]);
    e.hidden(F);
    e.notice(Notice::RenamedAndDeleted(F));
    e.done("rename_of_a_deleted_file_is_reported")
}

/// B names a version that it had not seen, and one of another file. Only v1 is closed.
fn unseen_version_is_not_closed() -> Scenario {
    let mut s = Story::default();
    let mut two_files = file(F, "a.txt", "v1");
    two_files.extend(file(G, "g.txt", "w1"));
    let a1 = s.write(A, None, &[], two_files);
    let a2 = s.write(A, Some(a1), &[], vec![put(F, &[version(a1, 1)], "v2")]);
    let base = [version(a1, 1), version(a2, 0), version(a1, 3)];
    let b1 = s.write(B, None, &[a1], vec![put(F, &base, "vB")]);

    let mut e = Expected::new(&s, &[(a1, 1), (a2, 2), (b1, 2)]);
    e.log(A, &[a2]);
    e.log(B, &[b1]);
    e.file(F, (a1, 0), "a.txt", &[(b1, 0), (a2, 0)]);
    e.file(G, (a1, 2), "g.txt", &[(a1, 3)]);
    e.done("unseen_version_is_not_closed")
}

fn smallest_create_counts() -> Scenario {
    let (mut s, a1) = start();
    let b1 = s.write(B, None, &[], file(F, "b.txt", "vB"));

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 1)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.file(F, (a1, 0), "a.txt", &[(b1, 1), (a1, 1)]);
    e.done("smallest_create_counts")
}

fn unknown_parent_is_reported() -> Scenario {
    let mut s = Story::default();
    let a1 = s.write(
        A,
        None,
        &[],
        vec![create(F, P, "a.txt", NodeKind::File), put(F, &[], "v1")],
    );

    let mut e = Expected::new(&s, &[(a1, 1)]);
    e.log(A, &[a1]);
    e.node(F, NodeKind::File, (a1, 0), (P, "a.txt"), &[(a1, 1)]);
    e.notice(Notice::NoParent(F));
    e.done("unknown_parent_is_reported")
}

/// The operation does not close the version in its `base` either.
fn put_into_a_folder_has_no_effect() -> Scenario {
    let mut s = Story::default();
    let a1 = s.write(A, None, &[], vec![folder(D, ROOT, "d")]);
    let b1 = s.write(B, None, &[a1], vec![put(D, &[version(a1, 0)], "v2")]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.folder(D, (a1, 0), (ROOT, "d"));
    let ignored = e.id(b1, 0);
    e.notice(Notice::NoEffect(ignored));
    e.done("put_into_a_folder_has_no_effect")
}

fn missing_dependency_waits() -> Scenario {
    let (mut s, a1) = start();
    let b1 = s.write(B, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let c1 = s.write(C, None, &[], file(G, "g.txt", "w1"));
    s.lose(a1);

    let mut e = Expected::new(&s, &[(c1, 1)]);
    e.log(B, &[]);
    let missing = BTreeSet::from([e.head(a1)]);
    e.stop(b1, Stop::Dependencies(missing));
    e.log(C, &[c1]);
    e.file(G, (c1, 0), "g.txt", &[(c1, 1)]);
    e.done("missing_dependency_waits")
}

// Broken entries and forks

/// C:2 names B:3, which comes after the broken B:2.
fn broken_log(content: Content) -> (Story, [StepNo; 6]) {
    let (mut s, a1) = start();
    let b1 = s.write(B, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let b2 = s.unreadable(B, Some(b1), content);
    let b3 = s.write(B, Some(b2), &[], vec![put(F, &[version(b1, 0)], "v3")]);
    let c1 = s.write(C, None, &[a1, b1], file(G, "g.txt", "w1"));
    let c2 = s.write(C, Some(c1), &[b3], file(H, "h.txt", "u1"));
    (s, [a1, b1, b2, b3, c1, c2])
}

fn broken_entry_stops_only_its_log() -> Scenario {
    let (s, [a1, b1, b2, b3, c1, c2]) = broken_log(Content::NewerFormat);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.stop(b2, Stop::NewerFormat);
    e.log(C, &[c1]);
    let stopped = BTreeSet::from([e.head(b3)]);
    e.stop(c2, Stop::Dependencies(stopped));
    e.file(F, (a1, 0), "a.txt", &[(b1, 0)]);
    e.file(G, (c1, 0), "g.txt", &[(c1, 1)]);
    e.done("broken_entry_stops_only_its_log")
}

/// C:2 does not wait for B:3 any more. B:1 takes its place, which is earlier than C:1.
fn closing_a_broken_log_frees_the_others() -> Scenario {
    let (mut s, [a1, b1, _, b3, c1, c2]) = broken_log(Content::Damaged);
    s.cut_log(B, Some(b1));

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 3), (c2, 4)]);
    e.log(A, &[a1]);
    e.closed(B, &[b1]);
    e.log(C, &[c2]);
    e.file(F, (a1, 0), "a.txt", &[(b1, 0)]);
    e.file(G, (c1, 0), "g.txt", &[(c1, 1)]);
    e.file(H, (c2, 0), "h.txt", &[(c2, 1)]);
    let offered = e.head(b3);
    e.notice(Notice::Recoverable(offered));
    e.done("closing_a_broken_log_frees_the_others")
}

fn broken_branch_does_not_stop_the_other() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], file(G, "g.txt", "w1"));
    let x2a = s.unreadable(X, Some(x1), Content::Damaged);
    let x2b = s.write(X, Some(x1), &[], vec![put(G, &[version(x1, 1)], "wb")]);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2b, 3)]);
    e.log(A, &[a1]);
    e.log(X, &[x2b]);
    e.stop(x2a, Stop::Damaged);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.file(G, (x1, 0), "g.txt", &[(x2b, 0)]);
    e.notice(Notice::Forked(X));
    e.done("broken_branch_does_not_stop_the_other")
}

/// X:1 creates g with the version w1. X:2a and X:2b both replace it.
fn fork() -> (Story, [StepNo; 4]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], file(G, "g.txt", "w1"));
    let x2a = s.write(X, Some(x1), &[], vec![put(G, &[version(x1, 1)], "wa")]);
    let x2b = s.write(X, Some(x1), &[], vec![put(G, &[version(x1, 1)], "wb")]);
    (s, [a1, x1, x2a, x2b])
}

fn both_branches_of_a_fork_act() -> Scenario {
    let (s, [a1, x1, x2a, x2b]) = fork();

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2a, 3), (x2b, 3)]);
    e.log(A, &[a1]);
    e.log(X, &[x2a, x2b]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    let both = e.by_hash(x2a, x2b).map(|step| (step, 0));
    e.file(G, (x1, 0), "g.txt", &both);
    e.notice(Notice::Forked(X));
    e.done("both_branches_of_a_fork_act")
}

fn fork_does_not_make_two_devices_wait() -> Scenario {
    let (mut s, [a1, x1, x2a, x2b]) = fork();
    let b1 = s.write(B, None, &[a1, x2a], vec![put(F, &[version(a1, 1)], "vB")]);
    let c1 = s.write(C, None, &[a1, x2b], file(H, "h.txt", "u1"));

    let mut e = Expected::new(
        &s,
        &[(a1, 1), (x1, 2), (x2a, 3), (x2b, 3), (b1, 4), (c1, 4)],
    );
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.log(X, &[x2a, x2b]);
    e.file(F, (a1, 0), "a.txt", &[(b1, 0)]);
    let both = e.by_hash(x2a, x2b).map(|step| (step, 0));
    e.file(G, (x1, 0), "g.txt", &both);
    e.file(H, (c1, 0), "h.txt", &[(c1, 1)]);
    e.notice(Notice::Forked(X));
    e.done("fork_does_not_make_two_devices_wait")
}

fn author_names_both_branches() -> Scenario {
    let (mut s, [a1, x1, x2a, x2b]) = fork();
    let b1 = s.write(B, None, &[a1, x2a], file(H, "h.txt", "u1"));
    let base = [version(x2a, 0), version(x2b, 0)];
    let b2 = s.write(B, Some(b1), &[x2b], vec![put(G, &base, "wm")]);

    let mut e = Expected::new(
        &s,
        &[(a1, 1), (x1, 2), (x2a, 3), (x2b, 3), (b1, 4), (b2, 5)],
    );
    e.log(A, &[a1]);
    e.log(B, &[b2]);
    e.log(X, &[x2a, x2b]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.file(G, (x1, 0), "g.txt", &[(b2, 0)]);
    e.file(H, (b1, 0), "h.txt", &[(b1, 1)]);
    e.notice(Notice::Forked(X));
    e.done("author_names_both_branches")
}

/// Closing a log does not change which entries count. It only ends the message.
fn closed_fork_keeps_both_branches() -> Scenario {
    let (mut s, [a1, x1, x2a, x2b]) = fork();
    s.cut_log(X, Some(x2a));

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2a, 3), (x2b, 3)]);
    e.log(A, &[a1]);
    e.closed(X, &[x2a, x2b]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    let both = e.by_hash(x2a, x2b).map(|step| (step, 0));
    e.file(G, (x1, 0), "g.txt", &both);
    e.done("closed_fork_keeps_both_branches")
}

// Cuts and logical time

/// X:1 and X:2 edit f one after another.
fn two_edits() -> (Story, [StepNo; 3]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let x2 = s.write(X, Some(x1), &[], vec![put(F, &[version(x1, 0)], "v3")]);
    (s, [a1, x1, x2])
}

/// B:1 vouches for X:2, which the removal leaves out.
fn named_entry_past_a_cut_counts() -> Scenario {
    let (mut s, [a1, x1, x2]) = two_edits();
    let b1 = s.write(B, None, &[a1, x2], file(G, "g.txt", "w1"));
    s.cut_device(X.0, &[x1]);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2, 3), (b1, 4)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.closed(X, &[x2]);
    e.file(F, (a1, 0), "a.txt", &[(x2, 0)]);
    e.file(G, (b1, 0), "g.txt", &[(b1, 1)]);
    e.done("named_entry_past_a_cut_counts")
}

/// X:2 is missing, but the removal is here, so B:1 does not wait. X:1 takes the place of X:2.
fn missing_entry_past_a_cut_is_replaced() -> Scenario {
    let (mut s, [a1, x1, x2]) = two_edits();
    let b1 = s.write(B, None, &[a1, x2], file(G, "g.txt", "w1"));
    s.cut_device(X.0, &[x1]);
    s.lose(x2);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (b1, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "a.txt", &[(x1, 0)]);
    e.file(G, (b1, 0), "g.txt", &[(b1, 1)]);
    e.done("missing_entry_past_a_cut_is_replaced")
}

/// Nobody vouches for X:2.
fn unnamed_entry_past_a_removal_is_offered() -> Scenario {
    let (mut s, [a1, x1, x2]) = two_edits();
    let b1 = s.write(B, None, &[a1, x1], file(G, "g.txt", "w1"));
    s.cut_device(X.0, &[x1]);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (b1, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "a.txt", &[(x1, 0)]);
    e.file(G, (b1, 0), "g.txt", &[(b1, 1)]);
    let offered = e.head(x2);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("unnamed_entry_past_a_removal_is_offered")
}

/// The removal names no log of X, and nothing takes the place of X:1. The version in `base` is
/// missing, so the one before it stays.
fn base_on_a_missing_version_closes_nothing() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let b1 = s.write(B, None, &[a1, x1], vec![put(F, &[version(x1, 0)], "vB")]);
    s.cut_device(X.0, &[]);
    s.lose(x1);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.file(F, (a1, 0), "a.txt", &[(b1, 0), (a1, 1)]);
    e.done("base_on_a_missing_version_closes_nothing")
}

/// B:1 had seen X:1 and has to stay after it, though both name entries that are missing. With
/// equal times, the move of X would win.
fn replaced_entries_keep_the_order() -> Scenario {
    let mut s = Story::default();
    let c1 = s.write(C, None, &[], file(F, "a.txt", "v1"));
    let c2 = s.write(C, Some(c1), &[], vec![]);
    let x1 = s.write(X, None, &[c2], vec![rename(F, ROOT, "x.txt")]);
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let b1 = s.write(B, None, &[c2, x2], vec![rename(F, ROOT, "b.txt")]);
    s.cut_log(C, Some(c1));
    s.cut_log(X, Some(x1));
    s.lose(c2);
    s.lose(x2);

    let mut e = Expected::new(&s, &[(c1, 1), (x1, 2), (b1, 3)]);
    e.log(B, &[b1]);
    e.closed(C, &[c1]);
    e.closed(X, &[x1]);
    e.file(F, (c1, 0), "b.txt", &[(c1, 1)]);
    e.done("replaced_entries_keep_the_order")
}

/// X:1 and X:2b could both take the place of X:3a. But X:2b names B:1 itself, so only X:1 does.
fn replacement_cannot_make_a_circle() -> Scenario {
    let mut s = Story::default();
    let x1 = s.write(X, None, &[], file(G, "g.txt", "w1"));
    let x2a = s.write(X, Some(x1), &[], vec![]);
    let x3a = s.write(X, Some(x2a), &[], vec![]);
    let b1 = s.write(B, None, &[x3a], vec![rename(G, ROOT, "b.txt")]);
    let x2b = s.write(X, Some(x1), &[b1], vec![rename(G, ROOT, "x.txt")]);
    s.cut_log(X, Some(x2b));
    s.lose(x2a);
    s.lose(x3a);

    let mut e = Expected::new(&s, &[(x1, 1), (b1, 2), (x2b, 3)]);
    e.log(B, &[b1]);
    e.closed(X, &[x2b]);
    e.file(G, (x1, 0), "x.txt", &[(x1, 1)]);
    e.done("replacement_cannot_make_a_circle")
}

/// The log is closed twice. One of the two entries is missing, but the other one is enough.
fn one_present_cut_ends_the_waiting() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], file(G, "g.txt", "w1"));
    let x2 = s.write(X, Some(x1), &[], file(H, "h.txt", "u1"));
    let x3 = s.write(X, Some(x2), &[], vec![]);
    let x1b = s.write(X, None, &[], vec![]);
    let b1 = s.write(B, None, &[a1, x3], file(K, "k.txt", "t1"));
    s.cut_log(X, Some(x2));
    s.cut_log(X, Some(x1b));
    s.lose(x3);
    s.lose(x1b);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2, 3), (b1, 4)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.closed(X, &[x2]);
    e.missing_end(x1b);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.file(G, (x1, 0), "g.txt", &[(x1, 1)]);
    e.file(H, (x2, 0), "h.txt", &[(x2, 1)]);
    e.file(K, (b1, 0), "k.txt", &[(b1, 1)]);
    e.done("one_present_cut_ends_the_waiting")
}

// Vouching and deletions

/// X was not removed, so its entries after the end of the log count too.
fn late_entry_of_a_closed_log_counts() -> Scenario {
    let (mut s, [a1, x1, x2]) = two_edits();
    s.cut_log(X, Some(x1));

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2, 3)]);
    e.log(A, &[a1]);
    e.closed(X, &[x2]);
    e.file(F, (a1, 0), "a.txt", &[(x2, 0)]);
    e.done("late_entry_of_a_closed_log_counts")
}

/// X:3 is lost behind a damaged entry, but its contents are back in an entry that the author of
/// X:3 had not seen.
fn republished_content_ends_the_message() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let x2 = s.unreadable(X, Some(x1), Content::Damaged);
    s.write(X, Some(x2), &[], vec![put(F, &[version(x1, 0)], "v3")]);
    let again = vec![put(F, &[version(x1, 0)], "v3")];
    let new1 = s.write(X_NEW, None, &[a1, x1], again);
    s.cut_log(X, Some(x1));

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (new1, 3)]);
    e.log(A, &[a1]);
    e.closed(X, &[x1]);
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "a.txt", &[(new1, 0)]);
    e.done("republished_content_ends_the_message")
}

/// B:1 and C:1 both vouch for X:1. C:1 comes after it, so its name wins.
fn later_rename_survives_a_removal() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![rename(F, ROOT, "b.txt")]);
    let c1 = s.write(C, None, &[a1, x1], vec![rename(F, ROOT, "c.txt")]);
    let b1 = s.write(B, None, &[a1, x1], vec![]);
    s.cut_device(X.0, &[]);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (b1, 3), (c1, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "c.txt", &[(a1, 1)]);
    e.done("later_rename_survives_a_removal")
}

/// B and C had seen different parts of the log of X.
fn two_vouches_make_no_conflict() -> Scenario {
    let (mut s, [a1, x1, x2]) = two_edits();
    let b1 = s.write(B, None, &[a1, x1], vec![]);
    let c1 = s.write(C, None, &[a1, x2], vec![]);
    s.cut_device(X.0, &[]);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2, 3), (b1, 3), (c1, 4)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.closed(X, &[x2]);
    e.file(F, (a1, 0), "a.txt", &[(x2, 0)]);
    e.done("two_vouches_make_no_conflict")
}

/// X:1 deletes f, and X:2 deletes g. B:1 names X:2.
fn two_deletions() -> (Story, [StepNo; 4]) {
    let mut s = Story::default();
    let mut two_files = file(F, "a.txt", "v1");
    two_files.extend(file(G, "g.txt", "w1"));
    let a1 = s.write(A, None, &[], two_files);
    let x1 = s.write(X, None, &[a1], vec![delete(F, &[version(a1, 1)])]);
    let x2 = s.write(X, Some(x1), &[], vec![delete(G, &[version(a1, 3)])]);
    let b1 = s.write(B, None, &[a1, x2], vec![]);
    (s, [a1, x1, x2, b1])
}

/// What the scenarios with two deletions have in common. Both files are still there.
fn before_two_deletions(s: &Story, [a1, x1, x2, b1]: [StepNo; 4]) -> Expected {
    let mut e = Expected::new(s, &[(a1, 1), (x1, 2), (x2, 3), (b1, 4)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.closed(X, &[x2]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.file(G, (a1, 2), "g.txt", &[(a1, 3)]);
    e
}

/// X:2 acts because of B:1, but no removal covers it, so its deletion needs the owner.
fn deletion_past_a_removal_waits_for_the_owner() -> Scenario {
    let (mut s, steps) = two_deletions();
    let [_, x1, x2, _] = steps;
    s.cut_device(X.0, &[x1]);

    let mut e = before_two_deletions(&s, steps);
    e.hidden(F);
    let waiting = e.id(x2, 0);
    e.notice(Notice::UnconfirmedDelete(waiting));
    e.done("deletion_past_a_removal_waits_for_the_owner")
}

/// As before, but a second removal covers X:2.
fn deletion_inside_another_removal_counts() -> Scenario {
    let (mut s, steps) = two_deletions();
    let [_, x1, x2, _] = steps;
    s.cut_device(X.0, &[x1]);
    s.cut_device(X.0, &[x2]);

    let mut e = before_two_deletions(&s, steps);
    e.hidden(F);
    e.hidden(G);
    e.done("deletion_inside_another_removal_counts")
}

/// The log is closed, but X was not removed.
fn deletion_in_a_closed_log_counts() -> Scenario {
    let (mut s, steps) = two_deletions();
    let [_, x1, _, _] = steps;
    s.cut_log(X, Some(x1));

    let mut e = before_two_deletions(&s, steps);
    e.hidden(F);
    e.hidden(G);
    e.done("deletion_in_a_closed_log_counts")
}

// Thieves, several removals and inexact references

/// The removal keeps the first entry of the new log. That entry names X:2, but an entry of a
/// removed device does not vouch.
fn removed_device_cannot_vouch_for_itself() -> Scenario {
    let (mut s, [a1, x1, x2]) = two_edits();
    let new1 = s.write(X_NEW, None, &[a1, x2], file(G, "g.txt", "w1"));
    s.cut_log(X, Some(x1));
    s.cut_device(X.0, &[x1, new1]);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (new1, 3)]);
    e.log(A, &[a1]);
    e.closed(X, &[x1]);
    e.closed(X_NEW, &[new1]);
    e.file(F, (a1, 0), "a.txt", &[(x1, 0)]);
    e.file(G, (new1, 0), "g.txt", &[(new1, 1)]);
    let offered = e.head(x2);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("removed_device_cannot_vouch_for_itself")
}

fn two_removed_devices_cannot_help_each_other() -> Scenario {
    let (mut s, a1) = start();
    let c1 = s.write(C, None, &[a1], file(G, "g.txt", "w1"));
    let c2 = s.write(C, Some(c1), &[], vec![put(F, &[version(a1, 1)], "vC")]);
    let x1 = s.write(X, None, &[a1, c2], file(H, "h.txt", "u1"));
    s.cut_device(C.0, &[c1]);
    s.cut_device(X.0, &[x1]);

    let mut e = Expected::new(&s, &[(a1, 1), (c1, 2), (x1, 3)]);
    e.log(A, &[a1]);
    e.closed(C, &[c1]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.file(G, (c1, 0), "g.txt", &[(c1, 1)]);
    e.file(H, (x1, 0), "h.txt", &[(x1, 1)]);
    let offered = e.head(c2);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("two_removed_devices_cannot_help_each_other")
}

/// The removal names X:3, which is missing. X:2b has a smaller number, but it is on another
/// branch. X:1 counts only because of B:1.
fn forged_entry_cannot_use_a_missing_end() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], file(G, "g.txt", "w1"));
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let x3 = s.write(X, Some(x2), &[], vec![]);
    let x2b = s.write(X, Some(x1), &[], vec![put(G, &[version(x1, 1)], "wb")]);
    let b1 = s.write(B, None, &[a1, x1], file(H, "h.txt", "u1"));
    s.cut_device(X.0, &[x3]);
    s.lose(x2);
    s.lose(x3);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (b1, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(X, &[x1]).end = LogEnd::Waiting;
    e.missing_end(x3);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.file(G, (x1, 0), "g.txt", &[(x1, 1)]);
    e.file(H, (b1, 0), "h.txt", &[(b1, 1)]);
    let offered = e.head(x2b);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("forged_entry_cannot_use_a_missing_end")
}

/// The entry at the end of the log is here, even though nobody can read it yet.
fn unreadable_end_ends_the_waiting() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], file(G, "g.txt", "w1"));
    let x2 = s.unreadable(X, Some(x1), Content::Locked);
    let b1 = s.write(B, None, &[a1, x2], vec![put(F, &[version(a1, 1)], "vB")]);
    s.cut_log(X, Some(x2));

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (b1, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.closed(X, &[x1]);
    e.stop(x2, Stop::Locked);
    e.file(F, (a1, 0), "a.txt", &[(b1, 0)]);
    e.file(G, (x1, 0), "g.txt", &[(x1, 1)]);
    e.done("unreadable_end_ends_the_waiting")
}

fn removals_of_two_branches_keep_the_common_part() -> Scenario {
    let (mut s, [a1, x1, x2a, x2b]) = fork();
    s.cut_device(X.0, &[x2a]);
    s.cut_device(X.0, &[x2b]);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2)]);
    e.log(A, &[a1]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.file(G, (x1, 0), "g.txt", &[(x1, 1)]);
    for branch in [x2a, x2b] {
        let offered = e.head(branch);
        e.notice(Notice::Recoverable(offered));
    }
    e.done_in_any_order("removals_of_two_branches_keep_the_common_part")
}

fn one_removal_names_both_branches() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], file(G, "g.txt", "w1"));
    let x2a = s.write(X, Some(x1), &[], vec![delete(F, &[version(a1, 1)])]);
    let x2b = s.write(X, Some(x1), &[], vec![delete(G, &[version(x1, 1)])]);
    s.cut_device(X.0, &[x2a, x2b]);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2a, 3), (x2b, 3)]);
    e.log(A, &[a1]);
    e.closed(X, &[x2a, x2b]);
    e.file(F, (a1, 0), "a.txt", &[]);
    e.hidden(F);
    e.file(G, (x1, 0), "g.txt", &[]);
    e.hidden(G);
    e.done("one_removal_names_both_branches")
}

/// B:1 names the hash of A:1 with the number 2. There is no such entry.
fn right_hash_with_a_wrong_number_is_another_entry() -> Scenario {
    let (mut s, a1) = start();
    let b1 = s.write(B, None, &[a1], file(G, "g.txt", "w1"));
    s.misnumber(b1, a1, 2);

    let mut e = Expected::new(&s, &[(a1, 1)]);
    e.log(A, &[a1]);
    e.log(B, &[]);
    let mut named = e.head(a1);
    named.entry.seq = 2;
    e.stop(b1, Stop::Dependencies(BTreeSet::from([named])));
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.done("right_hash_with_a_wrong_number_is_another_entry")
}

/// X:2 acts because of B:1, but no removal covers it, so the version stays pinned.
fn unpin_past_a_removal_waits_for_the_owner() -> Scenario {
    let (mut s, a1) = start();
    let a2 = s.write(A, Some(a1), &[], vec![pin(F, version(a1, 1))]);
    let x1 = s.write(X, None, &[a2], file(G, "g.txt", "w1"));
    let unpin = Op::Unpin {
        node: F,
        pins: vec![version(a2, 0)],
    };
    let x2 = s.write(X, Some(x1), &[], vec![unpin]);
    let b1 = s.write(B, None, &[a2, x2], vec![]);
    s.cut_device(X.0, &[x1]);

    let mut e = Expected::new(&s, &[(a1, 1), (a2, 2), (x1, 3), (x2, 4), (b1, 5)]);
    e.log(A, &[a2]);
    e.log(B, &[b1]);
    e.closed(X, &[x2]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.file(G, (x1, 0), "g.txt", &[(x1, 1)]);
    let pinned = (e.id(a2, 0), e.id(a1, 1));
    e.state.pins.insert(F, BTreeSet::from([pinned]));
    let waiting = e.id(x2, 0);
    e.notice(Notice::UnconfirmedUnpin(waiting));
    e.done("unpin_past_a_removal_waits_for_the_owner")
}

/// A:1 also creates the folder d with the folder p in it. C deletes both, while B puts the new
/// folder e into d.
fn new_folder_in_a_deleted_one() -> (Story, [StepNo; 3]) {
    let mut s = Story::default();
    let mut ops = file(F, "a.txt", "v1");
    ops.extend([folder(D, ROOT, "d"), folder(P, D, "p")]);
    let a1 = s.write(A, None, &[], ops);
    let b1 = s.write(B, None, &[a1], vec![folder(E, D, "e")]);
    let deletions = vec![delete(D, &[version(a1, 2)]), delete(P, &[version(a1, 3)])];
    let c1 = s.write(C, None, &[a1], deletions);
    (s, [a1, b1, c1])
}

/// The empty folder e keeps d visible.
fn new_folder_keeps_the_deleted_one() -> Scenario {
    let (s, [a1, b1, c1]) = new_folder_in_a_deleted_one();

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.node(D, NodeKind::Dir, (a1, 2), (ROOT, "d"), &[]);
    e.folder(E, (b1, 0), (D, "e"));
    e.folder(P, (a1, 3), (D, "p"));
    e.hidden(P);
    e.done("new_folder_keeps_the_deleted_one")
}

/// C deletes e as well, and then nothing keeps d.
fn new_folder_keeps_the_deleted_one_until_it_is_deleted() -> Scenario {
    let (mut s, [a1, b1, c1]) = new_folder_in_a_deleted_one();
    let c2 = s.write(C, Some(c1), &[b1], vec![delete(E, &[version(b1, 0)])]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 2), (c2, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c2]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.folder(D, (a1, 2), (ROOT, "d"));
    e.folder(E, (b1, 0), (D, "e"));
    e.folder(P, (a1, 3), (D, "p"));
    for id in [D, E, P] {
        e.hidden(id);
    }
    e.done("new_folder_keeps_the_deleted_one")
}

// Corners of the rules

/// Each `Pin` holds, whether its version was closed before it or after it.
fn pinned_version_stays_after_an_edit() -> Scenario {
    let (mut s, a1) = start();
    let a2 = s.write(A, Some(a1), &[], vec![pin(F, version(a1, 1))]);
    let b1 = s.write(B, None, &[a2], vec![put(F, &[version(a1, 1)], "v2")]);
    let c1 = s.write(C, None, &[a2, b1], vec![pin(F, version(a1, 1))]);

    let mut e = Expected::new(&s, &[(a1, 1), (a2, 2), (b1, 3), (c1, 4)]);
    e.log(A, &[a2]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.file(F, (a1, 0), "a.txt", &[(b1, 0)]);
    let v1 = e.id(a1, 1);
    let pins = [(e.id(a2, 0), v1), (e.id(c1, 0), v1)];
    e.state.pins.insert(F, BTreeSet::from(pins));
    e.done("pinned_version_stays_after_an_edit")
}

/// B had seen its own rename.
fn own_rename_before_a_deletion_is_not_reported() -> Scenario {
    let (mut s, a1) = start();
    let b1 = s.write(B, None, &[a1], vec![rename(F, ROOT, "b.txt")]);
    let b2 = s.write(B, Some(b1), &[], vec![delete(F, &[version(a1, 1)])]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (b2, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b2]);
    e.file(F, (a1, 0), "b.txt", &[]);
    e.hidden(F);
    e.done("own_rename_before_a_deletion_is_not_reported")
}

/// Y:1b would take the place of Y:2a, and X:1 the place of X:2. Together they are a circle, so
/// neither counts for the time. But Y had seen what X:1 wrote, and its edit closes v1.
fn circle_of_replacements_is_left_out() -> Scenario {
    let mut s = Story::default();
    let y1a = s.write(Y, None, &[], vec![]);
    let y2a = s.write(Y, Some(y1a), &[], vec![]);
    let x1 = s.write(X, None, &[y2a], file(F, "a.txt", "v1"));
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let y1b = s.write(Y, None, &[x2], vec![put(F, &[version(x1, 1)], "v2")]);
    s.cut_log(X, Some(x1));
    s.cut_log(Y, Some(y1b));
    s.lose(y1a);
    s.lose(y2a);
    s.lose(x2);

    let mut e = Expected::new(&s, &[(x1, 1), (y1b, 1)]);
    e.closed(X, &[x1]);
    e.closed(Y, &[y1b]);
    e.file(F, (x1, 0), "a.txt", &[(y1b, 0)]);
    e.done("circle_of_replacements_is_left_out")
}

/// X was removed at X:1. X:2 and X:4 are readable, and `middle` adds X:3 between them.
fn chain(middle: impl Fn(&mut Story, StepNo) -> StepNo) -> (Story, [StepNo; 4]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let x2 = s.write(X, Some(x1), &[], vec![put(F, &[version(x1, 0)], "v3")]);
    let x3 = middle(&mut s, x2);
    let x4 = s.write(X, Some(x3), &[], vec![put(F, &[version(x2, 0)], "v4")]);
    s.cut_device(X.0, &[x1]);
    (s, [a1, x1, x2, x4])
}

fn damaged_entry_does_not_split_a_chain() -> Scenario {
    let (s, [a1, x1, _, x4]) = chain(|s, x2| s.unreadable(X, Some(x2), Content::Damaged));

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2)]);
    e.log(A, &[a1]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "a.txt", &[(x1, 0)]);
    let offered = e.head(x4);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("only_a_missing_entry_splits_a_chain")
}

/// Without X:3, nothing shows that X:4 comes after X:2.
fn missing_entry_splits_a_chain() -> Scenario {
    let (s, [a1, x1, x2, x4]) = chain(|s, x2| {
        let x3 = s.write(X, Some(x2), &[], vec![]);
        s.lose(x3);
        x3
    });

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2)]);
    e.log(A, &[a1]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "a.txt", &[(x1, 0)]);
    for end in [x2, x4] {
        let offered = e.head(end);
        e.notice(Notice::Recoverable(offered));
    }
    e.done_in_any_order("only_a_missing_entry_splits_a_chain")
}

/// X:2 and X:3 both replace v1, so the chain has a conflict of two versions. Only the later one
/// is back.
fn one_republished_version_is_not_enough() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.unreadable(X, None, Content::Damaged);
    let x2 = s.write(X, Some(x1), &[], vec![put(F, &[version(a1, 1)], "v2")]);
    let x3 = s.write(X, Some(x2), &[], vec![put(F, &[version(a1, 1)], "v3")]);
    let again = vec![put(F, &[version(a1, 1)], "v3")];
    let new1 = s.write(X_NEW, None, &[a1], again);
    s.cut_log(X, None);

    let mut e = Expected::new(&s, &[(a1, 1), (new1, 2)]);
    e.log(A, &[a1]);
    e.closed(X, &[]);
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "a.txt", &[(new1, 0)]);
    let offered = e.head(x3);
    e.notice(Notice::Recoverable(offered));
    e.done("one_republished_version_is_not_enough")
}

/// X:3 comes right after X:1, so its number is wrong. For X:2, which comes after it, it does not
/// exist. X:2 names it as the entry number 1, because that is the number before its own.
fn entry_after_a_refused_one_waits() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], file(G, "g.txt", "w1"));
    let x3 = s.write(X, Some(x1), &[], vec![put(G, &[version(x1, 1)], "w3")]);
    s.set_number(x3, 3);
    let x2 = s.write(X, Some(x3), &[], vec![put(G, &[version(x1, 1)], "w2")]);
    s.set_number(x2, 2);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2)]);
    e.log(A, &[a1]);
    e.log(X, &[x1]);
    let mut named = e.head(x3);
    named.entry.seq = 1;
    e.stop(x2, Stop::Previous(named));
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.file(G, (x1, 0), "g.txt", &[(x1, 1)]);
    e.done("entry_after_a_refused_one_waits")
}

/// X deletes both files. Its deletion of f also names vB, which it had not seen. Of the versions
/// that it had seen, only the one of g is still there.
fn unconfirmed_deletion_counts_only_seen_versions() -> Scenario {
    let mut s = Story::default();
    let mut two_files = file(F, "a.txt", "v1");
    two_files.extend(file(G, "g.txt", "w1"));
    let a1 = s.write(A, None, &[], two_files);
    let b1 = s.write(B, None, &[a1], vec![put(F, &[version(a1, 1)], "vB")]);
    let deletions = vec![
        delete(F, &[version(a1, 1), version(b1, 0)]),
        delete(G, &[version(a1, 3)]),
    ];
    let x1 = s.write(X, None, &[a1], deletions);
    let c1 = s.write(C, None, &[a1, x1], vec![]);
    s.cut_device(X.0, &[]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (x1, 2), (c1, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "a.txt", &[(b1, 0)]);
    e.file(G, (a1, 2), "g.txt", &[(a1, 3)]);
    let waiting = e.id(x1, 1);
    e.notice(Notice::UnconfirmedDelete(waiting));
    e.done("unconfirmed_deletion_counts_only_seen_versions")
}

/// g has a name from its `Move`, h has none. k is moved but never written, so it is not shown.
fn node_without_create_is_reported() -> Scenario {
    let (mut s, a1) = start();
    let ops = vec![
        put(G, &[], "w1"),
        rename(G, ROOT, "g.txt"),
        put(H, &[], "u1"),
        rename(K, ROOT, "k.txt"),
    ];
    let b1 = s.write(B, None, &[], ops);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 1)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.uncreated(G, Some((ROOT, "g.txt")), &[(b1, 0)]);
    e.uncreated(H, None, &[(b1, 2)]);
    e.uncreated(K, Some((ROOT, "k.txt")), &[]);
    e.hidden(K);
    e.notice(Notice::NoCreate(G));
    e.notice(Notice::NoCreate(H));
    e.done("node_without_create_is_reported")
}
