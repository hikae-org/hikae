//! Short histories, each with the state that a folder has to end in.
//!
//! No code computes the expected states. They were worked out by hand from the
//! synchronization rules, so they can be used to check any implementation of these rules.
//!
//! The comments call the entry number 2 of device B "B:2". "X:2a" and "X:2b" are two branches of
//! a log. A number in parentheses is a logical time.

use std::collections::{BTreeMap, BTreeSet};

use model::input::{Content, Cut, Entry, Input, LogId};
use model::snapshot::{
    FileVersion, LogEnd, LogView, NodeView, Notice, OpId, Order, Snapshot, Stop, VersionView,
};
use wire::{
    ChunkRef, DeviceId, EntryRef, Hash32, LogHead, Manifest, Mtime, NodeId, NodeKind, Op, VersionId,
};

use crate::random::Random;
use crate::story::{StepNo, Story, node_id, settle, settle_row, version};
use crate::switched_off;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scenario {
    pub name: &'static str,
    pub story: Story,
    /// The story, built.
    pub inputs: Vec<Input>,
    /// How the inputs reach device B, call by call. Those of one call arrive together, and there is no
    /// state between them. A call has only entries or only cuts, at least one. All of them together are
    /// the `inputs`.
    ///
    /// `None` if the answers are the same for all calls.
    pub calls: Option<Vec<Vec<Input>>>,
    /// The state in the end, whatever the calls are.
    pub expected: Snapshot,
    /// What device B has to vouch for in the end, if the inputs arrive in these `calls`. `None` if this
    /// depends on the order in which they arrive. Then it can only be readable entries of removed
    /// devices that do not act, whether the user is told about them or not.
    pub vouch: Option<BTreeSet<LogHead>>,
    /// The entries that a device has to name in its `Restate`s, if it has applied everything that
    /// has managed to act in the story. This does not say how they are divided into operations.
    ///
    /// `None` if nobody has worked it out for this scenario. Nothing checks this yet, because no
    /// implementation gives an answer.
    pub restate: Option<BTreeSet<LogHead>>,
}

/// Each function with its name.
macro_rules! every_scenario {
    ($($function:ident,)*) => {
        [$((stringify!($function), $function as fn() -> Scenario)),*]
    };
}

/// All scenarios except those that are [switched off](switched_off). If several of them stand next to
/// each other with the same name, they show different sides of one rule.
pub fn all() -> Vec<Scenario> {
    let all = every_scenario![
        seen_version_is_replaced,
        concurrent_edits_conflict,
        edit_of_an_old_copy_conflicts,
        equal_contents_do_not_conflict,
        edit_survives_concurrent_delete,
        folder_with_a_live_file_stays,
        later_move_wins,
        cycle_is_skipped,
        earlier_move_makes_room,
        rename_and_edit_both_apply,
        rename_of_a_deleted_file_is_reported,
        named_version_is_closed_without_deps,
        smallest_create_counts,
        unknown_parent_is_reported,
        put_into_a_folder_is_damaged,
        missing_dependency_waits,
        broken_entry_stops_only_its_log,
        broken_branch_does_not_stop_the_other,
        closing_a_broken_log_frees_the_others,
        both_branches_of_a_fork_act,
        fork_does_not_make_two_devices_wait,
        author_names_both_branches,
        closed_fork_keeps_both_branches,
        named_entry_past_a_cut_counts,
        missing_entry_past_a_cut_is_replaced,
        unnamed_entry_past_a_removal_is_offered,
        base_on_a_missing_version_closes_nothing,
        replaced_entries_keep_the_order,
        replacement_cannot_make_a_circle,
        one_present_cut_ends_the_waiting,
        late_entry_of_a_closed_log_counts,
        republished_content_ends_the_message,
        later_rename_survives_a_removal,
        two_vouches_make_no_conflict,
        deletion_past_a_removal_waits_for_the_owner,
        deletion_inside_another_removal_counts,
        deletion_in_a_closed_log_counts,
        different_exec_is_reported,
        removed_device_cannot_vouch_for_itself,
        two_removed_devices_cannot_help_each_other,
        forged_entry_cannot_use_a_missing_end,
        unreadable_end_ends_the_waiting,
        removals_of_two_branches_keep_the_common_part,
        one_removal_names_both_branches,
        right_hash_with_a_wrong_number_is_another_entry,
        unpin_past_a_removal_waits_for_the_owner,
        new_folder_keeps_the_deleted_one,
        new_folder_keeps_the_deleted_one_until_it_is_deleted,
        pinned_version_stays_after_an_edit,
        own_rename_before_a_deletion_is_not_reported,
        circle_of_replacements_is_left_out,
        damaged_entry_does_not_split_a_chain,
        missing_entry_splits_a_chain,
        one_republished_version_is_not_enough,
        entry_after_a_refused_one_waits,
        every_unconfirmed_deletion_is_reported,
        node_without_create_is_reported,
        foreign_create_changes_only_the_place,
        log_that_goes_past_its_end_stops_visibly,
        log_that_is_closed_again_shows_no_stop,
        lost_entry_has_to_be_settled,
        settled_entry_is_not_reported,
        node_without_a_create_keeps_its_folder,
        folder_without_a_create_is_not_a_parent,
        branch_stays_in_its_log,
        deletion_before_an_unaccepted_end_counts,
        every_create_of_a_folder_is_a_version,
        smallest_create_in_a_circle_gives_no_place,
        closed_log_shows_a_later_unknown_operation,
        closed_log_shows_a_later_gap,
        circle_through_a_folder_without_create_is_skipped,
        chain_of_folders_keeps_its_message,
        deletion_at_the_end_cannot_end_the_message,
        edit_at_the_end_cannot_end_the_message,
        name_in_another_log_does_not_end_the_message,
        lost_folder_is_reported,
        settled_folder_is_not_reported,
        temporary_file_does_not_hide_a_lost_rename,
        settled_entry_ends_the_message,
        new_entry_after_a_settled_one_is_reported,
        count_limits_what_is_settled,
        removed_device_settles_nothing,
        empty_chain_is_not_reported,
        entry_in_a_newer_format_is_shown_in_a_closed_log,
        entry_in_a_newer_format_is_not_shown_after_a_removal,
        settled_entry_waits_for_the_one_before_it,
        settled_entry_may_act_later,
        damaged_entry_before_a_newer_format,
        newer_format_before_a_damaged_entry,
        reader_counts_through_unreadable_entries,
        entry_before_the_settled_one_is_reported,
        settled_branch_is_crossed_out_first,
        common_part_of_settled_branches_is_reported,
        count_goes_back_to_the_first_entry,
        count_goes_past_the_first_entry,
        waiting_entry_settles_nothing,
        entry_settles_once_it_acts,
        settle_needs_the_right_number,
        lost_deletion_is_reported,
        lost_pin_is_reported,
        lost_unpin_is_reported,
        message_names_the_last_change,
        settled_change_before_an_empty_entry_is_not_reported,
        kept_deletion_is_not_asked_again,
        kept_file_of_two_is_not_asked_again,
        kept_pin_is_not_asked_again,
        kept_pin_outlives_the_removal_of_c,
        settle_does_not_stop_an_entry,
        count_ends_before_a_missing_entry,
        settle_needs_the_right_log,
        settle_leaves_the_stop,
        settled_entry_acts_in_an_open_log,
        answer_outlives_a_second_removal,
        kept_pin_outlives_a_second_removal,
        kept_folder_stays,
        kept_folder_stays_after_a_second_removal,
        unread_entry_of_a_removed_device_stops_nothing,
        locked_entry_of_a_removed_device_stops_nothing,
        vouched_entry_in_a_newer_format_is_shown,
        circle_can_hide_who_was_later,
        later_rename_wins_without_a_circle,
        vouched_edit_counts,
        removed_voucher_does_not_count,
        removed_voucher_is_replaced_by_another,
        count_includes_entries_without_operations,
        one_change_of_a_file_is_enough,
        removal_closes_the_log_too,
        everything_after_a_missing_entry_is_lost,
        last_settled_entry_may_be_locked,
        entry_without_operations_does_not_split_a_chain,
        waiting_entry_is_not_lost,
        question_stays_until_every_pin_is_gone,
        renamed_folder_disappears_when_empty,
        renamed_folder_lives_again,
        rename_before_a_confirmed_deletion_is_reported,
        settled_rename_waits_for_the_entry_before_it,
        settled_rename_does_not_come_back,
        settled_folder_and_pin_wait_for_the_entry_before_them,
        settled_folder_and_pin_do_not_come_back,
        settle_orders_after_what_acts,
        settle_of_a_removed_device_orders_too,
        settle_orders_without_its_last_entry,
        settle_orders_after_its_last_entry,
        made_up_name_does_not_undo_later_order,
        made_up_name_does_nothing_without_the_last_entry,
        made_up_name_undoes_the_order_of_an_unseen_entry,
        moves_are_written_again_from_the_top,
        moves_are_settled_in_parts,
        moves_from_the_bottom_are_skipped,
        pin_of_a_replaced_version_is_written_again,
        pin_of_a_replaced_version_does_not_come_back,
        made_up_name_wins_until_a_real_one_acts,
        real_name_ends_what_a_made_up_one_does,
        name_written_again_may_win,
        new_rename_wins_over_a_name_written_again,
        move_after_a_declined_one,
        declined_move_may_block_a_later_one,
        order_is_lost_without_the_settling_entry,
        order_passes_through_the_settling_entry,
        rename_written_again_and_deleted,
        settling_is_not_seeing_a_rename,
        order_after_a_missing_end,
        order_after_a_damaged_end,
        count_zero_settles_nothing,
        count_zero_still_orders,
        places_continue_in_the_next_entry,
        places_continue_after_the_whole_log,
        answer_is_written_again,
        answer_written_again_keeps_the_order,
        restoring_does_not_answer_for_others,
        restoring_keeps_the_order,
        pin_of_others_moves_to_the_new_version,
        moved_pin_outlives_the_old_log,
        moved_pin_stays_after_a_late_unpin,
        replaced_version_with_a_pin_of_others,
        replaced_version_with_a_pin_of_others_does_not_come_back,
        later_pin_names_a_missing_version,
        later_pin_names_a_settled_version,
        waiting_pin_moves_too,
        waiting_pin_does_not_come_back,
        new_log_starts_while_the_old_one_waits,
        new_log_comes_after_an_entry_that_waits,
        cuts_that_arrive_together,
        cut_lets_an_entry_act_until_the_next_one,
    ];
    // Those that are switched off cannot even be built.
    let all = all.into_iter();
    let all = all.filter(|(function, _)| !switched_off::has_function(function));
    all.map(|(_, scenario)| scenario()).collect()
}

/// Checks the named scenarios with an implementation of the rules.
///
/// `run` gets the entries and cuts in the calls in which they reach device B. A call has only entries
/// or only cuts. It returns the state of the folder and what B has to vouch for in the end. Up to 6
/// inputs are delivered in every possible order, more of them in 200 random orders, the same ones each
/// time. In each order they arrive one by one, and also several in one call. If the scenario says which
/// [calls](Scenario::calls) there are, only the order inside each of them changes.
///
/// Panics if an answer is wrong, a name is unknown or there are no names. Leaves out the names of
/// scenarios that are switched off, but not if nothing is left.
pub fn check(names: &[&str], run: impl Fn(&[Vec<Input>]) -> (Snapshot, BTreeSet<LogHead>)) {
    assert!(!names.is_empty(), "no scenarios to check");
    let all = all();
    let mut are_off = true;
    for name in names {
        let found: Vec<&Scenario> = all.iter().filter(|s| s.name == *name).collect();
        if found.is_empty() && switched_off::has_scenario(name) {
            continue;
        }
        assert!(!found.is_empty(), "there is no scenario {name}");
        are_off = false;
        for scenario in found {
            let Scenario {
                inputs,
                expected,
                vouch,
                ..
            } = scenario;
            let not_acting = not_acting(inputs, expected);
            for calls in arrivals(scenario) {
                let one = |call: &Vec<usize>| call.iter().map(|i| inputs[*i].clone()).collect();
                let delivered: Vec<Vec<Input>> = calls.iter().map(one).collect();
                let (state, vouched) = run(&delivered);
                assert!(
                    state == *expected,
                    "{name}, inputs delivered in the calls {calls:?}\n\
                     expected: {expected:#?}\ngot: {state:#?}\ninputs: {inputs:#?}"
                );
                let is_right = match vouch {
                    Some(vouch) => vouched == *vouch,
                    None => vouched.is_subset(&not_acting),
                };
                assert!(
                    is_right,
                    "{name}, inputs delivered in the calls {calls:?}\n\
                     expected to vouch for: {vouch:?} or a part of {not_acting:?}\n\
                     got: {vouched:?}"
                );
            }
        }
    }
    assert!(!are_off, "all of {names:?} are switched off");
}

/// The ways in which [`check`] delivers a scenario: the places of the inputs in each call.
fn arrivals(scenario: &Scenario) -> Vec<Vec<Vec<usize>>> {
    let inputs = &scenario.inputs;
    let orders = orders(inputs.len()).into_iter();
    if let Some(calls) = &scenario.calls {
        let call_of = |place: &usize| calls.iter().position(|call| call.contains(&inputs[*place]));
        let inside = orders.map(|mut order| {
            order.sort_by_key(call_of);
            split(&order, |one, next| call_of(one) == call_of(next))
        });
        let different: BTreeSet<Vec<Vec<usize>>> = inside.collect();
        return different.into_iter().collect();
    }
    let is_cut = |place: &usize| matches!(inputs[*place], Input::Cut(_));
    let can_join = |one: &usize, next: &usize| is_cut(one) == is_cut(next);
    let mut random = Random::new(1);
    let ways = orders.flat_map(|order| {
        let one_by_one = split(&order, |_, _| false);
        let some = split(&order, |one, next| {
            can_join(one, next) && random.below(2) == 0
        });
        let all = split(&order, can_join);
        let mut ways = vec![one_by_one, some, all];
        ways.dedup();
        ways
    });
    ways.collect()
}

/// Splits an order into calls. `join` says whether two neighbors are in one call.
fn split(order: &[usize], join: impl FnMut(&usize, &usize) -> bool) -> Vec<Vec<usize>> {
    order.chunk_by(join).map(<[usize]>::to_vec).collect()
}

/// What one device has to vouch for at some moment, if it had applied entries that are missing now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vouching {
    /// Which history this is.
    pub name: &'static str,
    /// The moment in the history.
    pub when: String,
    pub own: DeviceId,
    /// What the device had applied before.
    pub applied: BTreeSet<LogHead>,
    /// What is here now.
    pub inputs: Vec<Input>,
    pub vouch: BTreeSet<LogHead>,
}

/// Checks all moments of [`vouching`] with an implementation of the rules, in every order of the
/// inputs. `run` gets `applied`, the inputs and the device. Panics if an answer is wrong.
pub fn check_vouching(run: impl Fn(&BTreeSet<LogHead>, &[Input], DeviceId) -> BTreeSet<LogHead>) {
    for moment in vouching() {
        for order in orders(moment.inputs.len()) {
            let delivered: Vec<Input> = order.iter().map(|i| moment.inputs[*i].clone()).collect();
            let vouch = run(&moment.applied, &delivered, moment.own);
            assert_eq!(
                vouch, moment.vouch,
                "{}, {}, inputs delivered in the order {order:?}",
                moment.name, moment.when
            );
        }
    }
}

/// The readable entries of removed devices that do not act in this state.
fn not_acting(inputs: &[Input], state: &Snapshot) -> BTreeSet<LogHead> {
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
    let removed: BTreeSet<DeviceId> = inputs
        .iter()
        .filter_map(|input| match input {
            Input::Cut(Cut::Device { device, .. }) => Some(*device),
            _ => None,
        })
        .collect();
    entries
        .values()
        .filter(|entry| removed.contains(&entry.at.device))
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
        let mut random = Random::new(0);
        (0..200)
            .map(|_| order(len, |left| random.below(left)))
            .collect()
    }
}

/// `pick` chooses one of the places that are left, given their number.
fn order(len: usize, mut pick: impl FnMut(usize) -> usize) -> Vec<usize> {
    let mut left: Vec<usize> = (0..len).collect();
    (1..=len).rev().map(|len| left.remove(pick(len))).collect()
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
// Files.
const F: NodeId = node_id(0xf1, NodeKind::File);
const G: NodeId = node_id(0xf2, NodeKind::File);
const H: NodeId = node_id(0xf3, NodeKind::File);
const K: NodeId = node_id(0xf4, NodeKind::File);
// Folders.
const D: NodeId = node_id(0xd1, NodeKind::Dir);
const E: NodeId = node_id(0xd2, NodeKind::Dir);
const P: NodeId = node_id(0xd3, NodeKind::Dir);

fn create(node: NodeId, parent: NodeId, name: &str) -> Op {
    Op::Create {
        node,
        parent,
        name: name.to_owned(),
    }
}

/// A new file in the root. Its first version is the second operation.
fn file(node: NodeId, name: &str, content: &str) -> Vec<Op> {
    vec![create(node, ROOT, name), put(node, &[], content)]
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

fn unpin(node: NodeId, pin: VersionId) -> Op {
    Op::Unpin {
        node,
        pins: vec![pin],
    }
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
    story: Story,
    inputs: BTreeMap<StepNo, Input>,
    times: BTreeMap<StepNo, u64>,
    state: Snapshot,
}

impl Expected {
    /// `times` has the logical time of every acting entry.
    fn new(story: &Story, times: &[(StepNo, u64)]) -> Self {
        Self {
            inputs: story.numbered(),
            story: story.clone(),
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
        created: (StepNo, u16),
        place: (NodeId, &str),
        versions: &[(StepNo, u16)],
    ) {
        let versions = self.versions(versions);
        let node = NodeView {
            id,
            kind: id.kind(),
            created: Some(self.order(created)),
            place: Some((place.0, place.1.to_owned())),
            versions,
            shown: true,
        };
        assert!(self.state.nodes.insert(id, node).is_none());
    }

    /// A shown node that is created without a place.
    fn without_place(&mut self, id: NodeId, created: (StepNo, u16), versions: &[(StepNo, u16)]) {
        self.node(id, created, (ROOT, ""), versions);
        let node = self.state.nodes.get_mut(&id).expect("just added");
        node.place = None;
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
        self.node(id, created, (ROOT, name), versions);
    }

    /// A shown folder with one version, the operation that creates it.
    fn folder(&mut self, id: NodeId, created: (StepNo, u16), place: (NodeId, &str)) {
        self.node(id, created, place, &[created]);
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

    /// The user has to decide whether this `Delete` closes these versions.
    fn unconfirmed_delete(&mut self, (step, op): (StepNo, u16), versions: &[(StepNo, u16)]) {
        let versions = versions.iter().map(|(step, op)| self.id(*step, *op));
        self.notice(Notice::UnconfirmedDelete {
            versions: versions.collect(),
            delete: self.id(step, op),
        });
    }

    /// The user has to decide whether this `Unpin` cancels these pins.
    fn unconfirmed_unpin(&mut self, (step, op): (StepNo, u16), pins: &[(StepNo, u16)]) {
        let pins = pins.iter().map(|(step, op)| self.id(*step, *op));
        self.notice(Notice::UnconfirmedUnpin {
            pins: pins.collect(),
            unpin: self.id(step, op),
        });
    }

    /// B has nothing to vouch for.
    fn done(self, name: &'static str) -> Scenario {
        Scenario {
            name,
            inputs: self.story.build(),
            story: self.story,
            calls: None,
            expected: self.state,
            vouch: Some(BTreeSet::new()),
            restate: None,
        }
    }

    /// B has to vouch for something only if it arrived early enough to act for a while.
    fn done_in_any_order(self, name: &'static str) -> Scenario {
        Scenario {
            vouch: None,
            ..self.done(name)
        }
    }

    /// B gets the inputs in these calls. Then it has to vouch for `vouch`.
    fn done_in_calls(self, name: &'static str, calls: &[&[StepNo]], vouch: &[StepNo]) -> Scenario {
        let call = |steps: &&[StepNo]| steps.iter().map(|step| self.inputs[step].clone()).collect();
        Scenario {
            calls: Some(calls.iter().map(call).collect()),
            vouch: Some(vouch.iter().map(|step| self.head(*step)).collect()),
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
            create(D, ROOT, "d"),
            create(F, D, "a.txt"),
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
    e.node(D, (a1, 0), (ROOT, "d"), &[]);
    e.node(F, (a1, 1), (D, "a.txt"), &[(c1, 0)]);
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
        vec![create(D, ROOT, "d"), create(E, ROOT, "e")],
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
    let a1 = s.write(A, None, &[], vec![create(D, ROOT, "d"), create(E, D, "e")]);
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

/// B:1 names v2 although A:2 is not in its `deps`. This closes v2, because only a device that has
/// the entry can know its hash. The version w1 of another file is not closed.
fn named_version_is_closed_without_deps() -> Scenario {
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
    e.file(F, (a1, 0), "a.txt", &[(b1, 0)]);
    e.file(G, (a1, 2), "g.txt", &[(a1, 3)]);
    e.done("named_version_is_closed_without_deps")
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
    let a1 = s.write(A, None, &[], vec![create(F, P, "a.txt"), put(F, &[], "v1")]);

    let mut e = Expected::new(&s, &[(a1, 1)]);
    e.log(A, &[a1]);
    e.node(F, (a1, 0), (P, "a.txt"), &[(a1, 1)]);
    e.notice(Notice::NoParent(F));
    e.done("unknown_parent_is_reported")
}

/// B:1 writes into the folder d. The format does not allow this, so the entry arrives as a damaged
/// one.
fn put_into_a_folder_is_damaged() -> Scenario {
    let mut s = Story::default();
    let mut ops = file(F, "a.txt", "v1");
    ops.push(create(D, ROOT, "d"));
    let a1 = s.write(A, None, &[], ops);
    let b1 = s.unreadable(B, None, Content::Damaged);

    let mut e = Expected::new(&s, &[(a1, 1)]);
    e.log(A, &[a1]);
    e.log(B, &[]);
    e.stop(b1, Stop::Damaged);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.folder(D, (a1, 2), (ROOT, "d"));
    e.done("put_into_a_folder_is_damaged")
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

/// X:3 is lost behind a damaged entry. X writes its contents again in a new log and settles X:3, so
/// nothing is missing.
fn republished_content_ends_the_message() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let x2 = s.unreadable(X, Some(x1), Content::Damaged);
    let x3 = s.write(X, Some(x2), &[], vec![put(F, &[version(x1, 0)], "v3")]);
    let again = vec![put(F, &[version(x1, 0), version(x3, 0)], "v3"), settle(x3)];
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
    let [a1, x1, x2, _] = steps;
    s.cut_device(X.0, &[x1]);

    let mut e = before_two_deletions(&s, steps);
    e.hidden(F);
    e.unconfirmed_delete((x2, 0), &[(a1, 3)]);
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
    let x2 = s.write(X, Some(x1), &[], vec![unpin(F, version(a2, 0))]);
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
    e.unconfirmed_unpin((x2, 0), &[(a2, 0)]);
    e.done("unpin_past_a_removal_waits_for_the_owner")
}

/// A:1 also creates the folder d with the folder p in it. C deletes both, while B puts the new
/// folder e into d.
fn new_folder_in_a_deleted_one() -> (Story, [StepNo; 3]) {
    let mut s = Story::default();
    let mut ops = file(F, "a.txt", "v1");
    ops.extend([create(D, ROOT, "d"), create(P, D, "p")]);
    let a1 = s.write(A, None, &[], ops);
    let b1 = s.write(B, None, &[a1], vec![create(E, D, "e")]);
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
    e.node(D, (a1, 2), (ROOT, "d"), &[]);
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
/// neither counts for the time. Y:1b still closes v1: for this, `deps` do not matter.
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
/// was written again, and nobody settled the two entries.
fn one_republished_version_is_not_enough() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.unreadable(X, None, Content::Damaged);
    let x2 = s.write(X, Some(x1), &[], vec![put(F, &[version(a1, 1)], "v2")]);
    let x3 = s.write(X, Some(x2), &[], vec![put(F, &[version(a1, 1)], "v3")]);
    let again = vec![put(F, &[version(a1, 1), version(x3, 0)], "v3")];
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

/// X deletes both files. In f, the version v1 is closed already, but X:1 also names vB, although
/// B:1 is not in its `deps`. So both deletions would have an effect, the first one only on vB.
fn every_unconfirmed_deletion_is_reported() -> Scenario {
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
    e.unconfirmed_delete((x1, 0), &[(b1, 0)]);
    e.unconfirmed_delete((x1, 1), &[(a1, 3)]);
    e.done("every_unconfirmed_deletion_is_reported")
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

/// X:1 has the smaller logical time, so it gives the place. B's own `Create`, the version and the
/// `Pin` do not depend on that.
fn foreign_create_changes_only_the_place() -> Scenario {
    let mut s = Story::default();
    let b1 = s.write(B, None, &[], vec![]);
    let b2 = s.write(B, Some(b1), &[], file(F, "a.txt", "v1"));
    let b3 = s.write(B, Some(b2), &[], vec![pin(F, version(b2, 1))]);
    let x1 = s.write(X, None, &[], vec![create(F, ROOT, "x.txt")]);

    let mut e = Expected::new(&s, &[(b1, 1), (b2, 2), (b3, 3), (x1, 1)]);
    e.log(B, &[b3]);
    e.log(X, &[x1]);
    e.file(F, (x1, 0), "x.txt", &[(b2, 1)]);
    let pinned = (e.id(b3, 0), e.id(b2, 1));
    e.state.pins.insert(F, BTreeSet::from([pinned]));
    e.done("foreign_create_changes_only_the_place")
}

/// X is closed at X:1, but X:2 acts too, and X:3 is not readable.
fn past_the_end(content: Content) -> (Story, [StepNo; 4]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], file(G, "g.txt", "w1"));
    let x2 = s.write(X, Some(x1), &[], vec![put(G, &[version(x1, 1)], "w2")]);
    let x3 = s.unreadable(X, Some(x2), content);
    s.cut_log(X, Some(x1));
    (s, [a1, x1, x2, x3])
}

/// What the scenarios with an entry past the end have in common.
fn both_edits_past_the_end(s: &Story, [a1, x1, x2, _]: [StepNo; 4]) -> Expected {
    let mut e = Expected::new(s, &[(a1, 1), (x1, 2), (x2, 3)]);
    e.log(A, &[a1]);
    e.closed(X, &[x2]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.file(G, (x1, 0), "g.txt", &[(x2, 0)]);
    e
}

/// The end of the log says nothing about what comes after X:2, so the damaged entry is shown.
fn log_that_goes_past_its_end_stops_visibly() -> Scenario {
    let (s, steps) = past_the_end(Content::Damaged);
    let [.., x3] = steps;

    let mut e = both_edits_past_the_end(&s, steps);
    e.stop(x3, Stop::Damaged);
    e.done("log_that_goes_past_its_end_stops_visibly")
}

/// The second end covers X:2.
fn log_that_is_closed_again_shows_no_stop() -> Scenario {
    let (mut s, steps) = past_the_end(Content::Damaged);
    let [_, _, x2, _] = steps;
    s.cut_log(X, Some(x2));

    let e = both_edits_past_the_end(&s, steps);
    e.done("log_that_goes_past_its_end_stops_visibly")
}

/// X:3 brings back the contents of v2, but it is lost behind two damaged entries.
fn lost_edit() -> (Story, [StepNo; 4]) {
    let (mut s, a1) = start();
    let b1 = s.write(B, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let c1 = s.write(C, None, &[a1, b1], vec![put(F, &[version(b1, 0)], "v9")]);
    let x1 = s.unreadable(X, None, Content::Damaged);
    let x2 = s.unreadable(X, Some(x1), Content::Damaged);
    let x3 = s.write(X, Some(x2), &[], vec![put(F, &[version(c1, 0)], "v2")]);
    s.cut_log(X, None);
    (s, [a1, b1, c1, x3])
}

/// There was a version with the same contents before, but this does not bring back the edit of X.
fn lost_entry_has_to_be_settled() -> Scenario {
    let (s, [a1, b1, c1, x3]) = lost_edit();

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.closed(X, &[]);
    e.file(F, (a1, 0), "a.txt", &[(c1, 0)]);
    let offered = e.head(x3);
    e.notice(Notice::Recoverable(offered));
    e.done("lost_entry_has_to_be_settled")
}

/// The user decided on other contents in B:2, and it settles X:3.
fn settled_entry_is_not_reported() -> Scenario {
    let (mut s, [a1, b1, c1, x3]) = lost_edit();
    let base = [version(c1, 0), version(x3, 0)];
    let b2 = s.write(B, Some(b1), &[c1], vec![put(F, &base, "v10"), settle(x3)]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 3), (b2, 4)]);
    e.log(A, &[a1]);
    e.log(B, &[b2]);
    e.log(C, &[c1]);
    e.closed(X, &[]);
    e.file(F, (a1, 0), "a.txt", &[(b2, 0)]);
    e.done("lost_entry_has_to_be_settled")
}

/// Nothing creates g, but it has a version and lies in d. So d is shown although C deleted it.
fn node_without_a_create_keeps_its_folder() -> Scenario {
    let mut s = Story::default();
    let mut ops = file(F, "a.txt", "v1");
    ops.push(create(D, ROOT, "d"));
    let a1 = s.write(A, None, &[], ops);
    let ops = vec![put(G, &[], "w1"), rename(G, D, "g.txt")];
    let b1 = s.write(B, None, &[a1], ops);
    let c1 = s.write(C, None, &[a1], vec![delete(D, &[version(a1, 2)])]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.node(D, (a1, 2), (ROOT, "d"), &[]);
    e.uncreated(G, Some((D, "g.txt")), &[(b1, 0)]);
    e.notice(Notice::NoCreate(G));
    e.done("node_without_a_create_keeps_its_folder")
}

/// B:2 gives the folder p a place, but nothing creates it. So it is not shown, not even because of
/// g and h, and they have no folder. Nothing creates h either, so there are two messages about it.
fn folder_without_a_create_is_not_a_parent() -> Scenario {
    let (mut s, a1) = start();
    let ops = vec![create(G, P, "g.txt"), put(G, &[], "w1")];
    let b1 = s.write(B, None, &[], ops);
    let ops = vec![
        rename(P, ROOT, "p"),
        put(H, &[], "u1"),
        rename(H, P, "h.txt"),
    ];
    let b2 = s.write(B, Some(b1), &[], ops);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 1), (b2, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b2]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.node(G, (b1, 0), (P, "g.txt"), &[(b1, 1)]);
    e.uncreated(P, Some((ROOT, "p")), &[]);
    e.hidden(P);
    e.uncreated(H, Some((P, "h.txt")), &[(b2, 1)]);
    e.notice(Notice::NoParent(G));
    e.notice(Notice::NoCreate(H));
    e.notice(Notice::NoParent(H));
    e.done("folder_without_a_create_is_not_a_parent")
}

/// C:4 comes after X:3, which is not accepted because X:2 is missing. C cannot go on in the log of
/// X, but this is only known for sure once X:3 is accepted. Until then, C:4 waits for an entry
/// number 3 of its own log.
fn branch_stays_in_its_log() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], file(G, "g.txt", "w1"));
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let x3 = s.write(X, Some(x2), &[], vec![put(G, &[version(x1, 1)], "w3")]);
    let c4 = s.write(C, Some(x3), &[], vec![put(G, &[version(x1, 1)], "w4")]);
    s.lose(x2);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2)]);
    e.log(A, &[a1]);
    e.log(X, &[x1]);
    let missing = e.head(x2);
    e.stop(x3, Stop::Previous(missing));
    e.log(C, &[]);
    let mut named = e.head(x3);
    named.entry.device = C.0;
    e.stop(c4, Stop::Previous(named));
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.file(G, (x1, 0), "g.txt", &[(x1, 1)]);
    e.done("branch_stays_in_its_log")
}

/// The removal ends the log at X:3. This entry has arrived, but it is not accepted without X:2.
/// So the removal is not here, and it is enough that X:1 has a smaller number.
fn deletion_before_an_unaccepted_end_counts() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![delete(F, &[version(a1, 1)])]);
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let x3 = s.write(X, Some(x2), &[], file(G, "g.txt", "w1"));
    let b1 = s.write(B, None, &[a1, x1], vec![]);
    s.cut_device(X.0, &[x3]);
    s.lose(x2);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (b1, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(X, &[x1]).end = LogEnd::Waiting;
    e.missing_end(x3);
    e.file(F, (a1, 0), "a.txt", &[]);
    e.hidden(F);
    let offered = e.head(x3);
    e.notice(Notice::Recoverable(offered));
    e.done("deletion_before_an_unaccepted_end_counts")
}

/// A:1 gives d its place. C deletes only the version that A:1 made, so the one of B:1 stays.
fn every_create_of_a_folder_is_a_version() -> Scenario {
    let mut s = Story::default();
    let mut ops = file(F, "a.txt", "v1");
    ops.push(create(D, ROOT, "a"));
    let a1 = s.write(A, None, &[], ops);
    let b1 = s.write(B, None, &[], vec![create(D, ROOT, "b")]);
    let c1 = s.write(C, None, &[a1], vec![delete(D, &[version(a1, 2)])]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 1), (c1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.node(D, (a1, 2), (ROOT, "a"), &[(b1, 0)]);
    e.done("every_create_of_a_folder_is_a_version")
}

/// B:1 creates d inside e, which lies in d already. C:1 offers a place in the root, but only the
/// smallest `Create` counts.
fn smallest_create_in_a_circle_gives_no_place() -> Scenario {
    let mut s = Story::default();
    let a1 = s.write(A, None, &[], vec![create(E, D, "e")]);
    let b1 = s.write(B, None, &[], vec![create(D, E, "d")]);
    let c1 = s.write(C, None, &[b1], vec![create(D, ROOT, "d")]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 1), (c1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.folder(E, (a1, 0), (D, "e"));
    e.without_place(D, (b1, 0), &[(c1, 0), (b1, 0)]);
    e.notice(Notice::NoParent(D));
    e.done("smallest_create_in_a_circle_gives_no_place")
}

fn closed_log_shows_a_later_unknown_operation() -> Scenario {
    let (s, steps) = past_the_end(Content::NewerFormat);
    let [.., x3] = steps;

    let mut e = both_edits_past_the_end(&s, steps);
    e.stop(x3, Stop::NewerFormat);
    e.done("closed_log_shows_every_later_stop")
}

/// X:3 is missing. The message about the lost edit is there too.
fn closed_log_shows_a_later_gap() -> Scenario {
    let (mut s, steps) = past_the_end(Content::Locked);
    let [_, _, x2, x3] = steps;
    let x4 = s.write(X, Some(x3), &[], vec![put(G, &[version(x2, 0)], "w3")]);
    s.lose(x3);

    let mut e = both_edits_past_the_end(&s, steps);
    let missing = e.head(x3);
    e.stop(x4, Stop::Previous(missing));
    let offered = e.head(x4);
    e.notice(Notice::Recoverable(offered));
    e.done("closed_log_shows_every_later_stop")
}

/// Nothing creates p, but it lies in d. This is enough to skip the move of d into p: the `Create`
/// of p can still arrive.
fn circle_through_a_folder_without_create_is_skipped() -> Scenario {
    let mut s = Story::default();
    let mut ops = file(F, "a.txt", "v1");
    ops.push(create(D, ROOT, "d"));
    let a1 = s.write(A, None, &[], ops);
    let b1 = s.write(B, None, &[a1], vec![rename(P, D, "p")]);
    let c1 = s.write(C, None, &[a1, b1], vec![rename(D, P, "d")]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (c1, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.folder(D, (a1, 2), (ROOT, "d"));
    e.uncreated(P, Some((D, "p")), &[]);
    e.hidden(P);
    let skipped = e.id(c1, 0);
    e.notice(Notice::MoveSkipped(skipped));
    e.done("circle_through_a_folder_without_create_is_skipped")
}

/// Nobody created the folder again or settled X:1. Nothing of the log of X counts, so it is not in
/// the list of logs.
fn chain_of_folders_keeps_its_message() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![create(D, ROOT, "d")]);
    s.cut_device(X.0, &[]);

    let mut e = Expected::new(&s, &[(a1, 1)]);
    e.log(A, &[a1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("chain_of_folders_keeps_its_message")
}

// Settled entries

/// The entries of X do not count, and nothing takes their place.
fn only_the_start(s: &Story, a1: StepNo) -> Expected {
    let mut e = Expected::new(s, &[(a1, 1)]);
    e.log(A, &[a1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e
}

/// The last entry of a chain replaces what the one before it wrote. A thief can add such an entry,
/// so it says nothing about what is lost.
fn end_of_a_chain(last: impl Fn(VersionId) -> Op) -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let x2 = s.write(X, Some(x1), &[], vec![last(version(x1, 0))]);
    s.cut_device(X.0, &[]);

    let mut e = only_the_start(&s, a1);
    let offered = e.head(x2);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("end_of_a_chain_cannot_end_the_message")
}

fn deletion_at_the_end_cannot_end_the_message() -> Scenario {
    end_of_a_chain(|lost| delete(F, &[lost]))
}

fn edit_at_the_end_cannot_end_the_message() -> Scenario {
    end_of_a_chain(|lost| put(F, &[lost], "w"))
}

/// The new log of X names the lost version and acts, but it does not settle X:1. Nothing closes
/// v1: neither X:1 nor its version acts.
fn name_in_another_log_does_not_end_the_message() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let new1 = s.write(X_NEW, None, &[a1], vec![put(F, &[version(x1, 0)], "w")]);
    s.cut_device(X.0, &[new1]);

    let mut e = Expected::new(&s, &[(a1, 1), (new1, 2)]);
    e.log(A, &[a1]);
    e.closed(X_NEW, &[new1]);
    e.file(F, (a1, 0), "a.txt", &[(new1, 0), (a1, 1)]);
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("name_in_another_log_does_not_end_the_message")
}

/// X:1 creates g inside the new folder d. B has written g again, but without d.
fn file_without_its_folder() -> (Story, [StepNo; 3]) {
    let (mut s, a1) = start();
    let ops = vec![
        create(D, ROOT, "d"),
        create(G, D, "g.txt"),
        put(G, &[], "w1"),
    ];
    let x1 = s.write(X, None, &[a1], ops);
    let again = vec![create(G, ROOT, "g.txt"), put(G, &[version(x1, 2)], "w1")];
    let b1 = s.write(B, None, &[a1], again);
    s.cut_device(X.0, &[]);
    (s, [a1, x1, b1])
}

fn lost_folder_is_reported() -> Scenario {
    let (s, [a1, x1, b1]) = file_without_its_folder();

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.file(G, (b1, 0), "g.txt", &[(b1, 1)]);
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("lost_folder_is_reported_until_it_is_settled")
}

fn settled_folder_is_not_reported() -> Scenario {
    let (mut s, [a1, x1, b1]) = file_without_its_folder();
    let ops = vec![create(D, ROOT, "d"), settle(x1)];
    let b2 = s.write(B, Some(b1), &[], ops);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (b2, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b2]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.file(G, (b1, 0), "g.txt", &[(b1, 1)]);
    e.folder(D, (b2, 0), (ROOT, "d"));
    e.done_in_any_order("lost_folder_is_reported_until_it_is_settled")
}

/// X:2 creates a file and deletes it at once. The rename in X:1 is still lost.
fn temporary_file_does_not_hide_a_lost_rename() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![rename(F, ROOT, "b.txt")]);
    let mut temporary = file(H, "t.txt", "t1");
    temporary.push(delete(H, &[VersionId::SameEntry { op: 1 }]));
    let x2 = s.write(X, Some(x1), &[], temporary);
    s.cut_device(X.0, &[]);

    let mut e = only_the_start(&s, a1);
    let offered = e.head(x2);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("temporary_file_does_not_hide_a_lost_rename")
}

/// The user does not need the edit in X:1.
fn unneeded_edit() -> (Story, [StepNo; 3]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let b1 = s.write(B, None, &[a1], vec![settle(x1)]);
    s.cut_device(X.0, &[]);
    (s, [a1, x1, b1])
}

fn only_the_start_and_b1(s: &Story, a1: StepNo, b1: StepNo) -> Expected {
    let mut e = Expected::new(s, &[(a1, 1), (b1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e
}

/// B:1 does not vouch for X:1, so its edit has no effect.
fn settled_entry_ends_the_message() -> Scenario {
    let (s, [a1, _, b1]) = unneeded_edit();
    let e = only_the_start_and_b1(&s, a1, b1);
    e.done_in_any_order("new_entry_after_a_settled_one_is_reported")
}

fn new_entry_after_a_settled_one_is_reported() -> Scenario {
    let (mut s, [a1, x1, b1]) = unneeded_edit();
    let x2 = s.write(X, Some(x1), &[], vec![rename(F, ROOT, "b.txt")]);

    let mut e = only_the_start_and_b1(&s, a1, b1);
    let offered = e.head(x2);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("new_entry_after_a_settled_one_is_reported")
}

/// Only X:2 is settled. The message names the last entry that is not.
fn count_limits_what_is_settled() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![create(D, ROOT, "d")]);
    let x2 = s.write(X, Some(x1), &[], vec![rename(F, ROOT, "b.txt")]);
    let b1 = s.write(B, None, &[a1], vec![settle(x2)]);
    s.cut_device(X.0, &[]);

    let mut e = only_the_start_and_b1(&s, a1, b1);
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("count_limits_what_is_settled")
}

/// C:1 acts, but this is not enough.
fn removed_device_settles_nothing() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let c1 = s.write(C, None, &[a1], vec![settle(x1)]);
    s.cut_device(X.0, &[]);
    s.cut_device(C.0, &[c1]);

    let mut e = Expected::new(&s, &[(a1, 1), (c1, 2)]);
    e.log(A, &[a1]);
    e.closed(C, &[c1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("removed_device_settles_nothing")
}

/// There is nothing to restore.
fn empty_chain_is_not_reported() -> Scenario {
    let (mut s, a1) = start();
    s.write(X, None, &[a1], vec![]);
    s.cut_device(X.0, &[]);

    let e = only_the_start(&s, a1);
    e.done_in_any_order("empty_chain_is_not_reported")
}

/// X:2 has an operation that this program does not know, and X:3 comes after it.
fn newer_format() -> (Story, [StepNo; 4]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], file(G, "g.txt", "w1"));
    let x2 = s.unreadable(X, Some(x1), Content::NewerFormat);
    let x3 = s.write(X, Some(x2), &[], vec![put(G, &[version(x1, 1)], "w3")]);
    (s, [a1, x1, x2, x3])
}

fn only_x1_in_a_closed_log(s: &Story, a1: StepNo, x1: StepNo) -> Expected {
    let mut e = Expected::new(s, &[(a1, 1), (x1, 2)]);
    e.log(A, &[a1]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.file(G, (x1, 0), "g.txt", &[(x1, 1)]);
    e
}

/// Before X:3, nothing is damaged or missing. After an update, X:2 and X:3 can act.
fn entry_in_a_newer_format_is_shown_in_a_closed_log() -> Scenario {
    let (mut s, [a1, x1, x2, _]) = newer_format();
    s.cut_log(X, Some(x1));

    let mut e = only_x1_in_a_closed_log(&s, a1, x1);
    e.stop(x2, Stop::NewerFormat);
    e.done("entry_in_a_newer_format_is_shown_in_a_closed_log")
}

/// Here X:2 and X:3 do not count, and an update does not change this.
fn entry_in_a_newer_format_is_not_shown_after_a_removal() -> Scenario {
    let (mut s, [a1, x1, _, x3]) = newer_format();
    s.cut_device(X.0, &[x1]);

    let mut e = only_x1_in_a_closed_log(&s, a1, x1);
    let offered = e.head(x3);
    e.notice(Notice::Recoverable(offered));
    e.done("entry_in_a_newer_format_is_shown_in_a_closed_log")
}

/// X is not removed, so its entries act as soon as they are all here. B wrote X:2 again before X:1
/// arrived.
fn edit_after_a_missing_one() -> (Story, [StepNo; 4]) {
    let (mut s, [a1, x1, x2]) = two_edits();
    s.cut_log(X, None);
    let again = vec![put(F, &[version(a1, 1), version(x2, 0)], "v4"), settle(x2)];
    let b1 = s.write(B, None, &[a1], again);
    (s, [a1, x1, x2, b1])
}

fn settled_entry_waits_for_the_one_before_it() -> Scenario {
    let (mut s, [a1, x1, _, b1]) = edit_after_a_missing_one();
    s.lose(x1);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.file(F, (a1, 0), "a.txt", &[(b1, 0)]);
    e.done("settled_entry_may_act_later")
}

/// B:1 has named the version of X:2, so it does not come back. B:1 is now later than X:2.
fn settled_entry_may_act_later() -> Scenario {
    let (s, [a1, x1, x2, b1]) = edit_after_a_missing_one();

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2, 3), (b1, 4)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.closed(X, &[x2]);
    e.file(F, (a1, 0), "a.txt", &[(b1, 0)]);
    e.done("settled_entry_may_act_later")
}

/// Neither of the first two entries of X can be read, so X:3 will never act. X is closed, but not
/// removed.
fn lost_behind_two(first: Content, second: Content) -> (Story, [StepNo; 4]) {
    let (mut s, a1) = start();
    let x1 = s.unreadable(X, None, first);
    let x2 = s.unreadable(X, Some(x1), second);
    let x3 = s.write(X, Some(x2), &[], vec![rename(F, ROOT, "b.txt")]);
    s.cut_log(X, None);
    (s, [a1, x1, x2, x3])
}

/// The entry before X:2 does not act, so X:2 is not shown.
fn damaged_entry_before_a_newer_format() -> Scenario {
    let (s, [a1, _, _, x3]) = lost_behind_two(Content::Damaged, Content::NewerFormat);

    let mut e = only_the_start(&s, a1);
    e.closed(X, &[]);
    let offered = e.head(x3);
    e.notice(Notice::Recoverable(offered));
    e.done("newer_format_does_not_hide_a_loss")
}

/// X:1 waits for an update, but X:2 stays damaged after it.
fn newer_format_before_a_damaged_entry() -> Scenario {
    let (s, [a1, x1, _, x3]) = lost_behind_two(Content::NewerFormat, Content::Damaged);

    let mut e = only_the_start(&s, a1);
    e.closed(X, &[]);
    e.stop(x1, Stop::NewerFormat);
    let offered = e.head(x3);
    e.notice(Notice::Recoverable(offered));
    e.done("newer_format_does_not_hide_a_loss")
}

/// The device that settles X:3 may know the secret of X:2, which is missing here.
fn settle_across_a_locked_entry(count: u32) -> (Story, [StepNo; 3]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let x2 = s.unreadable(X, Some(x1), Content::Locked);
    let x3 = s.write(X, Some(x2), &[], vec![rename(F, ROOT, "b.txt")]);
    let b1 = s.write(B, None, &[a1], vec![settle_row(x3, count)]);
    s.cut_device(X.0, &[]);
    (s, [a1, x1, b1])
}

fn reader_counts_through_unreadable_entries() -> Scenario {
    let (s, [a1, _, b1]) = settle_across_a_locked_entry(3);
    let e = only_the_start_and_b1(&s, a1, b1);
    e.done_in_any_order("reader_counts_through_unreadable_entries")
}

fn entry_before_the_settled_one_is_reported() -> Scenario {
    let (s, [a1, x1, b1]) = settle_across_a_locked_entry(2);

    let mut e = only_the_start_and_b1(&s, a1, b1);
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("reader_counts_through_unreadable_entries")
}

/// Two branches of X begin with X:1, and B:1 settles the last entry of some of them.
fn lost_fork(settled: impl Fn(StepNo, StepNo) -> Vec<Op>) -> (Story, [StepNo; 4]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![create(D, ROOT, "d")]);
    let x2a = s.write(X, Some(x1), &[], vec![rename(F, ROOT, "b.txt")]);
    let x2b = s.write(X, Some(x1), &[], vec![put(F, &[version(a1, 1)], "v2")]);
    let b1 = s.write(B, None, &[a1], settled(x2a, x2b));
    s.cut_device(X.0, &[]);
    (s, [a1, x1, x2b, b1])
}

/// What is left of the branch of X:2a is X:1, and the other branch has it too. So there is one
/// message.
fn settled_branch_is_crossed_out_first() -> Scenario {
    let (s, [a1, _, x2b, b1]) = lost_fork(|x2a, _| vec![settle(x2a)]);

    let mut e = only_the_start_and_b1(&s, a1, b1);
    let offered = e.head(x2b);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("settled_entries_are_crossed_out_first")
}

fn common_part_of_settled_branches_is_reported() -> Scenario {
    let (s, [a1, x1, _, b1]) = lost_fork(|x2a, x2b| vec![settle(x2a), settle(x2b)]);

    let mut e = only_the_start_and_b1(&s, a1, b1);
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("settled_entries_are_crossed_out_first")
}

/// B:1 settles both entries of X.
fn settled_branch(count: u32) -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let x2 = s.write(X, Some(x1), &[], vec![rename(F, ROOT, "b.txt")]);
    let b1 = s.write(B, None, &[a1], vec![settle_row(x2, count)]);
    s.cut_device(X.0, &[]);

    let e = only_the_start_and_b1(&s, a1, b1);
    e.done_in_any_order("count_goes_back_along_the_branch")
}

fn count_goes_back_to_the_first_entry() -> Scenario {
    settled_branch(2)
}

/// The branch has only two entries, so both are settled.
fn count_goes_past_the_first_entry() -> Scenario {
    settled_branch(9)
}

/// B:1 names C:1 in `deps` and settles X:1.
fn settled_after_c1() -> (Story, [StepNo; 4]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let c1 = s.write(C, None, &[a1], vec![]);
    let b1 = s.write(B, None, &[a1, c1], vec![settle(x1)]);
    s.cut_device(X.0, &[]);
    (s, [a1, x1, c1, b1])
}

fn waiting_entry_settles_nothing() -> Scenario {
    let (mut s, [a1, x1, c1, b1]) = settled_after_c1();
    s.lose(c1);

    let mut e = only_the_start(&s, a1);
    e.log(B, &[]);
    let missing = BTreeSet::from([e.head(c1)]);
    e.stop(b1, Stop::Dependencies(missing));
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("waiting_entry_settles_nothing")
}

fn entry_settles_once_it_acts() -> Scenario {
    let (s, [a1, _, c1, b1]) = settled_after_c1();

    let mut e = Expected::new(&s, &[(a1, 1), (c1, 2), (b1, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.done_in_any_order("waiting_entry_settles_nothing")
}

/// B:1 has the hash of X:1, but calls it the entry number 2. There is no such entry.
fn settle_needs_the_right_number() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let mut last = Expected::new(&s, &[]).head(x1);
    last.entry.seq = 2;
    let b1 = s.write(B, None, &[a1], vec![Op::Settle { entry: last }]);
    s.cut_device(X.0, &[]);

    let mut e = only_the_start_and_b1(&s, a1, b1);
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("settle_needs_the_right_number")
}

/// X:1 has a single operation, which can name the version v1 and the pin of A:2.
fn lost_change(change: impl Fn(VersionId, VersionId) -> Op) -> Scenario {
    let (mut s, a1) = start();
    let a2 = s.write(A, Some(a1), &[], vec![pin(F, version(a1, 1))]);
    let ops = vec![change(version(a1, 1), version(a2, 0))];
    let x1 = s.write(X, None, &[a2], ops);
    s.cut_device(X.0, &[]);

    let mut e = Expected::new(&s, &[(a1, 1), (a2, 2)]);
    e.log(A, &[a2]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    let pinned = (e.id(a2, 0), e.id(a1, 1));
    e.state.pins.insert(F, BTreeSet::from([pinned]));
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("every_kind_of_lost_change_is_reported")
}

fn lost_deletion_is_reported() -> Scenario {
    lost_change(|v1, _| delete(F, &[v1]))
}

fn lost_pin_is_reported() -> Scenario {
    lost_change(|v1, _| pin(F, v1))
}

fn lost_unpin_is_reported() -> Scenario {
    lost_change(|_, pinned| unpin(F, pinned))
}

/// X:2 has no operations, so there is nothing to restore in it.
fn change_before_an_empty_entry() -> (Story, [StepNo; 2]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    s.write(X, Some(x1), &[], vec![]);
    s.cut_device(X.0, &[]);
    (s, [a1, x1])
}

fn message_names_the_last_change() -> Scenario {
    let (s, [a1, x1]) = change_before_an_empty_entry();

    let mut e = only_the_start(&s, a1);
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("message_names_the_last_change")
}

fn settled_change_before_an_empty_entry_is_not_reported() -> Scenario {
    let (mut s, [a1, x1]) = change_before_an_empty_entry();
    let b1 = s.write(B, None, &[a1], vec![settle(x1)]);

    let e = only_the_start_and_b1(&s, a1, b1);
    e.done_in_any_order("message_names_the_last_change")
}

/// A:1 creates f and g, and X:1 does nothing. X was removed there, so X:2 needs an entry that
/// vouches for it, and its deletions need the user.
fn two_files_and_x2(changes: impl Fn(StepNo) -> Vec<Op>) -> (Story, [StepNo; 3]) {
    let mut s = Story::default();
    let mut two_files = file(F, "a.txt", "v1");
    two_files.extend(file(G, "g.txt", "w1"));
    let a1 = s.write(A, None, &[], two_files);
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2 = s.write(X, Some(x1), &[], changes(a1));
    s.cut_device(X.0, &[x1]);
    (s, [a1, x1, x2])
}

/// B:1 vouches for X:2, and C:1 has the answer of the user: its last operation writes g again.
fn answered_deletion(
    changes: impl Fn(StepNo) -> Vec<Op>,
    answer: impl Fn(StepNo) -> Vec<Op>,
) -> Expected {
    let (mut s, [a1, x1, x2]) = two_files_and_x2(changes);
    let b1 = s.write(B, None, &[a1, x2], vec![]);
    let answer = answer(a1);
    let kept = answer.len() as u16 - 1;
    let c1 = s.write(C, None, &[a1, b1], answer);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2, 3), (b1, 4), (c1, 5)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.closed(X, &[x2]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.file(G, (a1, 2), "g.txt", &[(c1, kept)]);
    e
}

/// The user keeps g. The deletion does not name its new version.
fn kept_deletion_is_not_asked_again() -> Scenario {
    let e = answered_deletion(
        |a1| vec![delete(G, &[version(a1, 3)])],
        |a1| vec![put(G, &[version(a1, 3)], "w1")],
    );
    e.done("kept_deletion_is_not_asked_again")
}

/// The user deletes f and keeps g.
fn kept_file_of_two_is_not_asked_again() -> Scenario {
    let mut e = answered_deletion(
        |a1| vec![delete(G, &[version(a1, 3)]), delete(F, &[version(a1, 1)])],
        |a1| {
            vec![
                delete(F, &[version(a1, 1)]),
                put(G, &[version(a1, 3)], "w1"),
            ]
        },
    );
    e.hidden(F);
    e.done("kept_deletion_is_not_asked_again")
}

/// A new pin, and the end of the old one.
fn pin_again(kept: VersionId, old: VersionId) -> Vec<Op> {
    vec![pin(F, kept), unpin(F, old)]
}

/// The user keeps the version that X:2 would unpin. X was removed at X:1, and B:1 vouches for X:2.
fn kept_pin() -> (Story, [StepNo; 6]) {
    let (mut s, a1) = start();
    let a2 = s.write(A, Some(a1), &[], vec![pin(F, version(a1, 1))]);
    let x1 = s.write(X, None, &[a2], vec![]);
    let x2 = s.write(X, Some(x1), &[], vec![unpin(F, version(a2, 0))]);
    let b1 = s.write(B, None, &[a2, x2], vec![]);
    s.cut_device(X.0, &[x1]);
    let again = pin_again(version(a1, 1), version(a2, 0));
    let c1 = s.write(C, None, &[a2, b1], again);
    (s, [a1, a2, x1, x2, b1, c1])
}

fn after_kept_pin(s: &Story, [a1, a2, x1, x2, b1, c1]: [StepNo; 6]) -> Expected {
    let times = [(a1, 1), (a2, 2), (x1, 3), (x2, 4), (b1, 5), (c1, 6)];
    let mut e = Expected::new(s, &times);
    e.log(A, &[a2]);
    e.log(B, &[b1]);
    e.closed(X, &[x2]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    let pinned = (e.id(c1, 0), e.id(a1, 1));
    e.state.pins.insert(F, BTreeSet::from([pinned]));
    e
}

fn kept_pin_is_not_asked_again() -> Scenario {
    let (s, steps) = kept_pin();
    let [.., c1] = steps;

    let mut e = after_kept_pin(&s, steps);
    e.log(C, &[c1]);
    e.done("kept_pin_is_not_asked_again")
}

/// The device that gave the answer was removed too, but C:1 still acts.
fn kept_pin_outlives_the_removal_of_c() -> Scenario {
    let (mut s, steps) = kept_pin();
    let [.., c1] = steps;
    s.cut_device(C.0, &[c1]);

    let mut e = after_kept_pin(&s, steps);
    e.closed(C, &[c1]);
    e.done("kept_pin_is_not_asked_again")
}

/// B:1 settles X:2, and C:1 vouches for it. So X:2 acts, but its deletion still needs the user.
fn settle_does_not_stop_an_entry() -> Scenario {
    let (mut s, [a1, x1, x2]) =
        two_files_and_x2(|a1| vec![delete(G, &[version(a1, 3)]), rename(F, ROOT, "b.txt")]);
    let b1 = s.write(B, None, &[a1], vec![settle(x2)]);
    let c1 = s.write(C, None, &[a1, x2], vec![]);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2, 3), (b1, 4), (c1, 4)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.closed(X, &[x2]);
    e.file(F, (a1, 0), "b.txt", &[(a1, 1)]);
    e.file(G, (a1, 2), "g.txt", &[(a1, 3)]);
    e.unconfirmed_delete((x2, 0), &[(a1, 3)]);
    e.done("settle_does_not_stop_an_entry")
}

/// The count of B:1 would cover all of X, but it cannot go past the missing X:2.
fn count_ends_before_a_missing_entry() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let x3 = s.write(X, Some(x2), &[], vec![rename(F, ROOT, "b.txt")]);
    let b1 = s.write(B, None, &[a1], vec![settle_row(x3, 3)]);
    s.lose(x2);
    s.cut_device(X.0, &[]);

    let mut e = only_the_start_and_b1(&s, a1, b1);
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("count_ends_before_a_missing_entry")
}

/// B:1 has the hash and the number of X:1, but names the log of C. There is no such entry.
fn settle_needs_the_right_log() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let mut last = Expected::new(&s, &[]).head(x1);
    (last.entry.device, last.entry.incarnation) = C;
    let b1 = s.write(B, None, &[a1], vec![Op::Settle { entry: last }]);
    s.cut_device(X.0, &[]);

    let mut e = only_the_start_and_b1(&s, a1, b1);
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("settle_needs_the_right_log")
}

/// X writes the contents of X:3 again in a new log and settles X:3. Nobody closes the old log.
/// `second` writes X:2.
fn settled_in_an_open_log(second: impl Fn(&mut Story, StepNo) -> StepNo) -> (Story, [StepNo; 5]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    let x2 = second(&mut s, x1);
    let x3 = s.write(X, Some(x2), &[], vec![put(F, &[version(x1, 0)], "v3")]);
    let again = vec![put(F, &[version(x1, 0), version(x3, 0)], "v3"), settle(x3)];
    let new1 = s.write(X_NEW, None, &[a1, x1], again);
    (s, [a1, x1, x2, x3, new1])
}

/// The log still has to be closed, so the user sees that it has stopped.
fn settle_leaves_the_stop() -> Scenario {
    let (s, [a1, x1, x2, _, new1]) =
        settled_in_an_open_log(|s, x1| s.unreadable(X, Some(x1), Content::Damaged));

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (new1, 3)]);
    e.log(A, &[a1]);
    e.log(X, &[x1]);
    e.stop(x2, Stop::Damaged);
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "a.txt", &[(new1, 0)]);
    e.done("settle_leaves_the_stop")
}

/// Now X:3 acts. The new log has settled it, so the new log is still later.
fn settled_entry_acts_in_an_open_log() -> Scenario {
    let (s, [a1, x1, x2, x3, new1]) =
        settled_in_an_open_log(|s, x1| s.write(X, Some(x1), &[], vec![]));

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2, 3), (x3, 4), (new1, 5)]);
    e.log(A, &[a1]);
    e.log(X, &[x3]);
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "a.txt", &[(new1, 0)]);
    e.done("settle_leaves_the_stop")
}

/// B:1 vouches for the deletion in X:1, and C:1 writes the same contents again for the user. The
/// second removal of X covers X:1, so the deletion has an effect, but not on the new version.
fn answer_outlives_a_second_removal() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![delete(F, &[version(a1, 1)])]);
    let b1 = s.write(B, None, &[a1, x1], vec![]);
    s.cut_device(X.0, &[]);
    let c1 = s.write(C, None, &[a1, b1], vec![put(F, &[version(a1, 1)], "v1")]);
    s.cut_device(X.0, &[x1]);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (b1, 3), (c1, 4)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "a.txt", &[(c1, 0)]);
    e.done("answer_outlives_a_second_removal")
}

/// The same with a pin.
fn kept_pin_outlives_a_second_removal() -> Scenario {
    let (mut s, a1) = start();
    let a2 = s.write(A, Some(a1), &[], vec![pin(F, version(a1, 1))]);
    let x1 = s.write(X, None, &[a2], vec![unpin(F, version(a2, 0))]);
    let b1 = s.write(B, None, &[a2, x1], vec![]);
    s.cut_device(X.0, &[]);
    let again = pin_again(version(a1, 1), version(a2, 0));
    let c1 = s.write(C, None, &[a2, b1], again);
    s.cut_device(X.0, &[x1]);

    let mut e = Expected::new(&s, &[(a1, 1), (a2, 2), (x1, 3), (b1, 4), (c1, 5)]);
    e.log(A, &[a2]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    let pinned = (e.id(c1, 0), e.id(a1, 1));
    e.state.pins.insert(F, BTreeSet::from([pinned]));
    e.done("answer_outlives_a_second_removal")
}

/// The user keeps the folder that X:1 deletes. So C:1 creates it again and deletes the old version.
fn kept_folder() -> (Story, [StepNo; 4]) {
    let mut s = Story::default();
    let a1 = s.write(A, None, &[], vec![create(D, ROOT, "d")]);
    let x1 = s.write(X, None, &[a1], vec![delete(D, &[version(a1, 0)])]);
    let b1 = s.write(B, None, &[a1, x1], vec![]);
    s.cut_device(X.0, &[]);
    let again = vec![create(D, ROOT, "d"), delete(D, &[version(a1, 0)])];
    let c1 = s.write(C, None, &[a1, b1], again);
    (s, [a1, x1, b1, c1])
}

fn after_kept_folder(s: &Story, [a1, x1, b1, c1]: [StepNo; 4]) -> Scenario {
    let mut e = Expected::new(s, &[(a1, 1), (x1, 2), (b1, 3), (c1, 4)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.closed(X, &[x1]);
    e.node(D, (a1, 0), (ROOT, "d"), &[(c1, 0)]);
    e.done("kept_folder_stays")
}

fn kept_folder_stays() -> Scenario {
    let (s, steps) = kept_folder();
    after_kept_folder(&s, steps)
}

/// Now the deletion in X:1 has an effect.
fn kept_folder_stays_after_a_second_removal() -> Scenario {
    let (mut s, steps) = kept_folder();
    let [_, x1, ..] = steps;
    s.cut_device(X.0, &[x1]);
    after_kept_folder(&s, steps)
}

/// X was removed at X:1, and X:2 cannot be read.
fn unread_after_a_removal(content: Content) -> (Story, [StepNo; 3]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2 = s.unreadable(X, Some(x1), content);
    s.cut_device(X.0, &[x1]);
    (s, [a1, x1, x2])
}

fn only_an_empty_x1(s: &Story, a1: StepNo, x1: StepNo) -> Expected {
    let mut e = Expected::new(s, &[(a1, 1), (x1, 2)]);
    e.log(A, &[a1]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e
}

/// Nobody vouches for X:2, so it does not count.
fn unread_entry_of_a_removed_device_stops_nothing() -> Scenario {
    let (s, [a1, x1, _]) = unread_after_a_removal(Content::NewerFormat);
    let e = only_an_empty_x1(&s, a1, x1);
    e.done("unread_entry_of_a_removed_device_stops_nothing")
}

fn locked_entry_of_a_removed_device_stops_nothing() -> Scenario {
    let (s, [a1, x1, _]) = unread_after_a_removal(Content::Locked);
    let e = only_an_empty_x1(&s, a1, x1);
    e.done("unread_entry_of_a_removed_device_stops_nothing")
}

/// B:1 vouches for X:2, so it counts and waits for an update.
fn vouched_entry_in_a_newer_format_is_shown() -> Scenario {
    let (mut s, [a1, x1, x2]) = unread_after_a_removal(Content::NewerFormat);
    let b1 = s.write(B, None, &[a1, x2], vec![]);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (b1, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.closed(X, &[x1]);
    e.stop(x2, Stop::NewerFormat);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.done("unread_entry_of_a_removed_device_stops_nothing")
}

/// Y has a fork, and only the branch with Y:1b is here. X:1 names the other one, and B:1 names X:2.
fn renames_around_a_fork() -> (Story, [StepNo; 5]) {
    let (mut s, a1) = start();
    let y1a = s.write(Y, None, &[], vec![]);
    let y2a = s.write(Y, Some(y1a), &[], vec![]);
    let x1 = s.write(X, None, &[a1, y2a], vec![rename(F, ROOT, "old.txt")]);
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let b1 = s.write(B, None, &[a1, x2], vec![rename(F, ROOT, "new.txt")]);
    let y1b = s.write(Y, None, &[a1, b1], vec![]);
    s.cut_log(X, Some(x1));
    s.cut_log(Y, Some(y1b));
    s.lose(y1a);
    s.lose(y2a);
    (s, [a1, x1, x2, b1, y1b])
}

/// Y:1b would stand in for Y:2a, and X:1 for X:2. With the real names, this makes a circle. So
/// neither does, and B:1 is not later than X:1, although its author had seen X:1.
fn circle_can_hide_who_was_later() -> Scenario {
    let (mut s, [a1, x1, x2, b1, y1b]) = renames_around_a_fork();
    s.lose(x2);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (b1, 2), (y1b, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.closed(X, &[x1]);
    e.closed(Y, &[y1b]);
    e.file(F, (a1, 0), "old.txt", &[(a1, 1)]);
    e.done("circle_can_hide_who_was_later")
}

/// Now B:1 names an entry that is here.
fn later_rename_wins_without_a_circle() -> Scenario {
    let (s, [a1, x1, x2, b1, y1b]) = renames_around_a_fork();

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2, 3), (b1, 4), (y1b, 5)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.closed(X, &[x2]);
    e.closed(Y, &[y1b]);
    e.file(F, (a1, 0), "new.txt", &[(a1, 1)]);
    e.done("circle_can_hide_who_was_later")
}

/// X was removed, and Y:1 vouches for its edit.
fn edit_with_a_voucher() -> (Story, [StepNo; 3]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![put(F, &[version(a1, 1)], "v2")]);
    s.cut_device(X.0, &[]);
    let y1 = s.write(Y, None, &[a1, x1], vec![]);
    (s, [a1, x1, y1])
}

fn vouched_edit_counts() -> Scenario {
    let (s, [a1, x1, y1]) = edit_with_a_voucher();

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (y1, 3)]);
    e.log(A, &[a1]);
    e.closed(X, &[x1]);
    e.log(Y, &[y1]);
    e.file(F, (a1, 0), "a.txt", &[(x1, 0)]);
    e.done("removed_voucher_is_replaced_by_another")
}

/// Y was removed too, so nobody vouches for X:1 any more.
fn removed_voucher_does_not_count() -> Scenario {
    let (mut s, [a1, x1, _]) = edit_with_a_voucher();
    s.cut_device(Y.0, &[]);

    let mut e = only_the_start(&s, a1);
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("removed_voucher_is_replaced_by_another")
}

/// B had applied both entries, so B:1 vouches for them.
fn removed_voucher_is_replaced_by_another() -> Scenario {
    let (mut s, [a1, x1, y1]) = edit_with_a_voucher();
    s.cut_device(Y.0, &[]);
    let b1 = s.write(B, None, &[a1, x1, y1], vec![]);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (y1, 3), (b1, 4)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.closed(X, &[x1]);
    e.closed(Y, &[y1]);
    e.file(F, (a1, 0), "a.txt", &[(x1, 0)]);
    e.done("removed_voucher_is_replaced_by_another")
}

/// B:1 settles X:3 and X:2, although X:2 has nothing to restore. So X:1 is still reported.
fn count_includes_entries_without_operations() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![rename(F, ROOT, "b.txt")]);
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let x3 = s.write(X, Some(x2), &[], vec![rename(F, ROOT, "c.txt")]);
    let b1 = s.write(B, None, &[a1], vec![settle_row(x3, 2)]);
    s.cut_device(X.0, &[]);

    let mut e = only_the_start_and_b1(&s, a1, b1);
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("count_includes_entries_without_operations")
}

/// An `Ack` cannot be restored, but the rename next to it can.
fn one_change_of_a_file_is_enough() -> Scenario {
    let (mut s, a1) = start();
    let ack = Op::Ack {
        group: Hash32([1; 32]),
    };
    let x1 = s.write(X, None, &[a1], vec![rename(F, ROOT, "b.txt"), ack]);
    s.cut_device(X.0, &[]);

    let mut e = only_the_start(&s, a1);
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("one_change_of_a_file_is_enough")
}

/// The removal covers X:3, but X:3 cannot act after the damaged X:2. X is closed, so the user sees
/// what is lost and not where the log has stopped.
fn removal_closes_the_log_too() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2 = s.unreadable(X, Some(x1), Content::Damaged);
    let x3 = s.write(X, Some(x2), &[], vec![rename(F, ROOT, "b.txt")]);
    s.cut_device(X.0, &[x3]);

    let mut e = only_an_empty_x1(&s, a1, x1);
    let offered = e.head(x3);
    e.notice(Notice::Recoverable(offered));
    e.done("removal_closes_the_log_too")
}

/// X:2 is not the only one that cannot act without X:1. Nobody removed X.
fn everything_after_a_missing_entry_is_lost() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2 = s.write(X, Some(x1), &[], vec![rename(F, ROOT, "b.txt")]);
    let x3 = s.write(X, Some(x2), &[], vec![rename(F, ROOT, "c.txt")]);
    s.lose(x1);
    s.cut_log(X, None);

    let mut e = only_the_start(&s, a1);
    let offered = e.head(x3);
    e.notice(Notice::Recoverable(offered));
    e.done("everything_after_a_missing_entry_is_lost")
}

/// The author of B:1 could read X:2.
fn last_settled_entry_may_be_locked() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![rename(F, ROOT, "b.txt")]);
    let x2 = s.unreadable(X, Some(x1), Content::Locked);
    let b1 = s.write(B, None, &[a1], vec![settle_row(x2, 2)]);
    s.cut_device(X.0, &[]);

    let e = only_the_start_and_b1(&s, a1, b1);
    e.done_in_any_order("last_settled_entry_may_be_locked")
}

fn entry_without_operations_does_not_split_a_chain() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![rename(F, ROOT, "b.txt")]);
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let x3 = s.write(X, Some(x2), &[], vec![rename(F, ROOT, "c.txt")]);
    s.cut_device(X.0, &[]);

    let mut e = only_the_start(&s, a1);
    let offered = e.head(x3);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("entry_without_operations_does_not_split_a_chain")
}

/// X:1 counts and will act once C:1 is here.
fn waiting_entry_is_not_lost() -> Scenario {
    let (mut s, a1) = start();
    let c1 = s.write(C, None, &[], vec![]);
    let x1 = s.write(X, None, &[a1, c1], vec![rename(F, ROOT, "b.txt")]);
    s.lose(c1);
    s.cut_device(X.0, &[x1]);

    let mut e = only_the_start(&s, a1);
    e.closed(X, &[]);
    let missing = e.head(c1);
    e.stop(x1, Stop::Dependencies(BTreeSet::from([missing])));
    e.done("waiting_entry_is_not_lost")
}

/// B:1 vouches for X:1 and removes only one of the two pins that X:1 names. The user is still asked
/// about the other one.
fn question_stays_until_every_pin_is_gone() -> Scenario {
    let (mut s, a1) = start();
    let a2 = s.write(A, Some(a1), &[], vec![pin(F, version(a1, 1))]);
    let a3 = s.write(A, Some(a2), &[], vec![pin(F, version(a1, 1))]);
    let both = Op::Unpin {
        node: F,
        pins: vec![version(a2, 0), version(a3, 0)],
    };
    let x1 = s.write(X, None, &[a3], vec![both]);
    let b1 = s.write(B, None, &[a3, x1], vec![unpin(F, version(a2, 0))]);
    s.cut_device(X.0, &[]);

    let mut e = Expected::new(&s, &[(a1, 1), (a2, 2), (a3, 3), (x1, 4), (b1, 5)]);
    e.log(A, &[a3]);
    e.log(B, &[b1]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    let pinned = (e.id(a3, 0), e.id(a1, 1));
    e.state.pins.insert(F, BTreeSet::from([pinned]));
    e.unconfirmed_unpin((x1, 0), &[(a3, 0)]);
    e.done("question_stays_until_every_pin_is_gone")
}

/// C deletes the folder d while B puts the file g into it. Then B renames d with these operations.
fn deleted_folder_renamed(ops: Vec<Op>) -> (Story, [StepNo; 4]) {
    let mut s = Story::default();
    let a1 = s.write(A, None, &[], vec![create(D, ROOT, "d")]);
    let b1 = s.write(
        B,
        None,
        &[a1],
        vec![create(G, D, "g.txt"), put(G, &[], "w1")],
    );
    let c1 = s.write(C, None, &[a1], vec![delete(D, &[version(a1, 0)])]);
    let b2 = s.write(B, Some(b1), &[c1], ops);
    (s, [a1, b1, c1, b2])
}

/// `versions` are the ones of d.
fn after_renamed_folder(
    s: &Story,
    [a1, b1, c1, b2]: [StepNo; 4],
    versions: &[(StepNo, u16)],
) -> Expected {
    let mut e = Expected::new(s, &[(a1, 1), (b1, 2), (c1, 2), (b2, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b2]);
    e.log(C, &[c1]);
    e.node(D, (a1, 0), (ROOT, "e"), versions);
    e.node(G, (b1, 0), (D, "g.txt"), &[(b1, 1)]);
    e
}

/// Only g keeps d visible. B had seen the deletion, but C had not seen the rename.
fn renamed_folder_disappears_when_empty() -> Scenario {
    let (s, steps) = deleted_folder_renamed(vec![rename(D, ROOT, "e")]);
    let mut e = after_renamed_folder(&s, steps, &[]);
    e.notice(Notice::RenamedAndDeleted(D));
    e.done("renamed_folder_lives_again")
}

/// This is how a device has to rename such a folder: now d has a version again.
fn renamed_folder_lives_again() -> Scenario {
    let again = vec![create(D, ROOT, "e"), rename(D, ROOT, "e")];
    let (s, steps) = deleted_folder_renamed(again);
    let [.., b2] = steps;
    let e = after_renamed_folder(&s, steps, &[(b2, 0)]);
    e.done("renamed_folder_lives_again")
}

/// B had seen the deletion in X:1 when it had no effect, so f was still there to rename. The second
/// removal of X covers X:1. Without a message, f would just be gone.
fn rename_before_a_confirmed_deletion_is_reported() -> Scenario {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![delete(F, &[version(a1, 1)])]);
    s.cut_device(X.0, &[]);
    let b1 = s.write(B, None, &[a1, x1], vec![]);
    let b2 = s.write(B, Some(b1), &[], vec![rename(F, ROOT, "b.txt")]);
    s.cut_device(X.0, &[x1]);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (b1, 3), (b2, 4)]);
    e.log(A, &[a1]);
    e.log(B, &[b2]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "b.txt", &[]);
    e.hidden(F);
    e.notice(Notice::RenamedAndDeleted(F));
    e.done("rename_before_a_confirmed_deletion_is_reported")
}

/// X:2 comes after the empty X:1. X does not know whether others have X:1, so it writes the changes
/// of X:2 again in a new log and settles X:2. The old log is closed, but X was not removed.
///
/// `again` gets A:1 and X:2.
fn written_again(
    ops: impl Fn(StepNo) -> Vec<Op>,
    again: impl Fn(StepNo, StepNo) -> Vec<Op>,
) -> (Story, [StepNo; 4]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2 = s.write(X, Some(x1), &[], ops(a1));
    s.cut_log(X, None);
    let mut again = again(a1, x2);
    again.push(settle(x2));
    let new1 = s.write(X_NEW, None, &[a1], again);
    (s, [a1, x1, x2, new1])
}

fn rename_written_again() -> (Story, [StepNo; 4]) {
    written_again(
        |_| vec![rename(F, ROOT, "b.txt")],
        |_, _| vec![rename(F, ROOT, "c.txt")],
    )
}

fn settled_rename_waits_for_the_entry_before_it() -> Scenario {
    let (mut s, [a1, x1, _, new1]) = rename_written_again();
    s.lose(x1);

    let mut e = Expected::new(&s, &[(a1, 1), (new1, 2)]);
    e.log(A, &[a1]);
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "c.txt", &[(a1, 1)]);
    e.done("settled_rename_does_not_come_back")
}

/// X:2 acts now, but the new log has settled it. So its name is not the last one.
fn settled_rename_does_not_come_back() -> Scenario {
    let (s, [a1, x1, x2, new1]) = rename_written_again();

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2, 3), (new1, 4)]);
    e.log(A, &[a1]);
    e.closed(X, &[x2]);
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "c.txt", &[(a1, 1)]);
    e.done("settled_rename_does_not_come_back")
}

/// The new log also names the old folder and the old pin, and later it gives up both new ones.
fn folder_and_pin_written_again() -> (Story, [StepNo; 5]) {
    let (mut s, [a1, x1, x2, new1]) = written_again(
        |a1| vec![create(D, ROOT, "d"), pin(F, version(a1, 1))],
        |a1, x2| {
            vec![
                create(D, ROOT, "d"),
                delete(D, &[version(x2, 0)]),
                rename(D, ROOT, "d"),
                pin(F, version(a1, 1)),
                unpin(F, version(x2, 1)),
            ]
        },
    );
    let ops = vec![delete(D, &[version(new1, 0)]), unpin(F, version(new1, 3))];
    let new2 = s.write(X_NEW, Some(new1), &[], ops);
    (s, [a1, x1, x2, new1, new2])
}

fn settled_folder_and_pin_wait_for_the_entry_before_them() -> Scenario {
    let (mut s, [a1, x1, _, new1, new2]) = folder_and_pin_written_again();
    s.lose(x1);

    let mut e = Expected::new(&s, &[(a1, 1), (new1, 2), (new2, 3)]);
    e.log(A, &[a1]);
    e.log(X_NEW, &[new2]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.folder(D, (new1, 0), (ROOT, "d"));
    e.hidden(D);
    e.done("settled_folder_and_pin_do_not_come_back")
}

/// X:2 acts, but its folder and its pin are closed already. Its `Create` is the first one now.
fn settled_folder_and_pin_do_not_come_back() -> Scenario {
    let (s, [a1, x1, x2, new1, new2]) = folder_and_pin_written_again();

    let times = [(a1, 1), (x1, 2), (x2, 3), (new1, 4), (new2, 5)];
    let mut e = Expected::new(&s, &times);
    e.log(A, &[a1]);
    e.closed(X, &[x2]);
    e.log(X_NEW, &[new2]);
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.folder(D, (x2, 0), (ROOT, "d"));
    e.hidden(D);
    e.done("settled_folder_and_pin_do_not_come_back")
}

/// X:3 never acts. C had not seen X:1, but it has settled X:3.
fn rename_past_a_damaged_entry() -> (Story, [StepNo; 4]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![rename(F, ROOT, "b.txt")]);
    let x2 = s.unreadable(X, Some(x1), Content::Damaged);
    let x3 = s.write(X, Some(x2), &[], vec![rename(F, ROOT, "y.txt")]);
    s.cut_log(X, Some(x1));
    let again = vec![rename(F, ROOT, "c.txt"), settle(x3)];
    let c1 = s.write(C, None, &[a1], again);
    (s, [a1, x1, x3, c1])
}

/// X:1 stands in for X:3, so C:1 is later than X:1.
fn settle_orders_after_what_acts() -> Scenario {
    let (s, [a1, x1, _, c1]) = rename_past_a_damaged_entry();

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (c1, 3)]);
    e.log(A, &[a1]);
    e.log(C, &[c1]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "c.txt", &[(a1, 1)]);
    e.done("settle_orders_after_what_acts")
}

/// C was removed at C:1. So X:3 is not settled any more, but C:1 still acts and is as late as before.
fn settle_of_a_removed_device_orders_too() -> Scenario {
    let (mut s, [a1, x1, x3, c1]) = rename_past_a_damaged_entry();
    s.cut_device(C.0, &[c1]);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (c1, 3)]);
    e.log(A, &[a1]);
    e.closed(C, &[c1]);
    e.closed(X, &[x1]);
    e.file(F, (a1, 0), "c.txt", &[(a1, 1)]);
    let offered = e.head(x3);
    e.notice(Notice::Recoverable(offered));
    e.done("settle_orders_after_what_acts")
}

/// X:2 and X:3 rename one file each. X does this again in a new log and settles both entries. The old
/// log is open.
fn two_renames_written_again() -> (Story, [StepNo; 5]) {
    let mut s = Story::default();
    let mut two_files = file(F, "a.txt", "v1");
    two_files.extend(file(G, "g.txt", "w1"));
    let a1 = s.write(A, None, &[], two_files);
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2 = s.write(X, Some(x1), &[], vec![rename(F, ROOT, "b.txt")]);
    let x3 = s.write(X, Some(x2), &[], vec![rename(G, ROOT, "h.txt")]);
    let again = vec![
        rename(F, ROOT, "c.txt"),
        rename(G, ROOT, "h.txt"),
        settle_row(x3, 2),
    ];
    let new1 = s.write(X_NEW, None, &[a1], again);
    (s, [a1, x1, x2, x3, new1])
}

/// `last` is the last entry of the old log that is here, and `time` is the one of the new log.
fn after_two_renames(
    s: &Story,
    [a1, x1, x2, x3, new1]: [StepNo; 5],
    last: StepNo,
    time: u64,
) -> Scenario {
    let times = [(a1, 1), (x1, 2), (x2, 3), (x3, 4), (new1, time)];
    let mut e = Expected::new(s, &times);
    e.log(A, &[a1]);
    e.log(X, &[last]);
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "c.txt", &[(a1, 1)]);
    e.file(G, (a1, 2), "h.txt", &[(a1, 3)]);
    e.done("settle_orders_without_its_last_entry")
}

/// X:3 is missing, so X:1 and X:2 stand in for it. Otherwise the old name of f would come back.
fn settle_orders_without_its_last_entry() -> Scenario {
    let (mut s, steps) = two_renames_written_again();
    let [_, _, x2, x3, _] = steps;
    s.lose(x3);
    after_two_renames(&s, steps, x2, 4)
}

fn settle_orders_after_its_last_entry() -> Scenario {
    let (s, steps) = two_renames_written_again();
    let [_, _, _, x3, _] = steps;
    after_two_renames(&s, steps, x3, 5)
}

/// Names an entry of this log that does not exist, with the number 9.
fn settle_nothing((device, incarnation): LogId) -> Op {
    let last = LogHead {
        entry: EntryRef {
            device,
            incarnation,
            seq: 9,
        },
        hash: Hash32([1; 32]),
    };
    Op::Settle { entry: last }
}

/// Y:1 settles an entry of C that does not exist. X has seen Y:1. Its X:3 never acts, and C:1
/// settles it. `seen` has what C has seen, given A:1 and Y:1.
fn made_up_name(seen: impl Fn(StepNo, StepNo) -> Vec<StepNo>) -> (Story, [StepNo; 5]) {
    let (mut s, a1) = start();
    let y1 = s.write(Y, None, &[a1], vec![settle_nothing(C)]);
    let x1 = s.write(X, None, &[a1, y1], vec![rename(F, ROOT, "b.txt")]);
    let x2 = s.unreadable(X, Some(x1), Content::Damaged);
    let x3 = s.write(X, Some(x2), &[], vec![rename(F, ROOT, "y.txt")]);
    s.cut_log(X, Some(x1));
    let again = vec![rename(F, ROOT, "c.txt"), settle(x3)];
    let c1 = s.write(C, None, &seen(a1, y1), again);
    (s, [a1, y1, x1, x3, c1])
}

fn after_made_up_name(
    s: &Story,
    [a1, y1, x1, _, c1]: [StepNo; 5],
    time: u64,
    name: &str,
) -> Scenario {
    let mut e = Expected::new(s, &[(a1, 1), (y1, 2), (x1, 3), (c1, time)]);
    e.log(A, &[a1]);
    e.log(C, &[c1]);
    e.closed(X, &[x1]);
    e.log(Y, &[y1]);
    e.file(F, (a1, 0), name, &[(a1, 1)]);
    e.done("made_up_name_does_not_undo_later_order")
}

/// C has seen Y:1, so C:1 cannot stand in for the made-up entry. X:1 stands in for X:3.
fn made_up_name_does_not_undo_later_order() -> Scenario {
    let (s, steps) = made_up_name(|a1, y1| vec![a1, y1]);
    after_made_up_name(&s, steps, 4, "c.txt")
}

/// It does not matter that X:3 is missing.
fn made_up_name_does_nothing_without_the_last_entry() -> Scenario {
    let (mut s, steps) = made_up_name(|a1, y1| vec![a1, y1]);
    let [_, _, _, x3, _] = steps;
    s.lose(x3);
    after_made_up_name(&s, steps, 4, "c.txt")
}

/// This is as far as the rule goes. C had not seen Y:1, so C:1 stands in for the made-up entry, and
/// X:1 for X:3. X:1 follows Y:1, so this is a circle, and neither does.
fn made_up_name_undoes_the_order_of_an_unseen_entry() -> Scenario {
    let (s, steps) = made_up_name(|a1, _| vec![a1]);
    after_made_up_name(&s, steps, 2, "b.txt")
}

// Limits of settled entries

/// The file f and the empty folders d and e.
fn start_with_two_folders() -> (Story, StepNo) {
    let mut s = Story::default();
    let mut ops = file(F, "a.txt", "v1");
    ops.extend([create(D, ROOT, "d"), create(E, ROOT, "e")]);
    let a1 = s.write(A, None, &[], ops);
    (s, a1)
}

/// The folders d and e are in the given ones.
fn two_folders(e: &mut Expected, a1: StepNo, d_in: NodeId, e_in: NodeId) {
    e.file(F, (a1, 0), "a.txt", &[(a1, 1)]);
    e.folder(D, (a1, 2), (d_in, "d"));
    e.folder(E, (a1, 3), (e_in, "e"));
}

/// X moves d into e, back again, and then e into d. X:2 is missing, so X writes the last two moves
/// again. `first` is what X writes first in its new log, given X:4.
fn folders_moved_again(first: impl Fn(StepNo) -> Vec<Op>) -> (Story, [StepNo; 6]) {
    let (mut s, a1) = start_with_two_folders();
    let x1 = s.write(X, None, &[a1], vec![rename(D, E, "d")]);
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let x3 = s.write(X, Some(x2), &[], vec![rename(D, ROOT, "d")]);
    let x4 = s.write(X, Some(x3), &[], vec![rename(E, D, "e")]);
    s.lose(x2);
    let new1 = s.write(X_NEW, None, &[a1, x1], first(x4));
    (s, [a1, x1, x2, x3, x4, new1])
}

/// Everything except the places. `last` is the end of the new log.
fn after_folders_moved_again(
    s: &Story,
    [a1, x1, x2, x3, _, new1]: [StepNo; 6],
    last: StepNo,
) -> Expected {
    // If there is only one entry in the new log, `last` is the same.
    let mut times = vec![(a1, 1), (x1, 2), (new1, 3)];
    if last != new1 {
        times.push((last, 4));
    }
    let mut e = Expected::new(s, &times);
    e.log(A, &[a1]);
    e.log(X, &[x1]);
    let missing = e.head(x2);
    e.stop(x3, Stop::Previous(missing));
    e.log(X_NEW, &[last]);
    e
}

/// At the time of X:1, d is in e. So d has to go first.
fn moves_are_written_again_from_the_top() -> Scenario {
    let (s, steps) =
        folders_moved_again(|x4| vec![rename(D, ROOT, "d"), rename(E, D, "e"), settle_row(x4, 2)]);
    let [a1, .., new1] = steps;
    let mut e = after_folders_moved_again(&s, steps, new1);
    two_folders(&mut e, a1, ROOT, D);
    e.done("moves_are_written_again_from_the_top")
}

/// The first part is about X:4, which moves only e. But d is above e, so its move is there too.
fn moves_are_settled_in_parts() -> Scenario {
    let (mut s, steps) =
        folders_moved_again(|x4| vec![rename(D, ROOT, "d"), rename(E, D, "e"), settle(x4)]);
    let [a1, _, _, x3, _, new1] = steps;
    let new2 = s.write(X_NEW, Some(new1), &[], vec![settle(x3)]);
    let mut e = after_folders_moved_again(&s, steps, new2);
    two_folders(&mut e, a1, ROOT, D);
    e.done("moves_are_written_again_from_the_top")
}

/// A device must not write the moves in this order: d is still in e when e is moved into d.
fn moves_from_the_bottom_are_skipped() -> Scenario {
    let (s, steps) =
        folders_moved_again(|x4| vec![rename(E, D, "e"), rename(D, ROOT, "d"), settle_row(x4, 2)]);
    let [a1, .., new1] = steps;
    let mut e = after_folders_moved_again(&s, steps, new1);
    two_folders(&mut e, a1, ROOT, ROOT);
    let skipped = e.id(new1, 0);
    e.notice(Notice::MoveSkipped(skipped));
    e.done("moves_are_written_again_from_the_top")
}

/// X:2 pins v2, and X:3 replaces it. To pin v2 again, X first writes its contents again, and then
/// the ones of v3.
fn replaced_version_pinned_again() -> (Story, [StepNo; 5]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![]);
    let v2 = VersionId::SameEntry { op: 0 };
    let edit = vec![put(F, &[version(a1, 1)], "v2"), pin(F, v2)];
    let x2 = s.write(X, Some(x1), &[], edit);
    let x3 = s.write(X, Some(x2), &[], vec![put(F, &[version(x2, 0)], "v3")]);
    s.cut_log(X, None);
    let again = vec![
        put(F, &[version(a1, 1), version(x2, 0)], "v2"),
        pin(F, v2),
        unpin(F, version(x2, 1)),
        put(F, &[v2, version(x3, 0)], "v3"),
        settle_row(x3, 2),
    ];
    let new1 = s.write(X_NEW, None, &[a1], again);
    (s, [a1, x1, x2, x3, new1])
}

/// The file and the pin come from the new log. `last_put` is the operation with the present
/// contents, and the pinned ones are in the first operation.
fn after_pinned_again(e: &mut Expected, a1: StepNo, new1: StepNo, last_put: u16) {
    e.log(A, &[a1]);
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "a.txt", &[(new1, last_put)]);
    let pinned = (e.id(new1, 1), e.id(new1, 0));
    e.state.pins.insert(F, BTreeSet::from([pinned]));
}

fn pin_of_a_replaced_version_is_written_again() -> Scenario {
    let (mut s, [a1, x1, _, _, new1]) = replaced_version_pinned_again();
    s.lose(x1);

    let mut e = Expected::new(&s, &[(a1, 1), (new1, 2)]);
    after_pinned_again(&mut e, a1, new1, 3);
    e.done("pin_of_a_replaced_version_is_written_again")
}

/// The old log acts after all, but nothing of it comes back.
fn pin_of_a_replaced_version_does_not_come_back() -> Scenario {
    let (s, [a1, x1, x2, x3, new1]) = replaced_version_pinned_again();

    let times = [(a1, 1), (x1, 2), (x2, 3), (x3, 4), (new1, 5)];
    let mut e = Expected::new(&s, &times);
    after_pinned_again(&mut e, a1, new1, 3);
    e.closed(X, &[x3]);
    e.done("pin_of_a_replaced_version_is_written_again")
}

/// Y:1 settles an entry of C that does not exist. C had seen Y:1, but C:1 names only Y:2.
fn rename_with_a_made_up_name() -> (Story, [StepNo; 4]) {
    let (mut s, a1) = start();
    let y1 = s.write(
        Y,
        None,
        &[a1],
        vec![rename(F, ROOT, "y.txt"), settle_nothing(C)],
    );
    let y2 = s.write(Y, Some(y1), &[], vec![]);
    let c1 = s.write(C, None, &[a1, y2], vec![rename(F, ROOT, "c.txt")]);
    s.cut_log(Y, Some(y1));
    (s, [a1, y1, y2, c1])
}

/// C:1 would stand in for the made-up entry, and Y:1 for Y:2. This is a circle, so neither does.
fn made_up_name_wins_until_a_real_one_acts() -> Scenario {
    let (mut s, [a1, y1, y2, c1]) = rename_with_a_made_up_name();
    s.lose(y2);

    let mut e = Expected::new(&s, &[(a1, 1), (y1, 2), (c1, 2)]);
    e.log(A, &[a1]);
    e.log(C, &[c1]);
    e.closed(Y, &[y1]);
    e.file(F, (a1, 0), "y.txt", &[(a1, 1)]);
    e.done("made_up_name_wins_until_a_real_one_acts")
}

/// Now C:1 follows Y:1 by real names.
fn real_name_ends_what_a_made_up_one_does() -> Scenario {
    let (s, [a1, y1, y2, c1]) = rename_with_a_made_up_name();

    let mut e = Expected::new(&s, &[(a1, 1), (y1, 2), (y2, 3), (c1, 4)]);
    e.log(A, &[a1]);
    e.log(C, &[c1]);
    e.closed(Y, &[y2]);
    e.file(F, (a1, 0), "c.txt", &[(a1, 1)]);
    e.done("made_up_name_wins_until_a_real_one_acts")
}

/// B had seen the name of X:2 and gives f a newer one. X writes the old one again without knowing
/// this. The log of X is open.
fn old_name_written_again() -> (Story, [StepNo; 5]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2 = s.write(X, Some(x1), &[], vec![rename(F, ROOT, "b.txt")]);
    let b1 = s.write(B, None, &[a1, x2], vec![rename(F, ROOT, "d.txt")]);
    let again = vec![rename(F, ROOT, "b.txt"), settle(x2)];
    let new1 = s.write(X_NEW, None, &[a1], again);
    (s, [a1, x1, x2, b1, new1])
}

/// The two last renames are concurrent, and X comes after B.
fn name_written_again_may_win() -> Scenario {
    let (s, [a1, x1, x2, b1, new1]) = old_name_written_again();

    let times = [(a1, 1), (x1, 2), (x2, 3), (b1, 4), (new1, 4)];
    let mut e = Expected::new(&s, &times);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(X, &[x2]);
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "b.txt", &[(a1, 1)]);
    e.done("name_written_again_may_win")
}

fn new_rename_wins_over_a_name_written_again() -> Scenario {
    let (mut s, [a1, x1, x2, b1, new1]) = old_name_written_again();
    let b2 = s.write(B, Some(b1), &[new1], vec![rename(F, ROOT, "d.txt")]);

    let times = [(a1, 1), (x1, 2), (x2, 3), (b1, 4), (new1, 4), (b2, 5)];
    let mut e = Expected::new(&s, &times);
    e.log(A, &[a1]);
    e.log(B, &[b2]);
    e.log(X, &[x2]);
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "d.txt", &[(a1, 1)]);
    e.done("name_written_again_may_win")
}

/// The user does not need X:2, so C:1 only settles it. After that, B moves e into d.
fn declined_move() -> (Story, [StepNo; 5]) {
    let (mut s, a1) = start_with_two_folders();
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2 = s.write(X, Some(x1), &[], vec![rename(D, E, "d")]);
    s.cut_log(X, None);
    let c1 = s.write(C, None, &[a1], vec![settle(x2)]);
    let b1 = s.write(B, None, &[a1, c1], vec![rename(E, D, "e")]);
    (s, [a1, x1, x2, c1, b1])
}

fn move_after_a_declined_one() -> Scenario {
    let (mut s, [a1, x1, _, c1, b1]) = declined_move();
    s.lose(x1);

    let mut e = Expected::new(&s, &[(a1, 1), (c1, 2), (b1, 3)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    two_folders(&mut e, a1, ROOT, D);
    e.done("declined_move_may_block_a_later_one")
}

/// X:2 acts after all, and nobody has written another place for d. So d is in e before B:1.
fn declined_move_may_block_a_later_one() -> Scenario {
    let (s, [a1, x1, x2, c1, b1]) = declined_move();

    let times = [(a1, 1), (x1, 2), (x2, 3), (c1, 4), (b1, 5)];
    let mut e = Expected::new(&s, &times);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(C, &[c1]);
    e.closed(X, &[x2]);
    two_folders(&mut e, a1, E, ROOT);
    let skipped = e.id(b1, 0);
    e.notice(Notice::MoveSkipped(skipped));
    e.done("declined_move_may_block_a_later_one")
}

/// B:1 names C:1, and only C:1 settles X:2.
fn rename_after_a_settling_entry() -> (Story, [StepNo; 5]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2 = s.write(X, Some(x1), &[], vec![rename(F, ROOT, "x.txt")]);
    let c1 = s.write(C, None, &[a1], vec![settle(x2)]);
    let b1 = s.write(B, None, &[a1, c1], vec![rename(F, ROOT, "b.txt")]);
    s.cut_log(C, None);
    (s, [a1, x1, x2, c1, b1])
}

/// Without C:1, nothing tells that B:1 comes after X:2.
fn order_is_lost_without_the_settling_entry() -> Scenario {
    let (mut s, [a1, x1, x2, c1, b1]) = rename_after_a_settling_entry();
    s.lose(c1);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2, 3), (b1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(X, &[x2]);
    e.file(F, (a1, 0), "x.txt", &[(a1, 1)]);
    e.done("order_passes_through_the_settling_entry")
}

fn order_passes_through_the_settling_entry() -> Scenario {
    let (s, [a1, x1, x2, c1, b1]) = rename_after_a_settling_entry();

    let times = [(a1, 1), (x1, 2), (x2, 3), (c1, 4), (b1, 5)];
    let mut e = Expected::new(&s, &times);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.closed(C, &[c1]);
    e.log(X, &[x2]);
    e.file(F, (a1, 0), "b.txt", &[(a1, 1)]);
    e.done("order_passes_through_the_settling_entry")
}

/// X writes its rename again and then deletes f.
fn deleted_after_settling() -> (Story, [StepNo; 5]) {
    let (mut s, [a1, x1, x2, new1]) = written_again(
        |_| vec![rename(F, ROOT, "b.txt")],
        |_, _| vec![rename(F, ROOT, "b.txt")],
    );
    let deletion = vec![delete(F, &[version(a1, 1)])];
    let new2 = s.write(X_NEW, Some(new1), &[], deletion);
    (s, [a1, x1, x2, new1, new2])
}

fn rename_written_again_and_deleted() -> Scenario {
    let (mut s, [a1, x1, _, new1, new2]) = deleted_after_settling();
    s.lose(x1);

    let mut e = Expected::new(&s, &[(a1, 1), (new1, 2), (new2, 3)]);
    e.log(A, &[a1]);
    e.log(X_NEW, &[new2]);
    e.file(F, (a1, 0), "b.txt", &[]);
    e.hidden(F);
    e.done("settling_is_not_seeing_a_rename")
}

/// The new log settles X:2, but no `deps` name it. So the rename in X:2 counts as not seen. The
/// message is of no use here, but it does no harm.
fn settling_is_not_seeing_a_rename() -> Scenario {
    let (s, [a1, x1, x2, new1, new2]) = deleted_after_settling();

    let times = [(a1, 1), (x1, 2), (x2, 3), (new1, 4), (new2, 5)];
    let mut e = Expected::new(&s, &times);
    e.log(A, &[a1]);
    e.closed(X, &[x2]);
    e.log(X_NEW, &[new2]);
    e.file(F, (a1, 0), "b.txt", &[]);
    e.hidden(F);
    e.notice(Notice::RenamedAndDeleted(F));
    e.done("settling_is_not_seeing_a_rename")
}

// Settled entries with a count of 0

/// X creates f and renames it, and then its log stops, but nobody closes it. X writes all of this
/// again in a new log. That settles nothing and only names the end of the old log. Then X renames f
/// once more.
fn end_named_for_the_order() -> (Story, [StepNo; 5]) {
    let mut s = Story::default();
    let x1 = s.write(X, None, &[], file(F, "a.txt", "v1"));
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let x3 = s.write(X, Some(x2), &[], vec![rename(F, ROOT, "old")]);
    let again = vec![
        create(F, ROOT, "old"),
        put(F, &[version(x1, 1)], "v1"),
        rename(F, ROOT, "old"),
        settle_row(x3, 0),
    ];
    let new1 = s.write(X_NEW, None, &[], again);
    let new2 = s.write(X_NEW, Some(new1), &[], vec![rename(F, ROOT, "new")]);
    (s, [x1, x2, x3, new1, new2])
}

fn order_after_a_missing_end() -> Scenario {
    let (mut s, [x1, x2, x3, new1, new2]) = end_named_for_the_order();
    for missing in [x1, x2, x3] {
        s.lose(missing);
    }

    let mut e = Expected::new(&s, &[(new1, 1), (new2, 2)]);
    e.log(X_NEW, &[new2]);
    e.file(F, (new1, 0), "new", &[(new1, 1)]);
    e.done("order_after_a_damaged_end")
}

/// The old log arrives after all. Without its name, the old rename would come last.
fn order_after_a_damaged_end() -> Scenario {
    let (s, [x1, x2, x3, new1, new2]) = end_named_for_the_order();

    let times = [(x1, 1), (x2, 2), (x3, 3), (new1, 4), (new2, 5)];
    let mut e = Expected::new(&s, &times);
    e.log(X, &[x3]);
    e.log(X_NEW, &[new2]);
    e.file(F, (x1, 0), "new", &[(new1, 1)]);
    e.done("order_after_a_damaged_end")
}

/// The new log is only later than X:2 and does not settle it.
fn rename_after_an_unsettled_one() -> (Story, [StepNo; 4]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![]);
    let x2 = s.write(X, Some(x1), &[], vec![rename(F, ROOT, "b.txt")]);
    s.cut_log(X, None);
    let ops = vec![rename(F, ROOT, "c.txt"), settle_row(x2, 0)];
    let new1 = s.write(X_NEW, None, &[a1], ops);
    (s, [a1, x1, x2, new1])
}

fn count_zero_settles_nothing() -> Scenario {
    let (mut s, [a1, x1, x2, new1]) = rename_after_an_unsettled_one();
    s.lose(x1);

    let mut e = Expected::new(&s, &[(a1, 1), (new1, 2)]);
    e.log(A, &[a1]);
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "c.txt", &[(a1, 1)]);
    let offered = e.head(x2);
    e.notice(Notice::Recoverable(offered));
    e.done("count_zero_settles_nothing")
}

fn count_zero_still_orders() -> Scenario {
    let (s, [a1, x1, x2, new1]) = rename_after_an_unsettled_one();

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (x2, 3), (new1, 4)]);
    e.log(A, &[a1]);
    e.closed(X, &[x2]);
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "c.txt", &[(a1, 1)]);
    e.done("count_zero_settles_nothing")
}

/// X writes the two moves of X:3 again in two entries. Only the second one settles X:3, but the
/// first one is already later than X:3. The old log is open.
fn moves_in_two_entries() -> (Story, [StepNo; 6]) {
    let mut s = Story::default();
    let folders = vec![create(D, ROOT, "d"), create(E, ROOT, "e")];
    let a1 = s.write(A, None, &[], folders);
    let x1 = s.write(X, None, &[a1], vec![rename(D, E, "d")]);
    let x2 = s.write(X, Some(x1), &[], vec![]);
    let moves = vec![rename(D, ROOT, "d"), rename(E, D, "e")];
    let x3 = s.write(X, Some(x2), &[], moves);
    let first = vec![rename(D, ROOT, "d"), settle_row(x3, 0)];
    let new1 = s.write(X_NEW, None, &[a1, x1], first);
    let second = vec![rename(E, D, "e"), settle(x3)];
    let new2 = s.write(X_NEW, Some(new1), &[], second);
    (s, [a1, x1, x2, x3, new1, new2])
}

/// `last` is the end of the old log.
fn after_moves_in_two_entries(e: &mut Expected, [a1, _, _, _, _, new2]: [StepNo; 6], last: StepNo) {
    e.log(A, &[a1]);
    e.log(X, &[last]);
    e.log(X_NEW, &[new2]);
    e.folder(D, (a1, 0), (ROOT, "d"));
    e.folder(E, (a1, 1), (D, "e"));
}

fn places_continue_in_the_next_entry() -> Scenario {
    let (mut s, steps) = moves_in_two_entries();
    let [a1, x1, x2, x3, new1, new2] = steps;
    s.lose(x2);

    let mut e = Expected::new(&s, &[(a1, 1), (x1, 2), (new1, 3), (new2, 4)]);
    after_moves_in_two_entries(&mut e, steps, x1);
    let missing = e.head(x2);
    e.stop(x3, Stop::Previous(missing));
    e.done("places_continue_in_the_next_entry")
}

fn places_continue_after_the_whole_log() -> Scenario {
    let (s, steps) = moves_in_two_entries();
    let [a1, x1, x2, x3, new1, new2] = steps;

    let times = [(a1, 1), (x1, 2), (x2, 3), (x3, 4), (new1, 5), (new2, 6)];
    let mut e = Expected::new(&s, &times);
    after_moves_in_two_entries(&mut e, steps, x3);
    e.done("places_continue_in_the_next_entry")
}

/// Y was removed. X:2 settles its entries, but X:2 is lost, because X:1 is missing. So `log` writes
/// the rename of X:2 again and settles X:2. `count` is for the entries of Y.
fn answer_in_a_lost_entry(log: LogId, count: u32) -> (Story, [StepNo; 5]) {
    let (mut s, a1) = start();
    let y1 = s.write(Y, None, &[a1], vec![rename(F, ROOT, "y1")]);
    let y2 = s.write(Y, Some(y1), &[], vec![rename(F, ROOT, "y2")]);
    s.cut_device(Y.0, &[]);
    let x1 = s.write(X, None, &[a1], vec![]);
    s.lose(x1);
    let answer = vec![rename(F, ROOT, "x"), settle_row(y2, 2)];
    let x2 = s.write(X, Some(x1), &[], answer);
    s.cut_log(X, None);
    let again = vec![rename(F, ROOT, "x"), settle_row(y2, count), settle(x2)];
    let last = s.write(log, None, &[a1], again);
    (s, [a1, y1, y2, x2, last])
}

fn after_an_answer(s: &Story, log: LogId, [a1, _, _, _, last]: [StepNo; 5]) -> Expected {
    let mut e = Expected::new(s, &[(a1, 1), (last, 2)]);
    e.log(A, &[a1]);
    e.log(log, &[last]);
    e.file(F, (a1, 0), "x", &[(a1, 1)]);
    e
}

/// B has seen the entries of Y, so it vouches for them.
fn after_an_answer_and_b1(
    s: &mut Story,
    log: LogId,
    [a1, y1, y2, _, last]: [StepNo; 5],
) -> Expected {
    let b1 = s.write(B, None, &[a1, y2], vec![]);
    let times = [(a1, 1), (y1, 2), (y2, 3), (b1, 4), (last, 4)];
    let mut e = Expected::new(s, &times);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.closed(Y, &[y2]);
    e.log(log, &[last]);
    e.file(F, (a1, 0), "x", &[(a1, 1)]);
    e
}

/// X itself has decided about the entries of Y, so it writes this again too.
fn answer_is_written_again() -> Scenario {
    let (s, steps) = answer_in_a_lost_entry(X_NEW, 2);
    let e = after_an_answer(&s, X_NEW, steps);
    e.done_in_any_order("answer_is_written_again")
}

fn answer_written_again_keeps_the_order() -> Scenario {
    let (mut s, steps) = answer_in_a_lost_entry(X_NEW, 2);
    let e = after_an_answer_and_b1(&mut s, X_NEW, steps);
    e.done("answer_is_written_again")
}

/// C restores X:2 for the user, who was not asked about the entries of Y. So the user still is.
fn restoring_does_not_answer_for_others() -> Scenario {
    let (s, steps) = answer_in_a_lost_entry(C, 0);
    let [_, _, y2, ..] = steps;
    let mut e = after_an_answer(&s, C, steps);
    let offered = e.head(y2);
    e.notice(Notice::Recoverable(offered));
    e.done_in_any_order("restoring_does_not_answer_for_others")
}

fn restoring_keeps_the_order() -> Scenario {
    let (mut s, steps) = answer_in_a_lost_entry(C, 0);
    let e = after_an_answer_and_b1(&mut s, C, steps);
    e.done("restoring_does_not_answer_for_others")
}

// Pins of others

/// X:2 replaces v1 with v2, and B pins v2.
fn version_pinned_by_b() -> (Story, [StepNo; 4]) {
    let (mut s, a1) = start();
    let x1 = s.write(X, None, &[a1], vec![]);
    let edit = vec![put(F, &[version(a1, 1)], "v2")];
    let x2 = s.write(X, Some(x1), &[], edit);
    let b1 = s.write(B, None, &[a1, x2], vec![pin(F, version(x2, 0))]);
    (s, [a1, x1, x2, b1])
}

/// Writes v2 again and moves the pin of B to it.
fn pinned_again([a1, _, x2, b1]: [StepNo; 4]) -> Vec<Op> {
    vec![
        put(F, &[version(a1, 1), version(x2, 0)], "v2"),
        pin(F, VersionId::SameEntry { op: 0 }),
        unpin(F, version(b1, 0)),
    ]
}

/// X does this in a new log. The old one is open.
fn pin_moved() -> (Story, [StepNo; 5]) {
    let (mut s, steps) = version_pinned_by_b();
    let [a1, x1, x2, b1] = steps;
    let mut again = pinned_again(steps);
    again.push(settle(x2));
    let new1 = s.write(X_NEW, None, &[a1], again);
    (s, [a1, x1, x2, b1, new1])
}

/// B:1 names X:2, but does not wait for it, because the log of X is closed.
fn pin_of_others_moves_to_the_new_version() -> Scenario {
    let (mut s, [a1, x1, _, b1, new1]) = pin_moved();
    s.cut_log(X, None);
    s.lose(x1);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (new1, 2)]);
    e.log(B, &[b1]);
    after_pinned_again(&mut e, a1, new1, 0);
    e.done("pin_of_others_moves_to_the_new_version")
}

fn moved_pin_outlives_the_old_log() -> Scenario {
    let (mut s, [a1, x1, x2, b1, new1]) = pin_moved();
    s.cut_log(X, None);

    let times = [(a1, 1), (x1, 2), (x2, 3), (b1, 4), (new1, 4)];
    let mut e = Expected::new(&s, &times);
    e.log(B, &[b1]);
    e.closed(X, &[x2]);
    after_pinned_again(&mut e, a1, new1, 0);
    e.done("pin_of_others_moves_to_the_new_version")
}

/// B cancels its own pin and has not seen the new one. So the new one stays until somebody cancels
/// it too.
fn moved_pin_stays_after_a_late_unpin() -> Scenario {
    let (mut s, [a1, x1, _, b1, new1]) = pin_moved();
    s.cut_log(X, None);
    s.lose(x1);
    let b2 = s.write(B, Some(b1), &[], vec![unpin(F, version(b1, 0))]);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (b2, 3), (new1, 2)]);
    e.log(B, &[b2]);
    after_pinned_again(&mut e, a1, new1, 0);
    e.done("pin_of_others_moves_to_the_new_version")
}

/// X:3 replaces v2, which B has pinned. So X first writes v2 again for the pin, and then v3.
fn replaced_version_pinned_by_b() -> (Story, [StepNo; 6]) {
    let (mut s, steps) = version_pinned_by_b();
    let [a1, x1, x2, b1] = steps;
    let x3 = s.write(X, Some(x2), &[], vec![put(F, &[version(x2, 0)], "v3")]);
    s.cut_log(X, None);
    let mut again = pinned_again(steps);
    let old = [VersionId::SameEntry { op: 0 }, version(x3, 0)];
    again.extend([put(F, &old, "v3"), settle_row(x3, 2)]);
    let new1 = s.write(X_NEW, None, &[a1], again);
    (s, [a1, x1, x2, x3, b1, new1])
}

fn replaced_version_with_a_pin_of_others() -> Scenario {
    let (mut s, [a1, x1, _, _, b1, new1]) = replaced_version_pinned_by_b();
    s.lose(x1);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (new1, 2)]);
    e.log(B, &[b1]);
    after_pinned_again(&mut e, a1, new1, 3);
    e.done("replaced_version_with_a_pin_of_others")
}

fn replaced_version_with_a_pin_of_others_does_not_come_back() -> Scenario {
    let (s, [a1, x1, x2, x3, b1, new1]) = replaced_version_pinned_by_b();

    let times = [(a1, 1), (x1, 2), (x2, 3), (x3, 4), (b1, 4), (new1, 5)];
    let mut e = Expected::new(&s, &times);
    e.log(B, &[b1]);
    e.closed(X, &[x3]);
    after_pinned_again(&mut e, a1, new1, 3);
    e.done("replaced_version_with_a_pin_of_others")
}

/// X writes v2 again before it learns of the pin of B, and does not write anything about it later.
fn pin_that_x_does_not_know() -> (Story, [StepNo; 5]) {
    let (mut s, [a1, x1, x2, b1]) = version_pinned_by_b();
    s.cut_log(X, None);
    let again = vec![put(F, &[version(a1, 1), version(x2, 0)], "v2"), settle(x2)];
    let new1 = s.write(X_NEW, None, &[a1], again);
    (s, [a1, x1, x2, b1, new1])
}

/// The pin names a version that does not act, so it is not in force. But the version has to be
/// kept: X:2 may still act, as in the next history.
fn later_pin_names_a_missing_version() -> Scenario {
    let (mut s, [a1, x1, _, b1, new1]) = pin_that_x_does_not_know();
    s.lose(x1);

    let mut e = Expected::new(&s, &[(a1, 1), (b1, 2), (new1, 2)]);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "a.txt", &[(new1, 0)]);
    e.done("later_pin_names_a_settled_version")
}

fn later_pin_names_a_settled_version() -> Scenario {
    let (s, [a1, x1, x2, b1, new1]) = pin_that_x_does_not_know();

    let times = [(a1, 1), (x1, 2), (x2, 3), (b1, 4), (new1, 4)];
    let mut e = Expected::new(&s, &times);
    e.log(A, &[a1]);
    e.log(B, &[b1]);
    e.closed(X, &[x2]);
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "a.txt", &[(new1, 0)]);
    let pinned = (e.id(b1, 0), e.id(x2, 0));
    e.state.pins.insert(F, BTreeSet::from([pinned]));
    e.done("later_pin_names_a_settled_version")
}

/// The log of X is open, so B:1 waits for X:2. X has read B:1 and moves its pin anyway.
fn waiting_pin_moves_too() -> Scenario {
    let (mut s, [a1, x1, x2, b1, new1]) = pin_moved();
    s.lose(x1);

    let mut e = Expected::new(&s, &[(a1, 1), (new1, 2)]);
    let waits_for = BTreeSet::from([e.head(x2)]);
    e.log(B, &[]);
    e.stop(b1, Stop::Dependencies(waits_for));
    let missing = e.head(x1);
    e.log(X, &[]);
    e.stop(x2, Stop::Previous(missing));
    after_pinned_again(&mut e, a1, new1, 0);
    e.done("waiting_pin_moves_too")
}

fn waiting_pin_does_not_come_back() -> Scenario {
    let (s, [a1, x1, x2, b1, new1]) = pin_moved();

    let times = [(a1, 1), (x1, 2), (x2, 3), (b1, 4), (new1, 4)];
    let mut e = Expected::new(&s, &times);
    e.log(B, &[b1]);
    e.log(X, &[x2]);
    after_pinned_again(&mut e, a1, new1, 0);
    e.done("waiting_pin_moves_too")
}

/// X:1 names A:2, which is gone. So X goes on in a new log, which names X:1 only for the order.
/// Both logs rename f.
fn new_log_after_one_that_waits() -> (Story, [StepNo; 4]) {
    let (mut s, a1) = start();
    let a2 = s.write(A, Some(a1), &[], vec![]);
    let edit = vec![rename(F, ROOT, "old"), put(F, &[version(a1, 1)], "v2")];
    let x1 = s.write(X, None, &[a2], edit);
    let ops = vec![rename(F, ROOT, "new"), settle_row(x1, 0)];
    let new1 = s.write(X_NEW, None, &[a1], ops);
    (s, [a1, a2, x1, new1])
}

fn new_log_starts_while_the_old_one_waits() -> Scenario {
    let (mut s, [a1, a2, x1, new1]) = new_log_after_one_that_waits();
    s.lose(a2);

    let mut e = Expected::new(&s, &[(a1, 1), (new1, 2)]);
    e.log(A, &[a1]);
    let missing = BTreeSet::from([e.head(a2)]);
    e.log(X, &[]);
    e.stop(x1, Stop::Dependencies(missing));
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "new", &[(a1, 1)]);
    e.done("new_log_comes_after_an_entry_that_waits")
}

/// Without its name, the old rename would come last.
fn new_log_comes_after_an_entry_that_waits() -> Scenario {
    let (s, [a1, a2, x1, new1]) = new_log_after_one_that_waits();

    let mut e = Expected::new(&s, &[(a1, 1), (a2, 2), (x1, 3), (new1, 4)]);
    e.log(A, &[a2]);
    e.log(X, &[x1]);
    e.log(X_NEW, &[new1]);
    e.file(F, (a1, 0), "new", &[(x1, 1)]);
    e.done("new_log_comes_after_an_entry_that_waits")
}

// Several inputs in one call

/// X:1 waits for Y:2, which is lost. Then the log of Y is closed, so X:1 does not have to wait any more.
/// But X is removed, and nobody vouches for X:1.
fn closing_and_removal() -> (Expected, [StepNo; 4]) {
    let mut s = Story::default();
    let y1 = s.write(Y, None, &[], file(F, "a.txt", "v1"));
    let y2 = s.write(Y, Some(y1), &[], vec![]);
    let x1 = s.write(X, None, &[y2], file(G, "g.txt", "w1"));
    let closing = s.cut_log(Y, Some(y1));
    let removal = s.cut_device(X.0, &[]);
    s.lose(y2);

    let mut e = Expected::new(&s, &[(y1, 1)]);
    e.closed(Y, &[y1]);
    e.file(F, (y1, 0), "a.txt", &[(y1, 1)]);
    let offered = e.head(x1);
    e.notice(Notice::Recoverable(offered));
    (e, [y1, x1, closing, removal])
}

/// Both cuts come in one call, so X:1 never acts.
fn cuts_that_arrive_together() -> Scenario {
    let (e, [y1, x1, closing, removal]) = closing_and_removal();
    let calls: [&[StepNo]; 2] = [&[y1, x1], &[closing, removal]];
    e.done_in_calls("cuts_that_arrive_together", &calls, &[])
}

/// X:1 acts between the two cuts. So B has applied it, and has to vouch for it.
fn cut_lets_an_entry_act_until_the_next_one() -> Scenario {
    let (e, [y1, x1, closing, removal]) = closing_and_removal();
    let calls: [&[StepNo]; 3] = [&[y1, x1], &[closing], &[removal]];
    e.done_in_calls("cut_lets_an_entry_act_until_the_next_one", &calls, &[x1])
}

// Vouching for entries that need a missing one

/// Three histories, moment by moment. In the first two, A and C had applied two entries, one of them
/// is lost everywhere, and X was removed. So the other one, which is from X, needs somebody who
/// vouches for it. But it does not act then either, because it needs the lost one.
///
/// In the third one, C names the entry of X after an entry that is damaged. This does not count, so A
/// has to vouch for it.
pub fn vouching() -> Vec<Vouching> {
    [
        moments_of_vouching("waits_for_a_lost_entry", waits_for_a_lost_entry),
        moments_of_vouching("follows_a_lost_entry", follows_a_lost_entry),
        voucher_after_an_unreadable_entry(),
    ]
    .concat()
}

/// X:1 names B:1 in `deps`. Once the log of B is closed, X:1 does not wait any more.
fn waits_for_a_lost_entry(can_act: bool) -> (Story, [StepNo; 2]) {
    let mut s = Story::default();
    let b1 = s.write(B, None, &[], file(F, "a.txt", "v1"));
    let edit = vec![put(F, &[version(b1, 1)], "v2")];
    let x1 = s.write(X, None, &[b1], edit);
    s.lose(b1);
    if can_act {
        s.cut_log(B, None);
    }
    (s, [b1, x1])
}

/// X:2 comes after X:1. So an entry that names X:2 vouches for nothing until X:1 is here again.
fn follows_a_lost_entry(can_act: bool) -> (Story, [StepNo; 2]) {
    let mut s = Story::default();
    let x1 = s.write(X, None, &[], file(F, "a.txt", "v1"));
    let edit = vec![put(F, &[version(x1, 1)], "v2")];
    let x2 = s.write(X, Some(x1), &[], edit);
    if !can_act {
        s.lose(x1);
    }
    (s, [x1, x2])
}

/// `history` gets whether the entry of X acts if somebody vouches for it. The answers do not depend
/// on this. It returns the two entries that were applied, the one of X last.
fn moments_of_vouching(
    name: &'static str,
    history: impl Fn(bool) -> (Story, [StepNo; 2]),
) -> Vec<Vouching> {
    let mut moments = Vec::new();
    for can_act in [false, true] {
        let (mut s, applied) = history(can_act);
        let of_x = applied[1];
        let mut add = |when: &str, s: &Story, own: LogId, vouch: &[StepNo]| {
            let when = format!("{when}, the entry can act: {can_act}");
            moments.push(moment(name, when, s, own, &applied, vouch));
        };
        s.cut_device(X.0, &[]);
        add("A before anybody vouches", &s, A, &[of_x]);
        add("C before anybody vouches", &s, C, &[of_x]);
        let c1 = s.write(C, None, &applied, vec![]);
        add("A after C has vouched", &s, A, &[]);
        add("C after it has vouched", &s, C, &[]);
        // Entries of a removed device do not vouch, not even those that count.
        s.cut_device(C.0, &[c1]);
        add("A after C was removed", &s, A, &[of_x]);
        add("C after it was removed", &s, C, &[]);
        s.write(A, None, &applied, vec![]);
        add("A after it has vouched too", &s, A, &[]);
    }
    moments
}

/// A had applied X:1, and X was removed. C:2 names X:1, but C:1 before it is damaged. So nobody can
/// tell what C had done before, and C:2 does not vouch for anything. A has to do it, and then X:1
/// acts.
fn voucher_after_an_unreadable_entry() -> Vec<Vouching> {
    let mut s = Story::default();
    let x1 = s.write(X, None, &[], file(F, "a.txt", "v1"));
    s.cut_device(X.0, &[]);
    let c1 = s.unreadable(C, None, Content::Damaged);
    let mut moments = Vec::new();
    let mut add = |when: &str, s: &Story, vouch: &[StepNo]| {
        let name = "voucher_after_an_unreadable_entry";
        moments.push(moment(name, when.to_owned(), s, A, &[x1], vouch));
    };
    add("before anybody names it", &s, &[x1]);
    s.write(C, Some(c1), &[x1], vec![]);
    add("after C has named it", &s, &[x1]);
    s.write(A, None, &[x1], vec![]);
    add("after A has vouched", &s, &[]);
    moments
}

fn moment(
    name: &'static str,
    when: String,
    s: &Story,
    own: LogId,
    applied: &[StepNo],
    vouch: &[StepNo],
) -> Vouching {
    let e = Expected::new(s, &[]);
    let heads = |steps: &[StepNo]| steps.iter().map(|step| e.head(*step)).collect();
    Vouching {
        name,
        when,
        own: own.0,
        applied: heads(applied),
        inputs: s.build(),
        vouch: heads(vouch),
    }
}
