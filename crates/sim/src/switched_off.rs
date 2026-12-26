//! The scenarios and tests that do not run for now.
//!
//! A `Settle` could name a row of entries, or none and only give the order, and the author of lost
//! entries wrote them again. Now a `Settle` names one entry, and `Restate` names lost entries again.
//! No implementation follows `Restate` yet, so what is listed here has nothing to check. Once there
//! are scenarios for `Restate`, they replace it, and this file goes away together with
//! [`settle_row`](crate::story::settle_row).

pub const COUNT: &str = "a Settle names one entry, so there is nothing to count";
pub const ORDER: &str = "a Settle for no entry, or for a row of them, only gave the order";
pub const AGAIN: &str =
    "an author names lost entries again with Restate and does not write them again";
/// The same for a test that was not a part of the usual run before either. If it comes back, it has to
/// stay ignored because it takes minutes.
pub const AGAIN_AND_LONG: &str = "an author names lost entries again with Restate and does not write them again; also takes minutes";

/// The function that builds a scenario, the name of the scenario, and the reason. If another function
/// builds a scenario with the same name, that one still runs.
pub const SCENARIOS: &[(&str, &str, &str)] = &[
    (
        "reader_counts_through_unreadable_entries",
        "reader_counts_through_unreadable_entries",
        COUNT,
    ),
    (
        "entry_before_the_settled_one_is_reported",
        "reader_counts_through_unreadable_entries",
        COUNT,
    ),
    (
        "count_goes_back_to_the_first_entry",
        "count_goes_back_along_the_branch",
        COUNT,
    ),
    (
        "count_goes_past_the_first_entry",
        "count_goes_back_along_the_branch",
        COUNT,
    ),
    (
        "count_ends_before_a_missing_entry",
        "count_ends_before_a_missing_entry",
        COUNT,
    ),
    (
        "count_includes_entries_without_operations",
        "count_includes_entries_without_operations",
        COUNT,
    ),
    (
        "last_settled_entry_may_be_locked",
        "last_settled_entry_may_be_locked",
        COUNT,
    ),
    (
        "settle_orders_without_its_last_entry",
        "settle_orders_without_its_last_entry",
        ORDER,
    ),
    (
        "settle_orders_after_its_last_entry",
        "settle_orders_without_its_last_entry",
        ORDER,
    ),
    (
        "moves_are_written_again_from_the_top",
        "moves_are_written_again_from_the_top",
        AGAIN,
    ),
    (
        "moves_from_the_bottom_are_skipped",
        "moves_are_written_again_from_the_top",
        AGAIN,
    ),
    (
        "pin_of_a_replaced_version_is_written_again",
        "pin_of_a_replaced_version_is_written_again",
        AGAIN,
    ),
    (
        "pin_of_a_replaced_version_does_not_come_back",
        "pin_of_a_replaced_version_is_written_again",
        AGAIN,
    ),
    (
        "order_after_a_missing_end",
        "order_after_a_damaged_end",
        ORDER,
    ),
    (
        "order_after_a_damaged_end",
        "order_after_a_damaged_end",
        ORDER,
    ),
    (
        "count_zero_settles_nothing",
        "count_zero_settles_nothing",
        ORDER,
    ),
    (
        "count_zero_still_orders",
        "count_zero_settles_nothing",
        ORDER,
    ),
    (
        "places_continue_in_the_next_entry",
        "places_continue_in_the_next_entry",
        AGAIN,
    ),
    (
        "places_continue_after_the_whole_log",
        "places_continue_in_the_next_entry",
        AGAIN,
    ),
    ("answer_is_written_again", "answer_is_written_again", AGAIN),
    (
        "answer_written_again_keeps_the_order",
        "answer_is_written_again",
        AGAIN,
    ),
    (
        "restoring_does_not_answer_for_others",
        "restoring_does_not_answer_for_others",
        AGAIN,
    ),
    (
        "restoring_keeps_the_order",
        "restoring_does_not_answer_for_others",
        AGAIN,
    ),
    (
        "replaced_version_with_a_pin_of_others",
        "replaced_version_with_a_pin_of_others",
        AGAIN,
    ),
    (
        "replaced_version_with_a_pin_of_others_does_not_come_back",
        "replaced_version_with_a_pin_of_others",
        AGAIN,
    ),
    (
        "new_log_starts_while_the_old_one_waits",
        "new_log_comes_after_an_entry_that_waits",
        ORDER,
    ),
    (
        "new_log_comes_after_an_entry_that_waits",
        "new_log_comes_after_an_entry_that_waits",
        ORDER,
    ),
];

const CUT_RULES: &str = "crates/sim/tests/cut_rules.rs";
const MODEL: &str = "crates/sim/tests/model.rs";
const REFERENCE: &str = "crates/sim/tests/reference.rs";

/// The file of a test, its name, and the reason. The test has `#[ignore]` with this reason too.
pub const TESTS: &[(&str, &str, &str)] = &[
    (
        CUT_RULES,
        "author_publishes_again_after_a_broken_entry",
        AGAIN,
    ),
    (CUT_RULES, "author_publishes_two_branches_again", AGAIN),
    (
        CUT_RULES,
        "author_moves_folders_of_two_branches_again",
        AGAIN,
    ),
    (CUT_RULES, "author_moves_folders_again", AGAIN),
    (CUT_RULES, "new_move_that_loses_is_found", AGAIN),
    (CUT_RULES, "large_losses_of_the_author", AGAIN_AND_LONG),
    (CUT_RULES, "large_losses_of_two_branches", AGAIN_AND_LONG),
    (CUT_RULES, "large_folders_of_two_branches", AGAIN_AND_LONG),
    (
        CUT_RULES,
        "branch_that_the_author_does_not_know_is_concurrent",
        ORDER,
    ),
    (
        CUT_RULES,
        "name_from_a_damaged_end_does_not_come_back",
        ORDER,
    ),
    (CUT_RULES, "restoring_repeats_only_the_order", ORDER),
    (MODEL, "settle_counts_back_on_the_branch", COUNT),
    (MODEL, "settle_counts_what_is_here", COUNT),
    (REFERENCE, "missing_entry_ends_the_count", COUNT),
    (REFERENCE, "count_includes_unreadable_entries", COUNT),
    (REFERENCE, "count_follows_one_branch", COUNT),
];

pub(crate) fn has_function(function: &str) -> bool {
    SCENARIOS.iter().any(|(off, ..)| *off == function)
}

/// Whether some scenario with this name is switched off.
pub(crate) fn has_scenario(name: &str) -> bool {
    SCENARIOS.iter().any(|(_, off, _)| *off == name)
}
