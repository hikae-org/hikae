//! Histories that a wrong model has failed once.
//!
//! The history itself is kept, not its seed: after a change of the generator, a seed stands for another
//! one. `hikae-sim` prints a failing history as a function. To keep it, put the function into a new file
//! here, make it `pub`, say at the top what was wrong, and add the name of the file below in both places.

use hikae_sim::compare::{check, describe};

mod every_settle_counts_for_the_time;
mod folder_placed_again;
mod lost_branch_of_a_removed_device;
mod lost_end_of_the_own_log;
mod order_of_two_branches;
mod order_of_two_branches_reversed;
mod removal_takes_back_a_rename;
mod settle_ends_with_a_removal;
mod vouching_after_a_backup;

macro_rules! check_histories {
    ($($name:ident,)*) => {
        $(
            #[test]
            fn $name() {
                let run = $name::history();
                if let Err(failure) = check(&run) {
                    panic!("{}", describe(&run, &failure));
                }
            }
        )*
    };
}

check_histories! {
    every_settle_counts_for_the_time,
    folder_placed_again,
    lost_branch_of_a_removed_device,
    lost_end_of_the_own_log,
    order_of_two_branches,
    order_of_two_branches_reversed,
    removal_takes_back_a_rename,
    settle_ends_with_a_removal,
    vouching_after_a_backup,
}
