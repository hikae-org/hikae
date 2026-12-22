//! Alone in its file, and so in its process: the allocator counts for the whole
//! process, and other tests running at the same time would seem to use this much.

use hikae_fuzz::{MEMORY_LIMIT, within_limit};

#[test]
#[should_panic(expected = "allocated")]
fn allocations_over_the_limit_are_caught() {
    within_limit(|| Vec::<u8>::with_capacity(MEMORY_LIMIT + 1));
}
