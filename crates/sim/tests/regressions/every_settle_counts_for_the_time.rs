//! One entry settles entries of two logs, and only the second one is here. The logical time follows
//! from it, not from the first one alone.

pub fn history() -> hikae_sim::generate::Run {
    use hikae_sim::generate::Event::{Got, Restored};
    use hikae_sim::generate::Run;
    use hikae_sim::story::{Story, settle};
    use std::collections::{BTreeMap, BTreeSet};
    use wire::DeviceId;

    let mut story = Story::default();
    let s0 = story.write((DeviceId([2; 32]), 30), None, &[], vec![]);
    let s1 = story.write((DeviceId([3; 32]), 67), None, &[], vec![]);
    let s2 = story.write(
        (DeviceId([5; 32]), 4),
        None,
        &[],
        vec![settle(s0, 1), settle(s1, 1)],
    );
    story.lose(s2);
    Run {
        story,
        events: vec![
            (DeviceId([3; 32]), Got(s1)),
            (DeviceId([3; 32]), Got(s2)),
            (DeviceId([3; 32]), Restored(1)),
            (DeviceId([3; 32]), Got(s0)),
        ],
        stolen: BTreeSet::from([DeviceId([5; 32])]),
        wanted: BTreeMap::from([]),
    }
}
