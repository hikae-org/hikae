//! The device had applied a branch, and lost all of it. Then its author was removed. The device has to
//! ask for the whole branch, one entry at a time, or it can never vouch for it.

pub fn history() -> hikae_sim::generate::Run {
    use hikae_sim::generate::Event::{Got, Lost};
    use hikae_sim::generate::Run;
    use hikae_sim::story::Story;
    use std::collections::{BTreeMap, BTreeSet};
    use wire::DeviceId;

    let mut story = Story::default();
    let s0 = story.write((DeviceId([1; 32]), 1), None, &[], vec![]);
    let s1 = story.write((DeviceId([1; 32]), 1), Some(s0), &[], vec![]);
    let s2 = story.cut_device(DeviceId([1; 32]), &[]);
    let s3 = story.write((DeviceId([2; 32]), 1), None, &[s1], vec![]);
    Run {
        story,
        events: vec![
            (DeviceId([2; 32]), Got(s0)),
            (DeviceId([2; 32]), Got(s1)),
            (DeviceId([2; 32]), Lost(s0)),
            (DeviceId([2; 32]), Lost(s1)),
            (DeviceId([2; 32]), Got(s2)),
            (DeviceId([2; 32]), Got(s1)),
            (DeviceId([2; 32]), Got(s0)),
            (DeviceId([2; 32]), Got(s3)),
        ],
        stolen: BTreeSet::from([]),
        wanted: BTreeMap::from([]),
    }
}
