//! The device had to vouch, and was restored from a backup that already knew the removal. It has to
//! vouch again.

pub fn history() -> hikae_sim::generate::Run {
    use hikae_sim::generate::Event::{Got, Restored};
    use hikae_sim::generate::Run;
    use hikae_sim::story::Story;
    use std::collections::{BTreeMap, BTreeSet};
    use wire::DeviceId;

    let mut story = Story::default();
    let s0 = story.write((DeviceId([1; 32]), 76), None, &[], vec![]);
    let s1 = story.cut_device(DeviceId([1; 32]), &[]);
    let s2 = story.write((DeviceId([3; 32]), 59), None, &[s0], vec![]);
    Run {
        story,
        events: vec![
            (DeviceId([3; 32]), Got(s0)),
            (DeviceId([3; 32]), Got(s1)),
            (DeviceId([3; 32]), Restored(2)),
            (DeviceId([3; 32]), Got(s2)),
        ],
        stolen: BTreeSet::from([]),
        wanted: BTreeMap::from([]),
    }
}
