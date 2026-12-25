//! The device lost its own last entry. It has to ask for it, and must not go on after the one before,
//! or it makes a fork. Once the entry is back, it can go on.

pub fn history() -> hikae_sim::generate::Run {
    use hikae_sim::generate::Event::{Got, Lost};
    use hikae_sim::generate::Run;
    use hikae_sim::story::Story;
    use std::collections::{BTreeMap, BTreeSet};
    use wire::DeviceId;

    let mut story = Story::default();
    let s0 = story.write((DeviceId([1; 32]), 1), None, &[], vec![]);
    let s1 = story.write((DeviceId([1; 32]), 1), Some(s0), &[], vec![]);
    Run {
        story,
        events: vec![
            (DeviceId([1; 32]), Got(s0)),
            (DeviceId([1; 32]), Got(s1)),
            (DeviceId([1; 32]), Lost(s1)),
            (DeviceId([1; 32]), Got(s1)),
        ],
        stolen: BTreeSet::from([]),
        wanted: BTreeMap::from([]),
    }
}
