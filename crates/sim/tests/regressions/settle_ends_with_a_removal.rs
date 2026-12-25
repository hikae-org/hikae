//! The user has settled what was lost of a log. Then a removal stops the entry that says so, together
//! with everything that it follows, and the loss is a message again. So the log with the loss has to be
//! named too, although neither the removal nor the stopped entries belong to it.

pub fn history() -> hikae_sim::generate::Run {
    use hikae_sim::generate::Event::Got;
    use hikae_sim::generate::Run;
    use hikae_sim::story::{Story, node_id, settle};
    use std::collections::{BTreeMap, BTreeSet};
    use wire::{DeviceId, NodeId, NodeKind, Op};

    let mut story = Story::default();
    // Nobody has it, so the entry after it is lost once the log is closed.
    let s0 = story.write((DeviceId([4; 32]), 1), None, &[], vec![]);
    story.lose(s0);
    let s1 = story.write(
        (DeviceId([4; 32]), 1),
        Some(s0),
        &[],
        vec![Op::Create {
            node: node_id(1, NodeKind::File),
            parent: NodeId::ROOT,
            name: "a.txt".to_owned(),
        }],
    );
    let s2 = story.cut_log((DeviceId([4; 32]), 1), None);
    let s3 = story.write((DeviceId([3; 32]), 1), None, &[], vec![]);
    let s4 = story.write((DeviceId([2; 32]), 1), None, &[s3], vec![]);
    let s5 = story.write((DeviceId([1; 32]), 1), None, &[s4], vec![settle(s1, 1)]);
    // The ends that these two name never come, so everything still waits for the logs.
    let s6 = story.write((DeviceId([2; 32]), 1), Some(s4), &[], vec![]);
    story.lose(s6);
    let s7 = story.cut_device(DeviceId([2; 32]), &[s6]);
    let s8 = story.write((DeviceId([3; 32]), 1), Some(s3), &[], vec![]);
    story.lose(s8);
    let s9 = story.cut_device(DeviceId([3; 32]), &[s8]);
    let s10 = story.write((DeviceId([1; 32]), 2), None, &[s3, s4], vec![]);
    Run {
        story,
        events: vec![
            (DeviceId([1; 32]), Got(s1)),
            (DeviceId([1; 32]), Got(s2)),
            (DeviceId([1; 32]), Got(s3)),
            (DeviceId([1; 32]), Got(s4)),
            (DeviceId([1; 32]), Got(s5)),
            (DeviceId([1; 32]), Got(s7)),
            (DeviceId([1; 32]), Got(s9)),
            (DeviceId([1; 32]), Got(s10)),
        ],
        stolen: BTreeSet::from([]),
        wanted: BTreeMap::from([]),
    }
}
