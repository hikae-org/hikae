//! An entry arrives that makes the first `Create` of a folder close a circle, so another folder gets its
//! place. That one has to be named too, although the entry says nothing about it.

pub fn history() -> hikae_sim::generate::Run {
    use hikae_sim::generate::Event::Got;
    use hikae_sim::generate::Run;
    use hikae_sim::story::{Story, node_id};
    use std::collections::{BTreeMap, BTreeSet};
    use wire::{DeviceId, NodeKind, Op};

    let mut story = Story::default();
    let s0 = story.write((DeviceId([1; 32]), 74), None, &[], vec![]);
    let s1 = story.write(
        (DeviceId([1; 32]), 74),
        Some(s0),
        &[],
        vec![Op::Create {
            node: node_id(7, NodeKind::Dir),
            parent: node_id(6, NodeKind::Dir),
            name: "b.txt".to_owned(),
        }],
    );
    let s2 = story.write(
        (DeviceId([1; 32]), 74),
        Some(s1),
        &[],
        vec![Op::Create {
            node: node_id(6, NodeKind::Dir),
            parent: node_id(7, NodeKind::Dir),
            name: "A.TXT".to_owned(),
        }],
    );
    let s3 = story.write(
        (DeviceId([2; 32]), 20),
        None,
        &[],
        vec![Op::Create {
            node: node_id(6, NodeKind::Dir),
            parent: node_id(7, NodeKind::Dir),
            name: "A.TXT".to_owned(),
        }],
    );
    Run {
        story,
        events: vec![
            (DeviceId([1; 32]), Got(s0)),
            (DeviceId([1; 32]), Got(s1)),
            (DeviceId([1; 32]), Got(s2)),
            (DeviceId([1; 32]), Got(s3)),
        ],
        stolen: BTreeSet::from([]),
        wanted: BTreeMap::from([]),
    }
}
