//! A removal takes back a rename that nobody had seen who deleted the folder. The message about it goes
//! away too.

pub fn history() -> hikae_sim::generate::Run {
    use hikae_sim::generate::Event::Got;
    use hikae_sim::generate::Run;
    use hikae_sim::story::{Story, node_id, version};
    use std::collections::{BTreeMap, BTreeSet};
    use wire::{DeviceId, NodeId, NodeKind, Op};

    let mut story = Story::default();
    let s0 = story.write(
        (DeviceId([2; 32]), 52),
        None,
        &[],
        vec![Op::Create {
            node: node_id(3, NodeKind::Dir),
            parent: NodeId::ROOT,
            name: "photos".to_owned(),
        }],
    );
    let s1 = story.write(
        (DeviceId([4; 32]), 37),
        None,
        &[],
        vec![Op::Delete {
            node: node_id(3, NodeKind::Dir),
            base: vec![version(s0, 0)],
        }],
    );
    let s2 = story.write(
        (DeviceId([3; 32]), 28),
        None,
        &[],
        vec![Op::Move {
            node: node_id(3, NodeKind::Dir),
            parent: NodeId::ROOT,
            name: "docs".to_owned(),
        }],
    );
    let s3 = story.write((DeviceId([1; 32]), 98), None, &[s2], vec![]);
    let s4 = story.cut_device(DeviceId([3; 32]), &[]);
    Run {
        story,
        events: vec![
            (DeviceId([4; 32]), Got(s0)),
            (DeviceId([3; 32]), Got(s0)),
            (DeviceId([1; 32]), Got(s0)),
            (DeviceId([4; 32]), Got(s1)),
            (DeviceId([3; 32]), Got(s1)),
            (DeviceId([3; 32]), Got(s2)),
            (DeviceId([1; 32]), Got(s1)),
            (DeviceId([1; 32]), Got(s2)),
            (DeviceId([1; 32]), Got(s3)),
            (DeviceId([3; 32]), Got(s4)),
            (DeviceId([1; 32]), Got(s4)),
            (DeviceId([4; 32]), Got(s4)),
            (DeviceId([4; 32]), Got(s2)),
            (DeviceId([4; 32]), Got(s3)),
        ],
        stolen: BTreeSet::from([]),
        wanted: BTreeMap::from([]),
    }
}
