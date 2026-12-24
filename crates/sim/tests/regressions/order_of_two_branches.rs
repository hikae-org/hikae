//! Two branches of one log rename a file at the same logical time. The hash of the entry decides, not
//! which one came first.

pub fn history() -> hikae_sim::generate::Run {
    use hikae_sim::generate::Event::Got;
    use hikae_sim::generate::Run;
    use hikae_sim::story::{Story, node_id};
    use std::collections::{BTreeMap, BTreeSet};
    use wire::{DeviceId, NodeId, NodeKind, Op};

    let mut story = Story::default();
    let s0 = story.write(
        (DeviceId([1; 32]), 12),
        None,
        &[],
        vec![Op::Move {
            node: node_id(2, NodeKind::File),
            parent: NodeId::ROOT,
            name: "photos".to_owned(),
        }],
    );
    let s1 = story.write(
        (DeviceId([1; 32]), 12),
        None,
        &[],
        vec![Op::Move {
            node: node_id(2, NodeKind::File),
            parent: NodeId::ROOT,
            name: "A.TXT".to_owned(),
        }],
    );
    Run {
        story,
        events: vec![(DeviceId([2; 32]), Got(s0)), (DeviceId([2; 32]), Got(s1))],
        stolen: BTreeSet::from([]),
        wanted: BTreeMap::from([]),
    }
}
