//! The code that `shrunk_history_is_printed_as_a_test` expects, laid out by the formatter.

pub fn history() -> hikae_sim::generate::Run {
    use hikae_sim::generate::Event::{Damaged, Got, Locked, Lost, NewerFormat, Restored};
    use hikae_sim::generate::Run;
    use hikae_sim::story::{Story, node_id, restate, restate_against, settle, version};
    use model::input::Content;
    use std::collections::{BTreeMap, BTreeSet};
    use wire::{
        ChunkRef, DeviceId, EntryRef, EpochId, Hash32, LogHead, Manifest, Mtime, NodeId, NodeKind,
        Op, VersionId,
    };

    let mut story = Story::default();
    let s0 = story.write(
        (DeviceId([1; 32]), 1),
        None,
        &[],
        vec![
            Op::Create {
                node: node_id(3, NodeKind::File),
                parent: NodeId::ROOT,
                name: "a \"file\"".to_owned(),
            },
            Op::Put {
                node: node_id(3, NodeKind::File),
                base: vec![],
                manifest: Manifest::Inline(vec![ChunkRef {
                    id: Hash32([
                        4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0,
                    ]),
                    len: 5,
                }]),
                mtime: Mtime { secs: -6, nanos: 7 },
                exec: true,
            },
            Op::Pin {
                node: node_id(3, NodeKind::File),
                version: VersionId::SameEntry { op: 1 },
            },
            Op::Ack {
                group: Hash32([
                    8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0,
                ]),
            },
        ],
    );
    story.set_wall_time(s0, -9);
    story.skip();
    let s2 = story.write(
        (DeviceId([2; 32]), 10),
        None,
        &[s0],
        vec![
            Op::Put {
                node: node_id(3, NodeKind::File),
                base: vec![
                    version(s0, 1),
                    VersionId::OtherEntry {
                        hash: Hash32([
                            11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                            0, 0, 0, 0, 0, 0, 0, 0, 0,
                        ]),
                        op: 12,
                    },
                ],
                manifest: Manifest::Segmented {
                    segments: vec![ChunkRef {
                        id: Hash32([
                            4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                            0, 0, 0, 0, 0, 0, 0, 0,
                        ]),
                        len: 5,
                    }],
                    size: 13,
                },
                mtime: Mtime { secs: 0, nanos: 0 },
                exec: false,
            },
            Op::Move {
                node: node_id(3, NodeKind::File),
                parent: NodeId([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 2]),
                name: "b".to_owned(),
            },
            Op::Delete {
                node: node_id(3, NodeKind::File),
                base: vec![version(s0, 1)],
            },
            Op::Unpin {
                node: node_id(3, NodeKind::File),
                pins: vec![version(s0, 2)],
            },
            Op::PackAdded {
                storage_node: DeviceId([1; 32]),
                pack_id: Hash32([
                    15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0,
                ]),
                chunks: vec![ChunkRef {
                    id: Hash32([
                        4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0,
                    ]),
                    len: 5,
                }],
            },
            Op::PackRetired {
                storage_node: DeviceId([1; 32]),
                pack_id: Hash32([
                    16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0,
                ]),
            },
            settle(s0),
            Op::Settle {
                entry: LogHead {
                    entry: EntryRef {
                        device: DeviceId([2; 32]),
                        incarnation: 24,
                        seq: 25,
                    },
                    hash: Hash32([
                        26, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0,
                    ]),
                },
            },
            restate(s0, 23),
            Op::Restate {
                last: LogHead {
                    entry: EntryRef {
                        device: DeviceId([2; 32]),
                        incarnation: 24,
                        seq: 25,
                    },
                    hash: Hash32([
                        26, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0,
                    ]),
                },
                count: 27,
                against: vec![LogHead {
                    entry: EntryRef {
                        device: DeviceId([2; 32]),
                        incarnation: 24,
                        seq: 25,
                    },
                    hash: Hash32([
                        26, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0,
                    ]),
                }],
            },
        ],
    );
    story.misnumber(s2, s0, 17);
    let s3 = story.unreadable((DeviceId([2; 32]), 10), Some(s2), Content::Damaged);
    story.set_epoch(
        s3,
        EpochId {
            number: 19,
            hash: Hash32([
                20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0,
            ]),
        },
    );
    story.set_number(s3, 18);
    story.lose(s3);
    let s4 = story.cut_log((DeviceId([1; 32]), 1), Some(s0));
    story.misnumber(s4, s0, 21);
    story.cut_log((DeviceId([1; 32]), 2), None);
    let s6 = story.cut_device(DeviceId([2; 32]), &[s2, s3]);
    story.misnumber(s6, s2, 22);
    let s7 = story.write((DeviceId([1; 32]), 3), None, &[], vec![settle(s2)]);
    story.misnumber(s7, s2, 28);
    let s8 = story.write(
        (DeviceId([1; 32]), 4),
        None,
        &[],
        vec![restate_against(s0, 29, &[s2, s7])],
    );
    story.misnumber(s8, s0, 30);
    story.misnumber(s8, s7, 31);
    let s9 = story.cut_device_with_list(DeviceId([1; 32]), &[s0, s2]);
    story.misnumber(s9, s2, 32);
    Run {
        story,
        events: vec![
            (DeviceId([1; 32]), Got(s0)),
            (DeviceId([2; 32]), Got(s2)),
            (DeviceId([2; 32]), Restored(0)),
            (DeviceId([2; 32]), Locked(s0)),
            (DeviceId([2; 32]), Damaged(s0)),
            (DeviceId([2; 32]), NewerFormat(s0)),
            (DeviceId([2; 32]), Lost(s0)),
            (DeviceId([1; 32]), Got(s4)),
            (DeviceId([1; 32]), Got(s6)),
        ],
        stolen: BTreeSet::from([DeviceId([2; 32])]),
        wanted: BTreeMap::from([(s2, s0)]),
    }
}
