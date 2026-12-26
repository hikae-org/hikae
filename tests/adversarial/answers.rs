//! Attacks on what a device writes when its user answers a message.

use std::collections::BTreeSet;

use model::FolderState;
use model::input::{Content, Cut, Entry, LogId};
use model::snapshot::{Notice, OpId};
use wire::{
    ChunkRef, DeviceId, EntryBody, EntryRef, EpochId, Hash32, LogHead, Manifest, Mtime, NodeId, Op,
    VersionId,
};

const F: NodeId = NodeId([1; 16]);
const D: NodeId = NodeId([2; 16]);
const E: NodeId = NodeId([3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 2]);
const A: LogId = (DeviceId([1; 32]), 1);
/// Its user answers.
const C: LogId = (DeviceId([3; 32]), 1);
/// It is removed.
const X: LogId = (DeviceId([4; 32]), 1);

fn entry(log: LogId, before: Option<&Entry>, hash: u8, deps: Vec<LogHead>, ops: Vec<Op>) -> Entry {
    Entry {
        at: EntryRef {
            device: log.0,
            incarnation: log.1,
            seq: before.map_or(1, |before| before.at.seq + 1),
        },
        hash: Hash32([hash; 32]),
        prev_hash: before.map_or(Hash32([0; 32]), |before| before.hash),
        epoch: EpochId {
            number: 1,
            hash: Hash32([1; 32]),
        },
        content: Content::Opened(EntryBody {
            deps,
            wall_time_ms: 0,
            ops,
        }),
    }
}

fn put(id: u8) -> Op {
    Op::Put {
        node: F,
        base: vec![],
        manifest: Manifest::Inline(vec![ChunkRef {
            id: Hash32([id; 32]),
            len: 1,
        }]),
        mtime: Mtime { secs: 0, nanos: 0 },
        exec: false,
    }
}

fn removal() -> Cut {
    Cut::Device {
        device: X.0,
        list: [].into(),
    }
}

fn lost(state: &FolderState) -> BTreeSet<LogHead> {
    let notices = state.snapshot().notices.into_iter();
    let ends = notices.filter_map(|notice| match notice {
        Notice::Recoverable(end) => Some(end),
        _ => None,
    });
    ends.collect()
}

/// X:4 changes nothing, so nobody has to settle it. The answer must not settle X:1 either, which
/// nobody can read here yet and the user was not asked about.
#[test]
fn an_answer_names_only_what_was_reported() {
    let x1 = Entry {
        content: Content::Locked,
        ..entry(X, None, 11, vec![], vec![put(1)])
    };
    let x2 = entry(X, Some(&x1), 12, vec![], vec![put(2)]);
    let x3 = entry(X, Some(&x2), 13, vec![], vec![put(3)]);
    let x4 = entry(X, Some(&x3), 14, vec![], vec![]);
    let x5 = entry(X, Some(&x4), 15, vec![], vec![put(5)]);
    let last = x5.head();
    let expected = [&x5, &x3, &x2].map(|entry| Op::Settle {
        entry: entry.head(),
    });
    let mut state = FolderState::new(C.0, BTreeSet::new(), [removal()]);
    state.insert([x1, x2, x3, x4, x5]);
    assert_eq!(lost(&state), [last].into());
    assert_eq!(state.dismiss(last), expected);
}

/// The log of X has a fork after X:1. The user gives up on one of the branches, together with X:1. Then
/// the message about the other branch is still there, but it does not bring X:1 back.
#[test]
fn the_other_branch_does_not_bring_a_settled_entry_back() {
    // Which branch comes first depends on the hashes.
    for hashes in [[12, 13], [13, 12]] {
        for is_reversed in [false, true] {
            let x1 = entry(X, None, 11, vec![], vec![put(1)]);
            let [one, other] =
                hashes.map(|hash| entry(X, Some(&x1), hash, vec![], vec![put(hash)]));
            let mut entries = vec![x1.clone(), one.clone(), other.clone()];
            if is_reversed {
                entries.swap(1, 2);
            }
            let mut state = FolderState::new(C.0, BTreeSet::new(), [removal()]);
            state.insert(entries);
            assert_eq!(lost(&state), [one.head(), other.head()].into());
            let ops = state.dismiss(one.head());
            state.insert([entry(C, None, 31, vec![], ops)]);
            assert_eq!(lost(&state), [other.head()].into());
            let expected = Op::Settle {
                entry: other.head(),
            };
            assert_eq!(state.dismiss(other.head()), [expected]);
        }
    }
}

/// D and E lie in each other, so one of them has no place. X deletes both, and the user keeps them.
#[test]
fn a_folder_without_a_place_can_be_kept() {
    let create = |node, parent| Op::Create {
        node,
        parent,
        name: "name".to_owned(),
    };
    let a1 = entry(A, None, 1, vec![], vec![create(D, E), create(E, D)]);
    let delete = |(op, node)| Op::Delete {
        node,
        base: vec![VersionId::OtherEntry { hash: a1.hash, op }],
    };
    let ops = [(0, D), (1, E)].map(delete).to_vec();
    let x1 = entry(X, None, 11, vec![a1.head()], ops);
    let mut state = FolderState::new(C.0, BTreeSet::new(), []);
    let created = a1.hash;
    state.insert([a1, x1.clone()]);
    let seen = state.deps_for(C);
    let c1 = entry(C, None, 31, seen, vec![]);
    state.insert([c1.clone()]);
    state.cut([removal()]);

    let before = state.snapshot();
    let places = [D, E].map(|node| before.nodes[&node].place.clone());
    assert_eq!(places.iter().flatten().count(), 1);
    let mut last = c1;
    for (no, node) in [(0, D), (1, E)] {
        let delete = OpId {
            entry: x1.hash,
            op: no,
        };
        let question = Notice::UnconfirmedDelete {
            delete,
            versions: [OpId {
                entry: created,
                op: no,
            }]
            .into(),
        };
        assert!(before.notices.contains(&question));
        let ops = state.keep_deleted(delete);
        assert_eq!(ops.len(), 2);
        last = entry(C, Some(&last), 32 + no as u8, vec![], ops);
        state.insert([last.clone()]);
        let after = state.snapshot();
        let is_question = |notice: &Notice| matches!(notice, Notice::UnconfirmedDelete { delete: by, .. } if *by == delete);
        assert!(!after.notices.iter().any(is_question));
        assert!(after.nodes[&node].shown);
        assert_eq!(after.nodes[&node].versions.len(), 1);
    }
}
