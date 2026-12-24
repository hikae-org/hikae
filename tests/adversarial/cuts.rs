//! Attacks with closed logs and removed devices, on the state of a folder.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use model::FolderState;
use model::input::{Content, Cut, End, Entry, LogId};
use model::snapshot::Notice;
use wire::{
    DeviceId, EntryBody, EntryRef, EpochId, Hash32, LogHead, Manifest, Mtime, NodeId, Op, VersionId,
};

const HONEST: DeviceId = DeviceId([1; 32]);
const THIEF: DeviceId = DeviceId([4; 32]);

/// Writes entries without signatures: here the signatures were checked already.
#[derive(Default)]
struct Writer(u64);

impl Writer {
    fn write(
        &mut self,
        (device, incarnation): LogId,
        before: Option<&Entry>,
        deps: &[&Entry],
        ops: Vec<Op>,
    ) -> Entry {
        self.0 += 1;
        let mut hash = [0xee; 32];
        hash[..8].copy_from_slice(&self.0.to_be_bytes());
        Entry {
            at: EntryRef {
                device,
                incarnation,
                seq: before.map_or(1, |before| before.at.seq + 1),
            },
            hash: Hash32(hash),
            prev_hash: before.map_or(Hash32([0; 32]), |before| before.hash),
            epoch: EpochId {
                number: 1,
                hash: Hash32([1; 32]),
            },
            content: Content::Opened(EntryBody {
                deps: deps.iter().map(|entry| entry.head()).collect(),
                wall_time_ms: 0,
                ops,
            }),
        }
    }
}

fn file(no: u32) -> NodeId {
    let mut id = [1; 16];
    id[..4].copy_from_slice(&no.to_be_bytes());
    NodeId(id)
}

fn new_file(no: u32) -> [Op; 2] {
    let create = Op::Create {
        node: file(no),
        parent: NodeId::ROOT,
        name: format!("{no}.txt"),
    };
    let put = Op::Put {
        node: file(no),
        base: vec![],
        manifest: Manifest::Inline(vec![]),
        mtime: Mtime { secs: 0, nanos: 0 },
        exec: false,
    };
    [create, put]
}

/// The removal keeps one log of the thief up to this entry.
fn removal_at(last: &Entry) -> Cut {
    let end = End {
        seq: last.at.seq,
        hash: last.hash,
    };
    Cut::Device {
        device: last.at.device,
        logs: BTreeMap::from([(last.at.incarnation, BTreeSet::from([end]))]),
    }
}

/// The thief is removed, and then it writes one more entry. The device has never applied that one.
/// After a restart it knows the removal from the beginning, and it must not vouch for the entry of
/// the thief.
#[test]
fn restart_does_not_vouch_for_a_thief() {
    let mut writer = Writer::default();
    let first = writer.write((THIEF, 1), None, &[], vec![]);
    let forged = writer.write((THIEF, 1), Some(&first), &[], new_file(1).to_vec());
    let removal = removal_at(&first);

    let mut state = FolderState::new(HONEST, BTreeSet::new(), []);
    state.insert([first.clone()]);
    state.cut(removal.clone());
    assert_eq!(state.insert([forged.clone()]).applied, []);
    assert_eq!(state.to_vouch(), BTreeSet::new());
    let applied = state.applied().clone();
    assert_eq!(applied, [first.head()].into());

    let mut together = FolderState::new(HONEST, applied, [removal]);
    let mut late = together.clone();
    together.insert([first.clone(), forged.clone()]);
    late.insert([forged]);
    late.insert([first]);
    for again in [together, late] {
        assert_eq!(again.snapshot(), state.snapshot());
        assert_eq!(again.to_vouch(), BTreeSet::new());
        assert_eq!(again.applied(), state.applied());
    }
}

/// `Changed::applied` promises that every entry comes after those that it follows. An entry follows
/// those that it settles, and those in `deps`, also if their log is closed.
#[test]
fn applied_entries_come_after_those_that_they_follow() {
    let mut wrong = vec![];
    for is_closed in [false, true] {
        let mut writer = Writer::default();
        let named = writer.write((THIEF, 1), None, &[], vec![]);
        let settle = Op::Settle {
            last: named.head(),
            count: 0,
        };
        let mut state = FolderState::new(HONEST, BTreeSet::new(), []);
        let later = if is_closed {
            state.cut(Cut::Log {
                log: (THIEF, 1),
                end: None,
            });
            writer.write((HONEST, 1), None, &[&named], vec![])
        } else {
            writer.write((HONEST, 1), None, &[], vec![settle])
        };
        let heads: Vec<LogHead> = vec![named.head(), later.head()];
        let changed = state.insert([later, named]);
        assert_eq!(changed.applied.len(), 2);
        if changed.applied != heads {
            wrong.push(is_closed);
        }
    }
    assert!(wrong.is_empty(), "wrong order, closed: {wrong:?}");
}

/// The thief names an entry of its second log that nobody has. Everything that the honest device
/// writes comes after this name. Then each small entry of the second log moves all of it in the
/// order. A hundred of them must not take longer than all files together.
#[test]
#[ignore = "open: each small entry takes about as long as the whole folder"]
fn small_entries_do_not_repeat_the_whole_folder() {
    let mut writer = Writer::default();
    let made_up = LogHead {
        entry: EntryRef {
            device: THIEF,
            incarnation: 2,
            seq: u64::MAX,
        },
        hash: Hash32([9; 32]),
    };
    let ops = vec![Op::Settle {
        last: made_up,
        count: 0,
    }];
    let name = writer.write((THIEF, 1), None, &[], ops);
    let mut entries = vec![name.clone()];
    for no in 0..50u32 {
        let before = (no > 0).then(|| entries.last().expect("the name is there").clone());
        let deps: &[&Entry] = if no == 0 { &[&name] } else { &[] };
        let ops = (no * 500..(no + 1) * 500).flat_map(new_file).collect();
        entries.push(writer.write((HONEST, 1), before.as_ref(), deps, ops));
    }
    let mut state = FolderState::new(HONEST, BTreeSet::new(), []);
    let start = Instant::now();
    state.insert(entries);
    let whole_folder = start.elapsed();

    let mut last: Option<Entry> = None;
    let mut small = Duration::ZERO;
    for _ in 0..100 {
        let entry = writer.write((THIEF, 2), last.as_ref(), &[], vec![]);
        last = Some(entry.clone());
        let start = Instant::now();
        state.insert([entry]);
        small += start.elapsed();
    }
    println!("all files: {whole_folder:?}, 100 small entries: {small:?}");
    assert!(small < whole_folder);
}

/// The entries of Y, C and D arrive one after another. The first one of Y follows C, so it changes
/// no times. Then D names a later entry of Y, and the second one of Y has to move D.
#[test]
fn new_name_makes_later_entries_change_the_order() {
    const Y: LogId = (DeviceId([2; 32]), 1);
    const C: LogId = (DeviceId([3; 32]), 1);
    const D: LogId = (DeviceId([5; 32]), 1);
    let mut writer = Writer::default();
    let made_up = |seq| Op::Settle {
        last: LogHead {
            entry: EntryRef {
                device: Y.0,
                incarnation: Y.1,
                seq,
            },
            hash: Hash32([9; 32]),
        },
        count: 1,
    };
    let by_c = writer.write(C, None, &[], vec![made_up(9)]);
    let first = writer.write(Y, None, &[&by_c], vec![]);
    let by_d = writer.write(D, None, &[], vec![made_up(8)]);
    let second = writer.write(Y, Some(&first), &[], vec![]);

    let mut state = FolderState::new(HONEST, BTreeSet::new(), []);
    let time = |state: &FolderState| state.log(D).expect("D is there").tips[&by_d.head()];
    for entry in [by_c, first, by_d.clone()] {
        state.insert([entry]);
    }
    assert_eq!(time(&state), 3);
    state.insert([second]);
    assert_eq!(time(&state), 4);
}

/// The thief had seen the rename that it deleted, and another device had not. After the removal,
/// the deletion of the thief must not hide the message about the rename.
#[test]
fn removed_deletion_does_not_hide_a_lost_rename() {
    let [author, renamer, deleter, late] = [5, 6, 7, 8].map(|no| (DeviceId([no; 32]), 1));
    let mut writer = Writer::default();
    let missing = writer.write(late, None, &[], vec![]);
    let created = writer.write(author, None, &[&missing], new_file(1).to_vec());
    let rename = Op::Move {
        node: file(1),
        parent: NodeId::ROOT,
        name: "new.txt".to_owned(),
    };
    let rename = writer.write(renamer, None, &[], vec![rename]);
    let delete = Op::Delete {
        node: file(1),
        base: vec![VersionId::OtherEntry {
            hash: created.hash,
            op: 1,
        }],
    };
    let by_thief = writer.write((THIEF, 1), None, &[&rename], vec![delete.clone()]);
    let deleted = writer.write(deleter, None, &[], vec![delete]);

    let mut state = FolderState::new(HONEST, BTreeSet::new(), []);
    state.insert([created, rename, by_thief, deleted]);
    state.cut(Cut::Device {
        device: THIEF,
        logs: BTreeMap::new(),
    });
    // Only now the version acts that both have deleted.
    state.insert([missing]);
    let lost = Notice::RenamedAndDeleted(file(1));
    assert!(state.snapshot().notices.contains(&lost));
}
