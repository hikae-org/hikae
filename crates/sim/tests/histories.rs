//! Checks the model with the random histories of a few devices. The devices see what the model says,
//! so they vouch for entries and answer messages about lost ones as real devices do.

#![cfg(feature = "reference")]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use hikae_sim::cases::{Vouching, vouching};
use hikae_sim::deliver::received;
use hikae_sim::generate::{Event, Knobs, Run, Seen, generate};
use hikae_sim::oracle::{imposed, lost_versions};
use hikae_sim::reference;
use model::input::{Content, Entry, Input, LogId};
use model::snapshot::{Notice, OpId, Snapshot};
use model::{Changed, FolderState};
use wire::{DeviceId, LogHead, NodeId, Op};

/// More of them take longer than all other tests of the model.
const HISTORIES: u64 = 400;

fn give(state: &mut FolderState, input: Input) -> Changed {
    match input {
        Input::Entry(entry) => state.insert([entry]),
        Input::Cut(cut) => state.cut(cut),
    }
}

fn look(inputs: &[Input], device: DeviceId) -> Seen {
    let mut state = FolderState::new(device, BTreeSet::new(), []);
    for input in inputs {
        give(&mut state, input.clone());
    }
    let snapshot = state.snapshot();
    let tips = snapshot.logs.values().flat_map(|log| log.tips.keys());
    let lost = snapshot.notices.iter().filter_map(|notice| match notice {
        Notice::Recoverable(end) => Some(*end),
        _ => None,
    });
    Seen {
        tips: tips.copied().collect(),
        vouch: state.to_vouch(),
        lost: lost.collect(),
    }
}

/// Everything that looks different now has to be named.
fn check_changed(before: &Snapshot, after: &Snapshot, changed: &Changed, run: &Run) {
    let logs = before.logs.keys().chain(after.logs.keys());
    let logs = logs.filter(|id| before.logs.get(id) != after.logs.get(id));
    let mut logs: BTreeSet<LogId> = logs.copied().collect();
    let nodes = before.nodes.keys().chain(after.nodes.keys());
    let nodes = nodes.filter(|id| {
        before.nodes.get(id) != after.nodes.get(id) || before.pins.get(id) != after.pins.get(id)
    });
    let mut nodes: BTreeSet<NodeId> = nodes.copied().collect();
    for notice in before.notices.symmetric_difference(&after.notices) {
        match notice {
            Notice::NoCreate(id)
            | Notice::NoParent(id)
            | Notice::RenamedAndDeleted(id)
            | Notice::ExecDiffers(id) => {
                nodes.insert(*id);
            }
            Notice::MoveSkipped(id)
            | Notice::UnconfirmedDelete(id)
            | Notice::UnconfirmedUnpin(id) => {
                nodes.insert(node_of(run, *id));
            }
            Notice::Forked(id) => {
                logs.insert(*id);
            }
            Notice::Recoverable(end) => {
                logs.insert(end.entry.log());
            }
        }
    }
    assert!(changed.logs.is_superset(&logs), "{logs:?}, {changed:?}");
    assert!(changed.nodes.is_superset(&nodes), "{nodes:?}, {changed:?}");
}

fn node_of(run: &Run, id: OpId) -> NodeId {
    let inputs = run.story.numbered().into_values();
    let mut ops = inputs.filter_map(|input| match input {
        Input::Entry(Entry {
            hash,
            content: Content::Opened(mut body),
            ..
        }) if hash == id.entry => Some(body.ops.swap_remove(id.op.into())),
        _ => None,
    });
    match ops.next() {
        Some(Op::Move { node, .. } | Op::Delete { node, .. } | Op::Unpin { node, .. }) => node,
        other => panic!("there is no message about {other:?}"),
    }
}

/// What a device has at the end of a history. Every step on the way is compared with the reference.
fn replay(run: &Run, device: DeviceId) -> FolderState {
    let inputs = run.story.numbered();
    let events = run.events_of(device);
    let mut states = vec![FolderState::new(device, BTreeSet::new(), [])];
    let mut snapshots = vec![Snapshot::default()];
    for (at, event) in events.iter().enumerate() {
        let mut state = states[at].clone();
        if let Event::Restored(count) = event {
            states.push(states[*count].clone());
            snapshots.push(snapshots[*count].clone());
            continue;
        }
        let [input] = &received(&inputs, &[*event])[..] else {
            panic!("this is one entry or cut: {event:?}")
        };
        let changed = give(&mut state, input.clone());
        let is_entry = matches!(input, Input::Entry(_));
        assert!(!is_entry || changed.dropped.is_empty(), "{changed:?}");
        let received = received(&inputs, &events[..=at]);
        let snapshot = state.snapshot();
        assert_eq!(snapshot, reference::run(&received), "{at}");
        check_changed(&snapshots[at], &snapshot, &changed, run);
        snapshots.push(snapshot);
        let vouch = reference::to_vouch(&received, device);
        assert_eq!(state.to_vouch(), vouch, "{at}");
        assert_eq!(*state.rejected(), reference::rejected(&received), "{at}");
        states.push(state);
    }
    let state = states.pop().expect("the first one is always there");
    let received = received(&inputs, &events);
    for input in &received {
        if let Input::Entry(entry) = input {
            let covered = reference::covered(&received, entry.hash);
            assert_eq!(state.covered(entry.hash), covered);
        }
    }
    state
}

/// All devices that are left have the same state in the end, with nothing to vouch for. No change is
/// gone without a message, and no thief could change anything.
fn check(run: &Run) {
    let removed = run.story.removed();
    let mut ends: BTreeMap<DeviceId, Snapshot> = BTreeMap::new();
    for device in run.devices() {
        let state = replay(run, device);
        if !removed.contains(&device) {
            let vouch: BTreeSet<LogHead> = state.to_vouch();
            assert_eq!(vouch, BTreeSet::new());
            ends.insert(device, state.snapshot());
        }
    }
    let mut ends = ends.into_values();
    let Some(end) = ends.next() else {
        return;
    };
    assert!(ends.all(|other| other == end));
    assert_eq!(lost_versions(run, &end), []);
    assert_eq!(imposed(run, &end), []);
}

#[test]
fn random_histories() {
    let next = AtomicU64::new(0);
    let work = || {
        let mut found = BTreeSet::new();
        loop {
            let seed = next.fetch_add(1, Ordering::Relaxed);
            if seed >= HISTORIES {
                return found;
            }
            let run = generate(seed, &Knobs::ALL, &look);
            let result = std::panic::catch_unwind(|| check(&run));
            assert!(result.is_ok(), "the history of seed {seed} fails");
            found.extend(vouching(&run, &look));
        }
    };
    let threads = thread::available_parallelism().map_or(1, usize::from);
    let found: Vec<BTreeSet<Vouching>> = thread::scope(|scope| {
        let threads: Vec<_> = (0..threads.min(4)).map(|_| scope.spawn(work)).collect();
        let results = threads.into_iter();
        results
            .map(|thread| thread.join().expect("no history fails"))
            .collect()
    });
    let found: BTreeSet<Vouching> = found.into_iter().flatten().collect();
    assert_eq!(found, Vouching::ALL.into());
}
