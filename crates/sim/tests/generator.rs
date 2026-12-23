//! Checks the random histories, the way failing ones are made short, and the two checks that
//! judge a state by the history alone.

mod printed;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use hikae_sim::cases::{Case, Vouching, cases, vouching};
use hikae_sim::deliver::{everything_received, held};
use hikae_sim::generate::{Event, Knobs, Run, Seen, generate};
use hikae_sim::oracle::{imposed, lost_versions};
use hikae_sim::random::Random;
use hikae_sim::scenarios::{self, Scenario};
use hikae_sim::shrink::{as_code, shrink};
use hikae_sim::story::{StepNo, Story, node_id, version};
use model::input::{Content, Cut, Entry, Input, LogId};
use model::snapshot::{LogEnd, LogView, NodeView, Notice, OpId, Order, Snapshot, VersionView};
use wire::{
    ChunkRef, DeviceId, EntryRef, Hash32, LogHead, Manifest, Mtime, NodeId, NodeKind, Op, VersionId,
};

/// Runs `check` on the histories of the seeds from 0 on, on all cores. The results are in the
/// order of the seeds.
fn for_seeds<T: Send>(count: u64, check: impl Fn(u64) -> T + Sync) -> Vec<T> {
    let next = AtomicU64::new(0);
    let work = || {
        let mut done = Vec::new();
        loop {
            let seed = next.fetch_add(1, Ordering::Relaxed);
            if seed >= count {
                return done;
            }
            done.push((seed, check(seed)));
        }
    };
    let cores = thread::available_parallelism().map_or(1, usize::from);
    let mut all: Vec<(u64, T)> = thread::scope(|scope| {
        let threads: Vec<_> = (0..cores).map(|_| scope.spawn(work)).collect();
        let results = threads.into_iter();
        results
            .flat_map(|thread| thread.join().expect("no history fails"))
            .collect()
    });
    all.sort_by_key(|(seed, _)| *seed);
    all.into_iter().map(|(_, result)| result).collect()
}

fn random_run(seed: u64) -> Run {
    generate(seed, &Knobs::ALL, &everything_received)
}

const PEACEFUL: Knobs = Knobs {
    mistakes: false,
    thief: false,
    ..Knobs::ALL
};

fn entry_of(input: &Input) -> Option<&Entry> {
    match input {
        Input::Entry(entry) => Some(entry),
        Input::Cut(_) => None,
    }
}

fn deps_of(entry: &Entry) -> &[LogHead] {
    match &entry.content {
        Content::Opened(body) => &body.deps,
        _ => &[],
    }
}

fn ops_of(entry: &Entry) -> &[Op] {
    match &entry.content {
        Content::Opened(body) => &body.ops,
        _ => &[],
    }
}

fn all_ops(run: &Run) -> Vec<Op> {
    let inputs = run.story.numbered();
    let entries = inputs.values().filter_map(entry_of);
    entries.flat_map(ops_of).cloned().collect()
}

/// Each step with its author, what the author had before and how many of its own events there
/// had been.
fn authors(run: &Run) -> Vec<(StepNo, DeviceId, Vec<StepNo>)> {
    let mut written = BTreeSet::new();
    let mut counts: BTreeMap<DeviceId, usize> = BTreeMap::new();
    let mut found = Vec::new();
    for (device, event) in &run.events {
        let count = counts.entry(*device).or_default();
        if let Event::Got(step) = event
            && written.insert(*step)
        {
            found.push((*step, *device, held(&run.events_of(*device)[..*count])));
        }
        *count += 1;
    }
    found
}

// The generator

/// The first numbers of the published reference implementation for the seed 1234567.
#[test]
fn random_numbers_match_the_reference() {
    let mut random = Random::new(1_234_567);
    let numbers = [(); 5].map(|()| random.number());
    assert_eq!(
        numbers,
        [
            6_457_827_717_110_365_317,
            3_203_168_211_198_807_973,
            9_817_491_932_198_370_423,
            4_593_380_528_125_082_431,
            16_408_922_859_458_223_821,
        ]
    );
}

/// Changes whenever anything about the first histories does. Then a seed from an old failure
/// stands for another history, so this must not happen by accident.
const FIRST_100_HISTORIES: u64 = 0x174e_51e8_2792_dc61;

#[test]
fn one_seed_gives_one_history() {
    // FNV-1a, over the code of each history and over all of its hashes.
    let mut digest: u64 = 0xcbf2_9ce4_8422_2325;
    let mut add = |bytes: &[u8]| {
        for byte in bytes {
            digest = (digest ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3);
        }
    };
    for seed in 0..100 {
        let run = random_run(seed);
        assert_eq!(run, random_run(seed), "seed {seed}");
        add(as_code(&run).as_bytes());
        for input in run.story.numbered().values() {
            if let Input::Entry(entry) = input {
                add(&entry.hash.0);
            }
        }
    }
    assert_ne!(random_run(0), random_run(1));
    assert_eq!(digest, FIRST_100_HISTORIES, "got {digest:#x}");
}

#[test]
fn generator_reaches_every_rule() {
    const HISTORIES: u64 = 10_000;
    let mut counts: BTreeMap<Case, u64> = Case::ALL.iter().map(|case| (*case, 0)).collect();
    for found in for_seeds(HISTORIES, |seed| cases(&random_run(seed))) {
        for case in found {
            *counts.entry(case).or_default() += 1;
        }
    }
    let mut table = String::new();
    for (case, count) in &counts {
        let share = *count as f64 * 100.0 / HISTORIES as f64;
        let _ = writeln!(table, "{share:6.2} %  {case:?}");
    }
    println!("{table}");
    let rare: Vec<_> = counts
        .iter()
        .filter(|(_, count)| **count * 100 < HISTORIES)
        .collect();
    assert!(
        rare.is_empty(),
        "in less than 1 % of the histories: {rare:?}"
    );
}

/// Mistakes and thieves can lead to the same situations. That must not hide that users stopped
/// doing something.
#[test]
fn users_do_everything_without_mistakes() {
    let runs = for_seeds(1000, |seed| {
        cases(&generate(seed, &PEACEFUL, &everything_received))
    });
    for action in [
        Case::CreateFile,
        Case::CreateFolder,
        Case::CreateLink,
        Case::Edit,
        Case::EqualContents,
        Case::EditOldCopy,
        Case::Rename,
        Case::MoveIntoFolder,
        Case::DeleteFile,
        Case::DeleteFolder,
        Case::NewFolderInDeleted,
        Case::Pin,
        Case::Unpin,
        Case::Ack,
    ] {
        let count = runs.iter().filter(|found| found.contains(&action)).count();
        assert!(count >= 10, "{action:?} in {count} of 1000 histories");
    }
}

/// Not the real rules. Entries of a removed device act only if a device that is left has named
/// them or a later one, and until then everybody has to vouch for them.
fn vouch_for_everything(inputs: &[Input], device: DeviceId) -> Seen {
    let removed: BTreeSet<DeviceId> = inputs
        .iter()
        .filter_map(|input| match input {
            Input::Cut(Cut::Device { device, .. }) => Some(*device),
            _ => None,
        })
        .collect();
    let mut seen = everything_received(inputs, device);
    let is_left = |entry: &&Entry| !removed.contains(&entry.at.device);
    let named: BTreeSet<LogHead> = inputs
        .iter()
        .filter_map(entry_of)
        .filter(is_left)
        .flat_map(deps_of)
        .copied()
        .collect();
    seen.vouch = seen
        .tips
        .extract_if(.., |tip| {
            removed.contains(&tip.entry.device) && !named.contains(tip)
        })
        .collect();
    seen
}

#[test]
fn honest_devices_vouch_until_nothing_is_left() {
    let runs = for_seeds(1000, |seed| {
        generate(seed, &Knobs::ALL, &vouch_for_everything)
    });
    let mut reached: BTreeMap<Vouching, u32> = BTreeMap::new();
    for (seed, run) in runs.iter().enumerate() {
        let inputs = run.story.numbered();
        assert!(inputs.len() < 200, "seed {seed}: vouching goes on forever");
        for device in left(run) {
            let held = held(&run.events_of(device));
            let held: Vec<Input> = held.iter().map(|step| inputs[step].clone()).collect();
            let seen = vouch_for_everything(&held, device);
            assert_eq!(seen.vouch, BTreeSet::new(), "seed {seed}, {device:?}");
        }
        for case in vouching(run) {
            *reached.entry(case).or_default() += 1;
        }
    }
    println!("{reached:?}");
    for case in Vouching::ALL {
        assert!(reached.get(&case) >= Some(&10), "{case:?} in {reached:?}");
    }
}

/// The devices that were not removed.
fn left(run: &Run) -> BTreeSet<DeviceId> {
    &run.devices() - &run.story.removed()
}

#[test]
fn devices_that_are_left_end_with_the_same() {
    for_seeds(1000, |seed| {
        let run = random_run(seed);
        assert!(run.stolen.is_subset(&run.story.removed()), "seed {seed}");
        let left = left(&run);
        assert!(!left.is_empty(), "seed {seed}");
        for device in left {
            let held: BTreeSet<StepNo> = held(&run.events_of(device)).into_iter().collect();
            let inputs = run.story.numbered();
            let held: Vec<Input> = held.iter().map(|step| inputs[step].clone()).collect();
            // What is lost is exactly what none of them has.
            assert_eq!(held, run.story.build(), "seed {seed}, {device:?}");
        }
    });
}

#[test]
fn everything_arrives_one_by_one() {
    let runs = for_seeds(1000, |seed| {
        let run = generate(seed, &PEACEFUL, &everything_received);
        (is_broken_off(&run), waits_for_a_named_entry(&run))
    });
    let broken_off = runs.iter().filter(|(broken_off, _)| *broken_off).count();
    let waiting = runs.iter().filter(|(_, waits)| *waits).count();
    println!("{broken_off} connections broken off, {waiting} long waits in 1000 histories");
    assert!(broken_off >= 100, "{broken_off}");
    assert!(waiting >= 100, "{waiting}");
}

/// Whether a device wrote something after it had got only a part of a log. Everybody else who
/// could have sent this part had the next entry too.
fn is_broken_off(run: &Run) -> bool {
    let inputs = run.story.numbered();
    let mut now: BTreeMap<DeviceId, BTreeSet<StepNo>> = BTreeMap::new();
    let mut parts: BTreeSet<DeviceId> = BTreeSet::new();
    let mut written = BTreeSet::new();
    for (at, (device, event)) in run.events.iter().enumerate() {
        let count = run.events[..=at]
            .iter()
            .filter(|(id, _)| id == device)
            .count();
        let has = held(&run.events_of(*device)[..count]).into_iter().collect();
        now.insert(*device, has);
        let Event::Got(step) = event else {
            continue;
        };
        if written.insert(*step) {
            if parts.contains(device) {
                return true;
            }
            continue;
        }
        parts.remove(device);
        let Some(entry) = entry_of(&inputs[step]) else {
            continue;
        };
        let next = written
            .iter()
            .find(|next| entry_of(&inputs[next]).is_some_and(|next| next.prev_hash == entry.hash));
        let could_send = |next: &StepNo| {
            let mut others = now.iter().filter(|(id, _)| *id != device);
            others.all(|(_, has)| !has.contains(step) || has.contains(next))
        };
        if next.is_some_and(|next| !now[device].contains(next) && could_send(next)) {
            parts.insert(*device);
        }
    }
    false
}

/// Whether an entry came at least 3 events before one that it names.
fn waits_for_a_named_entry(run: &Run) -> bool {
    let inputs = run.story.numbered();
    run.devices().into_iter().any(|device| {
        let steps = held(&run.events_of(device));
        let place = |hash| {
            let mut entries = steps.iter().map(|step| entry_of(&inputs[step]));
            entries.position(|entry| entry.is_some_and(|entry| entry.hash == hash))
        };
        steps.iter().enumerate().any(|(at, step)| {
            let deps = entry_of(&inputs[step]).map_or(&[][..], deps_of);
            deps.iter().any(|dep| place(dep.hash) >= Some(at + 3))
        })
    })
}

#[test]
fn honest_device_names_only_what_it_sees() {
    let knobs = Knobs {
        mistakes: false,
        ..Knobs::ALL
    };
    let named = for_seeds(1000, |seed| {
        let mut named = 0;
        for look in [everything_received, vouch_for_everything] {
            let run = generate(seed, &knobs, &look);
            let inputs = run.story.numbered();
            for (step, author, held) in authors(&run) {
                let Some(entry) = entry_of(&inputs[&step]) else {
                    continue;
                };
                if run.stolen.contains(&author) {
                    continue;
                }
                let held: Vec<Input> = held.iter().map(|step| inputs[step].clone()).collect();
                let seen = look(&held, author);
                for dep in deps_of(entry) {
                    let is_seen = seen.tips.contains(dep) || seen.vouch.contains(dep);
                    assert!(is_seen, "seed {seed}: {step:?} names {dep:?}");
                    named += 1;
                }
            }
        }
        named
    });
    assert!(named.iter().sum::<u32>() > 1000);
}

#[test]
fn what_is_turned_off_does_not_happen() {
    let quiet = Knobs {
        devices: 2,
        entries: 20,
        moves: false,
        forks: false,
        cuts: false,
        mistakes: false,
        // Does nothing without cuts.
        thief: true,
    };
    let all = [
        (
            Knobs {
                moves: false,
                ..Knobs::ALL
            },
            vec![Case::Rename, Case::MoveIntoFolder],
        ),
        (
            Knobs {
                forks: false,
                ..PEACEFUL
            },
            vec![Case::Fork, Case::RestoredWithFork],
        ),
        (
            Knobs {
                cuts: false,
                ..Knobs::ALL
            },
            vec![Case::Removal, Case::Closing, Case::Stolen],
        ),
        (
            Knobs {
                thief: false,
                ..Knobs::ALL
            },
            vec![Case::Stolen],
        ),
        (
            PEACEFUL,
            vec![
                Case::ForeignBase,
                Case::UnseenBase,
                Case::UnknownParent,
                Case::SecondCreate,
                Case::WrongHash,
                Case::WrongNumber,
                Case::Misplaced,
                Case::Unreadable,
            ],
        ),
        (
            quiet,
            vec![
                Case::Rename,
                Case::Fork,
                Case::Removal,
                Case::Closing,
                Case::Stolen,
            ],
        ),
    ];
    for (knobs, never) in all {
        let runs = for_seeds(300, |seed| generate(seed, &knobs, &everything_received));
        for (seed, run) in runs.iter().enumerate() {
            let found = cases(run);
            for case in &never {
                assert!(
                    !found.contains(case),
                    "{case:?} with {knobs:?}, seed {seed}"
                );
            }
            assert!(run.devices().len() <= knobs.devices.into(), "seed {seed}");
        }
    }
}

// Short examples

/// A mistake that somebody could make: a node was deleted and moved.
fn deletes_and_moves_one_node(run: &Run) -> bool {
    let ops = all_ops(run);
    let deleted = |node: &NodeId| {
        ops.iter()
            .any(|op| matches!(op, Op::Delete { node: other, .. } if other == node))
    };
    ops.iter()
        .any(|op| matches!(op, Op::Move { node, .. } if deleted(node)))
}

fn first_failure(fails: impl Fn(&Run) -> bool) -> Run {
    let mut runs = (0..1000).map(random_run);
    runs.find(|run| fails(run)).expect("no history fails")
}

#[test]
fn shrinking_keeps_the_failure() {
    let mut checked = 0;
    for run in (0..1000)
        .map(random_run)
        .filter(deletes_and_moves_one_node)
        .take(20)
    {
        let before = all_ops(&run).len();
        let short = shrink(run, deletes_and_moves_one_node);
        assert!(deletes_and_moves_one_node(&short), "{}", as_code(&short));
        assert!(all_ops(&short).len() <= 3, "{}", as_code(&short));
        checked += usize::from(before > 10);
    }
    assert!(checked > 10, "the histories were short from the start");
}

/// The failure depends on how the entries travelled, not only on what they say.
#[test]
fn shrinking_keeps_what_the_devices_did() {
    let fails = |run: &Run| cases(run).contains(&Case::DeletionBeforeContent);
    let short = shrink(first_failure(fails), fails);
    assert!(fails(&short), "{}", as_code(&short));
    assert!(all_ops(&short).len() <= 3, "{}", as_code(&short));
    // Nobody is left waiting for something that others have.
    for device in left(&short) {
        let held: BTreeSet<StepNo> = held(&short.events_of(device)).into_iter().collect();
        assert_eq!(held.len(), short.story.build().len(), "{}", as_code(&short));
    }
    // Shrinking again finds nothing.
    assert_eq!(shrink(short.clone(), fails), short);
}

/// Devices with different entries end in different states. A comparison would call this a failure
/// too, but it is not the one that was found.
#[test]
fn shrinking_does_not_make_devices_incomplete() {
    let is_complete = |run: &Run| {
        let count = run.story.build().len();
        let mut left = left(run).into_iter();
        left.all(|device| {
            let held: BTreeSet<StepNo> = held(&run.events_of(device)).into_iter().collect();
            held.len() == count
        })
    };
    let fails = |run: &Run| cases(run).contains(&Case::HandedOutLate) || !is_complete(run);
    let failing: Vec<Run> = (0..1000).map(random_run).filter(&fails).take(10).collect();
    assert_eq!(failing.len(), 10);
    for run in failing {
        let short = shrink(run, fails);
        assert!(is_complete(&short), "{}", as_code(&short));
        assert!(cases(&short).contains(&Case::HandedOutLate));
    }
}

/// A backup is found by the number of events before it. If one of these goes, the number has to
/// follow.
#[test]
fn shrinking_keeps_the_place_of_a_backup() {
    let id = HONEST[0];
    let mut story = Story::default();
    let other = story.write((id, 2), None, &[], vec![]);
    let first = story.write((id, 1), None, &[], vec![]);
    let gone = story.write((id, 1), Some(first), &[], vec![]);
    let second = story.write((id, 1), Some(first), &[], vec![]);
    story.lose(gone);
    let events = [
        Event::Got(other),
        Event::Got(first),
        Event::Got(gone),
        Event::Restored(2),
        Event::Got(second),
    ];
    let run = Run {
        story,
        events: events.map(|event| (id, event)).to_vec(),
        stolen: BTreeSet::new(),
    };
    let short = shrink(run, |run| {
        cases(run).contains(&Case::RestoredWithFork) && {
            let story = &run.story;
            story
                .numbered()
                .values()
                .filter_map(entry_of)
                .any(|entry| entry.at.seq == 2)
        }
    });
    let [first, gone, second] = [0, 1, 2].map(StepNo);
    let events = [
        Event::Got(first),
        Event::Got(gone),
        Event::Restored(1),
        Event::Got(second),
    ];
    assert_eq!(short.events_of(id), events, "{}", as_code(&short));
}

/// Whatever the failure depends on, only a few steps are left.
#[test]
fn every_case_gets_short() {
    for_seeds(Case::ALL.len() as u64, |i| {
        let case = Case::ALL[i as usize];
        let fails = |run: &Run| cases(run).contains(&case);
        let short = shrink(first_failure(fails), fails);
        assert!(fails(&short), "{case:?}: {}", as_code(&short));
        let steps = short.story.numbers().len();
        assert!(steps <= 6, "{case:?}: {}", as_code(&short));
    });
}

#[test]
#[should_panic(expected = "there is no failure to keep")]
fn shrinking_needs_a_failure() {
    shrink(random_run(0), |_| false);
}

/// A history with everything that can be in one, whether it makes sense or not.
fn everything() -> Run {
    let [a, b] = [DeviceId([1; 32]), DeviceId([2; 32])];
    let node = node_id(3, NodeKind::File);
    let hash = |first| {
        let mut hash = [0; 32];
        hash[0] = first;
        Hash32(hash)
    };
    let chunk = ChunkRef {
        id: hash(4),
        len: 5,
    };
    let mut story = Story::default();
    let a1 = story.write(
        (a, 1),
        None,
        &[],
        vec![
            Op::Create {
                node,
                parent: NodeId::ROOT,
                name: "a \"file\"".to_owned(),
            },
            Op::Put {
                node,
                base: vec![],
                manifest: Manifest::Inline(vec![chunk]),
                mtime: Mtime { secs: -6, nanos: 7 },
                exec: true,
            },
            Op::Pin {
                node,
                version: VersionId::SameEntry { op: 1 },
            },
            Op::Ack { group: hash(8) },
        ],
    );
    story.set_wall_time(a1, -9);
    let gone = story.write((a, 1), Some(a1), &[], vec![]);
    let b1 = story.write(
        (b, 10),
        None,
        &[a1],
        vec![
            Op::Put {
                node,
                base: vec![
                    version(a1, 1),
                    VersionId::OtherEntry {
                        hash: hash(11),
                        op: 12,
                    },
                ],
                manifest: Manifest::Segmented {
                    segments: vec![chunk],
                    size: 13,
                },
                mtime: Mtime { secs: 0, nanos: 0 },
                exec: false,
            },
            Op::Move {
                node,
                // Not made by `node_id`.
                parent: NodeId([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 2]),
                name: "b".to_owned(),
            },
            Op::Delete {
                node,
                base: vec![version(a1, 1)],
            },
            Op::Unpin {
                node,
                pins: vec![version(a1, 2)],
            },
            Op::PackAdded {
                storage_node: a,
                pack_id: hash(15),
                chunks: vec![chunk],
            },
            Op::PackRetired {
                storage_node: a,
                pack_id: hash(16),
            },
        ],
    );
    story.misnumber(b1, a1, 17);
    let b2 = story.unreadable((b, 10), Some(b1), Content::Damaged);
    story.set_number(b2, 18);
    let epoch = wire::EpochId {
        number: 19,
        hash: hash(20),
    };
    story.set_epoch(b2, epoch);
    story.lose(b2);
    let closing = story.cut_log((a, 1), Some(a1));
    story.cut_log((a, 2), None);
    let removal = story.cut_device(b, &[b1, b2]);
    Run {
        story: story.without(gone),
        events: vec![
            (a, Event::Got(a1)),
            (b, Event::Got(b1)),
            (b, Event::Restored(0)),
            (a, Event::Got(closing)),
            (a, Event::Got(removal)),
        ],
        stolen: BTreeSet::from([b]),
    }
}

#[test]
fn shrunk_history_is_printed_as_a_test() {
    let run = everything();
    let code = as_code(&run);
    // The file has the printed code, so the compiler checks it too.
    let printed = include_str!("printed/mod.rs");
    let printed = printed.split_once("pub ").expect("the function").1;
    // Only the layout may be different, which is the work of the formatter.
    let plain = |code: &str| {
        let code: String = code.split_whitespace().collect();
        code.replace(",]", "]")
            .replace(",}", "}")
            .replace(",)", ")")
    };
    assert_eq!(plain(&code), plain(printed), "{code}");
    assert_eq!(printed::history(), run);
}

// The two checks

/// The history of a scenario. Everybody who is left gets everything that has arrived.
fn run_of(scenario: &Scenario) -> Run {
    let inputs = scenario.story.numbered();
    let arrived: BTreeSet<StepNo> = inputs
        .iter()
        .filter(|(_, input)| scenario.inputs.contains(input))
        .map(|(step, _)| *step)
        .collect();
    let authors = inputs.values().filter_map(entry_of);
    let mut devices: BTreeSet<DeviceId> = authors.map(|entry| entry.at.device).collect();
    // Somebody who only watches.
    devices.insert(DeviceId([0xff; 32]));
    let devices = &devices - &scenario.story.removed();
    let events = arrived
        .iter()
        .flat_map(|step| devices.iter().map(|id| (*id, Event::Got(*step))));
    Run {
        events: events.collect(),
        story: scenario.story.clone(),
        stolen: BTreeSet::new(),
    }
}

fn scenario(name: &str) -> Scenario {
    let mut all = scenarios::all().into_iter();
    all.find(|scenario| scenario.name == name)
        .expect("the scenario")
}

const NODE: NodeId = node_id(1, NodeKind::File);
const FOLDER: NodeId = node_id(2, NodeKind::Dir);

fn put(content: u8, base: &[VersionId]) -> Op {
    Op::Put {
        node: NODE,
        base: base.to_vec(),
        manifest: Manifest::Inline(vec![ChunkRef {
            id: Hash32([content; 32]),
            len: 1,
        }]),
        mtime: Mtime { secs: 0, nanos: 0 },
        exec: false,
    }
}

/// The operation of an entry of a history.
fn id(story: &Story, step: usize, op: u16) -> OpId {
    OpId {
        entry: head(story, step).hash,
        op,
    }
}

fn head(story: &Story, step: usize) -> LogHead {
    entry_of(&story.numbered()[&StepNo(step)])
        .expect("an entry")
        .head()
}

fn without_version(end: &Snapshot, id: OpId) -> Snapshot {
    let mut end = end.clone();
    for node in end.nodes.values_mut() {
        node.versions.retain(|version| version.id != id);
    }
    assert!(!end.nodes.is_empty());
    end
}

#[test]
fn oracle_accepts_every_right_state() {
    for scenario in scenarios::all() {
        let run = run_of(&scenario);
        assert_eq!(
            lost_versions(&run, &scenario.expected),
            [],
            "{}",
            scenario.name
        );
        assert_eq!(imposed(&run, &scenario.expected), [], "{}", scenario.name);
    }
}

/// Every version that acts in the end of some scenario is missed as soon as it is gone.
#[test]
fn oracle_misses_every_version_that_acts() {
    let mut checked = 0;
    for scenario in scenarios::all() {
        let run = run_of(&scenario);
        let versions = scenario
            .expected
            .nodes
            .values()
            .flat_map(|node| &node.versions);
        for version in versions {
            let end = without_version(&scenario.expected, version.id);
            let lost = lost_versions(&run, &end);
            assert_eq!(lost, [version.id], "{}", scenario.name);
            checked += 1;
        }
    }
    assert!(checked > 80, "{checked}");
}

/// The messages about entries that do not act. Without any of them, a change can be lost in
/// silence.
#[test]
fn oracle_misses_every_message() {
    let mut checked = 0;
    for scenario in scenarios::all() {
        let run = run_of(&scenario);
        let is_missed = |end: &Snapshot| !lost_versions(&run, end).is_empty();
        for notice in &scenario.expected.notices {
            if let Notice::Recoverable(last) = notice {
                let mut end = scenario.expected.clone();
                end.notices.remove(notice);
                // A stop of the same branch would be enough.
                if let Some(log) = end.logs.get_mut(&last.entry.log()) {
                    log.stops.clear();
                }
                assert!(is_missed(&end), "{}: {notice:?}", scenario.name);
                checked += 1;
            }
        }
    }
    assert!(checked > 10, "{checked}");
}

#[test]
fn oracle_finds_a_lost_version() {
    // Two devices edit one version. Nobody names the result of the other.
    let conflict = scenario("concurrent_edits_conflict");
    let v2 = id(&conflict.story, 1, 0);
    let end = without_version(&conflict.expected, v2);
    assert_eq!(lost_versions(&run_of(&conflict), &end), [v2]);

    // C:2 waits for a missing entry, so it cannot close v1.
    let mut story = Story::default();
    let [a, b, c] = [1, 2, 3].map(|id| (DeviceId([id; 32]), 1));
    let a1 = story.write(a, None, &[], vec![put(1, &[])]);
    let b1 = story.write(b, None, &[], vec![]);
    let c1 = story.write(c, None, &[a1, b1], vec![put(2, &[version(a1, 0)])]);
    story.lose(b1);
    let run = Run {
        events: vec![
            (a.0, Event::Got(a1)),
            (c.0, Event::Got(c1)),
            (a.0, Event::Got(c1)),
        ],
        story: story.clone(),
        stolen: BTreeSet::new(),
    };
    let mut end = Snapshot::default();
    end.logs.insert(a, log(&[head(&story, a1.0)]));
    let v1 = id(&story, a1.0, 0);
    // Nothing tells that C:1 waits either.
    assert_eq!(
        sorted(lost_versions(&run, &end)),
        sorted(vec![v1, id(&story, c1.0, 0)])
    );
    let stop = model::snapshot::Stop::Dependencies(BTreeSet::from([head(&story, b1.0)]));
    let mut waiting = log(&[]);
    waiting.stops.insert(head(&story, c1.0), stop);
    end.logs.insert(c, waiting);
    assert_eq!(lost_versions(&run, &end), [v1]);
    // Once C:1 acts, it has closed v1. Then only its own version has to be there.
    end.logs.insert(c, log(&[head(&story, c1.0)]));
    assert_eq!(lost_versions(&run, &end), [id(&story, c1.0, 0)]);

    // The entries after a broken one do not act, and nobody is told.
    let broken = scenario("broken_entry_stops_only_its_log");
    let mut end = broken.expected.clone();
    for log in end.logs.values_mut() {
        log.stops.clear();
    }
    assert!(!lost_versions(&run_of(&broken), &end).is_empty());
}

fn sorted(mut ids: Vec<OpId>) -> Vec<OpId> {
    ids.sort_unstable();
    ids
}

fn log(tips: &[LogHead]) -> LogView {
    LogView {
        tips: tips.iter().map(|tip| (*tip, 1)).collect(),
        stops: BTreeMap::new(),
        end: LogEnd::Open,
        missing_ends: BTreeSet::new(),
    }
}

/// What a removed device has written, in a history that A knows, and what is lost of it if the
/// user gets these messages. The device had nothing that acts.
fn lost_of_removed(story: &Story, messages: &[StepNo]) -> Vec<OpId> {
    let mut story = story.clone();
    story.cut_device(X.0, &[]);
    let run = known_to(HONEST[0], &story);
    let mut end = Snapshot::default();
    let inputs = story.numbered();
    for entry in inputs.values().filter_map(entry_of) {
        if entry.at.device != X.0 {
            // Every device has only one entry here.
            end.logs.insert(entry.at.log(), log(&[entry.head()]));
            for (op, change) in (0..).zip(ops_of(entry)) {
                if matches!(change, Op::Put { .. }) {
                    open(&mut end, entry.hash, op);
                }
            }
        }
    }
    let messages = messages.iter().map(|step| head(&story, step.0));
    end.notices.extend(messages.map(Notice::Recoverable));
    sorted(lost_versions(&run, &end))
}

/// The history if one device got everything, in the order in which it was written.
fn known_to(device: DeviceId, story: &Story) -> Run {
    let steps = story.numbers().into_iter();
    Run {
        events: steps.map(|step| (device, Event::Got(step))).collect(),
        story: story.clone(),
        stolen: BTreeSet::new(),
    }
}

/// Adds a version of [`NODE`] or [`FOLDER`] to a state.
fn open(end: &mut Snapshot, entry: Hash32, op: u16) {
    let id = OpId { entry, op };
    let order = Order {
        time: 1,
        at: EntryRef {
            device: X.0,
            incarnation: 1,
            seq: 1,
        },
        entry,
        op,
    };
    let version = VersionView {
        id,
        order,
        file: None,
    };
    let node = end.nodes.entry(NODE).or_insert_with(|| NodeView {
        id: NODE,
        kind: None,
        created: None,
        place: None,
        versions: vec![],
        shown: true,
    });
    node.versions.push(version);
}

fn delete(version: VersionId) -> Op {
    Op::Delete {
        node: NODE,
        base: vec![version],
    }
}

/// A branch that does not act has replaced some of its versions itself. Only the others have to
/// come back.
#[test]
fn oracle_ignores_what_a_dead_branch_replaced_itself() {
    let a = (HONEST[0], 1);
    // X:1 writes v1, X:2 does `last`, and A:1 names `named` in a version of its own.
    let lost = |last: fn(VersionId) -> Op, named: &[usize]| {
        let mut story = Story::default();
        let x1 = story.write(X, None, &[], vec![put(1, &[])]);
        let x2 = story.write(X, Some(x1), &[], vec![last(version(x1, 0))]);
        let named: Vec<VersionId> = named.iter().map(|x| version(StepNo(*x), 0)).collect();
        story.write(a, None, &[], vec![put(3, &named)]);
        // One message is enough for all versions.
        assert_eq!(lost_of_removed(&story, &[x2]), []);
        let lost = lost_of_removed(&story, &[]);
        lost.iter()
            .map(|lost| if *lost == id(&story, 0, 0) { 1 } else { 2 })
            .collect::<BTreeSet<_>>()
    };
    let none = BTreeSet::new();
    assert_eq!(lost(|v1| put(2, &[v1]), &[1]), none);
    assert_eq!(lost(|v1| put(2, &[v1]), &[0]), BTreeSet::from([2]));
    // The same contents do not help if the version is not named.
    assert_eq!(lost(|v1| put(3, &[v1]), &[]), BTreeSet::from([2]));
    // Both are the last ones.
    assert_eq!(lost(|_| put(2, &[]), &[1]), BTreeSet::from([1]));
    assert_eq!(lost(|_| put(2, &[]), &[0, 1]), none);
    // The author has deleted the file in the end, so there is nothing to bring back.
    assert_eq!(lost(delete, &[]), none);
}

/// Every branch is a chain of its own. What one of them replaces is still there in the other.
#[test]
fn oracle_looks_at_every_branch_to_its_end() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![put(1, &[])]);
    let x2a = story.write(X, Some(x1), &[], vec![put(2, &[version(x1, 0)])]);
    let ack = Op::Ack {
        group: Hash32([1; 32]),
    };
    let x2b = story.write(X, Some(x1), &[], vec![ack]);
    let named = [version(x2a, 0)];
    story.write((HONEST[0], 1), None, &[], vec![put(3, &named)]);
    assert_eq!(lost_of_removed(&story, &[]), [id(&story, x1.0, 0)]);
    assert_eq!(lost_of_removed(&story, &[x2b]), []);
}

/// The first two are deleted in the end by their own author. The third one is not.
#[test]
fn oracle_knows_what_a_dead_branch_deleted() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![put(1, &[])]);
    let x2 = story.write(X, Some(x1), &[], vec![put(2, &[version(x1, 0)])]);
    let x3 = story.write(X, Some(x2), &[], vec![delete(version(x2, 0))]);
    assert_eq!(lost_of_removed(&story, &[]), []);
    let x4 = story.write(X, Some(x3), &[], vec![put(4, &[])]);
    assert_eq!(lost_of_removed(&story, &[]), [id(&story, x4.0, 0)]);
    assert_eq!(lost_of_removed(&story, &[x4]), []);
}

/// An entry behind a missing one begins another chain. It cannot speak for the first one.
#[test]
fn oracle_knows_that_a_missing_entry_splits_a_branch() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![put(1, &[])]);
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let x3 = story.write(X, Some(x2), &[], vec![put(3, &[version(x1, 0)])]);
    let [v1, v3] = [x1, x3].map(|step| id(&story, step.0, 0));
    assert_eq!(lost_of_removed(&story, &[]), [v3]);
    story.lose(x2);
    let run = |story: &Story| {
        let mut run = known_to(HONEST[0], story);
        run.events.retain(|(_, event)| *event != Event::Got(x2));
        run
    };
    story.cut_device(X.0, &[]);
    let mut end = Snapshot::default();
    let lost = |end: &Snapshot| sorted(lost_versions(&run(&story), end));
    assert_eq!(lost(&end), sorted(vec![v1, v3]));
    end.notices.insert(Notice::Recoverable(head(&story, x3.0)));
    assert_eq!(lost(&end), [v1]);
    end.notices.insert(Notice::Recoverable(head(&story, x1.0)));
    assert_eq!(lost(&end), []);
}

fn create_folder() -> Op {
    Op::Create {
        node: FOLDER,
        parent: NodeId::ROOT,
        name: "docs".to_owned(),
    }
}

#[test]
fn oracle_finds_a_lost_folder() {
    let a = (HONEST[0], 1);
    // The entry does not act, and no message says so.
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![create_folder()]);
    let folder = id(&story, x1.0, 0);
    assert_eq!(lost_of_removed(&story, &[]), [folder]);
    assert_eq!(lost_of_removed(&story, &[x1]), []);
    // The author deletes it again. There are no contents that could be replaced, so the message
    // stays.
    let deletion = Op::Delete {
        node: FOLDER,
        base: vec![version(x1, 0)],
    };
    let mut deleted = story.clone();
    let x2 = deleted.write(X, Some(x1), &[], vec![deletion]);
    assert_eq!(lost_of_removed(&deleted, &[]), [folder]);
    assert_eq!(lost_of_removed(&deleted, &[x2]), []);
    // With contents in the chain, only these count.
    let x2 = story.write(X, Some(x1), &[], vec![put(1, &[])]);
    assert_eq!(
        lost_of_removed(&story, &[]),
        sorted(vec![folder, id(&story, x2.0, 0)])
    );
    story.write(a, None, &[], vec![put(2, &[version(x2, 0)])]);
    assert_eq!(lost_of_removed(&story, &[]), []);

    // The entry acts, but the folder is not in the state, or it has no version there.
    let mut story = Story::default();
    let a1 = story.write(a, None, &[], vec![create_folder()]);
    let folder = id(&story, a1.0, 0);
    let run = known_to(a.0, &story);
    let mut end = Snapshot::default();
    end.logs.insert(a, log(&[head(&story, a1.0)]));
    assert_eq!(lost_versions(&run, &end), [folder]);
    for kind in [None, Some(NodeKind::File), Some(NodeKind::Dir)] {
        open(&mut end, folder.entry, folder.op);
        let mut node = end.nodes.remove(&NODE).expect("just added");
        (node.id, node.kind) = (FOLDER, kind);
        end.nodes.insert(FOLDER, node);
        assert_eq!(lost_versions(&run, &end), []);
        end.nodes
            .get_mut(&FOLDER)
            .expect("the folder")
            .versions
            .clear();
        assert_eq!(lost_versions(&run, &end), [folder], "{kind:?}");
    }
}

/// A deletion of a removed device has not closed anything if no removal covers it.
#[test]
fn oracle_knows_that_a_deletion_is_unconfirmed() {
    let waiting = scenario("deletion_past_a_removal_waits_for_the_owner");
    let run = run_of(&waiting);
    // g is gone, although the message says that the deletion waits.
    let w1 = id(&waiting.story, 0, 3);
    let gone = without_version(&waiting.expected, w1);
    assert_eq!(lost_versions(&run, &gone), [w1]);
    // It is not better if nobody is told. Otherwise a thief could delete in silence.
    let mut silent = gone;
    silent.notices.clear();
    assert_eq!(lost_versions(&run, &silent), [w1]);

    // The entry X:2 deletes v1, and it acts. These removals of X name these entries.
    let a = (HONEST[0], 1);
    let is_lost = |removals: &[&[usize]], missing: &[usize]| {
        let mut story = Story::default();
        let a1 = story.write(a, None, &[], vec![put(1, &[])]);
        let x1 = story.write(X, None, &[a1], vec![]);
        let x2 = story.write(X, Some(x1), &[], vec![delete(version(a1, 0))]);
        let x3 = story.write(X, Some(x2), &[], vec![]);
        for ends in removals {
            let ends: Vec<StepNo> = ends.iter().map(|end| StepNo(*end)).collect();
            story.cut_device(X.0, &ends);
        }
        let mut run = known_to(a.0, &story);
        for step in missing {
            run.events
                .retain(|(_, event)| *event != Event::Got(StepNo(*step)));
        }
        let mut end = Snapshot::default();
        end.logs.insert(a, log(&[head(&story, a1.0)]));
        let last = if missing.contains(&x3.0) { x2 } else { x3 };
        end.logs.insert(X, log(&[head(&story, last.0)]));
        lost_versions(&run, &end) == [id(&story, a1.0, 0)]
    };
    let [x1, x2, x3] = [1, 2, 3];
    assert!(!is_lost(&[], &[]));
    assert!(!is_lost(&[&[x2]], &[]));
    assert!(is_lost(&[&[x1]], &[]));
    assert!(is_lost(&[&[]], &[]));
    // One removal is enough.
    assert!(!is_lost(&[&[], &[x3]], &[]));
    // The number is enough only as long as no removal is here.
    assert!(!is_lost(&[&[x3]], &[x3]));
    assert!(is_lost(&[&[x3], &[x1]], &[x3]));
    assert!(is_lost(&[&[x3], &[]], &[x3]));
}

#[test]
fn oracle_accepts_a_seen_replacement() {
    let seen = scenario("seen_version_is_replaced");
    assert_eq!(lost_versions(&run_of(&seen), &seen.expected), []);
    // v1 is gone in this state, and only because B:1 acts.
    let v1 = id(&seen.story, 0, 1);
    let mut end = seen.expected.clone();
    end.logs.remove(&(head(&seen.story, 1).entry.log()));
    assert!(lost_versions(&run_of(&seen), &end).contains(&v1));
}

/// A stolen device X writes X:2 and keeps it back. A removes it at X:1.
struct Theft {
    story: Story,
    x1: StepNo,
    x2: StepNo,
    removal: StepNo,
    /// Another stolen device names X:2.
    y1: StepNo,
    removal_of_y: StepNo,
}

const HONEST: [DeviceId; 2] = [DeviceId([1; 32]), DeviceId([2; 32])];
const X: LogId = (DeviceId([8; 32]), 1);
const Y: LogId = (DeviceId([9; 32]), 1);

impl Theft {
    fn new() -> Self {
        let mut story = Story::default();
        let x1 = story.write(X, None, &[], vec![]);
        let x2 = story.write(X, Some(x1), &[], vec![]);
        let removal = story.cut_device(X.0, &[x1]);
        let y1 = story.write(Y, None, &[x2], vec![]);
        let removal_of_y = story.cut_device(Y.0, &[y1]);
        Self {
            story,
            x1,
            x2,
            removal,
            y1,
            removal_of_y,
        }
    }

    /// What `imposed` says if X:2 acts in the end, and Y:1 too.
    fn imposed(&self, events: &[(DeviceId, StepNo)]) -> Vec<LogHead> {
        let run = Run {
            story: self.story.clone(),
            events: events
                .iter()
                .map(|(id, step)| (*id, Event::Got(*step)))
                .collect(),
            stolen: BTreeSet::from([X.0, Y.0]),
        };
        let mut end = Snapshot::default();
        end.logs.insert(X, log(&[head(&self.story, self.x2.0)]));
        end.logs.insert(Y, log(&[head(&self.story, self.y1.0)]));
        imposed(&run, &end)
    }
}

#[test]
fn oracle_finds_an_imposed_entry() {
    let theft = Theft::new();
    let Theft {
        x1,
        x2,
        removal,
        y1,
        removal_of_y,
        ..
    } = theft;
    let [a, b] = HONEST;
    let hidden = [head(&theft.story, x2.0)];

    // Both honest devices know about the removal when X:2 comes.
    let before = [(a, x1), (a, removal), (b, removal), (b, x1)];
    let late = [&before[..], &[(a, x2), (b, x2)]].concat();
    assert_eq!(theft.imposed(&late), hidden);
    // A thief has had it all the time, but that is no reason.
    assert_eq!(
        theft.imposed(&[&[(X.0, x1), (X.0, x2)], &late[..]].concat()),
        hidden
    );

    // B had it before it knew.
    let early = [
        (a, x1),
        (a, removal),
        (b, x1),
        (b, x2),
        (b, removal),
        (a, x2),
    ];
    assert_eq!(theft.imposed(&early), []);
    // Without the entry before it, it could not act.
    let alone = [
        (b, x2),
        (b, removal),
        (b, x1),
        (a, removal),
        (a, x1),
        (a, x2),
    ];
    assert_eq!(theft.imposed(&alone), hidden);

    // Y is still a member when its entry comes, and it vouches for X:2.
    let vouched = [&late[..], &[(a, y1), (a, removal_of_y)]].concat();
    assert_eq!(theft.imposed(&vouched), []);
    let too_late = [&late[..], &[(a, removal_of_y), (a, y1)]].concat();
    assert_eq!(theft.imposed(&too_late), hidden);
}

#[test]
fn entries_inside_all_removals_are_not_imposed() {
    let theft = Theft::new();
    let run = Run {
        events: vec![
            (HONEST[0], Event::Got(theft.removal)),
            (HONEST[0], Event::Got(theft.x1)),
        ],
        story: theft.story.clone(),
        stolen: BTreeSet::from([X.0]),
    };
    let mut end = Snapshot::default();
    end.logs.insert(X, log(&[head(&theft.story, theft.x1.0)]));
    assert_eq!(imposed(&run, &end), []);
    // An entry that does not act is nobody's problem.
    assert_eq!(imposed(&run, &Snapshot::default()), []);
}

/// An entry of Y names X:2 when X is already removed. What Y has written before decides if it can
/// vouch.
#[test]
fn oracle_knows_who_can_vouch() {
    let imposed = |change: fn(&mut Story, StepNo) -> bool| {
        let mut story = Story::default();
        let x1 = story.write(X, None, &[], vec![]);
        let removal = story.cut_device(X.0, &[x1]);
        let x2 = story.write(X, Some(x1), &[], vec![]);
        let mut y1 = story.write(Y, None, &[], vec![]);
        if change(&mut story, y1) {
            y1 = story.unreadable(Y, None, Content::Damaged);
        }
        let y2 = story.write(Y, Some(y1), &[x2], vec![]);
        let removal_of_y = story.cut_device(Y.0, &[y2]);
        let mut run = known_to(HONEST[0], &story);
        run.events
            .sort_by_key(|(_, event)| *event == Event::Got(y1));
        if story.build().len() < story.numbers().len() {
            run.events.retain(|(_, event)| *event != Event::Got(y1));
        } else {
            // Y:1 comes in time, only the removal of Y is later.
            let late = |event: &Event| [Event::Got(y2), Event::Got(removal_of_y)].contains(event);
            run.events.sort_by_key(|(_, event)| late(event));
        }
        run.stolen = BTreeSet::from([X.0, Y.0]);
        assert_eq!(run.events[1].1, Event::Got(removal));
        let mut end = Snapshot::default();
        end.logs.insert(X, log(&[head(&story, x2.0)]));
        let imposed = imposed(&run, &end);
        assert!(imposed.is_empty() || imposed == [head(&story, x2.0)]);
        !imposed.is_empty()
    };
    assert!(!imposed(|_, _| false), "Y:2 is accepted and can be read");
    assert!(
        imposed(|story, y1| {
            story.lose(y1);
            false
        }),
        "Y:1 is missing"
    );
    assert!(imposed(|_, _| true), "Y:1 cannot be read");
    assert!(
        imposed(|story, y1| {
            story.set_number(y1, 7);
            false
        }),
        "Y:1 is refused"
    );
}

/// A removal that names an entry which none of the devices that are left has covers nothing.
#[test]
fn oracle_knows_that_a_missing_end_covers_nothing() {
    let a = HONEST[0];
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let removal = story.cut_device(X.0, &[x2]);
    let mut end = Snapshot::default();
    end.logs.insert(X, log(&[head(&story, x1.0)]));
    let imposed = |steps: &[StepNo]| {
        let run = Run {
            // The thief has always had it.
            events: [(X.0, x1), (X.0, x2)]
                .into_iter()
                .chain(steps.iter().map(|step| (a, *step)))
                .map(|(device, step)| (device, Event::Got(step)))
                .collect(),
            story: story.clone(),
            stolen: BTreeSet::from([X.0]),
        };
        imposed(&run, &end)
    };
    assert_eq!(imposed(&[removal, x1]), [head(&story, x1.0)]);
    assert_eq!(imposed(&[removal, x1, x2]), []);
}
