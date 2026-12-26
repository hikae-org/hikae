//! Checks the random histories, the way failing ones are made short, and the two checks that
//! judge a state by the history alone.

mod printed;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use hikae_sim::cases::{Case, Vouching, cases, vouching};
use hikae_sim::deliver::{everything_received, held, readable, received, remembered, sees};
use hikae_sim::generate::{Event, Knobs, Look, Run, Seen, generate};
use hikae_sim::oracle::{imposed, lost_versions};
use hikae_sim::random::Random;
use hikae_sim::scenarios::{self, Scenario};
use hikae_sim::shrink::{as_code, shrink};
use hikae_sim::story::{StepNo, Story, node_id, restate, restate_against, settle, version};
use model::input::{Content, Cut, Entry, Input, LogId};
use model::snapshot::{
    LogEnd, LogView, NodeView, Notice, OpId, Order, Snapshot, Stop, VersionView,
};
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

/// The entries by hash. If one came in several forms, the one that says the most counts.
fn by_hash(inputs: &[Input]) -> BTreeMap<Hash32, &Entry> {
    let says = |entry: &Entry| match entry.content {
        Content::Locked => 0,
        Content::NewerFormat => 1,
        Content::Damaged => 2,
        Content::Opened(_) => 3,
    };
    let mut entries: BTreeMap<Hash32, &Entry> = BTreeMap::new();
    for entry in inputs.iter().filter_map(entry_of) {
        let known = entries.entry(entry.hash).or_insert(entry);
        if says(known) < says(entry) {
            *known = entry;
        }
    }
    entries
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

/// Each step with its author and the earlier events of the author.
fn authors(run: &Run) -> Vec<(StepNo, DeviceId, Vec<Event>)> {
    let mut written = BTreeSet::new();
    let mut counts: BTreeMap<DeviceId, usize> = BTreeMap::new();
    let mut found = Vec::new();
    for (device, event) in &run.events {
        let count = counts.entry(*device).or_default();
        if let Event::Got(step) = event
            && written.insert(*step)
        {
            found.push((*step, *device, run.events_of(*device)[..*count].to_vec()));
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
const FIRST_100_HISTORIES: u64 = 0x52a5_d8cb_5c93_5b2e;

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
    let counts = count_cases(10_000, 1.5, &random_run);
    // By chance, it would be about 6 %.
    let ends_last = counts[&Case::EndArrivesLast];
    assert!(ends_last >= 1000, "{ends_last}");
}

/// Prints how many histories have each case. None may be in less than `least` percent of them.
fn count_cases(
    histories: u64,
    least: f64,
    generate: &(dyn Fn(u64) -> Run + Sync),
) -> BTreeMap<Case, u64> {
    let mut counts: BTreeMap<Case, u64> = Case::ALL.iter().map(|case| (*case, 0)).collect();
    for found in for_seeds(histories, |seed| cases(&generate(seed))) {
        for case in found {
            *counts.entry(case).or_default() += 1;
        }
    }
    let mut table = String::new();
    let share = |count: u64| count as f64 * 100.0 / histories as f64;
    for (case, count) in &counts {
        let share = share(*count);
        let _ = writeln!(table, "{share:6.2} %  {case:?}");
    }
    println!("{table}");
    let rare = counts.iter().filter(|(_, count)| share(**count) < least);
    let rare: Vec<_> = rare.collect();
    assert!(
        rare.is_empty(),
        "in less than {least} % of the histories: {rare:?}"
    );
    counts
}

/// The user only answers a question that is there. The same operations can also be there because a
/// lost entry is written again, or because of an ordinary change.
#[test]
fn answers_are_only_counted_after_a_question() {
    let a = (HONEST[0], 1);
    // X:1 unpins, and the removal covers it or not. A names it, and keeps the pin or not.
    let found = |is_covered: bool, is_seen: bool, keeps: bool| {
        let mut story = Story::default();
        let file = vec![
            put(1, &[]),
            Op::Pin {
                node: NODE,
                version: VersionId::SameEntry { op: 0 },
            },
        ];
        let a1 = story.write(a, None, &[], file);
        let unpin = Op::Unpin {
            node: NODE,
            pins: vec![version(a1, 1)],
        };
        let x1 = story.write(X, None, &[a1], vec![unpin.clone()]);
        story.cut_device(X.0, &[x1][..usize::from(is_covered)]);
        let pin = Op::Pin {
            node: NODE,
            version: version(a1, 0),
        };
        let mut ops = if keeps { vec![pin] } else { vec![] };
        ops.push(unpin);
        story.write(a, Some(a1), &[x1][..usize::from(is_seen)], ops);
        let mut found = cases(&known_to(a.0, &story));
        found.retain(|case| matches!(case, Case::KeptPin | Case::UnpinConfirmed));
        found.into_iter().collect::<Vec<_>>()
    };
    assert_eq!(found(false, true, true), [Case::KeptPin]);
    assert_eq!(found(false, true, false), [Case::UnpinConfirmed]);
    for keeps in [true, false] {
        assert_eq!(found(true, true, keeps), [], "it has an effect");
        assert_eq!(found(false, false, keeps), [], "it does not act");
    }
}

/// Each `Settle` names one entry, so several of them alone mean nothing.
#[test]
fn settled_in_parts_means_that_something_is_left_out() {
    let is_found = |settled: &[usize]| {
        let mut story = Story::default();
        let mut last = None;
        let lost = [(); 4].map(|()| {
            let step = story.write(X, last, &[], vec![rename()]);
            last = Some(step);
            step
        });
        story.cut_device(X.0, &[]);
        let ops = settled.iter().map(|no| settle(lost[*no]));
        story.write((HONEST[0], 1), None, &[], ops.collect());
        cases(&known_to(HONEST[0], &story)).contains(&Case::SettledInParts)
    };
    for together in [&[0][..], &[3], &[3, 2], &[1, 0], &[3, 2, 1, 0]] {
        assert!(!is_found(together), "{together:?}");
    }
    for in_parts in [&[2, 0][..], &[3, 0], &[3, 1, 0], &[3, 2, 0]] {
        assert!(is_found(in_parts), "{in_parts:?}");
    }
}

/// It has to matter that the thief vouches.
#[test]
fn vouching_of_a_thief_is_only_counted_if_it_helps() {
    let is_found = |is_covered: bool, helper: Option<LogId>, first: Content| {
        let mut story = Story::default();
        let x1 = match first {
            Content::Opened(_) => story.write(X, None, &[], vec![]),
            content => story.unreadable(X, None, content),
        };
        let x2 = story.write(X, Some(x1), &[], vec![rename()]);
        story.cut_device(X.0, &[x2][..usize::from(is_covered)]);
        if let Some(helper) = helper {
            story.write(helper, None, &[x2], vec![]);
        }
        story.write(Y, None, &[x2], vec![]);
        let mut run = known_to(HONEST[0], &story);
        run.stolen = BTreeSet::from([X.0, Y.0]);
        cases(&run).contains(&Case::VouchedByThief)
    };
    let readable = || {
        let mut story = Story::default();
        story.write(X, None, &[], vec![]);
        let inputs = story.build();
        entry_of(&inputs[0]).expect("an entry").content.clone()
    };
    assert!(is_found(false, None, readable()));
    assert!(!is_found(true, None, readable()));
    assert!(!is_found(false, Some((HONEST[1], 1)), readable()));
    assert!(!is_found(false, None, Content::Locked));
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
fn vouch_for_everything(applied: &BTreeSet<LogHead>, inputs: &[Input], device: DeviceId) -> Seen {
    let removed: BTreeSet<DeviceId> = inputs
        .iter()
        .filter_map(|input| match input {
            Input::Cut(Cut::Device { device, .. }) => Some(*device),
            _ => None,
        })
        .collect();
    let mut seen = everything_received(applied, inputs, device);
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
            let seen = sees(
                &vouch_for_everything,
                &inputs,
                &run.events_of(device),
                device,
            );
            assert_eq!(seen.vouch, BTreeSet::new(), "seed {seed}, {device:?}");
        }
        for case in vouching(run, &vouch_for_everything) {
            *reached.entry(case).or_default() += 1;
        }
        // With these rules, everything that is whole acts.
        assert_eq!(run.wanted, BTreeMap::new(), "seed {seed}");
        // An honest device can also name an entry of a removed device because it still acts.
        let found = vouching(run, &everything_received);
        assert_eq!(found, BTreeSet::new(), "seed {seed}");
    }
    println!("{reached:?}");
    for case in Vouching::ALL {
        let least = match case {
            Vouching::Restored => continue,
            // A backup is restored so soon about 12 times by chance.
            Vouching::LostInCrash => 40,
            _ => 10,
        };
        assert!(
            reached.get(&case) >= Some(&least),
            "{case:?} in {reached:?}"
        );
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
            let held = readable(&run.events_of(device));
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

/// The key of an entry can come later. Until then, the entry is there and does not act.
#[test]
fn entry_is_read_once_its_key_comes() {
    let id = HONEST[0];
    let mut story = Story::default();
    let a1 = story.write((id, 1), None, &[], vec![]);
    let a2 = story.write((id, 1), Some(a1), &[], vec![]);
    let inputs = story.numbered();
    let contents = |events: &[Event]| {
        let received = received(&inputs, events);
        let entries: Vec<&Entry> = received.iter().filter_map(entry_of).collect();
        let tips = everything_received(&BTreeSet::new(), &received, id).tips;
        let tips: Vec<u64> = tips.iter().map(|tip| tip.entry.seq).collect();
        let locked = entries.iter().map(|entry| entry.content == Content::Locked);
        (locked.collect::<Vec<_>>(), tips)
    };
    let mut events = vec![Event::Locked(a1), Event::Got(a2)];
    assert_eq!(contents(&events), (vec![true, false], vec![]));
    assert_eq!(held(&events), [a1, a2]);
    assert_eq!(readable(&events), BTreeSet::from([a2]));
    events.push(Event::Got(a1));
    assert_eq!(contents(&events), (vec![true, false, false], vec![2]));
    assert_eq!(held(&events), [a1, a2]);
    assert_eq!(readable(&events), BTreeSet::from([a1, a2]));
    // The rules get worse copies too, but the best one counts.
    events.push(Event::Locked(a1));
    assert_eq!(contents(&events).1, [2]);
    events.extend([Event::Locked(a1), Event::Damaged(a1), Event::Got(a1)]);
    assert_eq!(
        contents(&events),
        (vec![true, false, false, false], vec![2])
    );
    assert_eq!(held(&events), [a1, a2]);
    // A backup from before that has no key.
    events.push(Event::Restored(2));
    assert_eq!(contents(&events), (vec![true, false], vec![]));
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

const HONEST_AUTHORS: Knobs = Knobs {
    mistakes: false,
    ..Knobs::ALL
};

#[test]
fn honest_device_names_only_what_it_sees() {
    let named = for_seeds(1000, |seed| {
        let (mut named, mut closed) = (0, 0);
        for look in [everything_received, vouch_for_everything] {
            let run = generate(seed, &HONEST_AUTHORS, &look);
            let inputs = run.story.numbered();
            for (step, author, before) in authors(&run) {
                let Some(entry) = entry_of(&inputs[&step]) else {
                    continue;
                };
                if run.stolen.contains(&author) {
                    continue;
                }
                let seen = sees(&look, &inputs, &before, author);
                for dep in deps_of(entry) {
                    let is_seen = seen.tips.contains(dep) || seen.vouch.contains(dep);
                    let wanted = run.wanted.get(&step).map(|wanted| &inputs[wanted]);
                    let is_wanted =
                        wanted.and_then(entry_of).map(Entry::head).as_ref() == Some(dep);
                    assert!(is_seen || is_wanted, "seed {seed}: {step:?} names {dep:?}");
                    named += 1;
                }
                // A version that does not act can be named too, but not one that nobody could read
                // or that no other entry names. The user can restore a pin without its version.
                let readable = readable(&before);
                let known = readable.iter().filter_map(|step| entry_of(&inputs[step]));
                let mut named_before = BTreeSet::new();
                let mut names = |old: &Entry| {
                    let versions = ops_of(old).iter().flat_map(named_in);
                    named_before.extend(versions.copied());
                    old.hash
                };
                let known: BTreeSet<Hash32> = known.map(&mut names).collect();
                for version in ops_of(entry).iter().flat_map(named_in) {
                    let is_known = match version {
                        VersionId::OtherEntry { hash, .. } => {
                            known.contains(hash) || named_before.contains(version)
                        }
                        VersionId::SameEntry { .. } => true,
                    };
                    assert!(is_known, "seed {seed}: {step:?} names {version:?}");
                    closed += 1;
                }
            }
        }
        (named, closed)
    });
    assert!(named.iter().map(|(named, _)| named).sum::<u32>() > 1000);
    assert!(named.iter().map(|(_, closed)| closed).sum::<u32>() > 1000);
}

/// An author who writes lost contents again closes what the lost entries closed, and these
/// entries. Another acting version stays, because nobody has decided about it.
#[test]
fn contents_that_are_written_again_close_only_what_they_did() {
    let counts = for_seeds(5000, |seed| {
        let run = generate(seed, &HONEST_AUTHORS, &everything_received);
        let inputs = run.story.numbered();
        let mut count = 0;
        for (step, author, before) in authors(&run) {
            let Some(entry) = entry_of(&inputs[&step]) else {
                continue;
            };
            if run.stolen.contains(&author) {
                continue;
            }
            let received = received(&inputs, &before);
            let known = by_hash(&received);
            let mut acting = BTreeSet::new();
            for tip in everything_received(&BTreeSet::new(), &received, author).tips {
                let mut next = known.get(&tip.hash);
                while let Some(entry) = next.filter(|entry| acting.insert(entry.hash)) {
                    next = known.get(&entry.prev_hash);
                }
            }
            for op in ops_of(entry) {
                let named: BTreeSet<Hash32> = named_in(op)
                    .iter()
                    .filter_map(|version| match version {
                        VersionId::OtherEntry { hash, .. } => Some(*hash),
                        VersionId::SameEntry { .. } => None,
                    })
                    .collect();
                let lost: Vec<&&Entry> = named
                    .iter()
                    .filter(|hash| !acting.contains(*hash))
                    .filter_map(|hash| known.get(hash))
                    .collect();
                let Some(lost) = lost.first() else {
                    continue;
                };
                let of_log = known
                    .values()
                    .filter(|old| old.at.log() == lost.at.log() && !acting.contains(&old.hash));
                let closed: Vec<&VersionId> = of_log
                    .flat_map(|old| ops_of(old))
                    .flat_map(named_in)
                    .collect();
                for version in named_in(op) {
                    let is_acting = matches!(version,
                        VersionId::OtherEntry { hash, .. } if acting.contains(hash));
                    assert!(
                        !is_acting || closed.contains(&version),
                        "seed {seed}: {step:?} closes {version:?}"
                    );
                    count += u32::from(is_acting);
                }
            }
        }
        count
    });
    let count: u32 = counts.iter().sum();
    assert!(count > 10, "{count}");
}

/// What the device knows to be its own after these events. `all` are all of its events.
fn wrote(run: &Run, author: DeviceId, before: &[Event]) -> BTreeSet<StepNo> {
    let mut kept: Vec<usize> = Vec::new();
    // The kept events before each event, as a backup has them.
    let mut saves = vec![vec![]];
    for (at, event) in before.iter().enumerate() {
        match event {
            Event::Restored(count) => kept.clone_from(&saves[*count]),
            Event::Lost(step) => kept.retain(|at| before[*at] != Event::Got(*step)),
            _ => kept.push(at),
        }
        saves.push(kept.clone());
    }
    let inputs = run.story.numbered();
    let is_first = |at: &usize| !before[..*at].contains(&before[*at]);
    let own = kept.into_iter().filter(is_first).filter_map(|at| {
        let Event::Got(step) = before[at] else {
            return None;
        };
        let entry = entry_of(&inputs[&step])?;
        (entry.at.device == author).then_some(step)
    });
    own.collect()
}

/// Every entry that these entries and those before them on their branches make up.
fn with_earlier(known: &BTreeMap<Hash32, &Entry>, ends: &BTreeSet<LogHead>) -> BTreeSet<Hash32> {
    let mut found = BTreeSet::new();
    for end in ends {
        let mut next = known.get(&end.hash);
        while let Some(entry) = next.filter(|entry| found.insert(entry.hash)) {
            next = known.get(&entry.prev_hash);
        }
    }
    found
}

fn is_change(op: &Op) -> bool {
    !matches!(
        op,
        Op::Ack { .. }
            | Op::Settle { .. }
            | Op::Restate { .. }
            | Op::PackAdded { .. }
            | Op::PackRetired { .. }
    )
}

/// Whether the entry is where it says it is. `None` if one before it is missing or in a wrong
/// place.
fn is_in_place(known: &BTreeMap<Hash32, &Entry>, entry: &Entry) -> Option<bool> {
    let is_first = entry.prev_hash == Hash32([0; 32]);
    if is_first || entry.at.seq == 1 {
        return Some(is_first && entry.at.seq == 1);
    }
    let prev = known.get(&entry.prev_hash)?;
    let is_accepted = is_in_place(known, prev)?;
    let fits = (prev.at.log(), prev.at.seq + 1) == (entry.at.log(), entry.at.seq);
    is_accepted.then_some(fits && prev.epoch <= entry.epoch)
}

/// How often honest devices settle own and other entries, after they have checked that they may.
///
/// - `Settle` comes after everything else in its entry.
/// - It names only entries with changes that are there, can be read and do not act.
/// - They are own ones that the device remembers, behind a damaged or missing entry.
///   Or they belong to one message for the user, and no member has settled them already.
/// - Either all contents are written again, before the `Settle` on the same branch, or the user
///   needs nothing.
fn check_settled(run: &Run, look: Look<'_>, name: &str) -> (u32, u32) {
    let inputs = run.story.numbered();
    let (mut own, mut others) = (0, 0);
    for (step, author, before) in authors(run) {
        let Some(entry) = entry_of(&inputs[&step]) else {
            continue;
        };
        let place = format!("{name}: {step:?} of {author:?}");
        let settles = |op: &&Op| matches!(op, Op::Settle { .. });
        let count = ops_of(entry).iter().filter(settles).count();
        if count == 0 || run.stolen.contains(&author) {
            continue;
        }
        let first = ops_of(entry).len() - count;
        assert!(
            ops_of(entry)[first..].iter().all(|op| settles(&op)),
            "{place}"
        );

        let received = received(&inputs, &before);
        let known = by_hash(&received);
        let seen = sees(look, &inputs, &before, author);
        let acting = with_earlier(&known, &seen.tips);
        let wrote = wrote(run, author, &before).into_iter();
        let wrote: BTreeSet<Hash32> = wrote
            .filter_map(|step| entry_of(&inputs[&step]))
            .map(|entry| entry.hash)
            .collect();
        // Such an entry is as good as missing.
        let is_refused = |entry: &Entry| is_in_place(&known, entry) == Some(false);
        let is_member = |device: DeviceId| {
            !received.iter().any(|input| {
                matches!(input, Input::Cut(Cut::Device { device: removed, .. }) if *removed == device)
            })
        };
        let mut settled: BTreeSet<Hash32> = BTreeSet::new();
        for old in acting.iter().map(|hash| known[hash]) {
            for op in ops_of(old).iter().filter(|_| is_member(old.at.device)) {
                let Op::Settle { entry: name } = op else {
                    continue;
                };
                let named = known.get(&name.hash).filter(|entry| entry.head() == *name);
                settled.extend(named.filter(|entry| !is_refused(entry)).map(|e| e.hash));
            }
        }
        let has_loss_before = |entry: &Entry| {
            let mut now = entry;
            while now.at.seq > 1 {
                match known.get(&now.prev_hash) {
                    Some(prev) if prev.content != Content::Damaged && !is_refused(prev) => {
                        now = prev;
                    }
                    _ => return true,
                }
            }
            false
        };
        // What this entry and those before it on its branch replace.
        let replaces = |entry: &Entry| -> BTreeSet<(NodeId, VersionId)> {
            let bases = ops_of(entry).iter().filter_map(|op| match op {
                Op::Put { node, base, .. } | Op::Delete { node, base } => Some((*node, base)),
                _ => None,
            });
            bases
                .flat_map(|(node, base)| base.iter().map(move |version| (node, *version)))
                .collect()
        };
        let replaced_here = replaces(entry);
        let mut replaced = BTreeSet::new();
        let mut next = Some(entry);
        while let Some(old) = next {
            replaced.append(&mut replaces(old));
            next = known.get(&old.prev_hash).copied();
        }
        for op in &ops_of(entry)[first..] {
            let Op::Settle { entry: name } = op else {
                unreachable!("checked before")
            };
            let old = known
                .get(&name.hash)
                .unwrap_or_else(|| panic!("{place}: not there"));
            assert!(matches!(old.content, Content::Opened(_)), "{place}");
            assert!(!acting.contains(&old.hash), "{place}: {:?} acts", old.at);
            assert!(!is_refused(old), "{place}: {:?} is refused", old.at);
            assert!(ops_of(old).iter().any(is_change), "{place}: no change");
            let is_own = wrote.contains(&old.hash) && has_loss_before(old);
            let is_asked = seen.lost.iter().any(|message| {
                let chain = with_earlier(&known, &BTreeSet::from([*message]));
                chain.contains(&old.hash) && !settled.contains(&old.hash)
            });
            assert!(is_own || is_asked, "{place}: nobody has asked");
            own += u32::from(is_own);
            others += u32::from(!is_own);
            let mut versions = Vec::new();
            for (op, i) in ops_of(old).iter().zip(0..) {
                if let Op::Put { node, .. } = op {
                    let hash = old.hash;
                    versions.push((*node, VersionId::OtherEntry { hash, op: i }));
                }
            }
            let is_done = versions.iter().all(|version| replaced.contains(version));
            let begins = versions
                .iter()
                .any(|version| replaced_here.contains(version));
            assert!(
                is_done || is_asked && !begins,
                "{place}: not all of {versions:?} are written again"
            );
        }
    }
    (own, others)
}

#[test]
fn honest_devices_settle_only_what_they_may() {
    let counts = for_seeds(3000, |seed| {
        check_settled(
            &random_run(seed),
            &everything_received,
            &format!("seed {seed}"),
        )
    });
    let own: u32 = counts.iter().map(|(own, _)| own).sum();
    let others: u32 = counts.iter().map(|(_, others)| others).sum();
    println!("{own} own ones, {others} others");
    assert!(own > 100 && others > 100, "{own}, {others}");
}

/// With the real rules, the user can also have a whole chain back. And there is more to see: who
/// may vouch, and which folders are shown.
#[cfg(feature = "reference")]
mod with_the_rules {
    use super::*;
    use hikae_sim::reference;

    fn rules(applied: &BTreeSet<LogHead>, inputs: &[Input], device: DeviceId) -> Seen {
        let state = reference::run(inputs);
        let lost = state.notices.iter().filter_map(|notice| match notice {
            Notice::Recoverable(last) => Some(*last),
            _ => None,
        });
        Seen {
            tips: state
                .logs
                .values()
                .flat_map(|log| log.tips.keys().copied())
                .collect(),
            vouch: reference::to_vouch_after(applied, inputs, device),
            lost: lost.collect(),
        }
    }

    /// What devices do depends on what they see.
    #[test]
    fn generator_reaches_every_rule_with_the_rules() {
        // Fewer histories, because the rules are slow. So the least share is less exact.
        count_cases(2000, 1.0, &|seed| generate(seed, &Knobs::ALL, &rules));
    }

    /// An entry that nobody can read stays so. If it came to some devices in another form, these
    /// would see something else than the rest for ever.
    #[test]
    fn devices_that_are_left_see_the_same() {
        let counts = for_seeds(2000, |seed| {
            let run = random_run(seed);
            let inputs = run.story.numbered();
            let is_unreadable = |step: &StepNo| {
                entry_of(&inputs[step])
                    .is_some_and(|entry| !matches!(entry.content, Content::Opened(_)))
            };
            let mut states = left(&run).into_iter().map(|device| {
                let received = received(&inputs, &run.events_of(device));
                reference::run(&received)
            });
            let first = states.next().expect("somebody is left");
            assert!(states.all(|state| state == first), "seed {seed}");
            run.events.iter().any(|(_, event)| match event {
                Event::Locked(step) | Event::Damaged(step) | Event::NewerFormat(step) => {
                    is_unreadable(step)
                }
                Event::Got(_) | Event::Lost(_) | Event::Restored(_) => false,
            })
        });
        let count = counts.iter().filter(|is_there| **is_there).count();
        assert!(count > 100, "{count}");
    }

    #[test]
    fn honest_devices_vouch_for_what_the_user_wants() {
        let counts = for_seeds(500, |seed| {
            let run = generate(seed, &Knobs::ALL, &rules);
            let inputs = run.story.numbered();
            check_settled(&run, &rules, &format!("seed {seed}"));
            for (step, author, before) in authors(&run) {
                let Some(wanted) = run.wanted.get(&step) else {
                    continue;
                };
                let entries = [&step, wanted].map(|step| entry_of(&inputs[step]).expect("one"));
                let [voucher, wanted] = entries;
                assert!(deps_of(voucher).contains(&wanted.head()), "seed {seed}");
                let seen = sees(&rules, &inputs, &before, author);
                let before = received(&inputs, &before);
                let known = by_hash(&before);
                assert!(!seen.tips.contains(&wanted.head()), "seed {seed}");
                let is_asked = with_earlier(&known, &seen.lost).contains(&wanted.hash);
                assert!(is_asked, "seed {seed}: {step:?} vouches without a question");
                // Everything before it is there and can be read.
                let chain = with_earlier(&known, &BTreeSet::from([wanted.head()]));
                let is_read = |hash| matches!(known[hash].content, Content::Opened(_));
                assert_eq!(chain.len() as u64, wanted.at.seq, "seed {seed}");
                assert!(chain.iter().all(is_read), "seed {seed}");
            }
            vouching(&run, &rules)
        });
        for case in Vouching::ALL {
            let count = counts.iter().filter(|found| found.contains(&case)).count();
            println!("{count} of 500 with {case:?}");
            assert!(count >= 5, "{case:?}: {count}");
        }
    }

    /// The user is not asked about an entry without changes. So a shorter history cannot do without
    /// the change.
    #[test]
    fn shrinking_keeps_what_the_user_was_asked() {
        let mut story = Story::default();
        // Without this one, all others get new numbers.
        story.write((HONEST[1], 1), None, &[], vec![]);
        story.cut_device(X.0, &[]);
        let x1 = story.write(X, None, &[], vec![rename()]);
        let a1 = story.write((HONEST[0], 1), None, &[x1], vec![]);
        let mut run = known_to(HONEST[0], &story);
        run.stolen.insert(X.0);
        run.wanted.insert(a1, x1);
        let is_restored = |run: &Run| {
            let inputs = run.story.numbered();
            let names =
                |step| entry_of(&inputs[step]).is_some_and(|entry| !deps_of(entry).is_empty());
            run.story.removed().contains(&X.0) && run.wanted.keys().any(names)
        };
        let short = shrink(run.clone(), &rules, |run| is_restored(run).then_some(()));
        assert_eq!(all_ops(&short), [rename()], "{}", as_code(&short));
        // Otherwise the pair has old numbers, and nobody can use the new ones.
        let numbers = [0, 1, 2].map(StepNo);
        assert_eq!(short.story.numbers(), numbers, "{}", as_code(&short));
        let inputs = short.story.numbered();
        let heads = |step| entry_of(&inputs[step]).expect("an entry");
        for (voucher, wanted) in &short.wanted {
            assert_eq!(deps_of(heads(voucher)), [heads(wanted).head()]);
        }

        // An entry that names nothing does not vouch.
        let short = shrink(run, &rules, |run| {
            let steps = run.story.numbers().len();
            (steps == 4 && run.story.removed().contains(&X.0)).then_some(())
        });
        let inputs = short.story.numbered();
        let mut entries = inputs.values().filter_map(entry_of);
        assert!(entries.all(|entry| deps_of(entry).is_empty()));
        assert_eq!(short.wanted, BTreeMap::new(), "{}", as_code(&short));
    }

    /// A folder without a version would go away as soon as nothing is left in it.
    #[test]
    fn honest_device_creates_a_folder_again_that_it_moves() {
        let counts = for_seeds(500, |seed| {
            let run = generate(seed, &HONEST_AUTHORS, &rules);
            let inputs = run.story.numbered();
            let mut count = 0;
            for (step, author, before) in authors(&run) {
                let ops = entry_of(&inputs[&step]).map_or(&[][..], ops_of);
                let moves = ops.iter().enumerate().filter_map(|(i, op)| match op {
                    Op::Move { node, parent, name } if node.kind() == Some(NodeKind::Dir) => {
                        Some((i, *node, *parent, name))
                    }
                    _ => None,
                });
                let moves: Vec<_> = moves.collect();
                if moves.is_empty() || run.stolen.contains(&author) {
                    continue;
                }
                let state = reference::run(&received(&inputs, &before));
                for (i, folder, place, called) in moves {
                    let is_kept = state
                        .nodes
                        .get(&folder)
                        .is_some_and(|folder| folder.shown && folder.versions.is_empty());
                    let is_created = ops[..i].iter().any(|op| {
                        matches!(op, Op::Create { node, parent, name }
                            if *node == folder && *parent == place && name == called)
                    });
                    assert!(is_created || !is_kept, "seed {seed}: {step:?}");
                    count += u32::from(is_kept);
                }
            }
            count
        });
        let count: u32 = counts.iter().sum();
        println!("{count} folders");
        assert!(count >= 5, "{count}");
    }
}

/// The versions and pins that an operation names.
fn named_in(op: &Op) -> &[VersionId] {
    match op {
        Op::Put { base, .. } | Op::Delete { base, .. } => base,
        Op::Pin { version, .. } => std::slice::from_ref(version),
        Op::Unpin { pins, .. } => pins,
        _ => &[],
    }
}

/// An honest device does not make a second branch when it knows the first one. It does not write
/// into a closed log, and it writes nothing at all once it knows that it was removed.
#[test]
fn honest_device_does_not_go_on_where_it_must_not() {
    let looks = [everything_received, vouch_for_everything];
    let counts = for_seeds(1000, |seed| {
        let (mut in_old_logs, mut after_forks, mut after_cuts) = (0, 0, 0);
        for look in looks {
            let run = generate(seed, &HONEST_AUTHORS, &look);
            let inputs = run.story.numbered();
            for (step, author, before) in authors(&run) {
                if run.stolen.contains(&author) {
                    continue;
                }
                let had = received(&inputs, &before);
                let cuts = || {
                    had.iter().filter_map(|input| match input {
                        Input::Cut(cut) => Some(cut),
                        Input::Entry(_) => None,
                    })
                };
                let is_removed = cuts()
                    .any(|cut| matches!(cut, Cut::Device { device, .. } if *device == author));
                assert!(!is_removed, "seed {seed}: {step:?} comes after the removal");
                let Some(entry) = entry_of(&inputs[&step]) else {
                    continue;
                };
                let log = entry.at.log();
                let is_closed =
                    |log| cuts().any(|cut| matches!(cut, Cut::Log { log: cut, .. } if *cut == log));
                assert!(!is_closed(log), "seed {seed}: {step:?} is in a closed log");
                // It would make a fork without knowing it.
                let applied = remembered(&look, &inputs, &before, author).into_iter();
                let mut applied = applied.filter(|name| name.entry.log() == log);
                let known = by_hash(&had);
                let is_whole = applied.all(|name| {
                    let chain = with_earlier(&known, &BTreeSet::from([name]));
                    chain.len() as u64 == name.entry.seq
                });
                assert!(is_whole, "seed {seed}: {step:?} goes on after a loss");
                let own = by_hash(&had).into_values();
                let own = own.filter(|old| old.at.device == author);
                let own: Vec<&Entry> = own.collect();
                let numbers = |log| {
                    let of_log = own.iter().filter(move |old| old.at.log() == log);
                    of_log.map(|old| old.at.seq)
                };
                // Without a fork, the new entry follows the last one, and the numbers are
                // different.
                let last = numbers(log).max().unwrap_or(0);
                assert_eq!(entry.at.seq, last + 1, "seed {seed}: {step:?} makes a fork");
                let distinct: BTreeSet<u64> = numbers(log).collect();
                assert_eq!(
                    distinct.len(),
                    numbers(log).count(),
                    "seed {seed}: {step:?} goes on after a fork"
                );
                in_old_logs += u32::from(last > 0);
                for old in own.iter().filter(|_| last == 0).map(|old| old.at.log()) {
                    let distinct: BTreeSet<u64> = numbers(old).collect();
                    after_forks += u32::from(distinct.len() < numbers(old).count());
                    after_cuts += u32::from(is_closed(old));
                }
            }
        }
        [in_old_logs, after_forks, after_cuts]
    });
    for i in 0..3 {
        let count: u32 = counts.iter().map(|counts| counts[i]).sum();
        assert!(count > 100, "{i}: {count}");
    }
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
                Case::BaseOfOtherKind,
                Case::BaseOfNothing,
                Case::UnknownParent,
                Case::WrongHash,
                Case::WrongNumber,
                Case::Misplaced,
                Case::NeverOpened,
                Case::Damaged,
                Case::NewerFormat,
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

/// For failures of only one kind, in histories without vouching.
fn shorten(run: Run, fails: impl Fn(&Run) -> bool) -> Run {
    shrink(run, &everything_received, |run| fails(run).then_some(()))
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
        let short = shorten(run, deletes_and_moves_one_node);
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
    let short = shorten(first_failure(fails), fails);
    assert!(fails(&short), "{}", as_code(&short));
    assert!(all_ops(&short).len() <= 3, "{}", as_code(&short));
    // Nobody is left waiting for something that others have.
    for device in left(&short) {
        let held = readable(&short.events_of(device));
        assert_eq!(held.len(), short.story.build().len(), "{}", as_code(&short));
    }
    // Shrinking again finds nothing.
    assert_eq!(shorten(short.clone(), fails), short);
}

/// Devices with different entries end in different states. A comparison would call this a failure
/// too, but it is not the one that was found.
#[test]
fn shrinking_does_not_make_devices_incomplete() {
    let is_complete = |run: &Run| {
        let count = run.story.build().len();
        let mut left = left(run).into_iter();
        left.all(|device| readable(&run.events_of(device)).len() == count)
    };
    let fails = |run: &Run| cases(run).contains(&Case::HandedOutLate) || !is_complete(run);
    let failing: Vec<Run> = (0..1000).map(random_run).filter(&fails).take(10).collect();
    assert_eq!(failing.len(), 10);
    for run in failing {
        let short = shorten(run, fails);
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
        wanted: BTreeMap::new(),
    };
    let short = shorten(run, |run| {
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
        let short = shorten(first_failure(fails), fails);
        assert!(fails(&short), "{case:?}: {}", as_code(&short));
        let steps = short.story.numbers().len();
        // To unpin something once more, somebody has to write it, pin it and unpin it before.
        let most = match case {
            Case::RemovedAfterAnswer | Case::AnswererRemoved => 7,
            _ => 6,
        };
        assert!(steps <= most, "{case:?}: {}", as_code(&short));
    });
}

/// What the devices saw of the entries that they named, and what they still have to do. This is
/// what [`generate`] promises, so a shorter history has to keep it.
fn assert_honest(run: &Run, look: Look<'_>) {
    let inputs = run.story.numbered();
    for (step, input) in &inputs {
        let Some(entry) = entry_of(input) else {
            continue;
        };
        let author = entry.at.device;
        if run.stolen.contains(&author) {
            continue;
        }
        let events = run.events_of(author);
        let count = events.iter().position(|event| *event == Event::Got(*step));
        let before = &events[..count.unwrap_or(0)];
        let seen = sees(look, &inputs, before, author);
        for dep in deps_of(entry) {
            assert!(
                seen.tips.contains(dep) || seen.vouch.contains(dep),
                "{step:?} names {dep:?}, which does not act: {}",
                as_code(run)
            );
        }
    }
    for device in left(run) {
        let seen = sees(look, &inputs, &run.events_of(device), device);
        assert!(
            seen.vouch.is_empty(),
            "{device:?} has not vouched: {}",
            as_code(run)
        );
    }
}

/// Otherwise a history could fail because of what a device did in it that none would do, and not
/// because of the rules.
#[test]
fn shrinking_keeps_devices_honest() {
    // What they settle.
    for case in [Case::SettledByAuthor, Case::SettledByOther, Case::NotNeeded] {
        let fails = |run: &Run| cases(run).contains(&case);
        let run = (0..1000).map(random_run).find(fails).expect("one of them");
        check_settled(&run, &everything_received, "before");
        let short = shorten(run, fails);
        check_settled(&short, &everything_received, &as_code(&short));
    }
    let names_a_removed_device = |run: &Run| {
        let removed = run.story.removed();
        let inputs = run.story.numbered();
        let mut entries = inputs.values().filter_map(entry_of);
        entries.any(|entry| {
            let mut deps = deps_of(entry).iter();
            !run.stolen.contains(&entry.at.device)
                && deps.any(|dep| removed.contains(&dep.entry.device))
        })
    };
    let deletes = |run: &Run| cases(run).contains(&Case::DeleteByRemoved);
    let fails: [&(dyn Fn(&Run) -> bool + Sync); 2] = [&names_a_removed_device, &deletes];
    for_seeds(4, |i| {
        // Made in every thread, because a look cannot be shared.
        let look = [&everything_received as Look<'_>, &vouch_for_everything][i as usize % 2];
        let fails = fails[i as usize / 2];
        let runs = (0..1000).map(|seed| generate(seed, &HONEST_AUTHORS, look));
        for run in runs.filter(fails).take(10) {
            assert_honest(&run, look);
            let short = shrink(run, look, |run| fails(run).then_some(()));
            assert!(fails(&short), "{}", as_code(&short));
            assert_honest(&short, look);
        }
    });
}

/// What an author does has to fit what it had, not only what it names in `deps`.
#[test]
fn shrinking_keeps_what_an_author_knew() {
    let [a, b] = HONEST;
    // B closes a version of A. It cannot name what it never had.
    let mut story = Story::default();
    let a1 = story.write((a, 1), None, &[], vec![put(1, &[])]);
    let b1 = story.write((b, 1), None, &[], vec![put(2, &[version(a1, 0)])]);
    let events = [(a, a1), (b, a1), (b, b1), (a, b1)];
    let run = Run {
        story,
        events: events.map(|(id, step)| (id, Event::Got(step))).to_vec(),
        stolen: BTreeSet::new(),
        wanted: BTreeMap::new(),
    };
    let closes = |run: &Run| all_ops(run).iter().any(|op| !named_in(op).is_empty());
    let short = shorten(run.clone(), closes);
    assert_eq!(short.events_of(b), run.events_of(b), "{}", as_code(&short));

    // B settles an entry of A. It has to know that entry too.
    let mut story = Story::default();
    let a1 = story.write((a, 1), None, &[], vec![]);
    let b1 = story.write((b, 1), None, &[], vec![settle(a1)]);
    let events = [(a, a1), (b, a1), (b, b1), (a, b1)];
    let run = Run {
        story,
        events: events.map(|(id, step)| (id, Event::Got(step))).to_vec(),
        stolen: BTreeSet::new(),
        wanted: BTreeMap::new(),
    };
    let short = shorten(run.clone(), |run| !settled(run).is_empty());
    assert_eq!(short.events_of(b), run.events_of(b), "{}", as_code(&short));

    // B forgets that it was removed. Otherwise it would not write.
    let mut story = Story::default();
    let removal = story.cut_device(b, &[]);
    let b1 = story.write((b, 1), None, &[], vec![]);
    let events = [
        (a, Event::Got(removal)),
        (b, Event::Got(removal)),
        (b, Event::Restored(0)),
        (b, Event::Got(b1)),
        (a, Event::Got(b1)),
    ];
    let run = Run {
        story,
        events: events.to_vec(),
        stolen: BTreeSet::new(),
        wanted: BTreeMap::new(),
    };
    let short = shorten(run.clone(), |run| {
        let got = |event: &&Event| matches!(event, Event::Got(_));
        run.events_of(b).iter().filter(got).count() == 2
    });
    assert_eq!(short.events_of(b), run.events_of(b), "{}", as_code(&short));
}

/// The entries that a `Settle` names, or a `Restate` as the last one, if they are in the history.
fn settled(run: &Run) -> Vec<LogHead> {
    let inputs = run.story.numbered();
    let heads: BTreeSet<LogHead> = inputs
        .values()
        .filter_map(entry_of)
        .map(Entry::head)
        .collect();
    let ops = all_ops(run);
    let last = ops.iter().filter_map(|op| match op {
        Op::Settle { entry: last } | Op::Restate { last, .. } => Some(*last),
        _ => None,
    });
    last.filter(|last| heads.contains(last)).collect()
}

/// Entries before and between the named ones go, and also operations next to the `Restate`.
#[test]
fn shrinking_keeps_what_is_named_again() {
    let [a, b] = HONEST;
    let history = |spare: usize| {
        let mut story = Story::default();
        for _ in 0..spare {
            story.write((b, 2), None, &[], vec![]);
        }
        let mut last = story.write((a, 1), None, &[], vec![]);
        for _ in 0..=spare {
            last = story.write((a, 1), Some(last), &[], vec![]);
        }
        let mut ops = vec![put(1, &[]); spare];
        ops.push(restate(last, 2 + spare as u32));
        story.write((b, 1), None, &[], ops);
        story
    };
    let story = history(2);
    let steps = story.numbers();
    let events = steps
        .iter()
        .flat_map(|step| [a, b].map(|id| (id, Event::Got(*step))));
    let run = Run {
        events: events.collect(),
        story,
        stolen: BTreeSet::new(),
        wanted: BTreeMap::new(),
    };
    let short = shorten(run, |run| {
        let names_two = |op: &Op| matches!(op, Op::Restate { count: 2.., .. });
        all_ops(run).iter().any(names_two) && settled(run).iter().any(|last| last.entry.seq > 1)
    });
    assert_eq!(short.story, history(0), "{}", as_code(&short));
}

/// An author who settles something has written it again before. Without that, it would be gone.
#[test]
fn shrinking_keeps_what_is_written_again() {
    let a = HONEST[0];
    let mut story = Story::default();
    let a1 = story.unreadable((a, 1), None, Content::Damaged);
    let a2 = story.write((a, 1), Some(a1), &[], vec![rename()]);
    let ops = vec![create_folder(), rename(), settle(a2)];
    story.write((a, 2), None, &[], ops);
    let short = shorten(known_to(a, &story), |run| {
        let steps = run.story.numbers();
        let inputs = run.story.numbered();
        let entries = steps.iter().filter_map(|step| entry_of(&inputs[step]));
        let mut changed = entries.filter(|entry| ops_of(entry).iter().any(is_change));
        let settled = settled(run);
        changed.any(|entry| settled.contains(&entry.head()))
    });
    let ops = all_ops(&short);
    assert_eq!(ops[..2], [rename(), rename()], "{}", as_code(&short));
    assert_eq!(ops.len(), 3, "{}", as_code(&short));
}

/// The count alone does not say how many entries are needed.
#[test]
fn shrinking_makes_counts_small() {
    let [a, b] = HONEST;
    for (count, least) in [(10_000, 1), (9, 2), (3, 3)] {
        let mut story = Story::default();
        let mut last = story.write((a, 1), None, &[], vec![]);
        for _ in 0..3 {
            last = story.write((a, 1), Some(last), &[], vec![]);
        }
        story.write((b, 1), None, &[], vec![restate(last, count)]);
        let named = move |run: &Run| {
            let ops = all_ops(run);
            let counts = ops.iter().filter_map(|op| match op {
                Op::Restate { count, .. } => Some(*count),
                _ => None,
            });
            counts.max()
        };
        let short = shorten(known_to(a, &story), |run| named(run) >= Some(least));
        assert_eq!(named(&short), Some(least), "{}", as_code(&short));
    }
}

/// A shorter history can have another failure, which may be known already. That is not the one to
/// look into.
#[test]
fn shrinking_keeps_the_kind_of_the_failure() {
    let failure = |run: &Run| {
        let has_move = all_ops(run).iter().any(|op| matches!(op, Op::Move { .. }));
        match deletes_and_moves_one_node(run) {
            true => Some("deleted and moved"),
            false => has_move.then_some("moved"),
        }
    };
    let short = shrink(
        first_failure(deletes_and_moves_one_node),
        &everything_received,
        failure,
    );
    assert_eq!(failure(&short), Some("deleted and moved"));
}

#[test]
#[should_panic(expected = "there is no failure to keep")]
fn shrinking_needs_a_failure() {
    shorten(random_run(0), |_| false);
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
    // Not made by `Story`.
    let real = LogHead {
        entry: EntryRef {
            device: b,
            incarnation: 24,
            seq: 25,
        },
        hash: hash(26),
    };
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
            settle(a1),
            Op::Settle { entry: real },
            restate(a1, 23),
            Op::Restate {
                last: real,
                count: 27,
                against: vec![real],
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
    story.misnumber(closing, a1, 21);
    story.misnumber(removal, b1, 22);
    let settled = story.write((a, 3), None, &[], vec![settle(b1)]);
    story.misnumber(settled, b1, 28);
    let ops = vec![restate_against(a1, 29, &[b1, settled])];
    let again = story.write((a, 4), None, &[], ops);
    story.misnumber(again, a1, 30);
    story.misnumber(again, settled, 31);
    let removal_with_list = story.cut_device_with_list(a, &[a1, b1]);
    story.misnumber(removal_with_list, b1, 32);
    Run {
        story: story.without(gone),
        events: vec![
            (a, Event::Got(a1)),
            (b, Event::Got(b1)),
            (b, Event::Restored(0)),
            (b, Event::Locked(a1)),
            (b, Event::Damaged(a1)),
            (b, Event::NewerFormat(a1)),
            (b, Event::Lost(a1)),
            (a, Event::Got(closing)),
            (a, Event::Got(removal)),
        ],
        stolen: BTreeSet::from([b]),
        wanted: BTreeMap::from([(b1, a1)]),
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
        wanted: BTreeMap::new(),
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
        wanted: BTreeMap::new(),
    };
    let mut end = Snapshot::default();
    end.logs.insert(a, log(&[head(&story, a1.0)]));
    let v1 = id(&story, a1.0, 0);
    // Nothing tells that C:1 waits either.
    assert_eq!(
        sorted(lost_versions(&run, &end)),
        sorted(vec![v1, id(&story, c1.0, 0)])
    );
    let stop = Stop::Dependencies(BTreeSet::from([head(&story, b1.0)]));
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

/// The history if one device got everything that is not lost, in the order in which it was
/// written.
fn known_to(device: DeviceId, story: &Story) -> Run {
    let arrived = story.build();
    let steps = story.numbered().into_iter();
    let steps = steps.filter(|(_, input)| arrived.contains(input));
    Run {
        events: steps.map(|(step, _)| (device, Event::Got(step))).collect(),
        story: story.clone(),
        stolen: BTreeSet::new(),
        wanted: BTreeMap::new(),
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

/// The end of a branch can come from a thief. So it does not matter what it replaces or deletes, and
/// not what others name in `base` either.
#[test]
fn oracle_does_not_trust_a_dead_branch() {
    let a = (HONEST[0], 1);
    let last: [fn(VersionId) -> Op; 3] = [|v1| put(2, &[v1]), |_| put(2, &[]), delete];
    for last in last {
        for named in [&[][..], &[0], &[1], &[0, 1]] {
            let mut story = Story::default();
            let x1 = story.write(X, None, &[], vec![put(1, &[])]);
            let x2 = story.write(X, Some(x1), &[], vec![last(version(x1, 0))]);
            let base: Vec<VersionId> = named.iter().map(|x| version(StepNo(*x), 0)).collect();
            // The first contents are there again too.
            story.write(a, None, &[], vec![put(1, &base)]);
            let [first, second] = [x1, x2].map(|step| id(&story, step.0, 0));
            assert_eq!(lost_of_removed(&story, &[]), sorted(vec![first, second]));
            assert_eq!(lost_of_removed(&story, &[x1]), [second]);
            // One message is enough for the whole chain.
            assert_eq!(lost_of_removed(&story, &[x2]), []);
        }
    }
}

/// Every branch needs a message or a decision of its own.
#[test]
fn oracle_looks_at_every_branch_to_its_end() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![put(1, &[])]);
    let x2a = story.write(X, Some(x1), &[], vec![put(2, &[version(x1, 0)])]);
    let ack = Op::Ack {
        group: Hash32([1; 32]),
    };
    let x2b = story.write(X, Some(x1), &[], vec![ack]);
    let [v1, v2] = [x1, x2a].map(|step| id(&story, step.0, 0));
    assert_eq!(lost_of_removed(&story, &[]), sorted(vec![v1, v2]));
    assert_eq!(lost_of_removed(&story, &[x2a]), []);
    assert_eq!(lost_of_removed(&story, &[x2b]), [v2]);
    // The number of X:2a is the same as the one of X:2b.
    story.write((HONEST[0], 1), None, &[], vec![settle(x2b), settle(x1)]);
    assert_eq!(lost_of_removed(&story, &[]), [v2]);
}

/// Not only contents can be lost.
#[test]
fn oracle_misses_every_kind_of_change() {
    let lost = |op: fn(VersionId) -> Op| {
        let mut story = Story::default();
        let a1 = story.write((HONEST[0], 1), None, &[], vec![put(1, &[])]);
        let x1 = story.write(X, None, &[a1], vec![op(version(a1, 0))]);
        assert_eq!(lost_of_removed(&story, &[x1]), []);
        let lost = lost_of_removed(&story, &[]);
        assert!(lost.is_empty() || lost == [id(&story, x1.0, 0)]);
        !lost.is_empty()
    };
    assert!(lost(|_| create_folder()));
    assert!(lost(|_| Op::Create {
        node: NODE,
        parent: NodeId::ROOT,
        name: "a".to_owned(),
    }));
    assert!(lost(|v1| put(2, &[v1])));
    assert!(lost(|_| Op::Move {
        node: NODE,
        parent: NodeId::ROOT,
        name: "b".to_owned(),
    }));
    assert!(lost(delete));
    assert!(lost(|v1| Op::Pin {
        node: NODE,
        version: v1,
    }));
    assert!(lost(|v1| Op::Unpin {
        node: NODE,
        pins: vec![v1],
    }));
    // These are not for the user.
    assert!(!lost(|_| Op::Ack {
        group: Hash32([1; 32]),
    }));
    assert!(!lost(|_| Op::PackRetired {
        storage_node: X.0,
        pack_id: Hash32([1; 32]),
    }));
    assert!(!lost(|v1| match v1 {
        VersionId::OtherEntry { hash, .. } => Op::Settle {
            entry: LogHead {
                entry: EntryRef {
                    device: X.0,
                    incarnation: 1,
                    seq: 1,
                },
                hash,
            },
        },
        VersionId::SameEntry { .. } => unreachable!("named by its step"),
    }));
}

/// An entry behind a missing one begins another chain. It cannot speak for the first one, neither
/// as a message nor in a `Settle`.
#[test]
fn oracle_knows_that_a_missing_entry_splits_a_branch() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![put(1, &[])]);
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let x3 = story.write(X, Some(x2), &[], vec![put(3, &[version(x1, 0)])]);
    let [v1, v3] = [x1, x3].map(|step| id(&story, step.0, 0));
    let mut settled = story.clone();
    settled.write((HONEST[0], 1), None, &[], vec![settle(x3)]);
    assert_eq!(lost_of_removed(&story, &[]), sorted(vec![v1, v3]));
    assert_eq!(lost_of_removed(&story, &[x3]), []);
    assert_eq!(lost_of_removed(&settled, &[]), [v1]);
    for story in [&mut story, &mut settled] {
        story.lose(x2);
    }
    assert_eq!(lost_of_removed(&story, &[]), sorted(vec![v1, v3]));
    assert_eq!(lost_of_removed(&story, &[x3]), [v1]);
    assert_eq!(lost_of_removed(&story, &[x1, x3]), []);
    assert_eq!(lost_of_removed(&settled, &[]), [v1]);
}

/// What is lost if one entry of X is settled in this way.
#[test]
fn oracle_knows_what_is_settled() {
    // X:1, X:2 and X:3 have a change each, and X:2 may be unreadable.
    let lost = |second: Option<Content>, op: &dyn Fn([StepNo; 3], &Story) -> Op| {
        let mut story = Story::default();
        let x1 = story.write(X, None, &[], vec![put(1, &[])]);
        let x2 = match second {
            None => story.write(X, Some(x1), &[], vec![put(2, &[])]),
            Some(content) => story.unreadable(X, Some(x1), content),
        };
        let x3 = story.write(X, Some(x2), &[], vec![put(3, &[])]);
        let steps = [x1, x2, x3];
        let op = op(steps, &story);
        story.write((HONEST[0], 1), None, &[], vec![op]);
        let ids = steps.map(|step| id(&story, step.0, 0));
        let lost = lost_of_removed(&story, &[]).into_iter();
        lost.map(|lost| {
            1 + ids
                .iter()
                .position(|id| *id == lost)
                .expect("an entry of X")
        })
        .collect::<BTreeSet<_>>()
    };
    let all = BTreeSet::from([1, 2, 3]);
    let settled = |number: usize| move |steps: [StepNo; 3], _: &Story| settle(steps[number - 1]);
    assert_eq!(lost(None, &settled(3)), BTreeSet::from([1, 2]));
    assert_eq!(lost(None, &settled(2)), BTreeSet::from([1, 3]));
    assert_eq!(lost(None, &settled(1)), BTreeSet::from([2, 3]));
    // An unreadable entry can be settled like any other.
    for content in [Content::Damaged, Content::Locked, Content::NewerFormat] {
        let content = Some(content);
        assert_eq!(lost(content.clone(), &settled(3)), BTreeSet::from([1]));
        assert_eq!(lost(content, &settled(2)), BTreeSet::from([1, 3]));
    }
    // All parts of the name have to fit.
    let named = |change: fn(&mut EntryRef)| {
        move |[_, _, x3]: [StepNo; 3], story: &Story| {
            let mut last = head(story, x3.0);
            change(&mut last.entry);
            Op::Settle { entry: last }
        }
    };
    assert_eq!(lost(None, &named(|_| {})), BTreeSet::from([1, 2]));
    assert_eq!(lost(None, &named(|at| at.seq = 2)), all);
    assert_eq!(lost(None, &named(|at| at.device = Y.0)), all);
    assert_eq!(lost(None, &named(|at| at.incarnation = 2)), all);
}

/// Only an acting entry of a device that is still a member settles something.
#[test]
fn oracle_knows_who_can_settle() {
    let a = (HONEST[0], 1);
    let is_lost = |settler: LogId, acts: bool, is_removed: bool| {
        let mut story = Story::default();
        let x1 = story.write(X, None, &[], vec![put(1, &[])]);
        story.cut_device(X.0, &[]);
        let own = story.write(settler, None, &[], vec![settle(x1)]);
        if is_removed {
            story.cut_device(settler.0, &[own]);
        }
        let mut end = Snapshot::default();
        if acts {
            end.logs.insert(settler, log(&[head(&story, own.0)]));
        }
        let lost = lost_versions(&known_to(a.0, &story), &end);
        assert!(lost.is_empty() || lost == [id(&story, x1.0, 0)]);
        !lost.is_empty()
    };
    assert!(!is_lost(a, true, false));
    assert!(!is_lost(Y, true, false));
    assert!(is_lost(a, false, false), "the entry waits");
    assert!(is_lost(Y, true, true), "Y was removed");
}

/// An entry that acts after all has to have its effect, even if it is settled.
#[test]
fn oracle_wants_the_versions_of_a_settled_entry_that_acts() {
    let a = (HONEST[0], 1);
    let mut story = Story::default();
    let y1 = story.write(Y, None, &[], vec![put(1, &[])]);
    let a1 = story.write(a, None, &[], vec![settle(y1)]);
    let run = known_to(a.0, &story);
    let mut end = Snapshot::default();
    end.logs.insert(a, log(&[head(&story, a1.0)]));
    assert_eq!(lost_versions(&run, &end), []);
    end.logs.insert(Y, log(&[head(&story, y1.0)]));
    let v1 = id(&story, y1.0, 0);
    assert_eq!(lost_versions(&run, &end), [v1]);
    open(&mut end, v1.entry, v1.op);
    assert_eq!(lost_versions(&run, &end), []);
}

/// An entry that names one of another log as the one before it does not go on with that branch.
#[test]
fn oracle_knows_that_a_branch_stays_in_its_log() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let x2 = story.write(X, Some(x1), &[], vec![put(1, &[])]);
    let other = story.write((X.0, 2), Some(x2), &[], vec![put(2, &[version(x2, 0)])]);
    // Otherwise the last entry would be refused.
    story.lose(x1);
    let both = [x2, other].map(|step| id(&story, step.0, 0));
    assert_eq!(lost_of_removed(&story, &[]), sorted(both.to_vec()));
    assert_eq!(lost_of_removed(&story, &[other]), [both[0]]);
}

/// The user sees an entry in a wrong place, but not in the state. What comes after it waits, and
/// the state has to say so.
#[test]
fn oracle_does_not_miss_a_refused_entry() {
    let a = (HONEST[0], 1);
    let lost = |number: Option<u64>, is_shown: bool| {
        let mut story = Story::default();
        let a1 = story.write(a, None, &[], vec![]);
        let a2 = story.write(a, Some(a1), &[], vec![put(1, &[])]);
        let a3 = story.write(a, Some(a2), &[], vec![put(2, &[])]);
        if let Some(number) = number {
            story.set_number(a2, number);
        }
        let mut shown = log(&[head(&story, a1.0)]);
        if is_shown {
            let stop = Stop::Previous(head(&story, a2.0));
            shown.stops.insert(head(&story, a3.0), stop);
        }
        let mut end = Snapshot::default();
        end.logs.insert(a, shown);
        let lost = lost_versions(&known_to(a.0, &story), &end).into_iter();
        lost.map(|lost| {
            if lost.entry == head(&story, a3.0).hash {
                3
            } else {
                2
            }
        })
        .collect::<BTreeSet<_>>()
    };
    assert_eq!(lost(None, false), BTreeSet::from([2, 3]));
    assert_eq!(lost(Some(5), false), BTreeSet::from([3]));
    assert_eq!(lost(Some(5), true), BTreeSet::new());
}

/// For the rules, an entry in a wrong place does not exist. So a `Settle` of it means nothing, and no
/// branch goes through it.
#[test]
fn oracle_does_not_go_through_a_refused_entry() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![rename()]);
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let x3 = story.write(X, Some(x2), &[], vec![rename()]);
    story.set_number(x2, 5);
    let [v1, v3] = [x1, x3].map(|step| id(&story, step.0, 0));
    assert_eq!(lost_of_removed(&story, &[x3]), [v1]);
    assert_eq!(lost_of_removed(&story, &[x1, x3]), []);

    story.write((HONEST[0], 1), None, &[], vec![settle(x2)]);
    assert_eq!(lost_of_removed(&story, &[]), sorted(vec![v1, v3]));
}

/// A stop says something only about its own branch.
#[test]
fn oracle_wants_a_stop_on_the_same_branch() {
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let x2a = story.unreadable(X, Some(x1), Content::Damaged);
    let y1 = story.write(Y, None, &[], vec![]);
    let x2b = story.write(X, Some(x1), &[y1], vec![rename()]);
    let missing = head(&story, y1.0);
    let [tip, damaged, waiting] = [x1, x2a, x2b].map(|step| head(&story, step.0));
    story.lose(y1);
    let run = known_to(HONEST[0], &story);
    let mut shown = log(&[tip]);
    shown.stops.insert(damaged, Stop::Damaged);
    let lost = |shown: &LogView| {
        let mut end = Snapshot::default();
        end.logs.insert(X, shown.clone());
        lost_versions(&run, &end)
    };
    assert_eq!(lost(&shown), [id(&story, x2b.0, 0)]);
    let stop = Stop::Dependencies(BTreeSet::from([missing]));
    shown.stops.insert(waiting, stop);
    assert_eq!(lost(&shown), []);
}

/// In a closed log, a damaged or missing entry stays so. The user has to learn what is lost
/// behind it. A log that has gone past its cuts still shows the stop, but that is not enough.
#[test]
fn oracle_wants_a_message_in_a_closed_log() {
    let a = HONEST[0];
    // The content of X:2, or `None` if it is missing, and whether the user gets the message.
    let is_lost = |second: Option<Content>, cut: Cutting, is_told: bool| {
        let mut story = Story::default();
        let x1 = story.write(X, None, &[], vec![]);
        let x2 = story.unreadable(X, Some(x1), second.clone().unwrap_or(Content::Damaged));
        let x3 = story.write(X, Some(x2), &[], vec![rename()]);
        let other = story.write(X, Some(x1), &[], vec![]);
        let [tip, gap, last] = [x1, x2, x3].map(|step| head(&story, step.0));
        match cut {
            Cutting::Nothing => {}
            Cutting::BeforeAll => _ = story.cut_log(X, None),
            Cutting::EndIsMissing => _ = story.cut_log(X, Some(other)),
        }
        story.lose(other);
        let (stopped, stop) = match second {
            None => (last, Stop::Previous(gap)),
            Some(Content::Damaged) => (gap, Stop::Damaged),
            Some(Content::Locked) => (gap, Stop::Locked),
            _ => (gap, Stop::NewerFormat),
        };
        if second.is_none() {
            story.lose(x2);
        }
        let mut shown = log(&[tip]);
        shown.stops.insert(stopped, stop);
        let mut end = Snapshot::default();
        end.logs.insert(X, shown);
        if is_told {
            end.notices.insert(Notice::Recoverable(last));
        }
        let lost = lost_versions(&known_to(a, &story), &end);
        assert!(lost.is_empty() || lost == [id(&story, x3.0, 0)]);
        !lost.is_empty()
    };
    for second in [None, Some(Content::Damaged)] {
        let second = || second.clone();
        assert!(is_lost(second(), Cutting::BeforeAll, false));
        assert!(!is_lost(second(), Cutting::BeforeAll, true));
        // Nothing is decided yet.
        assert!(!is_lost(second(), Cutting::Nothing, false));
        assert!(!is_lost(second(), Cutting::EndIsMissing, false));
    }
    // These can still act.
    for second in [Content::Locked, Content::NewerFormat] {
        assert!(!is_lost(Some(second), Cutting::BeforeAll, false));
    }
}

/// It does not matter what else is on the branch.
#[test]
fn oracle_wants_a_message_whatever_waits() {
    for unread in [Content::Locked, Content::NewerFormat] {
        for is_damaged_first in [true, false] {
            for is_closed in [true, false] {
                let mut story = Story::default();
                let x1 = story.write(X, None, &[], vec![]);
                let mut between = [Content::Damaged, unread.clone()];
                if !is_damaged_first {
                    between.reverse();
                }
                let [second, third] = between;
                let x2 = story.unreadable(X, Some(x1), second);
                let x3 = story.unreadable(X, Some(x2), third);
                let x4 = story.write(X, Some(x3), &[], vec![rename()]);
                if is_closed {
                    story.cut_log(X, None);
                }
                let mut shown = log(&[head(&story, x1.0)]);
                let waits = if is_damaged_first { x3 } else { x2 };
                shown.stops.insert(head(&story, waits.0), Stop::Locked);
                let mut end = Snapshot::default();
                end.logs.insert(X, shown);
                let run = known_to(HONEST[0], &story);
                let lost = lost_versions(&run, &end);
                assert_eq!(!lost.is_empty(), is_closed);
                let message = Notice::Recoverable(head(&story, x4.0));
                end.notices.insert(message);
                assert_eq!(lost_versions(&run, &end), []);
            }
        }
    }
}

/// What a removal does not cover is lost, even if something waits on the part that is covered.
#[test]
fn oracle_wants_a_message_behind_a_removal() {
    let mut story = Story::default();
    let x1 = story.unreadable(X, None, Content::Locked);
    let x2 = story.write(X, Some(x1), &[], vec![rename()]);
    let is_lost = |ends: &[StepNo], is_told: bool| {
        let mut story = story.clone();
        story.cut_device(X.0, ends);
        let mut shown = log(&[]);
        shown.stops.insert(head(&story, x1.0), Stop::Locked);
        let mut end = Snapshot::default();
        end.logs.insert(X, shown);
        if is_told {
            end.notices.insert(Notice::Recoverable(head(&story, x2.0)));
        }
        !lost_versions(&known_to(HONEST[0], &story), &end).is_empty()
    };
    assert!(!is_lost(&[x2], false));
    assert!(is_lost(&[x1], false));
    assert!(!is_lost(&[x1], true));
}

/// How a log is closed.
#[derive(Clone, Copy)]
enum Cutting {
    Nothing,
    BeforeAll,
    EndIsMissing,
}

fn rename() -> Op {
    Op::Move {
        node: NODE,
        parent: NodeId::ROOT,
        name: "b".to_owned(),
    }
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
    // The author deletes it again, and somebody else names it.
    let deletion = Op::Delete {
        node: FOLDER,
        base: vec![version(x1, 0)],
    };
    let x2 = story.write(X, Some(x1), &[], vec![deletion.clone()]);
    story.write(a, None, &[], vec![deletion]);
    let both = sorted(vec![folder, id(&story, x2.0, 0)]);
    assert_eq!(lost_of_removed(&story, &[]), both);
    assert_eq!(lost_of_removed(&story, &[x2]), []);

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
    let is_lost_if = |removals: &[&[usize]], missing: &[usize], is_told: bool| {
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
        if is_told {
            end.notices.insert(Notice::UnconfirmedDelete {
                delete: id(&story, x2.0, 0),
                versions: [id(&story, a1.0, 0)].into(),
            });
        }
        lost_versions(&run, &end) == [id(&story, a1.0, 0)]
    };
    let is_lost = |removals: &[&[usize]], missing: &[usize]| is_lost_if(removals, missing, false);
    let [x1, x2, x3] = [1, 2, 3];
    assert!(!is_lost(&[], &[]));
    assert!(!is_lost(&[&[x2]], &[]));
    assert!(is_lost(&[&[x1]], &[]));
    assert!(is_lost(&[&[]], &[]));
    // The message says that it waits, so it cannot have closed anything.
    assert!(is_lost_if(&[&[x2]], &[], true));
    // One removal is enough.
    assert!(!is_lost(&[&[], &[x3]], &[]));
    // The number is enough only as long as no removal is here.
    assert!(!is_lost(&[&[x3]], &[x3]));
    assert!(is_lost(&[&[x3], &[x1]], &[x3]));
    assert!(is_lost(&[&[x3], &[]], &[x3]));
}

/// Another entry has the number of the missing end. A member vouches for it, but its deletion needs
/// the user.
#[test]
fn oracle_wants_a_question_about_another_branch() {
    let a = (HONEST[0], 1);
    let mut story = Story::default();
    let a1 = story.write(a, None, &[], vec![put(1, &[])]);
    let x1 = story.write(X, None, &[a1], vec![]);
    let x2a = story.write(X, Some(x1), &[], vec![]);
    let x2b = story.write(X, Some(x1), &[], vec![delete(version(a1, 0))]);
    story.cut_device(X.0, &[x2a]);
    let b1 = story.write((HONEST[1], 1), None, &[x2b], vec![]);
    let deletion = id(&story, x2b.0, 0);
    let [last_a, last_x, last_b] = [a1, x2b, b1].map(|step| head(&story, step.0));
    let v1 = id(&story, a1.0, 0);
    story.lose(x2a);
    let run = known_to(a.0, &story);
    let mut end = Snapshot::default();
    for last in [last_a, last_x, last_b] {
        end.logs.insert(last.entry.log(), log(&[last]));
    }
    open(&mut end, v1.entry, v1.op);
    assert_eq!(lost_versions(&run, &end), [deletion]);
    let question = |versions: &[OpId]| Notice::UnconfirmedDelete {
        delete: deletion,
        versions: versions.iter().copied().collect(),
    };
    // It has to be about the version that is left.
    end.notices.insert(question(&[deletion]));
    assert_eq!(lost_versions(&run, &end), [deletion]);
    end.notices = [question(&[v1])].into();
    assert_eq!(lost_versions(&run, &end), []);
}

/// The user has to be asked about a deletion or an unpinning that has no effect.
#[test]
fn oracle_misses_every_question() {
    for name in [
        "deletion_past_a_removal_waits_for_the_owner",
        "unpin_past_a_removal_waits_for_the_owner",
        // This one is also settled.
        "settle_does_not_stop_an_entry",
    ] {
        let waiting = scenario(name);
        let run = run_of(&waiting);
        let mut end = waiting.expected.clone();
        let mut asked = std::mem::take(&mut end.notices).into_iter();
        let (
            Some(
                Notice::UnconfirmedDelete { delete: op, .. }
                | Notice::UnconfirmedUnpin { unpin: op, .. },
            ),
            None,
        ) = (asked.next(), asked.next())
        else {
            panic!("{name} has one question");
        };
        assert_eq!(lost_versions(&run, &end), [op], "{name}");
        // Without the version or the pin, there is nothing to ask.
        for node in end.nodes.values_mut() {
            node.versions.clear();
        }
        end.pins.clear();
        assert!(!lost_versions(&run, &end).contains(&op), "{name}");
    }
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
            wanted: BTreeMap::new(),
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

    // B has the entry in time, but not its key. So it could not apply the entry.
    let mut run = Run {
        story: theft.story.clone(),
        events: early
            .iter()
            .map(|(id, step)| (*id, Event::Got(*step)))
            .collect(),
        stolen: BTreeSet::from([X.0, Y.0]),
        wanted: BTreeMap::new(),
    };
    let mut end = Snapshot::default();
    end.logs.insert(X, log(&hidden));
    assert_eq!(imposed(&run, &end), []);
    assert_eq!(run.events[3], (b, Event::Got(x2)));
    run.events[3].1 = Event::Locked(x2);
    run.events.push((b, Event::Got(x2)));
    assert_eq!(imposed(&run, &end), hidden);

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
        wanted: BTreeMap::new(),
    };
    let mut end = Snapshot::default();
    end.logs.insert(X, log(&[head(&theft.story, theft.x1.0)]));
    assert_eq!(imposed(&run, &end), []);
    // An entry that does not act is nobody's problem.
    assert_eq!(imposed(&run, &Snapshot::default()), []);
}

/// The user can want an entry back that nobody had applied, and then those before it come too.
#[test]
fn oracle_knows_what_the_user_wanted() {
    // Which entry the user wants, and which one is named for that.
    let is_imposed = |wanted: usize, named: Option<usize>, is_known: bool| {
        let mut story = Story::default();
        story.cut_device(X.0, &[]);
        let x1 = story.write(X, None, &[], vec![]);
        let x2 = story.write(X, Some(x1), &[], vec![]);
        let x3 = story.write(X, Some(x2), &[], vec![]);
        let all = [x1, x2, x3];
        let named: Vec<StepNo> = named.map(|named| all[named]).into_iter().collect();
        let a1 = story.write((HONEST[0], 1), None, &named, vec![]);
        let mut run = known_to(HONEST[0], &story);
        run.stolen.insert(X.0);
        run.wanted.insert(a1, all[wanted]);
        if !is_known {
            run.events.retain(|(_, event)| *event != Event::Got(a1));
        }
        let mut end = Snapshot::default();
        end.logs.insert(X, log(&[head(&story, x2.0)]));
        let heads = [x1, x2].map(|step| head(&story, step.0));
        let imposed = imposed(&run, &end);
        heads.map(|head| imposed.contains(&head))
    };
    assert_eq!(is_imposed(1, Some(1), true), [false, false]);
    assert_eq!(is_imposed(2, Some(2), true), [false, false]);
    assert_eq!(is_imposed(0, Some(0), true), [false, true]);
    // To name more than the user wants is no reason.
    assert_eq!(is_imposed(0, Some(1), true), [false, true]);
    assert_eq!(is_imposed(1, Some(0), true), [true, true]);
    assert_eq!(is_imposed(1, None, true), [true, true]);
    assert_eq!(is_imposed(1, Some(1), false), [true, true], "no A:1");
}

/// B wants X:2 back when it is removed already. A vouches for X:2 without a reason of its own.
#[test]
fn wish_of_a_removed_device_is_no_reason() {
    let [a, b] = HONEST;
    let is_imposed = |b_is_removed: bool| {
        let mut story = Story::default();
        story.cut_device(X.0, &[]);
        if b_is_removed {
            story.cut_device(b, &[]);
        }
        let x1 = story.write(X, None, &[], vec![]);
        let b1 = story.write((b, 1), None, &[x1], vec![]);
        story.write((a, 1), None, &[x1], vec![]);
        let mut run = known_to(a, &story);
        run.stolen.insert(X.0);
        run.wanted.insert(b1, x1);
        let mut end = Snapshot::default();
        end.logs.insert(X, log(&[head(&story, x1.0)]));
        !imposed(&run, &end).is_empty()
    };
    assert!(is_imposed(true));
    assert!(!is_imposed(false));
}

/// The user wants X:2 back, but it still waits. So nobody applies it, and it must not act.
#[test]
fn wanted_entry_that_waits_is_imposed() {
    let mut story = Story::default();
    let y1 = story.write(Y, None, &[], vec![]);
    story.lose(y1);
    story.cut_device(X.0, &[]);
    let x1 = story.write(X, None, &[], vec![]);
    let x2 = story.write(X, Some(x1), &[y1], vec![]);
    let a1 = story.write((HONEST[0], 1), None, &[x2], vec![]);
    let mut run = known_to(HONEST[0], &story);
    run.stolen.insert(X.0);
    run.wanted.insert(a1, x2);
    let mut end = Snapshot::default();
    end.logs.insert(X, log(&[head(&story, x2.0)]));
    assert_eq!(imposed(&run, &end), [head(&story, x2.0)]);
}

/// An entry of Y names X:2 when X is already removed. What Y has written before decides if it can
/// vouch.
#[test]
fn oracle_knows_who_can_vouch() {
    let imposed = |first: Option<Content>, change: fn(&mut Story, [StepNo; 3])| {
        let mut story = Story::default();
        let x1 = story.write(X, None, &[], vec![]);
        let removal = story.cut_device(X.0, &[x1]);
        let x2 = story.write(X, Some(x1), &[], vec![]);
        let y1 = match first {
            None => story.write(Y, None, &[], vec![]),
            Some(content) => story.unreadable(Y, None, content),
        };
        let y2 = story.write(Y, Some(y1), &[x2], vec![]);
        let removal_of_y = story.cut_device(Y.0, &[y2]);
        change(&mut story, [x2, y1, y2]);
        let mut run = known_to(HONEST[0], &story);
        run.stolen = BTreeSet::from([X.0, Y.0]);
        assert_eq!(run.events[1].1, Event::Got(removal));
        assert_eq!(
            run.events.last(),
            Some(&(HONEST[0], Event::Got(removal_of_y)))
        );
        let mut end = Snapshot::default();
        end.logs.insert(X, log(&[head(&story, x2.0)]));
        let imposed = imposed(&run, &end);
        assert!(imposed.is_empty() || imposed == [head(&story, x2.0)]);
        !imposed.is_empty()
    };
    assert!(!imposed(None, |_, _| {}), "Y:2 can vouch");
    for content in [Content::Damaged, Content::Locked, Content::NewerFormat] {
        assert!(imposed(Some(content), |_, _| {}), "Y:1 cannot be read");
    }
    let missing = imposed(None, |story, [_, y1, _]| story.lose(y1));
    assert!(missing, "Y:1 is missing");
    let refused = imposed(None, |story, [_, y1, _]| story.set_number(y1, 7));
    assert!(refused, "Y:1 is refused");
    let wrong_name = imposed(None, |story, [x2, _, y2]| story.misnumber(y2, x2, 9));
    assert!(wrong_name, "Y:2 names another entry");
}

/// X:2 came before the removal of X, but it named an entry of Y that was not here. So the device had
/// the entry, but had not applied it.
#[test]
fn entry_that_still_waited_is_imposed() {
    let is_imposed = |change: fn(&mut Story, StepNo) -> Option<StepNo>, is_early: bool| {
        let mut story = Story::default();
        let y1 = story.write(Y, None, &[], vec![]);
        let x1 = story.write(X, None, &[], vec![]);
        let x2 = story.write(X, Some(x1), &[y1], vec![]);
        let removal = story.cut_device(X.0, &[x1]);
        let extra = change(&mut story, y1);
        let mut order = vec![x1, x2, removal, y1];
        if is_early {
            order = vec![x1, y1, x2, removal];
        }
        order.splice(0..0, extra);
        let events = order.into_iter().map(|step| (HONEST[0], Event::Got(step)));
        let run = Run {
            events: events.collect(),
            story: story.clone(),
            stolen: BTreeSet::from([X.0]),
            wanted: BTreeMap::new(),
        };
        let mut end = Snapshot::default();
        end.logs.insert(X, log(&[head(&story, x2.0)]));
        let imposed = imposed(&run, &end);
        assert!(imposed.is_empty() || imposed == [head(&story, x2.0)]);
        !imposed.is_empty()
    };
    assert!(is_imposed(|_, _| None, false));
    assert!(!is_imposed(|_, _| None, true));
    // Nothing waits for an entry of a log that has ended.
    assert!(!is_imposed(|story, _| Some(story.cut_log(Y, None)), false));
    assert!(!is_imposed(
        |story, _| Some(story.cut_device(Y.0, &[])),
        false
    ));
    // This end is not here yet, and that one is of another log.
    assert!(is_imposed(
        |story, y1| Some(story.cut_log(Y, Some(y1))),
        false
    ));
    assert!(is_imposed(
        |story, y1| Some(story.cut_device(Y.0, &[y1])),
        false
    ));
    assert!(is_imposed(
        |story, _| Some(story.cut_log((Y.0, 2), None)),
        false
    ));
}

/// The device had the entry before the removal, but it could not read the one that has to act first.
#[test]
fn entry_after_a_locked_one_is_imposed() {
    let a = HONEST[0];
    // Whether X:2 follows the locked entry or names it.
    for follows in [true, false] {
        let mut story = Story::default();
        let (first, last) = match follows {
            true => {
                let x1 = story.write(X, None, &[], vec![]);
                (x1, story.write(X, Some(x1), &[], vec![]))
            }
            false => {
                let y1 = story.write(Y, None, &[], vec![]);
                (y1, story.write(X, None, &[y1], vec![]))
            }
        };
        let removal = story.cut_device(X.0, &[]);
        let imposed_after = |start: Event| {
            let rest = [last, removal, first].map(Event::Got);
            let events = [start].into_iter().chain(rest);
            let run = Run {
                events: events.map(|event| (a, event)).collect(),
                story: story.clone(),
                stolen: BTreeSet::from([X.0]),
                wanted: BTreeMap::new(),
            };
            let mut end = Snapshot::default();
            end.logs.insert(X, log(&[head(&story, last.0)]));
            imposed(&run, &end).into_iter().collect::<BTreeSet<_>>()
        };
        let mut all = BTreeSet::from([head(&story, last.0)]);
        if follows {
            all.insert(head(&story, first.0));
        }
        assert_eq!(imposed_after(Event::Locked(first)), all);
        assert_eq!(imposed_after(Event::Got(first)), BTreeSet::new());
    }
}

/// B applied X:1 in time and vouched for it. It does not matter that B is removed later.
#[test]
fn reason_of_a_removed_device_counts() {
    let [a, b] = HONEST;
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let removal = story.cut_device(X.0, &[]);
    let b1 = story.write((b, 1), None, &[x1], vec![]);
    let a1 = story.write((a, 1), None, &[x1, b1], vec![]);
    let removal_of_b = story.cut_device(b, &[b1]);
    let events = |b_is_late: bool| {
        let of_b = match b_is_late {
            false => [x1, removal, b1],
            true => [removal, x1, b1],
        };
        let of_a = [removal, x1, b1, a1, removal_of_b];
        let of_b = of_b.map(|step| (b, Event::Got(step)));
        [&of_b[..], &of_a.map(|step| (a, Event::Got(step)))].concat()
    };
    let imposed_in = |events: Vec<(DeviceId, Event)>| {
        let run = Run {
            events,
            story: story.clone(),
            stolen: BTreeSet::from([X.0]),
            wanted: BTreeMap::new(),
        };
        let mut end = Snapshot::default();
        end.logs.insert(X, log(&[head(&story, x1.0)]));
        imposed(&run, &end)
    };
    assert_eq!(imposed_in(events(false)), []);
    assert_eq!(imposed_in(events(true)), [head(&story, x1.0)]);
}

/// The first removal covers X:2, so the device applied it. The second one does not.
#[test]
fn entry_inside_the_known_removals_has_a_reason() {
    let a = HONEST[0];
    let mut story = Story::default();
    let x1 = story.write(X, None, &[], vec![]);
    let x2 = story.write(X, Some(x1), &[], vec![]);
    let first = story.cut_device(X.0, &[x2]);
    let second = story.cut_device(X.0, &[x1]);
    let a1 = story.write((a, 1), None, &[x2], vec![]);
    let imposed_after = |order: [StepNo; 5]| {
        let events = order.map(|step| (a, Event::Got(step)));
        let run = Run {
            events: events.to_vec(),
            story: story.clone(),
            stolen: BTreeSet::from([X.0]),
            wanted: BTreeMap::new(),
        };
        let mut end = Snapshot::default();
        end.logs.insert(X, log(&[head(&story, x2.0)]));
        imposed(&run, &end)
    };
    assert_eq!(imposed_after([first, x1, x2, second, a1]), []);
    let late = imposed_after([first, second, x1, x2, a1]);
    assert_eq!(late, [head(&story, x2.0)]);
}

/// A hidden entry is not fine because some entry vouches for it. It has to be one of another stolen
/// device that is still a member, and to name this one.
#[test]
fn only_another_thief_can_be_the_reason() {
    // Who vouches, and whether for X:2 or only for X:1.
    let is_imposed = |vouchers: &[(LogId, bool)], is_y_removed: bool| {
        let mut story = Story::default();
        let x1 = story.write(X, None, &[], vec![]);
        story.cut_device(X.0, &[x1]);
        let x2 = story.write(X, Some(x1), &[], vec![]);
        if is_y_removed {
            story.cut_device(Y.0, &[]);
        }
        for (log, names_it) in vouchers {
            let named = if *names_it { x2 } else { x1 };
            story.write(*log, None, &[named], vec![]);
        }
        let mut run = known_to(HONEST[0], &story);
        run.stolen = BTreeSet::from([X.0, Y.0]);
        let mut end = Snapshot::default();
        end.logs.insert(X, log(&[head(&story, x2.0)]));
        !imposed(&run, &end).is_empty()
    };
    let b = (HONEST[1], 1);
    assert!(!is_imposed(&[(Y, true)], false));
    assert!(is_imposed(&[(Y, false)], false));
    assert!(is_imposed(&[((X.0, 2), true)], false));
    // B had no reason itself, whatever else is there.
    assert!(is_imposed(&[(b, true)], false));
    assert!(is_imposed(&[(b, true), (Y, false)], false));
    assert!(is_imposed(&[(b, true), (Y, true)], true));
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
    let imposed_in = |story: &Story, steps: &[StepNo]| {
        let run = Run {
            // The thief has always had it.
            events: [(X.0, x1), (X.0, x2)]
                .into_iter()
                .chain(steps.iter().map(|step| (a, *step)))
                .map(|(device, step)| (device, Event::Got(step)))
                .collect(),
            story: story.clone(),
            stolen: BTreeSet::from([X.0]),
            wanted: BTreeMap::new(),
        };
        imposed(&run, &end)
    };
    let hidden = [head(&story, x1.0)];
    assert_eq!(imposed_in(&story, &[removal, x1]), hidden);
    assert_eq!(imposed_in(&story, &[removal, x1, x2]), []);
    // The right hash with another number is another entry, and nobody has it.
    let mut wrong = story.clone();
    wrong.misnumber(removal, x2, 9);
    assert_eq!(imposed_in(&wrong, &[removal, x1, x2]), hidden);
}
