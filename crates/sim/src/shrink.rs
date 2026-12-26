//! Makes a failing history short, and prints it as code.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use model::input::{Input, LogId};
use wire::{ChunkRef, DeviceId, Hash32, LogHead, Manifest, Mtime, NodeId, Op, VersionId};

use crate::deliver::{held, readable, received, sees, wrote};
use crate::generate::{Event, Look, Run};
use crate::oracle::Known;
use crate::story::{Action, Body, RIGHT, Step, StepNo, Story, Write, node_id, step_of};

/// Takes parts out of a history as long as it still has the same failure. Panics if there is none
/// at first.
///
/// `failure` tells what is wrong with a history. It should say only what kind of failure it is:
/// steps and devices change on the way.
///
/// `look` has to be the one that made the history. Devices promise a lot in a random history: they
/// name and settle only what they may, they vouch, and all that are left end with the same. A
/// shorter history keeps these promises. Otherwise it could fail because of what a device does in
/// it that none would do, although the rules are right.
pub fn shrink<F: PartialEq>(run: Run, look: Look<'_>, failure: impl Fn(&Run) -> Option<F>) -> Run {
    let first = failure(&run);
    assert!(first.is_some(), "there is no failure to keep");
    let known = broken_promises(&run, look);
    let fails = |run: &Run| failure(run) == first && broken_promises(run, look).is_subset(&known);
    let mut run = run;
    loop {
        let before = run.clone();
        shrink_steps(&mut run, &fails);
        shrink_events(&mut run, &fails);
        shrink_entries(&mut run, &fails);
        if run == before {
            break;
        }
    }
    // Other numbers of steps mean other hashes, and the failure may depend on them.
    let numbers = run.story.numbers();
    let new = |step: StepNo| StepNo(place(&numbers, step));
    let known = known.into_iter().filter_map(|broken| match broken {
        Broken::Writes(step) => numbers.contains(&step).then(|| Broken::Writes(new(step))),
        Broken::Settles(step) => numbers.contains(&step).then(|| Broken::Settles(new(step))),
        Broken::Names(step, named) => (numbers.contains(&step) && numbers.contains(&named))
            .then(|| Broken::Names(new(step), new(named))),
        Broken::HasToVouch(_) | Broken::IsIncomplete(_) => Some(broken),
    });
    let known: BTreeSet<Broken> = known.collect();
    let fails = |run: &Run| failure(run) == first && broken_promises(run, look).is_subset(&known);
    keep_if(&mut run, &fails, |run| *run = renumbered(run));
    run
}

/// What an honest device does not do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Broken {
    /// The author knew that it was removed.
    Writes(StepNo),
    /// The author did not see the second entry, but named it in the first one.
    Names(StepNo, StepNo),
    /// The author settled something that it did not have to decide about.
    Settles(StepNo),
    /// The device was not removed, and there is something left that it has to vouch for.
    HasToVouch(DeviceId),
    /// The device was not removed, and it does not have everything that has arrived.
    IsIncomplete(DeviceId),
}

fn broken_promises(run: &Run, look: Look<'_>) -> BTreeSet<Broken> {
    let inputs = run.story.numbered();
    let removed = run.story.removed();
    let mut broken = BTreeSet::new();
    for step in run.story.numbers() {
        let Some(entry) = entry(&run.story, step) else {
            continue;
        };
        let author = entry.log.0;
        if run.stolen.contains(&author) {
            continue;
        }
        let events = run.events_of(author);
        // Without its author, an entry is as if the author had seen nothing.
        let count = events.iter().position(|event| *event == Event::Got(step));
        let before = &events[..count.unwrap_or(0)];
        let knows = |step: &StepNo| {
            matches!(run.story.step(*step).action,
                Action::CutDevice { device, .. } if device == author)
        };
        let had = held(before);
        if had.iter().any(knows) {
            broken.insert(Broken::Writes(step));
        }
        let Body::Readable { deps, ops, .. } = &entry.body else {
            continue;
        };
        let settles = ops.iter().any(|op| matches!(op, Op::Settle { .. }));
        if settles || !deps.is_empty() {
            let received = received(&inputs, before);
            let seen = sees(look, &inputs, before, author);
            // This takes long, and only a few entries need it.
            let needs_more = settles || run.wanted.contains_key(&step);
            let known = needs_more.then(|| Known::new(&received));
            let acting: BTreeSet<Hash32> =
                known.iter().flat_map(|k| k.before(&seen.tips)).collect();
            for (dep, _) in deps {
                let head = match &inputs[dep] {
                    Input::Entry(dep) => dep.head(),
                    Input::Cut(_) => unreachable!("only entries are named"),
                };
                let is_wanted = run.wanted.get(&step) == Some(dep);
                let is_seen = seen.tips.contains(&head)
                    || seen.vouch.contains(&head)
                    || known.as_ref().is_some_and(|known| {
                        is_wanted && known.may_vouch(&head, &acting, &seen.lost)
                    });
                if !is_seen {
                    broken.insert(Broken::Names(step, *dep));
                }
            }
            let is_own =
                |step| matches!(&inputs[&step], Input::Entry(entry) if entry.at.device == author);
            let wrote = wrote(before, is_own).into_iter();
            let wrote = wrote.filter_map(|step| match &inputs[&step] {
                Input::Entry(entry) => Some(entry.hash),
                Input::Cut(_) => None,
            });
            let wrote: BTreeSet<Hash32> = wrote.collect();
            let Input::Entry(built) = &inputs[&step] else {
                unreachable!("{step:?} is an entry");
            };
            if known.is_some_and(|known| !known.may_settle(built, &acting, &seen.lost, &wrote)) {
                broken.insert(Broken::Settles(step));
            }
        }
        for named in ops.iter().flat_map(named_in) {
            if !had.contains(&named) {
                broken.insert(Broken::Names(step, named));
            }
        }
    }
    let arrived = arrived(&run.story);
    for device in run.devices().difference(&removed) {
        let events = run.events_of(*device);
        if readable(&events) != arrived {
            broken.insert(Broken::IsIncomplete(*device));
        }
        if !sees(look, &inputs, &events, *device).vouch.is_empty() {
            broken.insert(Broken::HasToVouch(*device));
        }
    }
    broken
}

/// The entries that this operation names, or whose operations it names.
fn named_in(op: &Op) -> Vec<StepNo> {
    match op {
        Op::Settle { entry } => return step_of(entry.hash).into_iter().collect(),
        Op::Restate { last, against, .. } => {
            let names = [last].into_iter().chain(against);
            return names.filter_map(|name| step_of(name.hash)).collect();
        }
        _ => {}
    }
    let versions = match op {
        Op::Put { base, .. } | Op::Delete { base, .. } => &base[..],
        Op::Pin { version, .. } => std::slice::from_ref(version),
        Op::Unpin { pins, .. } => &pins[..],
        _ => &[],
    };
    let steps = versions.iter().filter_map(|version| match version {
        VersionId::OtherEntry { hash, .. } => step_of(*hash),
        VersionId::SameEntry { .. } => None,
    });
    steps.collect()
}

fn keep_if(run: &mut Run, fails: &impl Fn(&Run) -> bool, change: impl FnOnce(&mut Run)) {
    let mut changed = run.clone();
    change(&mut changed);
    if changed != *run && fails(&changed) {
        *run = changed;
    }
}

/// Many steps at once first, because every try can be slow.
fn shrink_steps(run: &mut Run, fails: &impl Fn(&Run) -> bool) {
    let mut size = run.story.numbers().len();
    while size > 0 {
        let mut end = run.story.numbers().len();
        while end > 0 {
            let start = end.saturating_sub(size);
            let steps = run.story.numbers()[start..end].to_vec();
            keep_if(run, fails, |run| {
                for step in steps {
                    remove_step(run, step);
                }
            });
            end = start;
        }
        size /= 2;
    }
    // Whoever has named the last entry of a branch can name the one before it.
    for step in run.story.numbers().into_iter().rev() {
        let Some(prev) = entry(&run.story, step).and_then(|entry| entry.prev) else {
            continue;
        };
        keep_if(run, fails, |run| {
            for other in run.story.numbers() {
                if entry(&run.story, other).is_some()
                    && let Body::Readable { deps, .. } = &mut run.story.entry_mut(other).body
                {
                    for (dep, _) in deps.iter_mut().filter(|(dep, _)| *dep == step) {
                        *dep = prev;
                    }
                }
            }
            for wanted in run.wanted.values_mut().filter(|wanted| **wanted == step) {
                *wanted = prev;
            }
            remove_step(run, step);
        });
    }
    // Without its removal, a device has to have everything in the end.
    for step in run.story.numbers() {
        if matches!(run.story.step(step).action, Action::CutDevice { .. }) {
            keep_if(run, fails, |run| {
                remove_step(run, step);
                complete(run);
            });
        }
    }
}

fn remove_step(run: &mut Run, step: StepNo) {
    run.story = run.story.without(step);
    run.wanted
        .retain(|voucher, wanted| ![*voucher, *wanted].contains(&step));
    remove_events(run, |event| {
        event == Event::Lost(step) || event.arrival().is_some_and(|arrival| arrival.step == step)
    });
}

/// All devices that are left get what has arrived somewhere and they do not have.
fn complete(run: &mut Run) {
    let arrived = arrived(&run.story);
    for device in run.devices().difference(&run.story.removed()) {
        let had = readable(&run.events_of(*device));
        let missing = arrived.difference(&had);
        run.events
            .extend(missing.map(|step| (*device, Event::Got(*step))));
    }
}

fn arrived(story: &Story) -> BTreeSet<StepNo> {
    let steps = story.numbers().into_iter();
    steps.filter(|step| !story.step(*step).lost).collect()
}

/// A device, a restored backup, a loss, an arrival that could not be read or a second one. Other arrivals
/// stay, or the devices would not have the same steps.
fn shrink_events(run: &mut Run, fails: &impl Fn(&Run) -> bool) {
    for device in run.devices() {
        keep_if(run, fails, |run| {
            run.events.retain(|(other, _)| *other != device);
        });
    }
    let mut at = run.events.len();
    while at > 0 {
        at -= 1;
        let Some((device, event)) = run.events.get(at).copied() else {
            continue;
        };
        let count = run.events[..at]
            .iter()
            .filter(|(id, _)| *id == device)
            .count();
        let is_spare = match event {
            Event::Got(step) => readable(&run.events_of(device)[..count]).contains(&step),
            _ => true,
        };
        if is_spare {
            keep_if(run, fails, |run| remove_event(run, at));
        }
    }
}

fn remove_events(run: &mut Run, is_gone: impl Fn(Event) -> bool) {
    for at in (0..run.events.len()).rev() {
        if is_gone(run.events[at].1) {
            remove_event(run, at);
        }
    }
}

/// A backup is counted in events of its device, so these numbers follow.
fn remove_event(run: &mut Run, at: usize) {
    let (device, _) = run.events.remove(at);
    let before = |(id, _): &&(_, Event)| *id == device;
    let count = run.events[..at].iter().filter(before).count();
    for (id, event) in &mut run.events[at..] {
        if let Event::Restored(backup) = event
            && *id == device
            && *backup > count
        {
            *backup -= 1;
        }
    }
}

fn shrink_entries(run: &mut Run, fails: &impl Fn(&Run) -> bool) {
    for step in run.story.numbers() {
        for op in (0..ops(&run.story, step).len()).rev() {
            keep_if(run, fails, |run| {
                run.story = run.story.without_op(step, op as u16);
            });
        }
        for op in 0..ops(&run.story, step).len() {
            for version in (0..base_len(&ops(&run.story, step)[op])).rev() {
                keep_if(run, fails, |run| {
                    if let Some(Op::Put { base, .. } | Op::Delete { base, .. }) =
                        ops_mut(&mut run.story, step).get_mut(op)
                    {
                        base.remove(version);
                    }
                });
            }
        }
        shrink_counts(run, fails, step);
        let Some(entry) = entry(&run.story, step) else {
            continue;
        };
        if let Body::Readable { deps, .. } = &entry.body {
            for dep in (0..deps.len()).rev() {
                keep_if(run, fails, |run| {
                    if let Body::Readable { deps, .. } = &mut run.story.entry_mut(step).body {
                        let (named, _) = deps.remove(dep);
                        // Then the entry does not vouch for it any more.
                        run.wanted
                            .retain(|voucher, wanted| (*voucher, *wanted) != (step, named));
                    }
                });
            }
            keep_if(run, fails, |run| run.story.set_wall_time(step, 0));
        }
        keep_if(run, fails, |run| run.story.entry_mut(step).epoch = None);
        keep_if(run, fails, |run| run.story.entry_mut(step).seq = None);
    }
}

/// A `Restate` that names more entries than there are looks as if it needed all of them.
fn shrink_counts(run: &mut Run, fails: &impl Fn(&Run) -> bool, step: StepNo) {
    for op in 0..ops(&run.story, step).len() {
        while let Op::Restate { count, .. } = ops(&run.story, step)[op] {
            for new in [1, count / 2, count.saturating_sub(1)] {
                if (1..count).contains(&new) {
                    keep_if(run, fails, |run| {
                        if let Op::Restate { count, .. } = &mut ops_mut(&mut run.story, step)[op] {
                            *count = new.min(*count);
                        }
                    });
                }
            }
            if matches!(ops(&run.story, step)[op], Op::Restate { count: now, .. } if now == count) {
                break;
            }
        }
    }
}

fn entry(story: &Story, step: StepNo) -> Option<&Write> {
    match &story.step(step).action {
        Action::Write(entry) => Some(entry),
        _ => None,
    }
}

fn ops(story: &Story, step: StepNo) -> &[Op] {
    match entry(story, step).map(|entry| &entry.body) {
        Some(Body::Readable { ops, .. }) => ops,
        _ => &[],
    }
}

fn ops_mut(story: &mut Story, step: StepNo) -> &mut [Op] {
    match &mut story.entry_mut(step).body {
        Body::Readable { ops, .. } => ops,
        Body::Unreadable(_) => &mut [],
    }
}

fn base_len(op: &Op) -> usize {
    match op {
        Op::Put { base, .. } | Op::Delete { base, .. } => base.len(),
        _ => 0,
    }
}

fn place(numbers: &[StepNo], step: StepNo) -> usize {
    numbers.binary_search(&step).expect("the step is there")
}

/// The same history without gaps between the numbers of the steps.
fn renumbered(run: &Run) -> Run {
    let numbers = run.story.numbers();
    let new = |step: &StepNo| StepNo(place(&numbers, *step));
    let events = run.events.iter().map(|(device, event)| {
        let event = match event {
            Event::Got(step) => Event::Got(new(step)),
            Event::Locked(step) => Event::Locked(new(step)),
            Event::Damaged(step) => Event::Damaged(new(step)),
            Event::NewerFormat(step) => Event::NewerFormat(new(step)),
            Event::Lost(step) => Event::Lost(new(step)),
            Event::Restored(_) => *event,
        };
        (*device, event)
    });
    Run {
        events: events.collect(),
        story: run.story.renumbered(),
        stolen: run.stolen.clone(),
        wanted: (run.wanted.iter())
            .map(|(step, wanted)| (new(step), new(wanted)))
            .collect(),
    }
}

/// A function in Rust that makes this history. It can be put into a test as it is.
pub fn as_code(run: &Run) -> String {
    let mut lines = vec!["let mut story = Story::default();".to_owned()];
    for (no, step) in run.story.steps.iter().enumerate() {
        match step {
            None => lines.push("story.skip();".to_owned()),
            Some(step) => print_step(&mut lines, no, step),
        }
    }
    let events = run.events.iter().map(|(device, event)| {
        let event = match event {
            Event::Got(step) => format!("Got(s{})", step.0),
            Event::Locked(step) => format!("Locked(s{})", step.0),
            Event::Damaged(step) => format!("Damaged(s{})", step.0),
            Event::NewerFormat(step) => format!("NewerFormat(s{})", step.0),
            Event::Lost(step) => format!("Lost(s{})", step.0),
            Event::Restored(count) => format!("Restored({count})"),
        };
        format!("({}, {event})", print_device(*device))
    });
    let stolen = run.stolen.iter().map(|device| print_device(*device));
    let wanted = run.wanted.iter();
    let wanted = wanted.map(|(step, wanted)| format!("(s{}, s{})", step.0, wanted.0));
    lines.push(format!(
        "Run {{ story, events: vec![{}], stolen: BTreeSet::from([{}]), \
         wanted: BTreeMap::from([{}]) }}",
        join(events),
        join(stolen),
        join(wanted)
    ));
    // A step that nothing names needs no name.
    for no in 0..run.story.steps.len() {
        let start = format!("let s{no} = ");
        let is_used = lines
            .iter()
            .any(|line| !line.starts_with(&start) && has_word(line, &format!("s{no}")));
        if !is_used {
            for line in &mut lines {
                if let Some(call) = line.strip_prefix(&start) {
                    *line = call.to_owned();
                }
            }
        }
    }
    const EVENTS: &str = "hikae_sim::generate::Event";
    // In the order that the formatter wants.
    let imports: [(&str, &[&str]); 6] = [
        (
            EVENTS,
            &[
                "Damaged",
                "Got",
                "Locked",
                "Lost",
                "NewerFormat",
                "Restored",
            ],
        ),
        ("hikae_sim::generate", &["Run"]),
        (
            "hikae_sim::story",
            &[
                "Story",
                "node_id",
                "restate",
                "restate_against",
                "settle",
                "version",
            ],
        ),
        ("model::input", &["Content"]),
        ("std::collections", &["BTreeMap", "BTreeSet"]),
        (
            "wire",
            &[
                "ChunkRef",
                "DeviceId",
                "EntryRef",
                "EpochId",
                "Hash32",
                "LogHead",
                "Manifest",
                "Mtime",
                "NodeId",
                "NodeKind",
                "Op",
                "VersionId",
            ],
        ),
    ];
    let mut code = "fn history() -> hikae_sim::generate::Run {\n".to_owned();
    for (path, names) in imports {
        // The contents of an entry have the same names as events, which are only in the last line.
        let first = if path == EVENTS { lines.len() - 1 } else { 0 };
        let is_used = |name: &&&str| lines[first..].iter().any(|line| has_word(line, name));
        let used: Vec<&str> = names.iter().filter(is_used).copied().collect();
        let _ = match used[..] {
            [] => Ok(()),
            [name] => writeln!(code, "    use {path}::{name};"),
            _ => writeln!(code, "    use {path}::{{{}}};", used.join(", ")),
        };
    }
    code.push('\n');
    for line in lines {
        let _ = writeln!(code, "    {line}");
    }
    code + "}\n"
}

fn has_word(line: &str, word: &str) -> bool {
    line.split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|found| found == word)
}

fn print_step(lines: &mut Vec<String>, no: usize, step: &Step) {
    let name = |step: &StepNo| format!("s{}", step.0);
    let some = |step: &Option<StepNo>| match step {
        Some(step) => format!("Some(s{})", step.0),
        None => "None".to_owned(),
    };
    match &step.action {
        Action::CutLog { log, at } => {
            lines.push(format!(
                "let s{no} = story.cut_log({}, {});",
                print_log(*log),
                some(&at.map(|(at, _)| at))
            ));
            print_wrong_numbers(lines, no, at.as_slice());
        }
        Action::CutDevice {
            device,
            at,
            is_whole,
        } => {
            let call = match is_whole {
                true => "cut_device_with_list",
                false => "cut_device",
            };
            lines.push(format!(
                "let s{no} = story.{call}({}, &[{}]);",
                print_device(*device),
                join(at.iter().map(|(at, _)| name(at)))
            ));
            print_wrong_numbers(lines, no, at);
        }
        Action::Write(entry) => {
            let (log, prev) = (print_log(entry.log), some(&entry.prev));
            match &entry.body {
                Body::Unreadable(content) => lines.push(format!(
                    "let s{no} = story.unreadable({log}, {prev}, Content::{content:?});"
                )),
                Body::Readable {
                    deps,
                    wall_time_ms,
                    ops,
                } => {
                    lines.push(format!(
                        "let s{no} = story.write({log}, {prev}, &[{}], vec![{}]);",
                        join(deps.iter().map(|(dep, _)| name(dep))),
                        join(ops.iter().map(print_op))
                    ));
                    if *wall_time_ms != 0 {
                        lines.push(format!("story.set_wall_time(s{no}, {wall_time_ms});"));
                    }
                    print_wrong_numbers(lines, no, deps);
                    let names = ops.iter().flat_map(|op| match op {
                        Op::Settle { entry } => vec![entry],
                        Op::Restate { last, against, .. } => {
                            [last].into_iter().chain(against).collect()
                        }
                        _ => vec![],
                    });
                    let wrong = names.filter(|name| name.entry.seq != RIGHT);
                    let wrong =
                        wrong.filter_map(|name| Some((step_of(name.hash)?, Some(name.entry.seq))));
                    let wrong: Vec<_> = wrong.collect();
                    print_wrong_numbers(lines, no, &wrong);
                }
            }
            if let Some(epoch) = entry.epoch {
                lines.push(format!(
                    "story.set_epoch(s{no}, EpochId {{ number: {}, hash: {} }});",
                    epoch.number,
                    print_hash(epoch.hash)
                ));
            }
            if let Some(seq) = entry.seq {
                lines.push(format!("story.set_number(s{no}, {seq});"));
            }
        }
    }
    if step.lost {
        lines.push(format!("story.lose(s{no});"));
    }
}

fn print_wrong_numbers(lines: &mut Vec<String>, no: usize, names: &[(StepNo, Option<u64>)]) {
    for (name, seq) in names {
        if let Some(seq) = seq {
            lines.push(format!("story.misnumber(s{no}, s{}, {seq});", name.0));
        }
    }
}

fn join(items: impl Iterator<Item = String>) -> String {
    items.collect::<Vec<_>>().join(", ")
}

fn print_bytes(bytes: &[u8]) -> String {
    if bytes.iter().all(|byte| *byte == bytes[0]) {
        format!("[{}; {}]", bytes[0], bytes.len())
    } else {
        format!("{bytes:?}")
    }
}

fn print_hash(hash: Hash32) -> String {
    format!("Hash32({})", print_bytes(&hash.0))
}

fn print_device(device: DeviceId) -> String {
    format!("DeviceId({})", print_bytes(&device.0))
}

fn print_log((device, incarnation): LogId) -> String {
    format!("({}, {incarnation})", print_device(device))
}

pub(crate) fn print_node(node: NodeId) -> String {
    if node == NodeId::ROOT {
        return "NodeId::ROOT".to_owned();
    }
    match node.kind() {
        Some(kind) if node == node_id(node.0[0], kind) => {
            format!("node_id({}, NodeKind::{kind:?})", node.0[0])
        }
        _ => format!("NodeId({})", print_bytes(&node.0)),
    }
}

fn print_version(version: &VersionId) -> String {
    match version {
        VersionId::SameEntry { op } => format!("VersionId::SameEntry {{ op: {op} }}"),
        VersionId::OtherEntry { hash, op } => match step_of(*hash) {
            Some(step) => format!("version(s{}, {op})", step.0),
            None => format!(
                "VersionId::OtherEntry {{ hash: {}, op: {op} }}",
                print_hash(*hash)
            ),
        },
    }
}

fn print_chunks(chunks: &[ChunkRef]) -> String {
    let chunks = chunks.iter().map(|chunk| {
        format!(
            "ChunkRef {{ id: {}, len: {} }}",
            print_hash(chunk.id),
            chunk.len
        )
    });
    format!("vec![{}]", join(chunks))
}

fn print_op(op: &Op) -> String {
    let versions =
        |versions: &[VersionId]| format!("vec![{}]", join(versions.iter().map(print_version)));
    match op {
        Op::Create { node, parent, name } => format!(
            "Op::Create {{ node: {}, parent: {}, name: {name:?}.to_owned() }}",
            print_node(*node),
            print_node(*parent)
        ),
        Op::Put {
            node,
            base,
            manifest,
            mtime: Mtime { secs, nanos },
            exec,
        } => {
            let manifest = match manifest {
                Manifest::Inline(chunks) => format!("Manifest::Inline({})", print_chunks(chunks)),
                Manifest::Segmented { segments, size } => format!(
                    "Manifest::Segmented {{ segments: {}, size: {size} }}",
                    print_chunks(segments)
                ),
            };
            format!(
                "Op::Put {{ node: {}, base: {}, manifest: {manifest}, \
                 mtime: Mtime {{ secs: {secs}, nanos: {nanos} }}, exec: {exec} }}",
                print_node(*node),
                versions(base)
            )
        }
        Op::Move { node, parent, name } => format!(
            "Op::Move {{ node: {}, parent: {}, name: {name:?}.to_owned() }}",
            print_node(*node),
            print_node(*parent)
        ),
        Op::Delete { node, base } => format!(
            "Op::Delete {{ node: {}, base: {} }}",
            print_node(*node),
            versions(base)
        ),
        Op::PackAdded {
            storage_node,
            pack_id,
            chunks,
        } => format!(
            "Op::PackAdded {{ storage_node: {}, pack_id: {}, chunks: {} }}",
            print_device(*storage_node),
            print_hash(*pack_id),
            print_chunks(chunks)
        ),
        Op::PackRetired {
            storage_node,
            pack_id,
        } => format!(
            "Op::PackRetired {{ storage_node: {}, pack_id: {} }}",
            print_device(*storage_node),
            print_hash(*pack_id)
        ),
        Op::Ack { group } => format!("Op::Ack {{ group: {} }}", print_hash(*group)),
        Op::Pin { node, version } => format!(
            "Op::Pin {{ node: {}, version: {} }}",
            print_node(*node),
            print_version(version)
        ),
        Op::Unpin { node, pins } => format!(
            "Op::Unpin {{ node: {}, pins: {} }}",
            print_node(*node),
            versions(pins)
        ),
        Op::Settle { entry } => match step_of(entry.hash) {
            Some(step) => format!("settle(s{})", step.0),
            None => format!("Op::Settle {{ entry: {} }}", print_head(entry)),
        },
        Op::Restate {
            last,
            count,
            against,
        } => {
            let steps = against.iter().map(|row| step_of(row.hash));
            let steps: Option<Vec<StepNo>> = steps.collect();
            match step_of(last.hash).zip(steps) {
                Some((last, rows)) if rows.is_empty() => format!("restate(s{}, {count})", last.0),
                Some((last, rows)) => format!(
                    "restate_against(s{}, {count}, &[{}])",
                    last.0,
                    join(rows.iter().map(|row| format!("s{}", row.0)))
                ),
                None => format!(
                    "Op::Restate {{ last: {}, count: {count}, against: vec![{}] }}",
                    print_head(last),
                    join(against.iter().map(print_head))
                ),
            }
        }
    }
}

fn print_head(head: &LogHead) -> String {
    format!(
        "LogHead {{ entry: EntryRef {{ device: {}, incarnation: {}, seq: {} }}, hash: {} }}",
        print_device(head.entry.device),
        head.entry.incarnation,
        head.entry.seq,
        print_hash(head.hash)
    )
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use wire::{DeviceId, NodeId, NodeKind, Op};

    use super::{Broken, broken_promises};
    use crate::deliver::everything_received;
    use crate::generate::{Event, Knobs, Look, Run, generate};
    use crate::story::{Story, node_id, restate_against, settle};

    /// A shorter history has to keep the promises of the first one. So these must not be too strict
    /// for what [`generate`] makes.
    #[test]
    fn random_histories_keep_their_promises() {
        keep_promises(1000, &everything_received);
    }

    #[cfg(feature = "reference")]
    #[test]
    fn random_histories_keep_their_promises_with_the_rules() {
        use model::snapshot::Notice;

        use crate::generate::Seen;
        use crate::reference;

        keep_promises(300, &|applied, inputs, device| {
            let state = reference::run(inputs);
            let tips = state.logs.values().flat_map(|log| log.tips.keys());
            let lost = state.notices.iter().filter_map(|notice| match notice {
                Notice::Recoverable(last) => Some(*last),
                _ => None,
            });
            Seen {
                tips: tips.copied().collect(),
                vouch: reference::to_vouch_after(applied, inputs, device),
                lost: lost.collect(),
            }
        });
    }

    /// An author settles its own entries without asking the user, but only those that it remembers. If
    /// it has lost one, it does not know that one any more, even if others give it back.
    #[test]
    fn author_does_not_settle_what_it_has_lost() {
        let id = DeviceId([1; 32]);
        let rename = Op::Move {
            node: node_id(1, NodeKind::File),
            parent: NodeId::ROOT,
            name: "a".to_owned(),
        };
        let mut story = Story::default();
        let first = story.write((id, 1), None, &[], vec![]);
        let second = story.write((id, 1), Some(first), &[], vec![rename.clone()]);
        let again = story.write((id, 2), None, &[], vec![rename, settle(second)]);
        let settles_wrongly = |lost: &[Event]| {
            let mut events = vec![Event::Got(first), Event::Got(second)];
            events.extend(lost);
            events.push(Event::Got(again));
            let run = Run {
                story: story.clone(),
                events: events.into_iter().map(|event| (id, event)).collect(),
                stolen: BTreeSet::new(),
                wanted: BTreeMap::new(),
            };
            broken_promises(&run, &everything_received).contains(&Broken::Settles(again))
        };
        let lost = [Event::Lost(first), Event::Lost(second), Event::Got(second)];
        assert!(!settles_wrongly(&lost[..1]));
        assert!(settles_wrongly(&lost));
    }

    /// The entries in `against` are names too, although nobody waits for them.
    #[test]
    fn author_knows_everything_that_its_restate_names() {
        let [a, b, x] = [1, 2, 3].map(|id| DeviceId([id; 32]));
        let mut story = Story::default();
        let x1 = story.write((x, 1), None, &[], vec![]);
        let answer = story.write((a, 1), None, &[], vec![settle(x1)]);
        let b1 = story.write((b, 1), None, &[], vec![restate_against(x1, 1, &[answer])]);
        for had in [&[][..], &[x1], &[answer], &[x1, answer]] {
            let events = had.iter().chain([&b1]).map(|step| (b, Event::Got(*step)));
            let run = Run {
                story: story.clone(),
                events: events.collect(),
                stolen: BTreeSet::new(),
                wanted: BTreeMap::new(),
            };
            let mut broken = broken_promises(&run, &everything_received);
            broken.retain(|broken| matches!(broken, Broken::Names(step, _) if *step == b1));
            let unknown = [x1, answer].into_iter().filter(|name| !had.contains(name));
            let unknown = unknown.map(|name| Broken::Names(b1, name));
            assert_eq!(broken, unknown.collect(), "B has {had:?}");
        }
    }

    fn keep_promises(count: u64, look: Look<'_>) {
        for seed in 0..count {
            let run = generate(seed, &Knobs::ALL, look);
            let mut broken = broken_promises(&run, look);
            // Authors with broken programs also name what does not exist.
            broken.retain(|broken| !matches!(broken, Broken::Names(..)));
            assert!(broken.is_empty(), "seed {seed}: {broken:?}");
        }
    }
}
