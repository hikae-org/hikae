//! Makes a failing history short, and prints it as code.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use model::input::{Input, LogId};
use wire::{ChunkRef, DeviceId, Hash32, Manifest, Mtime, NodeId, Op, VersionId};

use crate::deliver::{held, readable, received};
use crate::generate::{Event, Look, Run};
use crate::story::{Action, Body, Step, StepNo, Story, Write, node_id, step_of};

/// Takes parts out of a history as long as it still has the same failure. Panics if there is none
/// at first.
///
/// `failure` tells what is wrong with a history. It should say only what kind of failure it is:
/// steps and devices change on the way.
///
/// `look` has to be the one that made the history. Devices promise a lot in a random history: they
/// name only what they see, they vouch, and all that are left end with the same. A shorter history
/// keeps these promises. Otherwise it could fail because of what a device does in it that none
/// would do, although the rules are right.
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
        if !deps.is_empty() {
            let seen = look(&received(&inputs, before), author);
            for (dep, _) in deps {
                let is_seen = match &inputs[dep] {
                    Input::Entry(dep) => {
                        seen.tips.contains(&dep.head()) || seen.vouch.contains(&dep.head())
                    }
                    Input::Cut(_) => false,
                };
                if !is_seen {
                    broken.insert(Broken::Names(step, *dep));
                }
            }
        }
        for named in ops.iter().flat_map(named_in) {
            if !had.contains(&named) {
                broken.insert(Broken::Names(step, named));
            }
        }
    }
    let arrived = run.story.numbers().into_iter();
    let arrived: BTreeSet<StepNo> = arrived.filter(|step| !run.story.step(*step).lost).collect();
    for device in run.devices().difference(&removed) {
        let events = run.events_of(*device);
        if readable(&events) != arrived {
            broken.insert(Broken::IsIncomplete(*device));
        }
        if !look(&received(&inputs, &events), *device).vouch.is_empty() {
            broken.insert(Broken::HasToVouch(*device));
        }
    }
    broken
}

/// The entries that this operation names, or whose operations it names.
fn named_in(op: &Op) -> Vec<StepNo> {
    if let Op::Settle { last, .. } = op {
        return step_of(last.hash).into_iter().collect();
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
                    run.story = run.story.without(step);
                    remove_events(run, |event| {
                        [Event::Got(step), Event::Locked(step)].contains(&event)
                    });
                }
            });
            end = start;
        }
        size /= 2;
    }
}

/// A device, a restored backup, an arrival without the key or a second one. Other arrivals stay,
/// or the devices would not have the same steps.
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
            Event::Restored(_) | Event::Locked(_) => true,
            Event::Got(step) => readable(&run.events_of(device)[..count]).contains(&step),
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
        let Some(entry) = entry(&run.story, step) else {
            continue;
        };
        if let Body::Readable { deps, .. } = &entry.body {
            for dep in (0..deps.len()).rev() {
                keep_if(run, fails, |run| {
                    if let Body::Readable { deps, .. } = &mut run.story.entry_mut(step).body {
                        deps.remove(dep);
                    }
                });
            }
            keep_if(run, fails, |run| run.story.set_wall_time(step, 0));
        }
        keep_if(run, fails, |run| run.story.entry_mut(step).epoch = None);
        keep_if(run, fails, |run| run.story.entry_mut(step).seq = None);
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
    let events = run.events.iter().map(|(device, event)| {
        let event = match event {
            Event::Got(step) => Event::Got(StepNo(place(&numbers, *step))),
            Event::Locked(step) => Event::Locked(StepNo(place(&numbers, *step))),
            Event::Restored(_) => *event,
        };
        (*device, event)
    });
    Run {
        events: events.collect(),
        story: run.story.renumbered(),
        stolen: run.stolen.clone(),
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
    let events = run.events.iter().map(|(device, event)| match event {
        Event::Got(step) => format!("({}, Got(s{}))", print_device(*device), step.0),
        Event::Locked(step) => format!("({}, Locked(s{}))", print_device(*device), step.0),
        Event::Restored(count) => format!("({}, Restored({count}))", print_device(*device)),
    });
    let stolen = run.stolen.iter().map(|device| print_device(*device));
    lines.push(format!(
        "Run {{ story, events: vec![{}], stolen: BTreeSet::from([{}]) }}",
        join(events),
        join(stolen)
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
    // In the order that the formatter wants.
    let imports: [(&str, &[&str]); 6] = [
        ("hikae_sim::generate::Event", &["Got", "Locked", "Restored"]),
        ("hikae_sim::generate", &["Run"]),
        (
            "hikae_sim::story",
            &["Story", "node_id", "settle", "version"],
        ),
        ("model::input", &["Content"]),
        ("std::collections", &["BTreeSet"]),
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
        let is_used = |name: &&&str| lines.iter().any(|line| has_word(line, name));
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
        Action::CutDevice { device, at } => {
            lines.push(format!(
                "let s{no} = story.cut_device({}, &[{}]);",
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

fn print_node(node: NodeId) -> String {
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
        Op::Settle { last, count } => match step_of(last.hash) {
            Some(step) => format!("settle(s{}, {count})", step.0),
            None => format!(
                "Op::Settle {{ last: LogHead {{ entry: EntryRef {{ device: {}, incarnation: {}, \
                 seq: {} }}, hash: {} }}, count: {count} }}",
                print_device(last.entry.device),
                last.entry.incarnation,
                last.entry.seq,
                print_hash(last.hash)
            ),
        },
    }
}
