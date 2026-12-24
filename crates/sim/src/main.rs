//! Checks the model with many random histories.
//!
//! The histories are checked in processes of their own, one for each thread. If a mistake never ends,
//! takes all memory or overflows the stack, only a process can be ended, and the others still know
//! which history it was.

use std::alloc::System;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use hikae_sim::cases::{Case, Vouching, cases, vouching};
use hikae_sim::compare::{check, describe, look, shorten};
use hikae_sim::generate::{Knobs, Run, generate};
use hikae_sim::shrink::as_code;
use model::FolderState;
use stats_alloc::{INSTRUMENTED_SYSTEM, StatsAlloc};

/// Counts the memory of a history. In a process with one busy thread, this costs next to nothing.
#[global_allocator]
static MEMORY: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

const USAGE: &str = "\
usage: hikae-sim [options]

  --histories N          how many random histories to check (10000)
  --first-seed N         the seed of the first one, the others follow (0)
  --threads N            how many to check at the same time (one for each core)
  --minutes N            stop after this time, even if some are left
  --history-seconds N    the most time for one history (60)
  --history-megabytes N  the most memory for one history (256)";

/// The seeds that a process gets at once.
const PORTION: u64 = 100;
/// How often the progress is printed.
const PAUSE: Duration = Duration::from_secs(10);
/// How long to make a failing history shorter.
const SHRINKING: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Clone)]
struct Arguments {
    histories: u64,
    first: u64,
    threads: u64,
    minutes: Option<u64>,
    history_seconds: u64,
    history_megabytes: u64,
    /// This process checks histories for another one.
    is_worker: bool,
}

impl Arguments {
    fn read(mut words: impl Iterator<Item = String>) -> Result<Self, String> {
        let cores = thread::available_parallelism().map_or(1, usize::from);
        let mut read = Self {
            histories: 10_000,
            first: 0,
            threads: cores as u64,
            minutes: None,
            history_seconds: 60,
            history_megabytes: 256,
            is_worker: false,
        };
        while let Some(name) = words.next() {
            if name == "--worker" {
                read.is_worker = true;
                continue;
            }
            let number = words.next().and_then(|word| word.parse::<u64>().ok());
            let number = number.ok_or_else(|| format!("{name} needs a number"));
            match name.as_str() {
                "--histories" => read.histories = number?,
                "--first-seed" => read.first = number?,
                "--threads" => read.threads = number?,
                "--minutes" => read.minutes = Some(number?),
                "--history-seconds" => read.history_seconds = number?,
                "--history-megabytes" => read.history_megabytes = number?,
                _ => return Err(format!("there is no option {name}")),
            }
        }
        if read.histories == 0 || read.threads == 0 {
            return Err("there is nothing to do".to_owned());
        }
        if read.first.checked_add(read.histories).is_none() {
            return Err("the seeds are too large".to_owned());
        }
        Ok(read)
    }
}

fn main() -> ExitCode {
    let arguments = match Arguments::read(std::env::args().skip(1)) {
        Ok(arguments) => arguments,
        Err(reason) => {
            eprintln!("{reason}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if arguments.is_worker {
        work(&arguments);
        return ExitCode::SUCCESS;
    }
    supervise(&arguments)
}

/// A panic of another thread is a failure anyway.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// The process that checks histories. It writes a line when it begins one and a line with its cases
// when it is done. After the line `failed`, everything is for the user.

/// What this process is doing.
struct Task {
    /// As the user reads it.
    name: String,
    run: Option<Arc<Run>>,
    began: Instant,
    limit: Duration,
}

impl Task {
    fn new(name: String, limit: Duration) -> Self {
        Self {
            name,
            run: None,
            began: Instant::now(),
            limit,
        }
    }
}

fn work(arguments: &Arguments) {
    let limit = Duration::from_secs(arguments.history_seconds);
    let megabytes = arguments.history_megabytes;
    let task = Arc::new(Mutex::new(Task::new(String::new(), limit)));
    let watched = task.clone();
    // This thread ends with the process, also after a panic.
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_millis(10));
            end_over_limit(&watched, megabytes);
        }
    });
    for seed in arguments.first..arguments.first + arguments.histories {
        *lock(&task) = Task::new(format!("The history of seed {seed}"), limit);
        say(&format!("seed {seed}"));
        let run = Arc::new(generate(seed, &Knobs::ALL, &look));
        lock(&task).run = Some(run.clone());
        if check(&run).is_err() {
            say(&format!("failed\nThe history of seed {seed} fails."));
            {
                let mut task = lock(&task);
                task.name = format!("Making the history of seed {seed} shorter");
                task.limit += SHRINKING;
            }
            let (run, failure) = shorten(Run::clone(&run), &|own, applied, cuts| {
                FolderState::new(own, applied, cuts)
            });
            say(&describe(&run, &failure));
            std::process::exit(1);
        }
        let mut line = "done".to_owned();
        for case in cases(&run) {
            line += &format!(" {case:?}");
        }
        for case in vouching(&run, &look) {
            line += &format!(" {case:?}");
        }
        end_over_limit(&task, megabytes);
        say(&line);
    }
}

/// If nobody listens any more, there is no reason to go on.
fn say(text: &str) {
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{text}").and_then(|()| out.flush()).is_err() {
        std::process::exit(1);
    }
}

fn end_over_limit(task: &Mutex<Task>, megabytes: u64) {
    let memory = MEMORY.stats();
    let bytes = memory
        .bytes_allocated
        .wrapping_sub(memory.bytes_deallocated);
    // The two numbers are not read at the same time, so the difference can be a little below 0.
    let bytes = u64::try_from(bytes as isize).unwrap_or(0);
    let task = lock(task);
    let reason = if bytes > megabytes << 20 {
        format!("needs more than {megabytes} MB")
    } else if task.began.elapsed() > task.limit {
        format!("takes longer than {} seconds", task.limit.as_secs())
    } else {
        return;
    };
    let code = task.run.as_ref().map(|run| as_code(run));
    let code = code.unwrap_or_else(|| "It is not even complete.".to_owned());
    say(&format!("failed\n{} {reason}.\n{code}", task.name));
    std::process::exit(1);
}

// The process that the user has started.

#[derive(Debug, Default)]
struct Progress {
    /// The first seed that no process has got.
    next: u64,
    /// For every thread, the first seed of its portion that is not done.
    open: BTreeMap<u64, u64>,
    done: u64,
    cases: BTreeMap<String, u64>,
    /// Nobody begins anything any more.
    is_over: bool,
    has_failed: bool,
}

fn supervise(arguments: &Arguments) -> ExitCode {
    let progress = Mutex::new(Progress {
        next: arguments.first,
        ..Progress::default()
    });
    let began = Instant::now();
    let limit = arguments
        .minutes
        .map(|minutes| Duration::from_secs(60 * minutes));
    thread::scope(|scope| {
        let threads: Vec<_> = (0..arguments.threads)
            .map(|no| {
                let progress = &progress;
                scope.spawn(move || while check_portion(arguments, no, progress) {})
            })
            .collect();
        let mut printed = began;
        while !threads.iter().all(|thread| thread.is_finished()) {
            if limit.is_some_and(|limit| began.elapsed() >= limit) {
                lock(&progress).is_over = true;
            }
            if printed.elapsed() >= PAUSE {
                printed = Instant::now();
                print_progress(arguments, &lock(&progress), began, limit);
            }
            thread::sleep(Duration::from_millis(50));
        }
    });

    let progress = lock(&progress);
    if progress.has_failed {
        return ExitCode::FAILURE;
    }
    let (done, first) = (progress.done, arguments.first);
    if done == arguments.histories {
        println!("All {done} histories from seed {first} on are right.");
    } else {
        println!(
            "The time is over. All {done} histories that were checked are right. To go on, use \
             --first-seed {}.",
            first_open(&progress)
        );
    }
    let seconds = began.elapsed().as_secs_f64();
    println!(
        "{seconds:.1} seconds, {:.1} per second",
        done as f64 / seconds
    );
    print_cases(&progress);
    ExitCode::SUCCESS
}

/// All smaller seeds are done.
fn first_open(progress: &Progress) -> u64 {
    let open = progress.open.values().copied().min();
    open.unwrap_or(progress.next).min(progress.next)
}

fn print_progress(
    arguments: &Arguments,
    progress: &Progress,
    began: Instant,
    limit: Option<Duration>,
) {
    let (done, all) = (progress.done, arguments.histories);
    if done == 0 || progress.has_failed {
        return;
    }
    let passed = began.elapsed();
    let speed = done as f64 / passed.as_secs_f64();
    let mut left = (all - done) as f64 / speed;
    if let Some(limit) = limit {
        left = left.min(limit.saturating_sub(passed).as_secs_f64());
    }
    println!(
        "{done} of {all} histories, {speed:.1} per second, about {:.0} minutes left. All seeds before \
         {} are done.",
        (left / 60.0).ceil(),
        first_open(progress)
    );
}

fn print_cases(progress: &Progress) {
    if progress.done == 0 {
        return;
    }
    println!("Histories with each case:");
    let names = Case::ALL.iter().map(|case| format!("{case:?}"));
    for name in names.chain(Vouching::ALL.iter().map(|case| format!("{case:?}"))) {
        let count = progress.cases.get(&name).copied().unwrap_or(0);
        let share = count as f64 * 100.0 / progress.done as f64;
        println!("{share:6.2} %  {name}");
    }
}

/// Returns `false` if there is nothing more to do.
fn check_portion(arguments: &Arguments, thread: u64, progress: &Mutex<Progress>) -> bool {
    let end = arguments.first + arguments.histories;
    let (first, count) = {
        let mut progress = lock(progress);
        let first = progress.next;
        let count = PORTION.min(end - first);
        if progress.is_over || count == 0 {
            return false;
        }
        progress.next += count;
        progress.open.insert(thread, first);
        (first, count)
    };
    let mut worker = start_worker(arguments, first, count);
    let lines = BufReader::new(worker.stdout.take().expect("it is a pipe")).lines();
    let mut lines = lines.map_while(Result::ok);
    let mut seed = first;
    while let Some(line) = lines.next() {
        let (what, rest) = line.split_once(' ').unwrap_or((&line, ""));
        let mut progress = lock(progress);
        if progress.is_over {
            drop(progress);
            stop(&mut worker);
            return false;
        }
        match what {
            "seed" => seed = rest.parse().expect("a worker writes its seeds"),
            "done" => {
                progress.done += 1;
                progress.open.insert(thread, seed + 1);
                for case in rest.split(' ') {
                    *progress.cases.entry(case.to_owned()).or_default() += 1;
                }
            }
            "failed" => {
                progress.is_over = true;
                progress.has_failed = true;
                drop(progress);
                for line in lines {
                    println!("{line}");
                }
                stop(&mut worker);
                return false;
            }
            _ => panic!("a worker does not write {line:?}"),
        }
    }
    let status = worker.wait().expect("the worker was started");
    let mut progress = lock(progress);
    if status.success() {
        progress.open.remove(&thread);
        return true;
    }
    if !progress.is_over {
        println!("The history of seed {seed} ended its process: {status}.");
        progress.is_over = true;
        progress.has_failed = true;
    }
    false
}

fn start_worker(arguments: &Arguments, first: u64, count: u64) -> Child {
    let program = std::env::current_exe().expect("the program knows where it is");
    let mut command = Command::new(program);
    command.arg("--worker");
    for (name, number) in [
        ("--first-seed", first),
        ("--histories", count),
        ("--history-seconds", arguments.history_seconds),
        ("--history-megabytes", arguments.history_megabytes),
    ] {
        command.arg(name).arg(number.to_string());
    }
    command.stdin(Stdio::null()).stdout(Stdio::piped());
    command.spawn().expect("the program can be started again")
}

/// It may have ended by itself.
fn stop(worker: &mut Child) {
    let _ = worker.kill();
    let _ = worker.wait();
}
