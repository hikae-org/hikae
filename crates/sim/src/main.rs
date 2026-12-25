//! Checks the model with many random histories.
//!
//! The histories are checked in processes of their own, one for each thread. If a mistake never ends,
//! takes all memory or overflows the stack, only a process can be ended, and the others still know
//! which history it was.

use std::alloc::System;
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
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
  --history-megabytes N  the most memory for one history (256)
  --progress-seconds N   how often the progress is printed (10)";

/// The seeds that a process gets at once.
const PORTION: u64 = 100;
/// How long to make a failing history shorter.
const SHRINKING: Duration = Duration::from_secs(5 * 60);
/// Only for the tests of this program: what is wrong with the workers. After `hangs`, they never finish
/// their first history. After `prints 7`, the one that begins with seed 7 prints something that the
/// program does not expect, and all others hang.
const WORKER_MISTAKE: &str = "HIKAE_SIM_WORKER_MISTAKE";

#[derive(Debug, Clone)]
struct Arguments {
    histories: u64,
    first: u64,
    threads: u64,
    minutes: Option<u64>,
    history_seconds: u64,
    history_megabytes: u64,
    progress_seconds: u64,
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
            progress_seconds: 10,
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
                "--progress-seconds" => read.progress_seconds = number?,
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

/// `println!` would panic if nobody reads the output any more, as after `hikae-sim | head -1`.
fn print(text: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{text}")?;
    out.flush()
}

/// A panic of another thread is a failure anyway.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// The process that checks histories. It writes a line when it begins one and a line with its cases
// when it is done. After the line `failed`, everything is for the user. It ends when its standard input
// does.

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
    // These threads end with the process, also after a panic.
    thread::spawn(end_with_the_program);
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_millis(10));
            end_over_limit(&watched, megabytes);
        }
    });
    for seed in arguments.first..arguments.first + arguments.histories {
        *lock(&task) = Task::new(format!("The history of seed {seed}"), limit);
        say(&format!("seed {seed}"));
        make_mistake(seed);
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

fn make_mistake(seed: u64) {
    let Ok(mistake) = std::env::var(WORKER_MISTAKE) else {
        return;
    };
    if mistake == format!("prints {seed}") {
        say("nobody expects this");
        return;
    }
    eprintln!("a worker hangs");
    loop {
        thread::sleep(Duration::from_secs(1));
    }
}

/// The program never writes anything, it only keeps the pipe open. So this ends together with the
/// program, however that happens. It needs a thread of its own, because a history can take long.
fn end_with_the_program() {
    // An error means the same.
    let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
    std::process::exit(1);
}

/// If nobody listens any more, there is no reason to go on.
fn say(text: &str) {
    if print(text).is_err() {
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
    /// The process of every thread that is checking a portion.
    workers: BTreeMap<u64, Child>,
    /// The thread whose process has found a failure and tells the user about it.
    reporter: Option<u64>,
    /// Nobody begins anything any more.
    is_over: bool,
    has_failed: bool,
}

impl Progress {
    /// Ends all processes, except one that still has something to tell. A history can take long, so
    /// they are not asked.
    fn end(&mut self) {
        self.is_over = true;
        for (thread, worker) in &mut self.workers {
            if Some(*thread) != self.reporter {
                // It may have ended by itself.
                let _ = worker.kill();
            }
        }
    }

    /// Nothing can be told any more.
    fn give_up(&mut self) {
        self.has_failed = true;
        self.reporter = None;
        self.end();
    }
}

/// Ends the run if its thread panics. Without this, the other threads would go on for ever.
struct EndOnPanic<'a>(&'a Mutex<Progress>);

impl Drop for EndOnPanic<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            lock(self.0).give_up();
        }
    }
}

/// For the user. If the output is closed, the run is over. The progress must not be locked.
fn tell(progress: &Mutex<Progress>, text: &str) {
    if let Err(error) = print(text) {
        // Nothing is left to be done if this fails too.
        let _ = writeln!(io::stderr(), "The output cannot be written: {error}");
        lock(progress).give_up();
    }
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
        let _guard = EndOnPanic(&progress);
        let threads: Vec<_> = (0..arguments.threads)
            .map(|no| {
                let progress = &progress;
                scope.spawn(move || {
                    let _guard = EndOnPanic(progress);
                    while check_portion(arguments, no, progress) {}
                })
            })
            .collect();
        let pause = Duration::from_secs(arguments.progress_seconds);
        let mut printed = began;
        while !threads.iter().all(|thread| thread.is_finished()) {
            if limit.is_some_and(|limit| began.elapsed() >= limit) {
                let mut progress = lock(&progress);
                if !progress.is_over {
                    progress.end();
                }
            }
            if printed.elapsed() >= pause {
                printed = Instant::now();
                let text = describe_progress(arguments, &lock(&progress), began, limit);
                if let Some(text) = text {
                    tell(&progress, &text);
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
    });

    let has_failed = lock(&progress).has_failed;
    if !has_failed {
        let text = describe_result(arguments, &lock(&progress), began);
        tell(&progress, &text);
    }
    match lock(&progress).has_failed {
        true => ExitCode::FAILURE,
        false => ExitCode::SUCCESS,
    }
}

/// All smaller seeds are done.
fn first_open(progress: &Progress) -> u64 {
    let open = progress.open.values().copied().min();
    open.unwrap_or(progress.next).min(progress.next)
}

/// `None` if there is nothing to say yet, or something more important.
fn describe_progress(
    arguments: &Arguments,
    progress: &Progress,
    began: Instant,
    limit: Option<Duration>,
) -> Option<String> {
    let (done, all) = (progress.done, arguments.histories);
    if done == 0 || progress.is_over {
        return None;
    }
    let passed = began.elapsed();
    let speed = done as f64 / passed.as_secs_f64();
    let mut left = (all - done) as f64 / speed;
    if let Some(limit) = limit {
        left = left.min(limit.saturating_sub(passed).as_secs_f64());
    }
    Some(format!(
        "{done} of {all} histories, {speed:.1} per second, about {:.0} minutes left. All seeds before \
         {} are done.",
        (left / 60.0).ceil(),
        first_open(progress)
    ))
}

fn describe_result(arguments: &Arguments, progress: &Progress, began: Instant) -> String {
    let (done, first) = (progress.done, arguments.first);
    let mut text = if done == arguments.histories {
        format!("All {done} histories from seed {first} on are right.")
    } else {
        format!(
            "The time is over. All {done} histories that were checked are right. To go on, use \
             --first-seed {}.",
            first_open(progress)
        )
    };
    let seconds = began.elapsed().as_secs_f64();
    let speed = done as f64 / seconds;
    text += &format!("\n{seconds:.1} seconds, {speed:.1} per second");
    if done == 0 {
        return text;
    }
    text += "\nHistories with each case:";
    let names = Case::ALL.iter().map(|case| format!("{case:?}"));
    for name in names.chain(Vouching::ALL.iter().map(|case| format!("{case:?}"))) {
        let count = progress.cases.get(&name).copied().unwrap_or(0);
        let share = count as f64 * 100.0 / done as f64;
        text += &format!("\n{share:6.2} %  {name}");
    }
    text
}

/// Returns `false` if there is nothing more to do.
fn check_portion(arguments: &Arguments, thread: u64, progress: &Mutex<Progress>) -> bool {
    let end = arguments.first + arguments.histories;
    let (first, output) = {
        let mut progress = lock(progress);
        let first = progress.next;
        let count = PORTION.min(end - first);
        if progress.is_over || count == 0 {
            return false;
        }
        progress.next += count;
        progress.open.insert(thread, first);
        // This stays locked, so whoever ends the run knows all processes.
        let mut worker = start_worker(arguments, first, count);
        let output = worker.stdout.take().expect("it is a pipe");
        progress.workers.insert(thread, worker);
        (first, output)
    };
    let is_right = read_worker(thread, first, BufReader::new(output), progress);
    let worker = lock(progress).workers.remove(&thread);
    // If it has not ended by itself, nobody needs it any more.
    let mut worker = worker.expect("only this thread takes it out");
    if !is_right {
        let _ = worker.kill();
    }
    let status = worker.wait().expect("the worker was started");
    let seed = {
        let mut progress = lock(progress);
        if !is_right || progress.is_over {
            return false;
        }
        if status.success() {
            progress.open.remove(&thread);
            return true;
        }
        progress.has_failed = true;
        progress.end();
        progress.open[&thread]
    };
    tell(
        progress,
        &format!("The history of seed {seed} ended its process: {status}."),
    );
    false
}

/// Notes everything that a worker says, until it ends. Returns `false` if the run is over.
fn read_worker(thread: u64, first: u64, output: impl BufRead, progress: &Mutex<Progress>) -> bool {
    let mut seed = first;
    // The model could print anything, also something that is no text.
    let mut lines = output.split(b'\n').map(|line| match line {
        Ok(line) => String::from_utf8_lossy(&line).trim_end().to_owned(),
        Err(error) => error.to_string(),
    });
    while let Some(line) = lines.next() {
        let (what, rest) = line.split_once(' ').unwrap_or((&line, ""));
        let mut progress_now = lock(progress);
        if progress_now.is_over {
            return false;
        }
        match (what, rest.parse()) {
            ("seed", Ok(next)) => seed = next,
            ("done", _) => {
                progress_now.done += 1;
                progress_now.open.insert(thread, seed + 1);
                for case in rest.split(' ') {
                    *progress_now.cases.entry(case.to_owned()).or_default() += 1;
                }
            }
            ("failed", _) => {
                progress_now.has_failed = true;
                progress_now.reporter = Some(thread);
                progress_now.end();
                drop(progress_now);
                for line in lines {
                    tell(progress, &line);
                }
                return false;
            }
            _ => {
                progress_now.has_failed = true;
                progress_now.end();
                drop(progress_now);
                let text = format!(
                    "The process that checks the history of seed {seed} has written something \
                     unexpected: {line:?}."
                );
                tell(progress, &text);
                return false;
            }
        }
    }
    true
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
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    command.spawn().expect("the program can be started again")
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use super::*;

    #[test]
    fn panic_ends_the_run() {
        let progress = Mutex::new(Progress::default());
        drop(EndOnPanic(&progress));
        assert!(!lock(&progress).is_over);
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _guard = EndOnPanic(&progress);
            // The lock is released after the panic began, but before the guard is dropped.
            let _lock = lock(&progress);
            panic!("this is expected");
        }));
        assert!(result.is_err());
        let progress = lock(&progress);
        assert!(progress.is_over && progress.has_failed);
    }
}
