//! Checks the model with many random histories.
//!
//! The histories are checked in processes of their own, one for each thread. If a mistake never ends,
//! takes all memory or overflows the stack, only a process can be ended, and the others still know
//! which history it was.

use std::alloc::System;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, BufReader, Read, Write};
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
/// More than any line of a worker has. The model could print something that never ends.
const MAX_LINE: usize = 1 << 20;
/// Only for the tests of this program: what is wrong with the workers. After `hangs`, they never finish
/// their first history. After `prints 7`, the one that begins with seed 7 prints something that the
/// program does not expect, and all others hang. After `floods 7`, that one never ends its line.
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
// when it is done. The line `failed` means that the last one it began is wrong, and everything after it
// is for the user. It ends when its standard input does.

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
        {
            // Nothing can be said about this history before the program knows its seed.
            let mut task = lock(&task);
            *task = Task::new(format!("The history of seed {seed}"), limit);
            say(&format!("seed {seed}"));
        }
        make_mistake(seed);
        let run = Arc::new(generate(seed, &Knobs::ALL, &look));
        lock(&task).run = Some(run.clone());
        if check(&run).is_err() {
            say("failed");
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
    if mistake == format!("floods {seed}") {
        // Slow enough for a program that keeps all of this.
        while io::stdout().write_all(&[b'x'; 1 << 16]).is_ok() {
            thread::sleep(Duration::from_millis(1));
        }
    }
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
    /// The threads whose processes were stopped, so it means nothing how these have ended.
    stopped: BTreeSet<u64>,
    /// The thread whose process has found a failure and tells the user about it.
    reporter: Option<u64>,
    /// Nobody begins anything any more.
    is_over: bool,
    has_failed: bool,
    is_output_closed: bool,
}

impl Progress {
    /// Ends all processes, except one that still has something to tell. A history can take long, so
    /// they are not asked.
    fn end(&mut self) {
        self.is_over = true;
        for (thread, worker) in &mut self.workers {
            let has_ended = matches!(worker.try_wait(), Ok(Some(_)));
            if Some(*thread) != self.reporter && !has_ended {
                self.stopped.insert(*thread);
                // It may have ended just now.
                let _ = worker.kill();
            }
        }
    }

    /// Ends the run because of a failure. If the process of `reporter` has more to tell about it, it
    /// goes on. Returns `false` if there was a failure before. Only the first one is told.
    fn fail(&mut self, reporter: Option<u64>) -> bool {
        if self.has_failed {
            return false;
        }
        self.has_failed = true;
        self.reporter = reporter;
        self.end();
        true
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

/// For the user. If the output is closed, the run is over, and nothing is told any more. The progress
/// must not be locked.
fn tell(progress: &Mutex<Progress>, text: &str) {
    if lock(progress).is_output_closed {
        return;
    }
    if let Err(error) = print(text) {
        let mut progress = lock(progress);
        if !progress.is_output_closed {
            progress.is_output_closed = true;
            // Nothing is left to be done if this fails too.
            let _ = writeln!(io::stderr(), "The output cannot be written: {error}");
        }
        progress.give_up();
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
        let text = text.unwrap_or_else(|| {
            lock(&progress).has_failed = true;
            "The time is over, but no history was checked.".to_owned()
        });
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

/// `None` if nothing was checked. Then nobody can say that anything is right.
fn describe_result(arguments: &Arguments, progress: &Progress, began: Instant) -> Option<String> {
    let (done, first) = (progress.done, arguments.first);
    if done == 0 {
        return None;
    }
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
    text += "\nHistories with each case:";
    let names = Case::ALL.iter().map(|case| format!("{case:?}"));
    for name in names.chain(Vouching::ALL.iter().map(|case| format!("{case:?}"))) {
        let count = progress.cases.get(&name).copied().unwrap_or(0);
        let share = count as f64 * 100.0 / done as f64;
        text += &format!("\n{share:6.2} %  {name}");
    }
    Some(text)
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
    let tell = &mut |text: &str| tell(progress, text);
    let seed = read_worker(thread, first, BufReader::new(output), progress, tell);
    end_portion(thread, seed, progress, tell)
}

/// `seed` is the last one that the worker of this thread has begun. `None` if the run has failed, and
/// the user knows why. Returns `false` if there is nothing more to do.
fn end_portion(
    thread: u64,
    seed: Option<u64>,
    progress: &Mutex<Progress>,
    tell: &mut dyn FnMut(&str),
) -> bool {
    let worker = lock(progress).workers.remove(&thread);
    let mut worker = worker.expect("only this thread takes it out");
    let Some(seed) = seed else {
        // It may have ended by itself.
        let _ = worker.kill();
        let _ = worker.wait();
        return false;
    };
    let status = worker.wait().expect("the worker was started");
    {
        let mut progress = lock(progress);
        if status.success() {
            progress.open.remove(&thread);
            return !progress.is_over;
        }
        if progress.stopped.contains(&thread) || !progress.fail(None) {
            return false;
        }
    }
    tell(&format!(
        "The history of seed {seed} ended its process: {status}."
    ));
    false
}

/// What a worker has written up to the end of a line.
enum Line {
    Whole(String),
    /// Its process has ended in the middle of it.
    Unfinished(String),
    /// More than [`MAX_LINE`] bytes. The rest was not read.
    TooLong(String),
}

/// `None` after the last one.
fn read_line(output: &mut impl BufRead) -> io::Result<Option<Line>> {
    let mut line = Vec::new();
    let mut output = output.by_ref().take(MAX_LINE as u64 + 1);
    output.read_until(b'\n', &mut line)?;
    // The model could print anything, also something that is no text.
    let text = String::from_utf8_lossy(&line).trim_end().to_owned();
    Ok(match line.last() {
        None => None,
        Some(b'\n') => Some(Line::Whole(text)),
        Some(_) if line.len() > MAX_LINE => Some(Line::TooLong(text)),
        Some(_) => Some(Line::Unfinished(text)),
    })
}

/// Notes everything that a worker says, until it ends. After the run is over, its last lines count too:
/// there can be a failure in them. Returns the last seed that it began, or `None` if the run has failed
/// and the user knows why.
fn read_worker(
    thread: u64,
    first: u64,
    mut output: impl BufRead,
    progress: &Mutex<Progress>,
    tell: &mut dyn FnMut(&str),
) -> Option<u64> {
    let mut seed = first;
    let what = loop {
        let line = match read_line(&mut output) {
            Ok(Some(Line::Whole(line))) => line,
            // How the process has ended says more.
            Ok(None | Some(Line::Unfinished(_))) => return Some(seed),
            Ok(Some(Line::TooLong(line))) => break describe_long(&line),
            Err(error) => break describe_error(&error),
        };
        let (what, rest) = line.split_once(' ').unwrap_or((&line, ""));
        match (what, rest.parse()) {
            ("seed", Ok(next)) => seed = next,
            ("done", _) => {
                let mut progress = lock(progress);
                progress.done += 1;
                progress.open.insert(thread, seed + 1);
                for case in rest.split(' ') {
                    *progress.cases.entry(case.to_owned()).or_default() += 1;
                }
            }
            ("failed", _) => {
                if lock(progress).fail(Some(thread)) {
                    // Its process can end before it says more.
                    tell(&format!("The history of seed {seed} fails."));
                    tell_rest(&mut output, tell);
                }
                return None;
            }
            _ => break format!("something unexpected: {:?}", begin(&line)),
        }
    };
    if lock(progress).fail(None) {
        tell(&format!(
            "The process that checks the history of seed {seed} has written {what}."
        ));
    }
    None
}

/// Everything that a worker says about a failure.
fn tell_rest(output: &mut impl BufRead, tell: &mut dyn FnMut(&str)) {
    loop {
        match read_line(output) {
            Ok(None) => return,
            Ok(Some(Line::Whole(line) | Line::Unfinished(line))) => tell(&line),
            Ok(Some(Line::TooLong(line))) => {
                let what = describe_long(&line);
                return tell(&format!("Then its process has written {what}."));
            }
            Err(error) => {
                let what = describe_error(&error);
                return tell(&format!("Then its process has written {what}."));
            }
        }
    }
}

fn describe_long(line: &str) -> String {
    format!(
        "a line of more than 1 MB, which begins with {:?}",
        begin(line)
    )
}

fn describe_error(error: &io::Error) -> String {
    format!("something that cannot be read: {error}")
}

/// Enough to see what it is.
fn begin(line: &str) -> String {
    line.chars().take(200).collect()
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

    /// Reads what the worker of thread 1 has written after it began with seed 5. Returns the last seed, if
    /// nothing is wrong, and all that the user is told.
    fn read(progress: &Mutex<Progress>, output: impl Read) -> (Option<u64>, String) {
        let mut told = String::new();
        let mut tell = |text: &str| told += &format!("{text}\n");
        let seed = read_worker(1, 5, BufReader::new(output), progress, &mut tell);
        (seed, told)
    }

    fn after_its_time() -> Mutex<Progress> {
        Mutex::new(Progress {
            is_over: true,
            ..Progress::default()
        })
    }

    #[test]
    fn failure_counts_after_the_time_is_over() {
        for (output, seed) in [
            ("seed 5\ndone Edit\nseed 6\nfailed\nreason\n", 6),
            // The worker was stopped before it could say more.
            ("seed 5\nfailed\n", 5),
            ("seed 5\ndone Edit\nseed 6\nnobody expects this\n", 6),
        ] {
            let progress = after_its_time();
            let (last, told) = read(&progress, output.as_bytes());
            assert_eq!(last, None, "{output}");
            assert!(lock(&progress).has_failed, "{output}");
            assert!(told.contains(&format!("history of seed {seed} ")), "{told}");
            assert_eq!(told.contains("reason"), output.contains("reason"));
        }
    }

    /// The worker can be stopped in the middle of a line.
    #[test]
    fn stopped_worker_is_no_failure() {
        let progress = after_its_time();
        let output = "seed 5\ndone Edit\nseed 6\ndo";
        assert_eq!(read(&progress, output.as_bytes()), (Some(6), String::new()));
        let progress = lock(&progress);
        assert!(!progress.has_failed);
        assert_eq!(progress.done, 1);
    }

    #[test]
    fn unreadable_output_ends_the_run() {
        /// Would go on for ever.
        struct Broken(u32);

        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                assert!(self.0 < 3, "nobody tries again");
                Err(io::Error::other("the pipe is broken"))
            }
        }

        // The second one breaks while the worker tells what is wrong.
        for begin in ["seed 7\n", "seed 7\nfailed\n"] {
            let progress = Mutex::new(Progress::default());
            let output = begin.as_bytes().chain(Broken(0));
            let (last, told) = read(&progress, output);
            assert_eq!(last, None);
            assert!(lock(&progress).has_failed);
            assert!(told.contains("history of seed 7 "), "{told}");
            assert_eq!(told.matches("the pipe is broken").count(), 1, "{told}");
        }
    }

    #[test]
    fn result_says_what_was_checked() {
        let arguments = Arguments::read([].into_iter()).expect("nothing is needed");
        let describe = |done: u64| {
            let progress = Progress {
                next: 200,
                open: BTreeMap::from([(1, 107)]),
                done,
                ..Progress::default()
            };
            describe_result(&arguments, &progress, Instant::now())
        };
        assert_eq!(describe(0), None);
        let text = describe(105).expect("something was checked");
        assert!(
            text.contains("The time is over. All 105 histories"),
            "{text}"
        );
        assert!(text.contains("--first-seed 107."), "{text}");
        let text = describe(10_000).expect("something was checked");
        assert!(
            text.contains("All 10000 histories from seed 0 on"),
            "{text}"
        );
    }

    const OTHER_PROCESS: &str = "HIKAE_SIM_OTHER_PROCESS";

    /// Is not a test, but what the process does that [`ends_after_the_time`] starts.
    #[test]
    fn other_process() {
        match std::env::var(OTHER_PROCESS).as_deref() {
            Ok("fails") => std::process::exit(3),
            Ok("waits") => end_with_the_program(),
            _ => {}
        }
    }

    /// The time is over when the worker of thread 1 has ended with a failure, or while it still works on
    /// seed 6. Returns what the user is told.
    fn ends_after_the_time(what: &str) -> (bool, String) {
        let program = std::env::current_exe().expect("the test knows where it is");
        let mut worker = Command::new(program)
            .args(["--exact", "tests::other_process"])
            .env(OTHER_PROCESS, what)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("the test can be started again");
        while what == "fails" && worker.try_wait().expect("it was started").is_none() {
            thread::sleep(Duration::from_millis(1));
        }
        let progress = Mutex::new(Progress::default());
        lock(&progress).workers.insert(1, worker);
        lock(&progress).open.insert(1, 6);
        lock(&progress).end();
        let mut told = String::new();
        assert!(!end_portion(1, Some(6), &progress, &mut |text| {
            told += text;
        }));
        (lock(&progress).has_failed, told)
    }

    #[test]
    fn crash_counts_after_the_time_is_over() {
        let (has_failed, told) = ends_after_the_time("fails");
        assert!(has_failed);
        assert!(
            told.contains("The history of seed 6 ended its process"),
            "{told}"
        );
        assert_eq!(ends_after_the_time("waits"), (false, String::new()));
    }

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
