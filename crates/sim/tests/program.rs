//! Runs `hikae-sim` as a user does.

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Mutex, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

/// Far more than can be checked while a test runs.
const ENDLESS: [&str; 4] = ["--histories", "1000000000", "--threads", "3"];
/// Much less than the time that one history may take.
const SOON: Duration = Duration::from_secs(20);

fn command(arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hikae-sim"));
    command
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn start(command: &mut Command) -> Child {
    // On macOS, a program that starts at the same time could get the pipes of this one too. Then they
    // would stay open longer.
    static ONE_BY_ONE: Mutex<()> = Mutex::new(());
    let _guard = ONE_BY_ONE.lock().unwrap_or_else(PoisonError::into_inner);
    command.spawn().expect("the program starts")
}

fn run(arguments: &[&str]) -> Output {
    let child = start(&mut command(arguments));
    child.wait_with_output().expect("the program ends")
}

/// The processes that the program starts have its standard error too. So this ends only after all of
/// them have. If that is not soon, the program is stopped, and the test fails.
fn read_to_end(program: &mut Child, mut error: impl Read + Send + 'static) -> String {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut text = String::new();
        let result = error.read_to_string(&mut text);
        // Nobody waits for this any more if it took too long.
        let _ = sender.send(result.map(|_| text));
    });
    let text = receiver.recv_timeout(SOON);
    if text.is_err() {
        // It may have ended already.
        let _ = program.kill();
    }
    let text = text.expect("all processes end soon");
    text.expect("the text is readable")
}

fn text(output: &Output) -> String {
    let [out, err] = [&output.stdout, &output.stderr].map(|text| String::from_utf8_lossy(text));
    format!("{out}{err}")
}

#[test]
fn checks_all_histories() {
    let output = run(&["--histories", "120", "--first-seed", "7", "--threads", "2"]);
    let text = text(&output);
    assert!(output.status.success(), "{text}");
    assert!(
        text.contains("All 120 histories from seed 7 on are right"),
        "{text}"
    );
    assert!(text.contains("per second"), "{text}");
    // Shares of cases, also of those that only the rules can tell.
    for case in [
        "%  CreateFile",
        "%  RemovalOfTwoBranches",
        "%  VoucherRemoved",
    ] {
        assert!(text.contains(case), "{case}: {text}");
    }
}

/// Nobody can end a thread that does not stop, or take back its memory. The seed is all that is
/// needed to look at the history again.
#[test]
fn history_over_a_limit_ends_the_run() {
    for (limit, reason) in [
        (["--history-megabytes", "0"], "needs more than 0 MB"),
        (["--history-seconds", "0"], "takes longer than 0 seconds"),
    ] {
        let mut arguments = vec![
            "--histories",
            "100000",
            "--first-seed",
            "7",
            "--threads",
            "1",
        ];
        arguments.extend(limit);
        let output = run(&arguments);
        let text = text(&output);
        assert_eq!(output.status.code(), Some(1), "{text}");
        assert!(text.contains("The history of seed 7 "), "{text}");
        assert!(text.contains(reason), "{text}");
    }
}

/// Otherwise nobody would notice that the simulator does nothing any more.
#[test]
fn run_without_any_history_fails() {
    let mut command = command(&ENDLESS);
    command
        .args(["--minutes", "0"])
        .env("HIKAE_SIM_WORKER_MISTAKE", "hangs");
    let output = start(&mut command)
        .wait_with_output()
        .expect("the program ends");
    let text = text(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("The time is over"), "{text}");
    assert!(text.contains("no history was checked"), "{text}");
    assert!(!text.contains("ended its process"), "{text}");
}

/// As with `hikae-sim | head -1`.
#[test]
fn run_ends_when_nobody_reads_its_output() {
    let mut program = start(command(&ENDLESS).args(["--progress-seconds", "0"]));
    let mut output = BufReader::new(program.stdout.take().expect("it is a pipe"));
    let mut line = String::new();
    output.read_line(&mut line).expect("the output is readable");
    assert!(line.contains(" of 1000000000 histories"), "{line}");
    drop(output);
    let error = program.stderr.take().expect("it is a pipe");
    let text = read_to_end(&mut program, error);
    assert!(text.contains("The output cannot be written"), "{text}");
    assert!(!text.contains("panicked"), "{text}");
    let status = program.wait().expect("the program ends");
    assert_eq!(status.code(), Some(1), "{text}");
}

/// There is much to tell about a failure, but the first line already does not get through.
#[test]
fn closed_output_is_reported_once() {
    let mut program = start(command(&ENDLESS).args(["--history-megabytes", "0"]));
    drop(program.stdout.take());
    let error = program.stderr.take().expect("it is a pipe");
    let text = read_to_end(&mut program, error);
    let count = text.matches("The output cannot be written").count();
    assert_eq!(count, 1, "{text}");
    let status = program.wait().expect("the program ends");
    assert_eq!(status.code(), Some(1), "{text}");
}

/// The program must not keep all of it.
#[test]
fn endless_line_of_a_worker_ends_the_run() {
    let mut command = command(&ENDLESS);
    command
        .args(["--first-seed", "7"])
        .env("HIKAE_SIM_WORKER_MISTAKE", "floods 7");
    let mut program = start(&mut command);
    let error = program.stderr.take().expect("it is a pipe");
    read_to_end(&mut program, error);
    let output = program.wait_with_output().expect("the program ends");
    let text = text(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("the history of seed 7 "), "{text}");
    assert!(text.contains("more than 1 MB"), "{text}");
    assert!(text.len() < 10_000, "{} bytes", text.len());
}

/// Something in the model prints, for example. The histories of the other processes are not waited for.
#[test]
fn unexpected_line_of_a_worker_ends_the_run() {
    let mut command = command(&ENDLESS);
    command
        .args(["--first-seed", "7"])
        .env("HIKAE_SIM_WORKER_MISTAKE", "prints 7");
    let mut program = start(&mut command);
    let error = program.stderr.take().expect("it is a pipe");
    let errors = read_to_end(&mut program, error);
    let output = program.wait_with_output().expect("the program ends");
    let text = format!("{}{errors}", text(&output));
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("\"nobody expects this\""), "{text}");
    assert!(text.contains("the history of seed 7 "), "{text}");
    assert!(!text.contains("panicked"), "{text}");
}

/// Nobody else can stop these processes then.
#[test]
fn no_worker_outlives_the_program() {
    let mut command = command(&ENDLESS);
    command.env("HIKAE_SIM_WORKER_MISTAKE", "hangs");
    let mut program = start(&mut command);
    let mut error = BufReader::new(program.stderr.take().expect("it is a pipe"));
    for _ in 0..3 {
        let mut line = String::new();
        error.read_line(&mut line).expect("the text is readable");
        assert_eq!(line, "a worker hangs\n");
    }
    program.kill().expect("the program can be stopped");
    program.wait().expect("the program ends");
    let killed = Instant::now();
    read_to_end(&mut program, error);
    println!("the workers ended after {:?}", killed.elapsed());
}

#[test]
fn wrong_arguments_are_refused() {
    for arguments in [
        &["--histories"][..],
        &["--histories", "many"],
        &["--histories", "0"],
        &["--threads", "0"],
        &["--first-seed", "-1"],
        &["--first-seed", "18446744073709551615", "--histories", "2"],
        &["--something", "1"],
        &["1000"],
    ] {
        let output = run(arguments);
        let text = text(&output);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}: {text}");
        assert!(text.contains("usage: hikae-sim"), "{arguments:?}: {text}");
    }
}
