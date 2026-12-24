//! Runs `hikae-sim` as a user does.

use std::process::{Command, Output};

fn run(arguments: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hikae-sim"));
    command
        .args(arguments)
        .output()
        .expect("the program starts")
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

/// The rest can be checked later from there on.
#[test]
fn run_ends_after_its_time() {
    let output = run(&[
        "--histories",
        "1000000000",
        "--minutes",
        "0",
        "--threads",
        "1",
    ]);
    let text = text(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("The time is over"), "{text}");
    assert!(text.contains("--first-seed "), "{text}");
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
