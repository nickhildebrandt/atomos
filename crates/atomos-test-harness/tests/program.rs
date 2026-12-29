// SPDX-License-Identifier: Apache-2.0

//! A test program on the harness, as cargo and the CI start it: this
//! target runs its own tests on the harness, and each starts this same
//! program again as a fixture -- [`FIXTURE`] set, a test that passes, one
//! that fails and an ignored one -- with the words a test hands it, and
//! reads what it says, on which stream, and the status it ends with.

use std::path::PathBuf;
use std::process::{ExitCode, Output, Stdio};

use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::run::{Run, command, ended};
use atomos_testkit::timeout::Timeout;

/// The variable that makes this program the fixture.
const FIXTURE: &str = "ATOMOS_TEST_HARNESS_FIXTURE";

/// The variable that makes this program the fixture whose one test holds
/// that its tests were given on the one thread there is.
const COUNTED: &str = "ATOMOS_TEST_HARNESS_COUNTED";

fn main() -> ExitCode {
    if std::env::var_os(COUNTED).is_some() {
        atomos_test_harness::main(Threads::Asked, |_| counted(threads()))
    } else if std::env::var_os(FIXTURE).is_some() {
        atomos_test_harness::main(Threads::Asked, |_| fixture())
    } else {
        atomos_test_harness::main(Threads::Asked, |_| tests())
    }
}

/// The fixture's tests.
fn fixture() -> Vec<Trial> {
    vec![
        Trial::test("passes", || {
            says_a_line();
            Ok(())
        }),
        Trial::test("fails", || Err("it broke".into())),
        Trial::test("ignored_one", || Ok(())).with_ignored_flag(true),
    ]
}

/// The fixture's test that passes, writing a line of its own on standard
/// output, as a test may: the harness holds no test's output back.
#[expect(
    clippy::print_stdout,
    reason = "a test's own line, which the harness lets through, is no tool's output (CONTRIBUTING.md §6b)"
)]
fn says_a_line() {
    println!("a line of its own");
}

/// The counting fixture's one test: it passes where its tests were given
/// on `threads`, one, as a target that enters a namespace in its `trials`
/// needs (`unshare(2)` refuses a user namespace to a process of more).
fn counted(threads: Result<usize, String>) -> Vec<Trial> {
    vec![Trial::test(
        "the_tests_were_given_on_one_thread",
        move || match threads? {
            1 => Ok(()),
            threads => Err(format!(
                "the tests were given beside {} other thread(s)",
                threads - 1
            )
            .into()),
        },
    )]
}

/// How many threads this process has now, as `/proc/self/status` says.
fn threads() -> Result<usize, String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("/proc/self/status: {}", atomos_error::said(&error)))?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .and_then(|count| count.trim().parse().ok())
        .ok_or_else(|| format!("/proc/self/status names no count of threads: {status}"))
}

/// This program's own tests.
fn tests() -> Vec<Trial> {
    vec![
        Trial::test("a_refused_word_is_said_as_gnu_says_it", refused),
        Trial::test("the_help_and_the_version_are_answered", answered),
        Trial::test("a_run_says_each_test_plainly_into_a_pipe", plainly),
        Trial::test("the_cis_words_reach_their_effect", effected),
        Trial::test("the_variable_is_read_and_refused_as_the_option", variable),
        Trial::test(
            "the_tests_are_given_on_one_thread_where_standard_error_is_a_terminal",
            alone,
        ),
    ]
}

/// This program's own file, which the fixture is started from.
fn this_program() -> Result<PathBuf, Failed> {
    std::env::current_exe()
        .map_err(|error| Failed::from(format!("this program: {}", atomos_error::said(&error))))
}

/// The fixture started with `words` and `variables`.
fn started<'word>(
    words: impl IntoIterator<Item = &'word str>,
    variables: &[(&str, &str)],
) -> Result<Output, Failed> {
    let program = this_program()?;
    // The fixture reads the variables a test gives it, and none of this
    // program's own run.
    let run = variables
        .iter()
        .fold(
            Run::new(&program)
                .env(FIXTURE, "1")
                .env_remove("RUST_TEST_THREADS"),
            |run, (name, value)| run.env(name, value),
        )
        .args(words);
    run.output()
        .map_err(|error| Failed::from(atomos_error::said(&error)))
}

/// What `output` said on `stream`, as text.
fn text(stream: &[u8]) -> String {
    String::from_utf8_lossy(stream).into_owned()
}

/// Holds `holds`, else fails with `why` and what the run said.
fn held(holds: bool, why: &str, output: &Output) -> Result<(), Failed> {
    if holds {
        Ok(())
    } else {
        Err(format!(
            "{why}: {:?}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            text(&output.stdout),
            text(&output.stderr)
        )
        .into())
    }
}

/// Verifies: REQ-TEST-854. Technique: partition (an unknown option, a
/// missing argument). Oracle: specification (glibc's diagnostic and
/// coreutils' pointer to `--help`, the program named as started, on
/// standard error; the usage status 2; nothing on standard output).
fn refused() -> Result<(), Failed> {
    let program = this_program()?;
    let program = program.as_os_str().to_string_lossy();
    for (words, said) in [
        (["--frobnicate"], "unrecognized option '--frobnicate'"),
        (
            ["--test-threads"],
            "option '--test-threads' requires an argument",
        ),
    ] {
        let output = started(words, &[])?;
        held(output.status.code() == Some(2), "the usage status", &output)?;
        held(
            output.stdout.is_empty(),
            "nothing on standard output",
            &output,
        )?;
        held(
            text(&output.stderr)
                == format!("{program}: {said}\nTry '{program} --help' for more information.\n"),
            "GNU's report",
            &output,
        )?;
    }
    Ok(())
}

/// Verifies: REQ-TEST-854. Technique: partition (`--help`, `--version`,
/// each among other words). Oracle: specification (the reader answers
/// where they stand: the help from the tree, the version as every atomos
/// program says it, decision 0068; status 0; no test run).
fn answered() -> Result<(), Failed> {
    let output = started(["--exact", "--help", "passes"], &[])?;
    held(output.status.success(), "status 0", &output)?;
    held(
        text(&output.stdout).starts_with("Usage: atomos-test-harness [OPTION]... [FILTER]...\n")
            && !text(&output.stdout).contains("running"),
        "the help, and no run",
        &output,
    )?;
    let output = started(["--version"], &[])?;
    held(output.status.success(), "status 0", &output)?;
    held(
        text(&output.stdout)
            == format!("{}\n", atomos_version::Identity::of("atomos-test-harness")),
        "the version's one line",
        &output,
    )
}

/// Verifies: REQ-TEST-856, REQ-TEST-857. Technique: partition (a run with
/// a failure and a test that writes a line, on one thread). Oracle:
/// specification (libtest's words and status 101, each test's line whole
/// after what the test wrote, as the CI's `verdict::log` reads it;
/// standard output a pipe, so no colour: atomos's one colour policy,
/// decision 0156).
fn plainly() -> Result<(), Failed> {
    let output = started(["--test-threads=1"], &[("NO_COLOR", "")])?;
    held(
        output.status.code() == Some(101),
        "libtest's status",
        &output,
    )?;
    held(
        text(&output.stdout)
            .starts_with("\nrunning 3 tests\na line of its own\ntest passes ... ok\ntest fails ... FAILED\ntest ignored_one ... ignored\n\nfailures:\n\n---- fails ----\nit broke\n"),
        "libtest's words",
        &output,
    )?;
    held(
        !output.stdout.contains(&0x1b),
        "no escape into a pipe",
        &output,
    )
}

/// Verifies: REQ-TEST-854, REQ-TEST-855. Technique: partition (the words
/// the CI's driver and `ci/legacy.sh` hand a test program: the list its
/// judging reads, a test alone, the skips, the ignored). Oracle:
/// specification (`atomos-ci`'s `verdict::listing` reads `NAME: test`
/// lines; `verdict::alone` runs one test by `NAME --exact
/// --include-ignored`).
fn effected() -> Result<(), Failed> {
    let output = started(["--list", "--format", "terse"], &[])?;
    held(
        output.status.success()
            && text(&output.stdout) == "passes: test\nfails: test\nignored_one: test\n",
        "the list",
        &output,
    )?;
    let output = started(
        ["--nocapture", "ignored_one", "--exact", "--include-ignored"],
        &[],
    )?;
    held(
        output.status.success()
            && text(&output.stdout).contains(
                "test ignored_one ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out;",
            ),
        "one test alone",
        &output,
    )?;
    let output = started(
        ["--skip", "fails", "--skip=ignored", "--test-threads", "2"],
        &[],
    )?;
    held(
        output.status.success()
            && text(&output.stdout)
                .contains("1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out;"),
        "the skips",
        &output,
    )?;
    // `POSIXLY_CORRECT` set: libtest's grammar reads the options after
    // the filter still, as `verdict::alone` and `ci/legacy.sh` write them.
    let output = started(
        ["passes", "--exact", "--show-output"],
        &[("POSIXLY_CORRECT", "1")],
    )?;
    held(
        output.status.success()
            && text(&output.stdout)
                .contains("1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out;"),
        "the options after the filter under POSIXLY_CORRECT",
        &output,
    )?;
    let output = started(["--ignored"], &[])?;
    held(
        output.status.success()
            && text(&output.stdout).contains("test ignored_one ... ok\n")
            && text(&output.stdout)
                .contains("1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out;"),
        "the ignored alone",
        &output,
    )
}

/// Verifies: REQ-TEST-854. Technique: partition (the variable readable,
/// and a value the option refuses). Oracle: specification (libtest reads
/// `RUST_TEST_THREADS` where `--test-threads` is not given, and refuses 0).
fn variable() -> Result<(), Failed> {
    let output = started(["passes"], &[("RUST_TEST_THREADS", "3")])?;
    held(output.status.success(), "a count read", &output)?;
    let output = started(["passes"], &[("RUST_TEST_THREADS", "0")])?;
    held(output.status.code() == Some(2), "the usage status", &output)?;
    held(
        text(&output.stderr).contains("RUST_TEST_THREADS") && output.stdout.is_empty(),
        "the variable named in the refusal",
        &output,
    )
}

/// Verifies: REQ-TEST-857. Technique: state-transition (the program
/// before its tests are given, its standard error a terminal, where a
/// display draws and may start a thread). Oracle: specification
/// (`unshare(2)`: `CLONE_NEWUSER` needs a process of one thread; the
/// kernel's own count in `/proc/self/status`).
///
/// The counting fixture is started with its standard error a terminal --
/// a pseudo-terminal's, `TERM` a terminal's, where a display draws -- and
/// holds that the tests were given on the one thread there was.
fn alone() -> Result<(), Failed> {
    let said = |what: &str, error: &dyn std::error::Error| {
        Failed::from(format!("{what}: {}", atomos_error::said(error)))
    };
    let terminal = atomos_syscall::pseudo_terminal::open()
        .map_err(|error| said("a pseudo-terminal", &error))?;
    let side = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(terminal.path())
        .map_err(|error| said("the pseudo-terminal's side", &error))?;
    let child = command(this_program()?)
        .env(COUNTED, "1")
        .env("TERM", "xterm-256color")
        .env_remove("NO_COLOR")
        .env_remove("RUST_TEST_THREADS")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(side)
        .spawn()
        .map_err(|error| said("the fixture", &error))?;
    // What it answers is a few lines, which the pipe holds until its end.
    let in_time = ended(&child, Timeout::Answer).map_err(|error| said("its end", &error))?;
    let output = child
        .wait_with_output()
        .map_err(|error| said("its status", &error))?;
    drop(terminal);
    held(in_time, "ended in time", &output)?;
    held(
        output.status.success()
            && text(&output.stdout).contains("test the_tests_were_given_on_one_thread ... ok\n"),
        "the tests given on one thread",
        &output,
    )
}
