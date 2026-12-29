// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The run against libtest's: which tests run, what is said of them, on
//! which threads, and what the run comes to. Ported from libtest-mimic's
//! `tests/` (`ATTRIBUTION.md` names each test's port).

use std::ffi::OsString;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::ThreadId;

use atomos_arguments::Environment;
use atomos_output::Look;
use atomos_testkit::timeout::Timeout;

use crate::arguments::{Arguments, Reading, read_words};
use crate::{Conclusion, Failed, Threads, Trial, run_into};

/// What `line` asks of a run.
fn asked(line: &str) -> Arguments {
    let words: Vec<OsString> = line.split_whitespace().map(OsString::from).collect();
    match read_words(&words, &Environment::default()) {
        Ok(Reading::Run(arguments)) => arguments,
        other => panic!("{line:?} asks no run: {other:?}"),
    }
}

/// The run `line` asks of `trials` on `threads`: what it came to, and
/// what it said, its last line's time made `0.00s`.
fn ran(line: &str, threads: Threads, trials: Vec<Trial>) -> (Conclusion, String) {
    let mut said = String::new();
    let mut out = |piece: &str| said.push_str(piece);
    let conclusion = run_into(&asked(line), threads, trials, &mut out, Look::plain());
    let timeless = match said.rfind("finished in ") {
        Some(at) => format!("{}finished in 0.00s\n\n", &said[..at]),
        None => said,
    };
    (conclusion, timeless)
}

/// A conclusion of these counts.
fn counted(filtered_out: usize, passed: usize, failed: usize, ignored: usize) -> Conclusion {
    Conclusion {
        filtered_out,
        passed,
        failed,
        ignored,
    }
}

/// libtest-mimic's `mixed_bag` without its benchmarks and kinds: two that
/// pass, two that fail, a name with quotes, and ignored ones of each.
fn mixed() -> Vec<Trial> {
    vec![
        Trial::test("cat", || Ok(())),
        Trial::test("\"ups\"", || Err("failed to parse \"abc\"".into())),
        Trial::test("dog", || Err("was not a good boy".into())),
        Trial::test("fox", || Ok(())),
        Trial::test("frog", || Ok(())).with_ignored_flag(true),
        Trial::test("owl", || Err("broke neck".into())).with_ignored_flag(true),
    ]
}

/// libtest-mimic's `all_passing` without its tests ignored at their run.
fn passing() -> Vec<Trial> {
    vec![
        Trial::test("foo", || Ok(())),
        Trial::test("bar", || Ok(())),
        Trial::test("barro", || Ok(())),
    ]
}

/// A case of choosing: the words, the tests, what the run comes to and
/// the names it runs, in order.
type Choosing = (
    &'static str,
    fn() -> Vec<Trial>,
    Conclusion,
    &'static [&'static str],
);

/// The summary line of a conclusion.
fn summary(outcome: &str, conclusion: Conclusion) -> String {
    format!(
        "\ntest result: {outcome}. {} passed; {} failed; {} ignored; 0 measured; {} filtered out; finished in 0.00s\n\n",
        conclusion.passed, conclusion.failed, conclusion.ignored, conclusion.filtered_out
    )
}

/// Verifies: REQ-TEST-856. Technique: partition (passed, failed, ignored;
/// a message with quotes). Oracle: specification (libtest's pretty output
/// of a run, line by line, names unpadded; libtest-mimic's
/// `mixed_bag::normal`).
#[test]
fn a_mixed_run_is_said_as_libtest_says_it() {
    let (conclusion, said) = ran("", Threads::Main, mixed());
    let expected = counted(0, 2, 2, 2);
    assert_eq!(conclusion, expected);
    assert_eq!(
        said,
        format!(
            "\nrunning 6 tests\n\
             test cat ... ok\n\
             test \"ups\" ... FAILED\n\
             test dog ... FAILED\n\
             test fox ... ok\n\
             test frog ... ignored\n\
             test owl ... ignored\n\
             \nfailures:\n\n\
             ---- \"ups\" ----\nfailed to parse \"abc\"\n\n\
             ---- dog ----\nwas not a good boy\n\n\
             \nfailures:\n    \"ups\"\n    dog\n{}",
            summary("FAILED", expected)
        )
    );
}

/// Verifies: REQ-TEST-856. Technique: partition (passed, failed and
/// ignored, on threads of their own). Oracle: specification (a run on
/// several threads comes to what it comes to on one, each test said as it
/// ended, an ignored one ignored on whichever thread took it; libtest's).
#[test]
fn a_mixed_run_on_threads_comes_to_what_it_comes_to_on_one() {
    let (conclusion, said) = ran("--test-threads 3", Threads::Asked, mixed());
    assert_eq!(conclusion, counted(0, 2, 2, 2));
    for line in [
        "test cat ... ok\n",
        "test dog ... FAILED\n",
        "test frog ... ignored\n",
        "test owl ... ignored\n",
    ] {
        assert!(said.contains(line), "{line:?} in {said}");
    }
}

/// Verifies: REQ-TEST-855. Technique: partition (each way of choosing:
/// one filter, a part two names hold, `--exact`, a skip, several filters,
/// `--ignored`, `--include-ignored`). Oracle: specification (libtest's
/// `filter_tests`; libtest-mimic's `all_passing::filter_*` and
/// `mixed_bag::ignored`, `::include_ignored`).
#[test]
fn the_filters_choose_the_tests_as_libtest_s_do() {
    let cases: [Choosing; 8] = [
        ("foo", passing, counted(2, 1, 0, 0), &["foo"]),
        ("bar", passing, counted(1, 2, 0, 0), &["bar", "barro"]),
        ("bar --exact", passing, counted(2, 1, 0, 0), &["bar"]),
        ("--skip barro bar", passing, counted(2, 1, 0, 0), &["bar"]),
        ("foo barro", passing, counted(1, 2, 0, 0), &["foo", "barro"]),
        ("--ignored", mixed, counted(4, 1, 1, 0), &["frog", "owl"]),
        (
            "--include-ignored",
            mixed,
            counted(0, 3, 3, 0),
            &["cat", "\"ups\"", "dog", "fox", "frog", "owl"],
        ),
        (
            "o --skip dog",
            mixed,
            counted(3, 1, 0, 2),
            &["fox", "frog", "owl"],
        ),
    ];
    for (line, trials, expected, names) in cases {
        let (conclusion, said) = ran(line, Threads::Main, trials());
        assert_eq!(conclusion, expected, "{line:?}");
        let run: Vec<&str> = said
            .lines()
            .filter_map(|said| said.strip_prefix("test "))
            .filter_map(|said| said.rsplit_once(" ... ").map(|(name, _)| name))
            .collect();
        assert_eq!(run, names, "{line:?}");
    }
}

/// Verifies: REQ-TEST-855. Technique: partition (every test, the ignored
/// alone, a filter). Oracle: specification (libtest's `--list`: a line
/// `NAME: test` for each test chosen, and nothing run).
#[test]
fn a_list_names_the_tests_chosen_and_runs_none() {
    let listed = |line: &str| {
        let ran_none = Arc::new(Mutex::new(true));
        let trials = ["first", "second"]
            .map(|name| {
                let ran_none = Arc::clone(&ran_none);
                Trial::test(name, move || {
                    *ran_none.lock().unwrap_or_else(PoisonError::into_inner) = false;
                    Ok(())
                })
                .with_ignored_flag(name == "second")
            })
            .into();
        let (conclusion, said) = ran(line, Threads::Asked, trials);
        assert_eq!(conclusion, Conclusion::default(), "{line:?}");
        assert!(
            *ran_none.lock().unwrap_or_else(PoisonError::into_inner),
            "{line:?} ran a test"
        );
        said
    };
    assert_eq!(listed("--list"), "first: test\nsecond: test\n");
    assert_eq!(listed("--list --ignored"), "second: test\n");
    assert_eq!(listed("--list --format terse fir"), "first: test\n");
}

/// Verifies: REQ-TEST-856. Technique: partition (`-q`, `--format terse`).
/// Oracle: specification (libtest's terse output: a character a test, the
/// failures and the summary as in pretty).
#[test]
fn a_terse_run_says_a_character_a_test() {
    for line in ["-q", "--format terse"] {
        let (conclusion, said) = ran(line, Threads::Main, mixed());
        let expected = counted(0, 2, 2, 2);
        assert_eq!(conclusion, expected);
        assert!(
            said.starts_with("\nrunning 6 tests\n.FF.ii\nfailures:"),
            "{line:?}: {said}"
        );
        assert!(said.ends_with(&summary("FAILED", expected)), "{said}");
    }
}

/// Verifies: REQ-TEST-857. Technique: partition (a panic with a text,
/// with a formatted text, with no text). Oracle: specification (a test
/// that panics fails with what it panicked with, and the others run;
/// libtest-mimic's `panic::normal`).
#[test]
fn a_test_that_panics_fails_and_the_others_run() {
    let trials = vec![
        Trial::test("passes", || Ok(())),
        Trial::test("panics", || panic!("uh oh")),
        Trial::test("formats", || panic!("{} of {}", 1, 2)),
        Trial::test("says_nothing", || std::panic::panic_any(7_u8)),
        Trial::test("after", || Ok(())),
    ];
    let (conclusion, said) = ran("", Threads::Main, trials);
    assert_eq!(conclusion, counted(0, 2, 3, 0));
    assert!(
        said.contains(
            "---- panics ----\ntest panicked: uh oh\n\n\
             ---- formats ----\ntest panicked: 1 of 2\n\n\
             ---- says_nothing ----\ntest panicked\n\n"
        ),
        "{said}"
    );
    assert!(said.contains("test after ... ok\n"), "{said}");
}

/// Each run of `count` tests, run as `line` asks on `threads`: the test's
/// number and the thread it ran on, in the tests' order.
fn threads_of(line: &str, threads: Threads, count: usize) -> Vec<(usize, ThreadId)> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let trials = (0..count)
        .map(|index| {
            let seen = Arc::clone(&seen);
            Trial::test(format!("t{index}"), move || {
                seen.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((index, std::thread::current().id()));
                Ok(())
            })
        })
        .collect();
    let (conclusion, _) = ran(line, threads, trials);
    assert_eq!(conclusion, counted(0, count, 0, 0), "{line:?}");
    let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
    seen.sort_unstable_by_key(|(index, _)| *index);
    seen
}

/// Verifies: REQ-TEST-857. Technique: partition (the target's `Main`, with
/// and without a thread count asked). Oracle:
/// specification (decision 0104: every test of a target that needs the
/// main thread runs on it; libtest-mimic's
/// `threads::check_test_on_main_thread`).
#[test]
fn the_main_thread_runs_every_test_where_it_must() {
    let main = std::thread::current().id();
    for (line, threads) in [("", Threads::Main), ("--test-threads 4", Threads::Main)] {
        assert_eq!(
            threads_of(line, threads, 3),
            [(0, main), (1, main), (2, main)],
            "{line:?} on {threads:?}"
        );
    }
}

/// Verifies: REQ-TEST-857. Technique: partition (one thread asked, and
/// several). Oracle: specification (libtest runs each test on a thread of
/// its own named by the test, which a test's directory is named by, CONTRIBUTING
/// §5d rule 31) -- each test on a thread of its own, none the calling
/// one, named by its test.
#[test]
fn each_test_asked_runs_on_a_thread_of_its_own_named_by_it() {
    let main = std::thread::current().id();
    for line in ["--test-threads 1", "--test-threads 4"] {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let trials = (0..3)
            .map(|index| {
                let seen = Arc::clone(&seen);
                Trial::test(format!("t{index}"), move || {
                    let current = std::thread::current();
                    seen.lock().unwrap_or_else(PoisonError::into_inner).push((
                        index,
                        current.id(),
                        current.name().map(str::to_owned),
                    ));
                    Ok(())
                })
            })
            .collect();
        let (conclusion, _) = ran(line, Threads::Asked, trials);
        assert_eq!(conclusion, counted(0, 3, 0, 0), "{line:?}");
        let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
        seen.sort_unstable_by_key(|(index, _, _)| *index);
        let mut threads: Vec<ThreadId> = seen.iter().map(|(_, id, _)| *id).collect();
        assert!(!threads.contains(&main), "{line:?}: {seen:?}");
        threads.dedup();
        assert_eq!(threads.len(), 3, "{line:?}: {seen:?}");
        let names: Vec<Option<String>> = seen.into_iter().map(|(_, _, name)| name).collect();
        assert_eq!(
            names,
            [
                Some("t0".to_owned()),
                Some("t1".to_owned()),
                Some("t2".to_owned())
            ],
            "{line:?}"
        );
    }
}

/// Verifies: REQ-TEST-857. Technique: partition (tests on the main
/// thread: one that passes, one that panics, and the thread after them).
/// Oracle: specification (a test run on the process's own thread is said
/// as the running one, which its directory is named by, CONTRIBUTING §5d
/// rule 31; libtest names each test's thread by it) -- each test's
/// directory is named by the test, and once the run ended the thread's is
/// named by the thread again.
#[test]
fn each_test_on_the_main_thread_is_said_as_the_running_one_and_names_its_directory() {
    use atomos_syscall_process::temporary::{RunningTest, TemporaryDirectory};
    let place = atomos_testkit::directory!();
    let named = |place: &std::path::Path| {
        let made = TemporaryDirectory::for_test_in(place).expect("made");
        let file = made.path().file_name().expect("a name").to_string_lossy();
        file.rsplit_once('-').expect("a name and a -").0.to_owned()
    };
    let seen = Arc::new(Mutex::new(Vec::new()));
    let trials = ["suite::first", "second"]
        .into_iter()
        .map(|name| {
            let seen = Arc::clone(&seen);
            let place = place.path().to_owned();
            Trial::test(name, move || {
                seen.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((RunningTest::name(), named(&place)));
                assert!(name != "second", "it fails");
                Ok(())
            })
        })
        .collect();
    let (conclusion, _) = ran("", Threads::Main, trials);
    assert_eq!(conclusion, counted(0, 1, 1, 0));
    assert_eq!(
        *seen.lock().unwrap_or_else(PoisonError::into_inner),
        [
            (Some("suite::first".to_owned()), "first".to_owned()),
            (Some("second".to_owned()), "second".to_owned()),
        ]
    );
    assert_eq!(named(place.path()), "each_test_on_the_main_thread_is_");
}

/// A panic's payload that panics again as it goes: after its test's panic
/// was caught, out of the test's thread.
struct Loud;

impl Drop for Loud {
    fn drop(&mut self) {
        panic!("a payload that panics as it goes");
    }
}

/// Verifies: REQ-TEST-857. Technique: fault injection (a test's thread
/// that cannot be started, as no stack of half the address space can be
/// had; a panic that leaves the thread, its payload's as it goes). Oracle:
/// specification (each fails the test, saying why, and the run goes on).
#[test]
fn a_test_whose_thread_fails_fails_saying_why() {
    let unstarted = crate::ran_on(
        std::thread::Builder::new().stack_size(usize::MAX / 2),
        Box::new(|| Ok(())),
    );
    assert!(
        matches!(&unstarted, crate::report::Outcome::Failed(Some(said))
            if said.starts_with("the test's thread could not be started: ")),
        "{unstarted:?}"
    );
    let trials = vec![
        Trial::test("loud", || std::panic::panic_any(Loud)),
        Trial::test("after", || Ok(())),
    ];
    let (conclusion, said) = ran("--test-threads 1", Threads::Asked, trials);
    assert_eq!(conclusion, counted(0, 1, 1, 0));
    assert!(
        said.contains("---- loud ----\ntest panicked outside its body\n"),
        "{said}"
    );
}

/// Verifies: REQ-TEST-857. Technique: state transition (two tests each
/// waiting for the other to have started: they end only where they run at
/// once). Oracle: specification (`--test-threads 2` runs two tests at once;
/// libtest-mimic's `threads::multi_threads_are_used`, a rendezvous in place
/// of its sleeps).
#[test]
fn tests_run_at_once_on_the_threads_asked() {
    let met = Arc::new((Mutex::new(0_usize), Condvar::new()));
    let trials = (0..2)
        .map(|index| {
            let met = Arc::clone(&met);
            Trial::test(format!("meets_{index}"), move || {
                let (count, arrived) = &*met;
                let mut count = count.lock().unwrap_or_else(PoisonError::into_inner);
                *count += 1;
                arrived.notify_all();
                let (count, waited) = arrived
                    .wait_timeout_while(count, Timeout::Answer.duration(), |count| *count < 2)
                    .unwrap_or_else(PoisonError::into_inner);
                if waited.timed_out() {
                    Err(Failed::from(format!("{} of 2 tests met", *count)))
                } else {
                    Ok(())
                }
            })
        })
        .collect();
    let (conclusion, said) = ran("--test-threads 2", Threads::Asked, trials);
    assert_eq!(conclusion, counted(0, 2, 0, 0), "{said}");
    let mut lines: Vec<&str> = said
        .lines()
        .filter(|line| line.starts_with("test meets_"))
        .collect();
    lines.sort_unstable();
    assert_eq!(lines, ["test meets_0 ... ok", "test meets_1 ... ok"]);
}

/// Verifies: REQ-TEST-857. Technique: partition (more tests than threads,
/// the machine's count, none). Oracle: invariant (every test chosen runs
/// once and is said whole, whatever the threads).
#[test]
fn every_test_runs_once_whatever_the_threads() {
    for line in ["--test-threads 3", ""] {
        let runs: Vec<usize> = threads_of(line, Threads::Asked, 20)
            .into_iter()
            .map(|(index, _)| index)
            .collect();
        assert_eq!(runs, (0..20).collect::<Vec<_>>(), "{line:?}");
    }
    let (conclusion, said) = ran("--test-threads 2", Threads::Asked, Vec::new());
    assert_eq!(conclusion, Conclusion::default());
    assert_eq!(
        said,
        format!(
            "\nrunning 0 tests\n{}",
            summary("ok", Conclusion::default())
        )
    );
}

/// Verifies: REQ-TEST-857. Technique: partition (no failure, one).
/// Oracle: specification (libtest's statuses: 0, and 101 where a test
/// failed).
#[test]
fn a_run_exits_101_where_a_test_failed() {
    assert_eq!(
        Conclusion::default().exit_code(),
        std::process::ExitCode::SUCCESS
    );
    assert_eq!(
        counted(0, 3, 1, 0).exit_code(),
        std::process::ExitCode::from(101)
    );
}

/// Verifies: REQ-TEST-857. Technique: partition (each way a failure is
/// made). Oracle: specification (a failure says its message as given).
#[test]
fn a_failure_says_what_it_was_given() {
    assert_eq!(Failed::from("a text").message, "a text");
    assert_eq!(Failed::from("a text").message(), "a text");
    assert_eq!(Failed::from(String::from("owned")).message, "owned");
    assert_eq!(
        Failed::from(format_args!("{} of {}", 1, 2)).message,
        "1 of 2"
    );
    let trial = Trial::test("named", || Ok(())).with_ignored_flag(true);
    assert_eq!(
        format!("{trial:?}"),
        "Trial { name: \"named\", ignored: true, .. }"
    );
    assert_eq!(trial.name(), "named");
    assert!(trial.has_ignored_flag());
}
