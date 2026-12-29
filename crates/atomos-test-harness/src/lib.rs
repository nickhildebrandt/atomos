// SPDX-License-Identifier: Apache-2.0

//! Follows `libtest-mimic`: `src/lib.rs`; changed for atomos, its run's threads
//! a `Threads` the target chooses and `main` its own.
//!
//! The test harness of atomos's targets of `harness = false`: a test
//! program's tests run as libtest runs them, with libtest's options and
//! its words, where libtest's own runner cannot -- a test that needs the
//! program's main thread, as GTK does (decision 0104) and a namespace the
//! main thread entered does, or a program that prepares the machine before
//! its tests. Adopted from libtest-mimic (CONTRIBUTING §5d rule 47;
//! `ATTRIBUTION.md`), its command line read by `atomos-arguments`, atomos's
//! one way to read options (the owner's D-20261223-0659-4), and
//! its colours by `atomos-output`'s one colour policy (decision 0156).
//!
//! A target's `main` hands its tests, each a [`Trial`], to [`main`], which
//! reads the process's own words, answers `--help` and `--version`, says a
//! refused command line in GNU's words, and runs the tests:
//!
//! ```
//! use atomos_test_harness::{Failed, Trial};
//!
//! fn a_sum_is_its_parts() -> Result<(), Failed> {
//!     if 2 + 2 == 4 { Ok(()) } else { Err("the sum is not its parts".into()) }
//! }
//!
//! let tests = vec![
//!     Trial::test("a_sum_is_its_parts", a_sum_is_its_parts),
//!     Trial::test("a_long_one", || Ok(())).with_ignored_flag(true),
//! ];
//! assert_eq!(tests[0].name(), "a_sum_is_its_parts");
//! assert!(tests[1].has_ignored_flag());
//! // In the target: `fn main() -> ExitCode { atomos_test_harness::main(Threads::Asked, |_| tests) }`,
//! // or `Threads::Main` where the tests need the program's main thread.
//! ```

#![forbid(unsafe_code)]

mod arguments;
mod report;

use std::ffi::OsString;
use std::io::Write as _;
use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::ExitCode;
use std::sync::{Mutex, PoisonError, mpsc};
use std::time::Instant;

use atomos_arguments::Environment;
use atomos_syscall_process::temporary::RunningTest;

use arguments::{Ignored, NAME, PROGRAM, Reading, read_words};
use report::{Outcome, Report};

pub use arguments::Arguments;

/// The status a test program ends with where a test failed: libtest's,
/// which cargo, the CI and a harness running the program as a child read.
pub const FAILED: u8 = 101;

/// A test: its name, whether it is ignored, and its body.
///
/// libtest calls a test or a benchmark a trial; the harness runs tests
/// alone. A body that panics fails, as one that returns [`Failed`] does.
pub struct Trial {
    /// The name the filters match and the report says.
    name: String,
    /// Whether it runs only when the ignored are asked for.
    ignored: bool,
    /// What it does.
    body: Box<dyn FnOnce() -> Result<(), Failed> + Send>,
}

impl Trial {
    /// A test named `name` whose body is `body`: it passes where `body`
    /// returns `Ok`, and fails where it returns [`Failed`] or panics.
    #[must_use]
    pub fn test<B>(name: impl Into<String>, body: B) -> Self
    where
        B: FnOnce() -> Result<(), Failed> + Send + 'static,
    {
        Self {
            name: name.into(),
            ignored: false,
            body: Box::new(body),
        }
    }

    /// The same test, ignored or not: an ignored test runs only under
    /// `--ignored` or `--include-ignored`, as `#[ignore]` makes a test of
    /// libtest's.
    #[must_use]
    pub fn with_ignored_flag(self, ignored: bool) -> Self {
        Self { ignored, ..self }
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether it is ignored.
    #[must_use]
    pub const fn has_ignored_flag(&self) -> bool {
        self.ignored
    }
}

impl std::fmt::Debug for Trial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Trial")
            .field("name", &self.name)
            .field("ignored", &self.ignored)
            .finish_non_exhaustive()
    }
}

/// Why a test failed: what its report says under its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    /// The message.
    message: String,
}

impl Failed {
    /// What it says.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl<M: std::fmt::Display> From<M> for Failed {
    fn from(message: M) -> Self {
        Self {
            message: message.to_string(),
        }
    }
}

/// What a run came to: how many tests passed, failed, were ignored and
/// were filtered out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Conclusion {
    /// The tests the filters and `--skip` left out, and under `--ignored`
    /// the tests not ignored.
    pub(crate) filtered_out: usize,
    /// The tests that passed.
    pub(crate) passed: usize,
    /// The tests that failed.
    pub(crate) failed: usize,
    /// The ignored tests not run.
    pub(crate) ignored: usize,
}

impl Conclusion {
    /// The status the program exits with: 0 where no test failed, else
    /// libtest's 101.
    pub fn exit_code(&self) -> ExitCode {
        if self.failed > 0 {
            ExitCode::from(FAILED)
        } else {
            ExitCode::SUCCESS
        }
    }
}

/// Where the tests run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Threads {
    /// As the command line asks: on `--test-threads` threads, or as many as
    /// `RUST_TEST_THREADS` says, or as the machine has processors; where
    /// that is one, one after another. Each test runs on a thread of its
    /// own named by the test, as libtest runs it.
    Asked,
    /// One after another on the thread that runs them, the program's main
    /// thread, whatever the command line asks: the tests need that thread
    /// -- GTK started there (decision 0104), a namespace it entered. Each
    /// test is said as the running one while it runs
    /// (`atomos_syscall_process::temporary::RunningTest`), which its
    /// directory is named by, as the thread's name names none.
    Main,
}

impl Arguments {
    /// What this process's command line asks of a run. Where it asks the
    /// help or the version, that is said on standard output; where it is
    /// refused, GNU's report is said on standard error.
    ///
    /// # Errors
    ///
    /// The status the program exits with once the help, the version or
    /// the refusal is said: 0, or the usage status 2.
    pub fn of_process() -> Result<Self, ExitCode> {
        let mut words = std::env::args_os();
        let called = words.next().unwrap_or_else(|| OsString::from(NAME));
        let words: Vec<OsString> = words.collect();
        match read_words(&words, &Environment::of_process(&PROGRAM)) {
            Ok(Reading::Run(arguments)) => Ok(arguments),
            Ok(Reading::Help(text)) => {
                atomos_output::answer(&text);
                Err(ExitCode::SUCCESS)
            }
            Ok(Reading::Version) => {
                atomos_output::say!("{}", atomos_version::Identity::of(NAME));
                Err(ExitCode::SUCCESS)
            }
            Err(refused) => {
                refuse(&refused.report(&called));
                Err(ExitCode::from(refused.status))
            }
        }
    }
}

/// Says a refused command line's report on standard error, as its bytes
/// are: GNU's diagnostic, the program named as it was called, and the
/// pointer to `--help` (`atomos_arguments::Error::report`). Where standard
/// error takes nothing there is nowhere left to say it; the status says
/// the refusal all the same.
#[expect(
    clippy::disallowed_methods,
    reason = "a test program's refused command line is said on its own standard error before anything else, as every GNU program says one (CONTRIBUTING.md §6b)"
)]
fn refuse(report: &[u8]) {
    let mut error = std::io::stderr().lock();
    let _unsayable = error.write_all(report).and_then(|()| error.flush());
}

/// Runs a test program: reads its command line ([`Arguments::of_process`]),
/// hands what it asks to `trials`, which gives the tests -- a target that
/// prepares the machine first does not where only a list is asked
/// ([`Arguments::lists`]) -- and runs them as asked, on `threads`.
///
/// The status to exit with: the run's ([`Conclusion::exit_code`]), or the
/// help's, the version's or the refusal's.
pub fn main(threads: Threads, trials: impl FnOnce(&Arguments) -> Vec<Trial>) -> ExitCode {
    match Arguments::of_process() {
        Ok(arguments) => {
            let trials = trials(&arguments);
            run(&arguments, threads, trials).exit_code()
        }
        Err(status) => status,
    }
}

/// Runs `trials` as `arguments` ask, on `threads`, and says the run on
/// standard output, coloured by atomos's one colour policy; or, where the
/// arguments ask a list, says the list and runs none.
#[must_use]
pub fn run(arguments: &Arguments, threads: Threads, trials: Vec<Trial>) -> Conclusion {
    let mut out = |piece: &str| atomos_output::answer(piece);
    run_into(
        arguments,
        threads,
        trials,
        &mut out,
        atomos_output::answer_look(),
    )
}

/// [`run`], said to `out` in `look`.
fn run_into(
    arguments: &Arguments,
    threads: Threads,
    trials: Vec<Trial>,
    out: &mut dyn FnMut(&str),
    look: atomos_output::Look,
) -> Conclusion {
    let started = Instant::now();
    let mut conclusion = Conclusion::default();
    let count = trials.len();
    let trials: Vec<Trial> = trials
        .into_iter()
        .filter(|trial| {
            arguments.chooses(&trial.name) && (arguments.ignored != Ignored::Only || trial.ignored)
        })
        .collect();
    conclusion.filtered_out = count - trials.len();
    let mut report = Report::new(out, look, arguments.format);
    if arguments.list {
        report.list(trials.iter().map(Trial::name));
        return Conclusion::default();
    }
    report.title(trials.len());
    let mut failed = Vec::new();
    let mut ended = |name: String, outcome: Outcome, report: &mut Report<'_>| {
        report.ended(&outcome);
        match outcome {
            Outcome::Passed => conclusion.passed += 1,
            Outcome::Failed(message) => {
                conclusion.failed += 1;
                failed.push((name, message));
            }
            Outcome::Ignored => conclusion.ignored += 1,
        }
    };
    let skipped = |trial: &Trial| trial.ignored && arguments.ignored == Ignored::Left;
    let width = match threads {
        Threads::Main => 1,
        Threads::Asked => arguments
            .threads
            .or_else(|| std::thread::available_parallelism().ok())
            .map_or(1, NonZeroUsize::get),
    };
    let on_main = matches!(threads, Threads::Main);
    if width == 1 {
        for trial in trials {
            let outcome = if skipped(&trial) {
                Outcome::Ignored
            } else if on_main {
                // On the process's own thread, whose name names no test:
                // said as the running one, which its directory is named by.
                let _running = RunningTest::said(&trial.name);
                ran(trial.body)
            } else {
                ran_as(&trial.name, trial.body)
            };
            // Each line said whole once its test has ended, as on many
            // threads: the harness holds no test's output back, and a line
            // a test writes would otherwise stand between `test NAME ... `
            // and how it ended, where the CI's reader of test logs reads.
            report.started(&trial.name);
            ended(trial.name, outcome, &mut report);
        }
    } else {
        let (to, from) = mpsc::channel();
        let threads = width.min(trials.len());
        let waiting = Mutex::new(trials.into_iter());
        std::thread::scope(|scope| {
            for _ in 0..threads {
                let to = to.clone();
                let waiting = &waiting;
                scope.spawn(move || {
                    loop {
                        // The next test, taken while no other thread takes
                        // one, and the lock given back before it runs: held
                        // by a `while let`, it would run the tests one after
                        // another. A thread a test panicked on has given its
                        // test up.
                        let next = waiting
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .next();
                        let Some(trial) = next else {
                            break;
                        };
                        let outcome = if skipped(&trial) {
                            Outcome::Ignored
                        } else {
                            ran_as(&trial.name, trial.body)
                        };
                        // Taken always: the calling thread reads the
                        // channel until its last sender is gone.
                        let _taken = to.send((trial.name, outcome));
                    }
                });
            }
            // The threads hold the channel open while they run: it ends
            // with the last of them.
            drop(to);
            // Each line said whole when its test has ended: tests that run
            // at once would say theirs into each other.
            for (name, outcome) in from {
                report.started(&name);
                ended(name, outcome, &mut report);
            }
        });
    }
    if !failed.is_empty() {
        report.failures(&failed);
    }
    report.summary(&conclusion, started.elapsed());
    conclusion
}

/// Runs a test's body on a thread of its own named `name`, as libtest runs
/// each test: what a test names by its thread -- its directory
/// (`TemporaryDirectory::for_test`), a panic's line -- names the test.
fn ran_as(name: &str, body: Box<dyn FnOnce() -> Result<(), Failed> + Send>) -> Outcome {
    ran_on(std::thread::Builder::new().name(name.to_owned()), body)
}

/// Runs a test's body on the thread `thread` starts. A thread that cannot
/// be started fails the test, saying why, and so does a panic that leaves
/// the thread although the body's is caught: its payload's, as it goes.
fn ran_on(
    thread: std::thread::Builder,
    body: Box<dyn FnOnce() -> Result<(), Failed> + Send>,
) -> Outcome {
    match thread.spawn(move || ran(body)) {
        Ok(running) => running
            .join()
            .unwrap_or_else(|_| Outcome::Failed(Some("test panicked outside its body".to_owned()))),
        Err(error) => Outcome::Failed(Some(format!(
            "the test's thread could not be started: {}",
            atomos_error::said(&error)
        ))),
    }
}

/// Runs a test's body: passed, or failed with what it returned, or with
/// what it panicked with -- a text, or nothing that says one.
fn ran(body: Box<dyn FnOnce() -> Result<(), Failed> + Send>) -> Outcome {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => Outcome::Passed,
        Ok(Err(failed)) => Outcome::Failed(Some(failed.message)),
        Err(payload) => {
            let said = payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied());
            Outcome::Failed(Some(said.map_or_else(
                || "test panicked".to_owned(),
                |said| format!("test panicked: {said}"),
            )))
        }
    }
}

#[cfg(test)]
mod tests;
