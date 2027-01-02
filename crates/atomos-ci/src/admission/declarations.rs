// SPDX-License-Identifier: Apache-2.0

//! What every acceptance test declares of its machines, held to what its
//! runs measured: `cargo xtask validate declaration`.
//!
//! A test declares its machines in its own code, from what they are given
//! (`atomos_testkit::qemu::Machines`), never from a figure an earlier run
//! measured ([`super::need`]); the measured histories are the check of it.
//! Each test of a program is run as far as its declaration
//! ([`read`]): started with a broker of the listing's own named, its first
//! request is read -- what it declares, or a machine it asks for before it
//! declares any -- and refused, so that the test ends there without
//! starting anything; one that asks for nothing within its bound declares
//! nothing. What each declared is then held to the most it held or
//! reserved at once in any run of the histories given ([`judged`]): below
//! it, more than a quarter above it, or never measured, each listed
//! ([`listed`]). A history's figure is what a test's groups held -- its
//! machines and its builds beside them -- or what its machines reserved,
//! whichever was more: a declaration below it may be one whose builds held
//! more than its machines, which the list cannot tell apart, and is to be
//! read against the test's code.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_arguments::Invocation;
use atomos_output::Output;
use atomos_task_grammar::admission::MEMORY;
use atomos_task_grammar::bless::PACKAGE;

use super::broker::{self, Broker, Event};
use crate::history::Fields;
use crate::process::Program;
use crate::task::{Misread, every, operand, required};

/// What a test declared of its machines, as far as its first request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Declared {
    /// Its machines, at what they are given together and their QEMUs'
    /// own, in mebibytes.
    At(u64),
    /// A machine of these mebibytes asked for before it declared any.
    Undeclared(u64),
    /// Nothing within the bound: it ended, or ran past it, asking for
    /// nothing.
    Nothing,
}

/// How a declaration stands against what its test's runs measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judged {
    /// Below the most measured.
    Below,
    /// More than a quarter above the most measured.
    Above,
    /// At or above the most measured, and no more than a quarter above it.
    Within,
    /// Never measured in the histories given.
    Unmeasured,
}

impl Judged {
    /// Its word in the list.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Below => "below",
            Self::Above => "above",
            Self::Within => "within",
            Self::Unmeasured => "unmeasured",
        }
    }
}

/// How `declared` mebibytes stand against `measured`, the most a test's
/// runs held or reserved at once, where it was measured.
#[must_use]
pub fn judged(declared: u64, measured: Option<u64>) -> Judged {
    match measured {
        None => Judged::Unmeasured,
        Some(measured) if declared < measured => Judged::Below,
        // A quarter above: declared > measured * 5 / 4, in whole numbers.
        Some(measured) if u128::from(declared) * 4 > u128::from(measured) * 5 => Judged::Above,
        Some(_) => Judged::Within,
    }
}

/// The most `test` held or reserved at once in any run `history` keeps --
/// a time's columns, the mebibytes where the seconds are -- by its whole
/// name, its module's path with it, as the stage keeps it and its program
/// lists it; none where no run of it was measured.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a whole count of mebibytes at or above nought, as the stage writes it"
)]
pub fn measured(history: &[Fields<'_>], test: &str) -> Option<u64> {
    history
        .iter()
        .filter(|row| {
            row.name == test.as_bytes() && row.seconds >= 0.0 && row.seconds.fract() == 0.0
        })
        .map(|row| row.seconds as u64)
        .max()
}

/// The list of what each test of `declared` declared, against `history`:
/// a line each, the test, what it declared, what was measured and how it
/// stands, tab-separated beneath a heading -- the tests that declared
/// nothing and those that asked before they declared among them --, and a
/// count of each kind.
#[must_use]
pub fn listed(declared: &[(String, Declared)], history: &[Fields<'_>]) -> (String, String) {
    let mut list = String::from("# test\tdeclared\tmeasured\tjudged\n");
    let mut counted: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for (test, said) in declared {
        let most = measured(history, test);
        let most_said = most.map_or_else(|| "-".to_owned(), |most| most.to_string());
        let (mebibytes, word) = match said {
            Declared::At(mebibytes) => (mebibytes.to_string(), judged(*mebibytes, most).word()),
            Declared::Undeclared(mebibytes) => (format!("({mebibytes})"), "undeclared"),
            Declared::Nothing => ("-".to_owned(), "nothing"),
        };
        *counted.entry(word).or_default() += 1;
        let _ = writeln!(list, "{test}\t{mebibytes}\t{most_said}\t{word}");
    }
    let counts: Vec<String> = counted
        .iter()
        .map(|(word, count)| format!("{count} {word}"))
        .collect();
    (
        list,
        format!(
            "{} test(s): {} -- below: under the most a run held or reserved at once; above: more \
             than a quarter over it; unmeasured: in no history given; undeclared: a machine \
             asked for before its test declared any; nothing: no machine declared",
            declared.len(),
            counts.join(", ")
        ),
    )
}

atomos_error::error! {
    /// Why the declarations could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// The listing's broker could not listen.
        #[error("the listing's broker of the host's memory could not listen")]
        Broker(#[source] std::io::Error),
        /// A test could not be started: the test, and why.
        #[error("{0} could not be started")]
        Unstarted(String, #[source] atomos_syscall_process::supervision::Error),
        /// A test's end could not be waited for: the test, and why.
        #[error("the end of {0} could not be waited for")]
        Unwaited(String, #[source] std::io::Error),
    }
}

/// What a test is answered as the listing reads its first request: every
/// request refused, so that the test ends without starting anything.
pub const LISTED: &str = "only listed: cargo xtask validate declaration reads what a test declares, and \
                          starts no machine";

/// What each of `tests` declares, read one after the other: each started
/// by `start` -- its program, its arguments and its environment -- with a
/// broker of the listing's own named in its environment
/// ([`super::BROKER`]), the account its place among `tests`, its output
/// written to `log`; its first request read and refused ([`LISTED`]), and
/// the test ended once it ends or `within` of its start has passed, its
/// group killed.
///
/// # Errors
///
/// Where the broker cannot listen, a test cannot be started, or its end
/// cannot be waited for.
pub fn read(
    tests: &[String],
    start: impl Fn(&str) -> Program,
    log: &std::fs::File,
    within: Duration,
) -> Result<Vec<(String, Declared)>, Error> {
    let (sender, events) = mpsc::channel();
    let broker = Broker::listening(None, sender).map_err(Error::Broker)?;
    let mut read = Vec::new();
    for (account, test) in tests.iter().enumerate() {
        let program = start(test)
            .env(super::BROKER.0, broker.socket())
            .env(super::BROKER.1, account.to_string());
        let unwaited = |source| Error::Unwaited(test.clone(), source);
        let mut started = program
            .start(log, None)
            .map_err(|source| Error::Unstarted(test.clone(), source))?;
        let began = Instant::now();
        let mut declared = Declared::Nothing;
        loop {
            match events.recv_timeout(super::LOOK / 20) {
                Ok(Event::Asked {
                    account: asked,
                    mebibytes,
                    declares,
                    answer,
                    ..
                }) if asked == account => {
                    super::said(&answer, &broker::refused(LISTED));
                    declared = if declares {
                        Declared::At(mebibytes)
                    } else {
                        Declared::Undeclared(mebibytes)
                    };
                    break;
                }
                // A request of an earlier test's, or a line that is none, is
                // answered with the same refusal; an end is no request.
                Ok(Event::Asked { answer, .. } | Event::Unread { answer, .. }) => {
                    super::said(&answer, &broker::refused(LISTED));
                }
                Ok(Event::Gone(_) | Event::Ended(..))
                | Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => {}
            }
            if started.ended().map_err(unwaited)? || began.elapsed() >= within {
                break;
            }
        }
        started.kill();
        started.waited().map_err(unwaited)?;
        read.push((test.clone(), declared));
    }
    Ok(read)
}

/// The tests of the test program `binary`, ignored ones too, as it lists
/// them (`--list --format terse`): one name a line, each `<name>: test`.
fn tests_of(listing: &str) -> Vec<String> {
    listing
        .lines()
        .filter_map(|line| line.strip_suffix(": test"))
        .map(str::to_owned)
        .collect()
}

/// How long a test is given to declare its machines: its first act, which
/// takes no more than its program's start.
pub const WITHIN: Duration = Duration::from_secs(60);

/// `cargo xtask validate declaration --package CRATE --memory FILE... FILE`:
/// what each test of the test program `FILE` of the workspace's package
/// `CRATE` declares of its machines ([`read`]), ignored ones too, against
/// the most it held or reserved at once in the histories ([`listed`]): the
/// list answered, its counts said.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let package: String = required(invocation, &PACKAGE)?;
    let histories: Vec<PathBuf> = every(invocation, &MEMORY)?;
    let binary: PathBuf = operand(invocation, 0)?;
    let Some(directory) = directory_of(&package, output) else {
        return Ok(ExitCode::FAILURE);
    };
    Ok(compared(&directory, &binary, &histories, output))
}

/// The directory of the workspace's package `package`, below the root of
/// the work tree this process runs in; where it cannot be found, said
/// through `output`, and none.
fn directory_of(package: &str, output: &Output) -> Option<PathBuf> {
    let found = std::env::current_dir()
        .map_err(|error| atomos_error::said(&error))
        .and_then(|here| crate::repository::root(&here).map_err(|error| atomos_error::said(&error)))
        .and_then(|root| {
            crate::touched::members(&root)
                .map_err(|error| atomos_error::said(&error))
                .map(|members| {
                    members
                        .into_iter()
                        .find(|member| member.name == package)
                        .map(|member| root.join(member.directory))
                })
        });
    match found {
        Ok(Some(directory)) => Some(directory),
        Ok(None) => {
            output.error(&format!("no package of the workspace is called {package}"));
            None
        }
        Err(why) => {
            output.error(&format!(
                "the workspace's packages could not be read: {why}"
            ));
            None
        }
    }
}

/// `validate declaration`'s work, its words read.
fn compared(directory: &Path, binary: &Path, histories: &[PathBuf], output: &Output) -> ExitCode {
    let mut kept = Vec::new();
    for history in histories {
        match crate::history::read(history) {
            Ok(read) => kept.push(read.kept),
            Err(error) => {
                output.error(&atomos_error::said(&error));
                return ExitCode::FAILURE;
            }
        }
    }
    let fields: Vec<Fields<'_>> = kept
        .iter()
        .flat_map(|kept| crate::history::fields(kept))
        .collect();
    let listed_tests = super::handed(directory, binary)
        .map_err(|error| atomos_error::said(&error))
        .and_then(|handed| {
            let listing = super::as_cargo_runs(
                Program::new(binary).args(["--list", "--format", "terse"]),
                directory,
                &handed.0,
                &handed.1,
            )
            .output(WITHIN)
            .map_err(|error| atomos_error::said(&error))?;
            if !listing.exit.success() {
                return Err(format!(
                    "it ended with status {}: {}",
                    listing.exit.status(),
                    String::from_utf8_lossy(&listing.errors).trim()
                ));
            }
            Ok((handed, tests_of(&String::from_utf8_lossy(&listing.output))))
        });
    let ((placed, told), tests) = match listed_tests {
        Ok(listed) => listed,
        Err(why) => {
            output.error(&format!(
                "the tests of {} could not be listed: {why}",
                binary.display()
            ));
            return ExitCode::FAILURE;
        }
    };
    let log = match tempfile::tempfile() {
        Ok(log) => log,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::FAILURE;
        }
    };
    let start = |test: &str| {
        super::as_cargo_runs(
            Program::new(binary).args(["--exact", test, "--include-ignored", "--test-threads=1"]),
            directory,
            &placed,
            &told,
        )
    };
    match read(&tests, start, &log, WITHIN) {
        Ok(declared) => {
            let (list, counts) = listed(&declared, &fields);
            output.answer(&list);
            output.note(&counts);
            ExitCode::SUCCESS
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Declared, Judged, judged, listed, measured, tests_of};
    use crate::history::fields;

    /// Verifies: REQ-CI-641. Technique: boundary-value (a mebibyte below
    /// the most measured, at it, at a quarter above, a mebibyte past that;
    /// never measured). Oracle: specification: the coordinator's check of
    /// 2026-12-29 -- below, more than a quarter above, unmeasured, listed.
    #[test]
    fn a_declaration_is_below_within_or_a_quarter_above_what_its_runs_measured() {
        assert_eq!(judged(4095, Some(4096)), Judged::Below);
        assert_eq!(judged(4096, Some(4096)), Judged::Within);
        assert_eq!(judged(5120, Some(4096)), Judged::Within, "a quarter above");
        assert_eq!(judged(5121, Some(4096)), Judged::Above);
        assert_eq!(judged(1, Some(0)), Judged::Above);
        assert_eq!(judged(0, Some(0)), Judged::Within);
        assert_eq!(judged(4096, None), Judged::Unmeasured);
        assert_eq!(
            judged(u64::MAX, Some(u64::MAX)),
            Judged::Within,
            "never wraps"
        );
    }

    /// Verifies: REQ-CI-641. Technique: partition (several hosts' and
    /// tiers' rows; a row of no figure, of a fraction; a test of the same
    /// name in another module; another test; none). Oracle: specification:
    /// the most any run held or reserved, by the test's whole name.
    #[test]
    fn what_a_test_was_measured_at_is_the_most_of_any_of_its_runs_by_its_whole_name() {
        let history = "1\tfeature\tc\t900\tok\trouted::a\t-\t-\t-\t-\n\
                       2\trelease\tc\t2100\tfailed\trouted::a\t-\t-\t-\t-\n\
                       3\tfeature\tc\t-\tok\trouted::a\t-\t-\t-\t-\n\
                       4\tfeature\tc\t9000.5\tok\trouted::a\t-\t-\t-\t-\n\
                       5\tfeature\tc\t3000\tok\theld::a\t-\t-\t-\t-\n\
                       6\tfeature\tc\t700\tok\tb\t-\t-\t-\t-\n";
        let rows = fields(history.as_bytes());
        assert_eq!(measured(&rows, "routed::a"), Some(2100));
        assert_eq!(measured(&rows, "held::a"), Some(3000));
        assert_eq!(measured(&rows, "a"), None);
        assert_eq!(measured(&rows, "b"), Some(700));
        assert_eq!(measured(&rows, "c"), None);
    }

    /// Verifies: REQ-CI-641. Technique: partition (each kind of what a test
    /// declared, and each way it stands). Oracle: specification: every
    /// test listed with what it declared, what was measured and how it
    /// stands, and each kind counted.
    #[test]
    fn every_test_is_listed_with_its_declaration_its_measure_and_how_it_stands() {
        let history = "1\tfeature\tc\t4096\tok\tqemu::low\t-\t-\t-\t-\n\
                       2\tfeature\tc\t1000\tok\tqemu::high\t-\t-\t-\t-\n\
                       3\tfeature\tc\t1000\tok\tqemu::fits\t-\t-\t-\t-\n";
        let rows = fields(history.as_bytes());
        let declared = [
            ("qemu::low".to_owned(), Declared::At(2112)),
            ("qemu::high".to_owned(), Declared::At(4160)),
            ("qemu::fits".to_owned(), Declared::At(1088)),
            ("qemu::new".to_owned(), Declared::At(1088)),
            ("qemu::asks".to_owned(), Declared::Undeclared(1088)),
            ("qemu::none".to_owned(), Declared::Nothing),
        ];
        let (list, counts) = listed(&declared, &rows);
        assert_eq!(
            list,
            "# test\tdeclared\tmeasured\tjudged\n\
             qemu::low\t2112\t4096\tbelow\n\
             qemu::high\t4160\t1000\tabove\n\
             qemu::fits\t1088\t1000\twithin\n\
             qemu::new\t1088\t-\tunmeasured\n\
             qemu::asks\t(1088)\t-\tundeclared\n\
             qemu::none\t-\t-\tnothing\n"
        );
        assert!(
            counts.starts_with(
                "6 test(s): 1 above, 1 below, 1 nothing, 1 undeclared, 1 unmeasured, 1 within -- "
            ),
            "{counts}"
        );
    }

    /// Verifies: REQ-CI-641. Technique: partition (a test, a benchmark, a
    /// summary line). Oracle: specification (libtest's terse listing).
    #[test]
    fn a_program_s_tests_are_the_lines_its_listing_says_are_tests() {
        assert_eq!(
            tests_of("qemu::a: test\nqemu::b: test\nqemu::c: bench\n\n2 tests, 1 benchmark\n"),
            ["qemu::a", "qemu::b"]
        );
    }
}
