// SPDX-License-Identifier: Apache-2.0

//! A release is built once and signed as that one build
//! ([decision 0115](../../../../docs/decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
//! as amended on 2026-12-24, D-20261224-0010; roadmap M2.14, M2.8, M2.10).
//!
//! - `cargo xtask build release [--environment reference|changed]
//!   [--tested-by RUN] --into DIRECTORY COMMIT` ([`BUILD_RELEASE`]) -- a
//!   build, its artefacts listed
//!   and attested ([`build`]): the release VM packages the programs stage 3
//!   tested, in stage 3's own checkout, compiling nothing; a rebuild
//!   compiles the commit anew alone, in surroundings changed on purpose,
//!   to show that builds are repeatable;
//! - `cargo xtask release verify [--evidence DIRECTORY] FIRST SECOND`
//!   ([`VERIFY`]) --
//!   two builds' directories compared byte for byte, the first artefact
//!   that differs named and `diffoscope`'s report on it kept ([`compare`],
//!   [`evidence`]): a test of repeatability, scheduled by no job;
//! - `cargo xtask __release request [--keys DIRECTORY] REVISION BUILD
//!   OUTBOX` ([`REQUEST`]) -- the lane on the publishing builder, started
//!   by its unit: the release build checked, held to the publication's
//!   precondition ([`held`]), its request written into the outbox for the
//!   owner to copy to his own computer and sign there himself, and the
//!   answer he copies back verified and the signed release laid out whole
//!   for the web space ([`lane`]), what the commit cites of a standard
//!   replaced or not checked for long named ([`cited`]);
//! - `cargo xtask build programs [--measured] [--unchanged] [--tested]
//!   [--target DIRECTORY] [--messages FILE]`
//!   ([`atomos_task_grammar::release::BUILD_PROGRAMS`]) -- every program a
//!   release carries, the release set, built the one way the effect stage,
//!   the release step, the README and every hint build them, and the
//!   programs a machine's test alone runs ([`programs`], decision 0318),
//!   taken from the tests' store where a run that tests may ([`store`]);
//! - `cargo xtask __store key|write|run|build|verify`
//!   ([`atomos_task_grammar::release::STORE`]) -- the tests' store of built
//!   programs: its key, an entry built, the store's unit's one request, the
//!   builder's unit's one build, and the check that no other account
//!   writes it ([`store`]).
//!
//! And the job of the driver's own `effect/repeated` ([`repeated`]): the
//! release set built twice on one machine, the second time in a checkout of
//! its own in surroundings changed on purpose, compared byte for byte, and
//! every program that answers asked the revision it says.
//!
//! What a release builds in its one cargo invocation, the release set, is
//! [`set`]'s: read from where each program is declared, recorded as the
//! epoch generator's root `release` and written down for the release's
//! shell steps.
//!
//! The release key never comes here: it is the owner's one file on his own
//! computer, where he signs each version himself by the release signer's
//! command, `atomos-release-signer sign`, on the request he copied there
//! (decision 0115 as amended on 2026-12-28 and 2026-12-30,
//! D-20261227-1526-9, D-20261229-1147-8). No machine fetches a request,
//! nothing signs without him, and nothing of atomos's serves the release:
//! the laid-out directory is copied as it is to ordinary web space.
//!
//! Exit: 0 built, agreed, or signed and laid out; 1 refused or failed;
//! 2 attested and held (not signed, and why); 3 a usage error; 4 asked, and
//! not answered yet; 128 and the signal where a build was asked to end. No
//! release is signed while the release set is not a root of the epoch
//! generator (the coordinator, 2026-12-22), which [`held`] reads.

pub mod build;
pub mod cited;
pub mod compare;
pub mod evidence;
pub mod held;
pub mod lane;
pub mod places;
pub mod programs;
pub mod repeated;
pub mod set;
pub mod store;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::Invocation;
use atomos_output::Output;
use atomos_release_record::provenance::Environment;
use atomos_release_record::sums::valid_name;
use atomos_task_grammar::release::{
    BUILD_RELEASE, ENVIRONMENT, EVIDENCE, KEYS, REQUEST, STORE_BUILD, STORE_KEY, STORE_RUN,
    STORE_VERIFY, STORE_WRITE, TESTED_BY, VERIFY,
};

use crate::release::build::Built;
use crate::release::lane::{Asked as Lane, Outcome};
use crate::task::grammar::{DRY_RUN, INTO};
use crate::task::{Misread, operand, optional, path_of, required};

/// The status of a release build attested and held.
pub const HELD: u8 = 2;

/// The status of a release asked to be signed and not answered yet.
pub const PENDING: u8 = 4;

/// What a command of `build release`, `build programs`, `release` or
/// `__release` is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// `build release`.
    Build {
        /// The surroundings.
        environment: Environment,
        /// The stage-3 run that tested what the release VM packages.
        tested_by: Option<String>,
        /// The revision.
        revision: String,
        /// Where the builds are kept.
        builds: PathBuf,
        /// With `--dry-run`: rehearsed, nothing built.
        rehearsal: bool,
    },
    /// `release verify`.
    Verify {
        /// Where `diffoscope`'s report is kept.
        evidence: Option<PathBuf>,
        /// The first build's directory.
        first: PathBuf,
        /// The second build's directory.
        second: PathBuf,
    },
    /// `__release request`.
    Request {
        /// The public half's directory, the repository's `docs/` unless
        /// named.
        keys: Option<PathBuf>,
        /// The revision.
        revision: String,
        /// The release build's directory.
        build: PathBuf,
        /// The outbox.
        outbox: PathBuf,
    },
    /// `build programs`.
    Programs(atomos_programs::built_by::Request),
    /// `__store`.
    Store(store::Command),
}

/// A command line of `build release` its tree takes and the release does
/// not: what `--environment` and `--tested-by` say of each other.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// The release VM's build names no stage-3 run, or a rebuild names one.
    #[error(
        "the release VM's build names the stage-3 run that tested it, as a file is named (--tested-by RUN), and a rebuild (--environment changed) names none"
    )]
    Tested,
}

/// What the command line `invocation` reads asks of `build release`,
/// `build programs`, `release`, `__release` or `__store`.
///
/// # Errors
///
/// [`Misused`], what `--environment` and `--tested-by` say of each other,
/// which the tree cannot say; [`Misread`], a fault of the tree.
pub fn asked(invocation: &Invocation) -> Result<Result<Asked, Misused>, Misread> {
    let command = invocation.command();
    if std::ptr::eq(
        command,
        &raw const atomos_task_grammar::release::BUILD_PROGRAMS,
    ) {
        return Ok(Ok(Asked::Programs(programs::requested(invocation)?)));
    }
    if std::ptr::eq(command, &raw const BUILD_RELEASE) {
        let build::Named(environment) = required(invocation, &ENVIRONMENT)?;
        let tested_by: Option<String> = optional(invocation, &TESTED_BY)?;
        let fitting = match environment {
            Environment::Reference => tested_by.as_deref().is_some_and(valid_name),
            Environment::Changed => tested_by.is_none(),
        };
        if !fitting {
            return Ok(Err(Misused::Tested));
        }
        return Ok(Ok(Asked::Build {
            environment,
            tested_by,
            revision: operand(invocation, 0)?,
            builds: required(invocation, &INTO)?,
            rehearsal: invocation.flag(&DRY_RUN),
        }));
    }
    if std::ptr::eq(command, &raw const VERIFY) {
        return Ok(Ok(Asked::Verify {
            evidence: optional(invocation, &EVIDENCE)?,
            first: operand(invocation, 0)?,
            second: operand(invocation, 1)?,
        }));
    }
    if let Some(store) = store_asked(invocation)? {
        return Ok(Ok(Asked::Store(store)));
    }
    // The one command left of the tree's four: `__release request`.
    debug_assert!(std::ptr::eq(command, &raw const REQUEST));
    Ok(Ok(Asked::Request {
        keys: optional(invocation, &KEYS)?,
        revision: operand(invocation, 0)?,
        build: operand(invocation, 1)?,
        outbox: operand(invocation, 2)?,
    }))
}

/// What the command line `invocation` reads asks of `__store`, where it
/// names one of its commands.
fn store_asked(invocation: &Invocation) -> Result<Option<store::Command>, Misread> {
    let command = invocation.command();
    let part = || store::Part::of(invocation.flag(&atomos_programs::built_by::TESTED));
    Ok(if std::ptr::eq(command, &raw const STORE_KEY) {
        Some(store::Command::Key(part()))
    } else if std::ptr::eq(command, &raw const STORE_WRITE) {
        Some(store::Command::Write(part(), required(invocation, &INTO)?))
    } else if std::ptr::eq(command, &raw const STORE_RUN) {
        Some(store::Command::Run)
    } else if std::ptr::eq(command, &raw const STORE_BUILD) {
        Some(store::Command::Build)
    } else if std::ptr::eq(command, &raw const STORE_VERIFY) {
        Some(store::Command::Verify)
    } else {
        None
    })
}

/// The command of `build release`, `build programs`, `release`,
/// `__release` or `__store` `invocation` names, run, saying what it does on `output`:
/// its status.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let asked = match asked(invocation)? {
        Ok(asked) => asked,
        Err(misused) => {
            output.error(&format!(
                "{}: {}",
                path_of(invocation),
                atomos_error::said(&misused)
            ));
            return Ok(ExitCode::from(crate::task::USAGE));
        }
    };
    // As `cargo xtask doctor` finds it: a directory that is gone is no
    // repository, and Git says so.
    let root = || {
        crate::repository::root(&std::env::current_dir().unwrap_or_default())
            .map_err(|error| atomos_error::said(&error))
    };
    Ok(match asked {
        Asked::Build {
            environment,
            tested_by,
            revision,
            builds,
            rehearsal,
        } => match root() {
            Ok(root) => built(
                output,
                &root,
                (environment, tested_by.as_deref()),
                (&revision, &builds),
                rehearsal,
            ),
            Err(why) => failed(output, &why),
        },
        Asked::Verify {
            evidence,
            first,
            second,
        } => match compare::compared(&first, &second, evidence.as_deref()) {
            Ok((agreed, commit)) => {
                output.note(&format!(
                    "the two builds agree on {} artefact(s) of {commit}",
                    agreed.entries().len()
                ));
                ExitCode::SUCCESS
            }
            Err((refusal, report)) => {
                let report =
                    report.map_or_else(String::new, |report| format!("; {}", report.said()));
                failed(output, &format!("{}{report}", atomos_error::said(&refusal)))
            }
        },
        Asked::Request {
            keys,
            revision,
            build,
            outbox,
        } => match root() {
            Ok(root) => requested(output, &root, keys, &revision, &build, &outbox),
            Err(why) => failed(output, &why),
        },
        Asked::Programs(request) => match root() {
            Ok(root) => built_programs(output, &root, &request, &programs::stated),
            Err(why) => failed(output, &why),
        },
        Asked::Store(command) => stored(output, &command, &root),
    })
}

/// `build release`, run: a signal to it ends the release's own build with
/// its process group, and the status is `128 + n`, as a run's of the CI.
fn built(
    output: &Output,
    root: &Path,
    (environment, tested_by): (Environment, Option<&str>),
    (revision, builds): (&str, &Path),
    rehearsal: bool,
) -> ExitCode {
    let runs = build::runs(root);
    let asked = build::Asked {
        root,
        environment,
        tested_by,
        runs: &runs,
        revision,
        builds,
        within: build::WITHIN,
        // No job of the driver's: a signal ends it (`Error::Interrupted`).
        stop: None,
    };
    if rehearsal {
        return match build::rehearsed(&asked) {
            Ok(said) => {
                for line in said {
                    output.answer(&format!("{line}\n"));
                }
                ExitCode::SUCCESS
            }
            Err(error) => failed(output, &atomos_error::said(&error)),
        };
    }
    // Where the kernel will not take the handlers, a signal ends the
    // program at once, and its unit's manager what it started.
    let _ = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON);
    match build::build(&asked, output) {
        Ok(Built::Now(directory)) => {
            output.note(&format!("built: {}", directory.display()));
            ExitCode::SUCCESS
        }
        Ok(Built::Before(directory)) => {
            output.note(&format!("built before: {}", directory.display()));
            ExitCode::SUCCESS
        }
        Err(error @ build::Error::Interrupted { signal, .. }) => {
            output.error(&atomos_error::said(&error));
            ExitCode::from(u8::try_from(128 + signal).unwrap_or(u8::MAX))
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// `build programs`, run in the checkout at `root` for what `request`
/// chooses ([`programs::chosen`]), the revision stated by `stated`: where
/// nothing can be chosen, failure, and nothing built.
fn built_programs(
    output: &Output,
    root: &Path,
    request: &atomos_programs::built_by::Request,
    stated: &programs::Stating,
) -> ExitCode {
    match programs::chosen(root, request) {
        Ok(chosen) => {
            // As `build release`'s: a signal ends the build with its
            // process group (`supervision::Error::Interrupted`).
            let _ = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON);
            programs::main(
                output,
                root,
                (&chosen, request),
                (stated, &store::keyed),
                &store::Places::this(),
            )
        }
        Err(why) => failed(output, &atomos_error::said(&why)),
    }
}

/// `__release request`, run on the repository at `root`, the verifier the
/// release signer of the repository's own commit ([`lane::verifier`]).
fn requested(
    output: &Output,
    root: &Path,
    keys: Option<PathBuf>,
    revision: &str,
    build: &Path,
    outbox: &Path,
) -> ExitCode {
    let keys = keys.unwrap_or_else(|| root.join("docs"));
    // What the commit cites that a release should look at again: named,
    // never a reason to hold it (CONTRIBUTING §7a rule 2).
    for line in cited::named(root, revision, crate::verdict::today()) {
        output.note(&line);
    }
    let asked = Lane {
        root,
        keys: &keys,
        revision,
        build,
        outbox,
        verifier: lane::verifier(),
    };
    said_outcome(output, lane::request(&asked))
}

/// What a run of the lane came to, said, and its status.
fn said_outcome(output: &Output, outcome: Result<Outcome, lane::Error>) -> ExitCode {
    match outcome {
        Ok(Outcome::Signed(release)) => {
            output.note(&format!(
                "signed and laid out, to be copied to the web space as it is: {}",
                release.display()
            ));
            ExitCode::SUCCESS
        }
        Ok(Outcome::Held(held)) => {
            output.error(&format!(
                "the build is attested, and nothing is signed: {}",
                atomos_error::said(&held)
            ));
            ExitCode::from(HELD)
        }
        Ok(Outcome::Requested(request)) => {
            output.note(&format!(
                "asked: copy {} to your own computer, sign it there with atomos-release-signer sign, and copy its answer back beside it",
                request.display()
            ));
            ExitCode::from(PENDING)
        }
        Ok(Outcome::Waiting(request)) => {
            output.note(&format!(
                "asked before, and not answered yet: {} waits to be signed by the owner at his own computer, or its answer to be copied back",
                request.display()
            ));
            ExitCode::from(PENDING)
        }
        Ok(Outcome::Refused(refusal)) => failed(output, &atomos_error::said(&refusal)),
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// `__store`'s `command`, in the checkout `root` finds where it reads one:
/// its status.
fn stored(
    output: &Output,
    command: &store::Command,
    root: &dyn Fn() -> Result<PathBuf, String>,
) -> ExitCode {
    match command {
        // `run`, `build` and `verify` read no checkout: the units run the
        // installed driver, and an account checks the store from anywhere.
        store::Command::Run | store::Command::Build | store::Command::Verify => {
            store::main(output, Path::new("/"), command)
        }
        store::Command::Key(_) | store::Command::Write(..) => match root() {
            Ok(root) => store::main(output, &root, command),
            Err(why) => failed(output, &why),
        },
    }
}

/// `why` said, and failure.
fn failed(output: &Output, why: &str) -> ExitCode {
    output.error(why);
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_arguments::{Environment as Variables, Refusal, Why};
    use atomos_output::Output;
    use atomos_release_record::provenance::Environment;

    use super::{
        Asked, HELD, Misused, PENDING, asked, built_programs, programs, said_outcome, set, store,
    };
    use crate::release::held::Held;
    use crate::release::lane::{Error, Outcome, Refusal as Refused};

    /// A status as it is compared: its form.
    fn status(code: ExitCode) -> String {
        format!("{code:?}")
    }

    /// Verifies: REQ-SIGN-205. Technique: partition. Oracle:
    /// the release command's documented statuses (0 signed and laid out,
    /// 1 refused or failed, 2 held, 4 pending).
    #[test]
    fn each_outcome_of_a_run_ends_with_its_status() {
        // Partition of the lane's outcomes and its failure, each said and
        // ended by its status.
        let output = Output::new(false);
        for (outcome, expected) in [
            (
                Ok(Outcome::Signed(PathBuf::from("/outbox/release"))),
                ExitCode::SUCCESS,
            ),
            (
                Ok(Outcome::Held(Held::NoRoot {
                    commit: "c".to_owned(),
                })),
                ExitCode::from(HELD),
            ),
            (
                Ok(Outcome::Requested(PathBuf::from("/outbox/request"))),
                ExitCode::from(PENDING),
            ),
            (
                Ok(Outcome::Waiting(PathBuf::from("/outbox/request"))),
                ExitCode::from(PENDING),
            ),
            (
                Ok(Outcome::Refused(Refused::Rejected("no".to_owned()))),
                ExitCode::FAILURE,
            ),
            (
                Err(Error::Verifier {
                    status: 9,
                    said: "gone".to_owned(),
                }),
                ExitCode::FAILURE,
            ),
        ] {
            assert_eq!(status(said_outcome(&output, outcome)), status(expected));
        }
    }

    /// `words`, the program's name left out, read by the driver's tree:
    /// what the reader refuses, or what `build release`, `build programs`,
    /// `release` or `__release` is asked.
    fn read(words: &[&str]) -> Result<Result<Asked, Misused>, atomos_arguments::Error> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        match atomos_arguments::read(
            &crate::task::grammar::PROGRAM,
            &words,
            &Variables::default(),
        )? {
            atomos_arguments::Asked::Run(invocation) => {
                Ok(asked(&invocation).expect("read as the tree declares it"))
            }
            other => panic!("{words:?}: {other:?}"),
        }
    }

    /// What the reader refuses `words` with, at the usage status.
    fn refused(words: &[&str]) -> Refusal {
        let error = read(words).map(|_| ()).expect_err("refused");
        assert_eq!(error.status, crate::task::USAGE, "{words:?}");
        error.refusal
    }

    /// Verifies: REQ-CI-6256. Technique: decision table of `__store`'s
    /// commands and of a checkout found or none. Oracle: specification --
    /// `key` and `write` read the checkout the driver runs in, and fail
    /// where there is none; `verify` reads none.
    #[test]
    fn the_store_s_commands_read_the_checkout_only_where_they_key_it() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let (output, kept) = Output::kept(false);
        let none = || -> Result<PathBuf, String> { Err("no repository here".to_owned()) };
        let key = store::Command::Key(store::Part::Set);
        assert_eq!(super::stored(&output, &key, &none), ExitCode::FAILURE);
        assert!(
            kept.status().contains("no repository here"),
            "{}",
            kept.status()
        );
        let asked = std::cell::Cell::new(0);
        let bare = || -> Result<PathBuf, String> {
            asked.set(asked.get() + 1);
            Ok(scratch.path().to_path_buf())
        };
        let write = store::Command::Write(store::Part::Set, scratch.path().join("entry"));
        assert_eq!(super::stored(&output, &write, &bare), ExitCode::FAILURE);
        let _ = super::stored(&output, &store::Command::Verify, &bare);
        assert_eq!(asked.get(), 1, "`verify` found no checkout");
    }

    /// Verifies: REQ-CI-6259. Technique: equivalence partitioning of
    /// `__store`'s words as the driver's tree reads them. Oracle:
    /// specification -- `key` and `write` of either part, `write` into the
    /// directory named, `run`, `build` and `verify` with nothing; any other
    /// word refused at the usage status.
    #[test]
    fn the_store_s_commands_read_their_part_and_directory() {
        let store = |words: &[&str]| match read(words) {
            Ok(Ok(Asked::Store(command))) => command,
            other => panic!("{words:?}: {other:?}"),
        };
        assert_eq!(
            store(&["__store", "key"]),
            store::Command::Key(store::Part::Set)
        );
        assert_eq!(
            store(&["__store", "key", "--tested"]),
            store::Command::Key(store::Part::Tested)
        );
        assert_eq!(
            store(&["__store", "write", "--into", "/e"]),
            store::Command::Write(store::Part::Set, PathBuf::from("/e"))
        );
        assert_eq!(
            store(&["__store", "write", "--tested", "--into", "/e"]),
            store::Command::Write(store::Part::Tested, PathBuf::from("/e"))
        );
        assert_eq!(store(&["__store", "run"]), store::Command::Run);
        assert_eq!(store(&["__store", "build"]), store::Command::Build);
        assert_eq!(store(&["__store", "verify"]), store::Command::Verify);
        for words in [
            &["__store", "write"][..],
            &["__store", "write", "--into"],
            &["__store", "write", "into", "/e"],
            &["__store", "keys"],
            &["__store", "key", "--into", "/i"],
            &["__store", "run", "--tested"],
            &["__store", "run", "--repository", "/r"],
            &["__store", "build", "/b"],
            &["__store", "verify", "--into", "/i"],
            &["__store", "verify", "now"],
        ] {
            let _ = refused(words);
        }
    }

    /// Verifies: CLI-060 as amended for `cargo xtask` (2026-12-29).
    /// Technique: scenario -- a rehearsal read from its words, then of a
    /// commit, and of a revision that names none. Oracle: specification
    /// (each step answered and none taken, 0; a revision of no commit
    /// fails, said).
    #[test]
    fn a_rehearsed_build_answers_its_steps_and_builds_nothing() {
        assert!(matches!(
            read(&[
                "build",
                "release",
                "-n",
                "--tested-by",
                "run-1",
                "--into",
                "/b",
                "main"
            ]),
            Ok(Ok(Asked::Build {
                rehearsal: true,
                ..
            }))
        ));
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir(&root).expect("made");
        let git = |arguments: &[&str]| {
            let ran = atomos_testkit::run::Run::new("git")
                .args(arguments)
                .current_dir(&root)
                .env_remove("GIT_DIR")
                .env_remove("GIT_INDEX_FILE")
                .env("GIT_AUTHOR_NAME", "atomos")
                .env("GIT_AUTHOR_EMAIL", "tests@atomos.invalid")
                .env("GIT_COMMITTER_NAME", "atomos")
                .env("GIT_COMMITTER_EMAIL", "tests@atomos.invalid")
                .timeout(atomos_testkit::timeout::Timeout::Answer)
                .output()
                .expect("git ran");
            assert!(ran.status.success(), "{arguments:?}");
        };
        git(&["init", "--quiet", "--initial-branch=main"]);
        std::fs::write(root.join("a"), "a\n").expect("written");
        git(&["add", "--all"]);
        git(&["commit", "--quiet", "--message", "the commit"]);
        let builds = directory.path().join("builds");
        let (output, kept) = Output::kept(false);
        assert_eq!(
            super::built(
                &output,
                &root,
                (Environment::Changed, None),
                ("main", &builds),
                true
            ),
            ExitCode::SUCCESS
        );
        assert!(
            kept.answered().starts_with("would build "),
            "{}",
            kept.answered()
        );
        assert!(!builds.exists());
        assert_eq!(
            super::built(
                &output,
                &root,
                (Environment::Changed, None),
                ("nonesuch", &builds),
                true
            ),
            ExitCode::FAILURE
        );
    }

    /// Verifies: REQ-CI-6, CLI-035. Technique: equivalence partitioning
    /// over each command and each of its flags, given and not, in either
    /// order around the operands. Oracle: specification -- the grammar of
    /// `docs/cli/standard.md` (decision 0285) as the statics declare it:
    /// `--environment` reference where not given, `--into` the builds'
    /// directory, the internal commands' operands in their order.
    #[test]
    fn each_command_reads_its_operands_and_flags() {
        let asked = |words: &[&str]| read(words).expect("read").expect("asked");
        let build = |environment, tested_by: Option<&str>| Asked::Build {
            environment,
            tested_by: tested_by.map(str::to_owned),
            revision: "main".to_owned(),
            builds: PathBuf::from("/b"),
            rehearsal: false,
        };
        let reference = build(Environment::Reference, Some("run-1"));
        for words in [
            &[
                "build",
                "release",
                "--tested-by",
                "run-1",
                "--into",
                "/b",
                "main",
            ][..],
            &["build", "release", "main", "--into=/b", "--tested-by=run-1"],
            &[
                "build",
                "release",
                "--environment",
                "reference",
                "--tested-by",
                "run-1",
                "--into",
                "/b",
                "main",
            ],
            // A prefix of a flag and of a choice's word.
            &[
                "build", "release", "--env", "ref", "--tested", "run-1", "--in", "/b", "main",
            ],
        ] {
            assert_eq!(asked(words), reference, "{words:?}");
        }
        assert_eq!(
            asked(&[
                "build",
                "release",
                "--environment",
                "changed",
                "--into",
                "/b",
                "main"
            ]),
            build(Environment::Changed, None)
        );
        assert_eq!(
            asked(&["release", "verify", "--evidence", "/e", "/1", "/2"]),
            Asked::Verify {
                evidence: Some(PathBuf::from("/e")),
                first: PathBuf::from("/1"),
                second: PathBuf::from("/2"),
            }
        );
        assert_eq!(
            asked(&["release", "verify", "/1", "/2"]),
            Asked::Verify {
                evidence: None,
                first: PathBuf::from("/1"),
                second: PathBuf::from("/2"),
            }
        );
        assert_eq!(
            asked(&["__release", "request", "--keys", "/k", "main", "/1", "/x"]),
            Asked::Request {
                keys: Some(PathBuf::from("/k")),
                revision: "main".to_owned(),
                build: PathBuf::from("/1"),
                outbox: PathBuf::from("/x"),
            }
        );
        assert_eq!(
            asked(&["__release", "request", "main", "/1", "/x"]),
            Asked::Request {
                keys: None,
                revision: "main".to_owned(),
                build: PathBuf::from("/1"),
                outbox: PathBuf::from("/x"),
            }
        );
    }

    /// Verifies: REQ-CI-6, decision 0115 §1. Technique: equivalence
    /// partitioning -- no command, an unknown one and a former one, too few
    /// operands and too many, a flag of another command, a missing
    /// `--into`, a word no environment is, and each pairing of
    /// `--environment` and `--tested-by` the release refuses. Oracle:
    /// specification -- the tree's refusals at the usage status, and the
    /// release VM's build names the stage-3 run that tested it, as a file
    /// is named, where a rebuild names none.
    #[test]
    fn a_misused_command_line_is_refused_at_the_usage_status() {
        assert_eq!(refused(&["release"]), Refusal::MissingCommand);
        assert_eq!(refused(&["__release"]), Refusal::MissingCommand);
        for word in ["publish", "build", "programs", "compare", "request", "sign"] {
            assert!(
                matches!(
                    refused(&["release", word]),
                    Refusal::UnknownCommand { word: said, .. } if said == word
                ),
                "{word}"
            );
        }
        assert_eq!(
            refused(&["build", "release", "--tested-by", "r", "main"]),
            Refusal::Missing(vec!["--into".to_owned()])
        );
        assert_eq!(
            refused(&["build", "release", "--into", "/b"]),
            Refusal::MissingOperand("COMMIT")
        );
        assert_eq!(
            refused(&["build", "release", "--into", "/b", "main", "/c"]),
            Refusal::ExtraOperand("/c".into())
        );
        assert_eq!(
            refused(&["release", "verify", "/1"]),
            Refusal::MissingOperand("TO")
        );
        assert_eq!(
            refused(&["release", "verify", "/1", "/2", "/3"]),
            Refusal::ExtraOperand("/3".into())
        );
        assert_eq!(
            refused(&["__release", "request", "main", "/1"]),
            Refusal::MissingOperand("OUTBOX")
        );
        // The signature is the owner's own command, at his own computer.
        assert!(matches!(
            refused(&["__release", "sign", "/x"]),
            Refusal::UnknownCommand { word, .. } if word == "sign"
        ));
        assert!(matches!(
            refused(&["release", "verify", "--keys", "/k", "/1", "/2"]),
            Refusal::Scan(_)
        ));
        let scanned = [
            "__release",
            "request",
            "--evidence",
            "/e",
            "main",
            "/1",
            "/x",
        ];
        assert!(matches!(refused(&scanned), Refusal::Scan(_)));
        assert!(matches!(
            refused(&["build", "release", "--environment", "warm", "--into", "/b", "main"]),
            Refusal::InvalidArgument { of, why: Why::Choices { .. }, .. } if of == "--environment"
        ));
        assert!(matches!(
            refused(&["build", "release", "--into", "", "main"]),
            Refusal::InvalidArgument { of, .. } if of == "--into"
        ));
        // Decision 0115 §1: the release VM's build names the stage-3 run
        // that tested it, as a file is named; a rebuild names none.
        for words in [
            &["build", "release", "--into", "/b", "main"][..],
            &[
                "build",
                "release",
                "--tested-by",
                "a run",
                "--into",
                "/b",
                "main",
            ],
            &[
                "build",
                "release",
                "--tested-by",
                "",
                "--into",
                "/b",
                "main",
            ],
            &[
                "build",
                "release",
                "--environment",
                "changed",
                "--tested-by",
                "r",
                "--into",
                "/b",
                "main",
            ],
        ] {
            assert_eq!(
                read(words).expect("read by the tree"),
                Err(Misused::Tested),
                "{words:?}"
            );
        }
    }

    /// Verifies: REQ-CI-493. Technique: equivalence classes of a checkout
    /// (its programs chosen, none choosable), the revision's statement
    /// stood in for by one a signal ended. Oracle: specification: what can
    /// be chosen is built, the revision stated first, and a signal's status
    /// is `128 + n`; where nothing can be chosen, failure, and nothing
    /// stated or built.
    #[test]
    fn release_programs_builds_what_it_chooses_and_fails_where_it_can_choose_nothing() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let root = scratch.path().join("checkout");
        let table = root.join(set::TABLE);
        std::fs::create_dir_all(table.parent().expect("in a directory")).expect("made");
        std::fs::write(
            &table,
            "atomos-signer\tatomos-signer\tusr/lib/atomos\trelease\ttested\n",
        )
        .expect("the table");
        let target = scratch.path().join("target");
        let request = atomos_programs::built_by::Request {
            tested: true,
            target: Some(target.clone()),
            ..atomos_programs::built_by::Request::default()
        };
        // Its status, 143, is this statement's alone: where it is not
        // asked, the status is another.
        let stated = |at: &Path| -> Result<Vec<(String, String)>, programs::Error> {
            assert!(at.ends_with("checkout"), "the checkout's: {}", at.display());
            Err(programs::Error::Program(
                atomos_syscall_process::supervision::Error::Interrupted {
                    program: "ci/revision.py".to_owned(),
                    signal: 15,
                },
            ))
        };
        let output = Output::kept(false).0;
        assert_eq!(
            built_programs(&output, &root, &request, &stated),
            ExitCode::from(143),
            "the revision stated first"
        );

        std::fs::remove_file(&table).expect("the table taken away");
        assert_eq!(
            built_programs(&output, &root, &request, &stated),
            ExitCode::FAILURE
        );
        let elsewhere = scratch.path().join("no checkout");
        assert_eq!(
            built_programs(&output, &elsewhere, &request, &stated),
            ExitCode::FAILURE,
            "nothing chosen, nothing stated"
        );
        assert!(!target.exists(), "nothing built");
    }
}
