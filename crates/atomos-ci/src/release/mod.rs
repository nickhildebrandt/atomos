// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask release`: a release is built once and signed as that one
//! build ([decision 0115](../../../../docs/decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
//! as amended on 2026-12-24, D-20261224-0010; roadmap M2.14, M2.8, M2.10).
//!
//! - `release build [--environment reference|changed] <revision> <builds>`
//!   -- a build, its artefacts listed and attested ([`build`]): the release
//!   VM packages the programs stage 3 tested, in stage 3's own checkout,
//!   compiling nothing; a rebuild compiles the revision anew from its
//!   commit alone, in surroundings changed on purpose, to show that builds
//!   are repeatable;
//! - `release compare [--evidence <directory>] <first> <second>` -- two
//!   builds' directories compared byte for byte, the first artefact that
//!   differs named and `diffoscope`'s report on it kept ([`compare`],
//!   [`evidence`]): a test of repeatability, scheduled by no job;
//! - `release request [--keys <directory>] <revision> <build> <outbox>`
//!   -- the lane on the publishing builder: the release build checked, held
//!   to the publication's precondition ([`held`]), its request written into
//!   the outbox for the owner to copy to his own computer and sign there
//!   himself, and the answer he copies back verified and the signed
//!   release laid out whole for the web space ([`lane`]), what the commit
//!   cites of a standard replaced or not checked for long named
//!   ([`cited`]);
//! - `release programs [--measured] [--unchanged] [--tested] [--target-dir
//!   <directory>] [--messages <file>]` -- every program a release carries,
//!   the release set, built the one way the effect stage, the release step,
//!   the README and every hint build them, and the programs a machine's test
//!   alone runs ([`programs`], decision 0318).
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
pub mod programs;
pub mod repeated;
pub mod set;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_output::Output;
use atomos_release_record::provenance::{Environment, Unknown};
use atomos_release_record::sums::valid_name;

use crate::release::build::Built;
use crate::release::lane::{Asked, Outcome};

/// The status of a release build attested and held.
pub const HELD: u8 = 2;

/// The status of a release asked to be signed and not answered yet.
pub const PENDING: u8 = 4;

/// A command line of `release`, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `build`.
    Build {
        /// The surroundings.
        environment: Environment,
        /// The stage-3 run that tested what the release VM packages.
        tested_by: Option<String>,
        /// The revision.
        revision: String,
        /// Where the builds are kept.
        builds: PathBuf,
    },
    /// `compare`.
    Compare {
        /// Where `diffoscope`'s report is kept.
        evidence: Option<PathBuf>,
        /// The first build's directory.
        first: PathBuf,
        /// The second build's directory.
        second: PathBuf,
    },
    /// `request`.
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
    /// `programs`.
    Programs(atomos_programs::built_by::Request),
}

/// A usage error of `release`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// No such command.
    #[error("release takes build, compare, request or programs, not {0}")]
    Command(String),
    /// None at all.
    #[error("release takes build, compare, request or programs")]
    None,
    /// Not the words the command takes.
    #[error("usage: cargo xtask release {0}")]
    Words(&'static str),
    /// A surroundings' name that is none.
    #[error(transparent)]
    Environment(#[from] Unknown),
    /// The release VM's build names no stage-3 run, or a rebuild names one.
    #[error(
        "the release VM's build names the stage-3 run that tested it, as a file is named (--tested-by <run>), and a rebuild names none"
    )]
    Tested,
}

/// What each command takes.
const BUILD: &str =
    "build [--environment reference|changed] [--tested-by <run>] <revision> <builds>";
const COMPARE: &str = "compare [--evidence <directory>] <first> <second>";
const REQUEST: &str = "request [--keys <directory>] <revision> <build> <outbox>";

/// `release`'s command line read.
///
/// # Errors
///
/// A usage error, named.
pub fn read_command(words: &[String]) -> Result<Command, Misused> {
    let Some((command, rest)) = words.split_first() else {
        return Err(Misused::None);
    };
    match command.as_str() {
        "build" => return read_build(rest),
        "programs" => return programs::read(rest).map(Command::Programs),
        _ => {}
    }
    let (option, rest) = match (command.as_str(), rest) {
        ("compare", [flag, value, rest @ ..]) if flag == "--evidence" => (Some(value), rest),
        ("request", [flag, value, rest @ ..]) if flag == "--keys" => (Some(value), rest),
        (_, rest) => (None, rest),
    };
    let positional = |usage| {
        if rest.iter().any(|word| word.starts_with("--")) {
            Err(Misused::Words(usage))
        } else {
            Ok(rest)
        }
    };
    match command.as_str() {
        "compare" => match positional(COMPARE)? {
            [first, second] => Ok(Command::Compare {
                evidence: option.map(PathBuf::from),
                first: PathBuf::from(first),
                second: PathBuf::from(second),
            }),
            _ => Err(Misused::Words(COMPARE)),
        },
        "request" => match positional(REQUEST)? {
            [revision, build, outbox] => Ok(Command::Request {
                keys: option.map(PathBuf::from),
                revision: revision.clone(),
                build: PathBuf::from(build),
                outbox: PathBuf::from(outbox),
            }),
            _ => Err(Misused::Words(REQUEST)),
        },
        other => Err(Misused::Command(other.to_owned())),
    }
}

/// `release build`'s words after `build`, read: `--environment` and
/// `--tested-by`, each at most once and in either order, then the revision
/// and the builds' directory.
fn read_build(mut rest: &[String]) -> Result<Command, Misused> {
    let (mut environment, mut tested_by) = (None, None);
    while let [flag, value, more @ ..] = rest {
        match flag.as_str() {
            "--environment" if environment.is_none() => environment = Some(value.parse()?),
            "--tested-by" if tested_by.is_none() => tested_by = Some(value.clone()),
            _ => break,
        }
        rest = more;
    }
    let [revision, builds] = rest else {
        return Err(Misused::Words(BUILD));
    };
    if revision.starts_with("--") || builds.starts_with("--") {
        return Err(Misused::Words(BUILD));
    }
    let environment = environment.unwrap_or(Environment::Reference);
    let fitting = match environment {
        Environment::Reference => tested_by.as_deref().is_some_and(valid_name),
        Environment::Changed => tested_by.is_none(),
    };
    if !fitting {
        return Err(Misused::Tested);
    }
    Ok(Command::Build {
        environment,
        tested_by,
        revision: revision.clone(),
        builds: PathBuf::from(builds),
    })
}

/// `cargo xtask release`, its words after `release`: its status.
pub fn main(words: &[String], output: &Output) -> ExitCode {
    let command = match read_command(words) {
        Ok(command) => command,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::from(crate::task::USAGE);
        }
    };
    // As `cargo xtask tools` finds it: a directory that is gone is no
    // repository, and Git says so.
    let root = || {
        crate::repository::root(&std::env::current_dir().unwrap_or_default())
            .map_err(|error| atomos_error::said(&error))
    };
    match command {
        Command::Build {
            environment,
            tested_by,
            revision,
            builds,
        } => match root() {
            Ok(root) => built(
                output,
                &root,
                (environment, tested_by.as_deref()),
                &revision,
                &builds,
            ),
            Err(why) => failed(output, &why),
        },
        Command::Compare {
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
        Command::Request {
            keys,
            revision,
            build,
            outbox,
        } => match root() {
            Ok(root) => requested(output, &root, keys, &revision, &build, &outbox),
            Err(why) => failed(output, &why),
        },
        Command::Programs(request) => match root() {
            Ok(root) => built_programs(output, &root, &request, &programs::stated),
            Err(why) => failed(output, &why),
        },
    }
}

/// `release build`, run: a signal to it ends the release's own build with
/// its process group, and the status is `128 + n`, as a run's of the CI.
fn built(
    output: &Output,
    root: &Path,
    (environment, tested_by): (Environment, Option<&str>),
    revision: &str,
    builds: &Path,
) -> ExitCode {
    // Where the kernel will not take the handlers, a signal ends the
    // program at once, and its unit's manager what it started.
    let _ = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON);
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

/// `release programs`, run in the checkout at `root` for what `request`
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
            // As `release build`'s: a signal ends the build with its
            // process group (`supervision::Error::Interrupted`).
            let _ = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON);
            programs::main(output, root, (&chosen, request), stated)
        }
        Err(why) => failed(output, &atomos_error::said(&why)),
    }
}

/// `release request`, run on the repository at `root`, the verifier the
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
    for line in cited::named(root, revision, crate::clock::today()) {
        output.note(&line);
    }
    let asked = Asked {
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

/// `why` said, and failure.
fn failed(output: &Output, why: &str) -> ExitCode {
    output.error(why);
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_output::Output;
    use atomos_release_record::provenance::Environment;

    use super::{
        Command, HELD, Misused, PENDING, built_programs, programs, read_command, said_outcome, set,
    };
    use crate::release::held::Held;
    use crate::release::lane::{Error, Outcome, Refusal};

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
                Ok(Outcome::Refused(Refusal::Rejected("no".to_owned()))),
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

    fn read(words: &[&str]) -> Result<Command, Misused> {
        read_command(
            &words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn each_command_reads_its_words_and_its_one_option() {
        assert_eq!(
            read(&["build", "--tested-by", "run-1", "main", "/b"]),
            Ok(Command::Build {
                environment: Environment::Reference,
                tested_by: Some("run-1".to_owned()),
                revision: "main".to_owned(),
                builds: PathBuf::from("/b"),
            })
        );
        assert_eq!(
            read(&[
                "build",
                "--tested-by",
                "run-1",
                "--environment",
                "reference",
                "main",
                "/b"
            ]),
            read(&["build", "--tested-by", "run-1", "main", "/b"])
        );
        assert_eq!(
            read(&["build", "--environment", "changed", "main", "/b"]),
            Ok(Command::Build {
                environment: Environment::Changed,
                tested_by: None,
                revision: "main".to_owned(),
                builds: PathBuf::from("/b"),
            })
        );
        assert_eq!(
            read(&["compare", "--evidence", "/e", "/1", "/2"]),
            Ok(Command::Compare {
                evidence: Some(PathBuf::from("/e")),
                first: PathBuf::from("/1"),
                second: PathBuf::from("/2"),
            })
        );
        assert_eq!(
            read(&["compare", "/1", "/2"]),
            Ok(Command::Compare {
                evidence: None,
                first: PathBuf::from("/1"),
                second: PathBuf::from("/2"),
            })
        );
        assert_eq!(
            read(&["request", "--keys", "/k", "main", "/1", "/x"]),
            Ok(Command::Request {
                keys: Some(PathBuf::from("/k")),
                revision: "main".to_owned(),
                build: PathBuf::from("/1"),
                outbox: PathBuf::from("/x"),
            })
        );
    }

    #[test]
    fn a_misused_command_line_is_named_with_the_command_s_usage() {
        // Partition: no command, an unknown one, too few, too many, an
        // option out of place or of another command, an unknown value.
        let said = |words: &[&str]| read(words).map_err(|error| atomos_error::said(&error));
        assert_eq!(
            said(&[]),
            Err("release takes build, compare, request or programs".to_owned())
        );
        assert_eq!(
            said(&["publish"]),
            Err("release takes build, compare, request or programs, not publish".to_owned())
        );
        let usage = |command: &str| Err(format!("usage: cargo xtask release {command}"));
        assert_eq!(said(&["build", "main"]), usage(super::BUILD));
        assert_eq!(said(&["compare", "/1"]), usage(super::COMPARE));
        assert_eq!(said(&["request", "main", "/1"]), usage(super::REQUEST));
        assert_eq!(
            said(&["request", "main", "/1", "/2", "/x"]),
            usage(super::REQUEST)
        );
        // The signature is the owner's own command, at his own computer.
        assert_eq!(
            said(&["sign", "/x"]),
            Err("release takes build, compare, request or programs, not sign".to_owned())
        );
        assert_eq!(
            said(&["build", "main", "--environment", "changed", "/b"]),
            usage(super::BUILD)
        );
        assert_eq!(
            said(&["compare", "--keys", "/k", "/1"]),
            usage(super::COMPARE)
        );
        assert_eq!(
            said(&["request", "--keys", "/k", "--keys", "/k", "a", "b"]),
            usage(super::REQUEST)
        );
        assert_eq!(
            said(&["build", "--environment", "warm", "main", "/b"]),
            Err("unknown environment: warm (expected reference or changed)".to_owned())
        );
        assert_eq!(
            said(&[
                "build",
                "--environment",
                "changed",
                "--environment",
                "changed",
                "main",
                "/b"
            ]),
            usage(super::BUILD)
        );
        assert_eq!(
            said(&["build", "--tested-by", "r", "main", "--b"]),
            usage(super::BUILD)
        );
        // Decision 0115 §1: the release VM's build names the stage-3 run
        // that tested it, as a file is named; a rebuild names none.
        let tested = Err(atomos_error::said(&super::Misused::Tested));
        assert_eq!(said(&["build", "main", "/b"]), tested);
        assert_eq!(
            said(&["build", "--tested-by", "a run", "main", "/b"]),
            tested
        );
        assert_eq!(
            said(&[
                "build",
                "--environment",
                "changed",
                "--tested-by",
                "r",
                "main",
                "/b"
            ]),
            tested
        );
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
