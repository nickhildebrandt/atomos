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
//! - `release request [--keys <directory>] <revision> <build> <exchange>`
//!   -- the lane on the signing machine: the release build checked, held to
//!   the publication's precondition ([`held`]), handed to the signer, its
//!   answer verified ([`sign::request`]), what the commit cites of a
//!   standard replaced or not checked for long named ([`cited`]);
//! - `release sign <exchange>` -- the signer, the one program the release
//!   key is opened for ([`sign::sign`]);
//! - `release programs [--measured] [--unchanged] [--tested] [--target-dir
//!   <directory>] [--messages <file>]` -- every program a release carries,
//!   the release set, built the one way the effect stage, the release step,
//!   the README and every hint build them, and the programs a machine's test
//!   alone runs ([`programs`], decision 0318), taken from the tests' store
//!   where a run that tests may ([`store`]);
//! - `release store key|write|serve|build|check ...` -- the tests' store of
//!   built programs: its key, an entry built, the store's unit's one
//!   request, the builder's unit's one build, and the check that no other
//!   account writes it ([`store`]).
//!
//! What a release builds in its one cargo invocation, the release set, is
//! [`set`]'s: read from where each program is declared, recorded as the
//! epoch generator's root `release` and written down for the release's
//! shell steps.
//!
//! Exit: 0 built, agreed or signed; 1 refused or failed; 2 attested and held
//! (not signed, and why); 3 a usage error; 128 and the signal where a build
//! was asked to end. No release is published here:
//! the publication waits for the release set to be a root of the epoch
//! generator (the coordinator, 2026-12-22), which [`held`] reads.

pub mod build;
pub mod checks;
pub mod cited;
pub mod compare;
pub mod evidence;
pub mod held;
pub mod programs;
pub mod provenance;
pub mod set;
pub mod sign;
pub mod store;
pub mod sums;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_output::Output;

use crate::release::build::{Built, Environment};
use crate::release::sign::{Answer, Asked, Outcome};

/// The status of a release build attested and held.
pub const HELD: u8 = 2;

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
        /// The public halves' directory, the repository's `docs/` unless
        /// named.
        keys: Option<PathBuf>,
        /// The revision.
        revision: String,
        /// The release build's directory.
        build: PathBuf,
        /// The exchange directory.
        exchange: PathBuf,
    },
    /// `sign`.
    Sign {
        /// The exchange directory.
        exchange: PathBuf,
    },
    /// `programs`.
    Programs(atomos_programs::built_by::Request),
    /// `store`.
    Store(store::Command),
}

/// A usage error of `release`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// No such command.
    #[error("release takes build, compare, request, sign, programs or store, not {0}")]
    Command(String),
    /// None at all.
    #[error("release takes build, compare, request, sign, programs or store")]
    None,
    /// Not the words the command takes.
    #[error("usage: cargo xtask release {0}")]
    Words(&'static str),
    /// A surroundings' name that is none.
    #[error(transparent)]
    Environment(#[from] build::Unknown),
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
const REQUEST: &str = "request [--keys <directory>] <revision> <build> <exchange>";
const SIGN: &str = "sign <exchange>";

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
        "store" => return store::read(rest).map(Command::Store),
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
            [revision, build, exchange] => Ok(Command::Request {
                keys: option.map(PathBuf::from),
                revision: revision.clone(),
                build: PathBuf::from(build),
                exchange: PathBuf::from(exchange),
            }),
            _ => Err(Misused::Words(REQUEST)),
        },
        "sign" => match positional(SIGN)? {
            [exchange] => Ok(Command::Sign {
                exchange: PathBuf::from(exchange),
            }),
            _ => Err(Misused::Words(SIGN)),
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
        Environment::Reference => tested_by.as_deref().is_some_and(sums::valid_name),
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
        } => match sign::compared(&first, &second, evidence.as_deref()) {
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
            exchange,
        } => match root() {
            Ok(root) => requested(output, &root, keys, &revision, &build, &exchange),
            Err(why) => failed(output, &why),
        },
        Command::Programs(request) => match root() {
            Ok(root) => built_programs(output, &root, &request, &programs::stated),
            Err(why) => failed(output, &why),
        },
        Command::Store(command) => stored(output, &command, &root),
        Command::Sign { exchange } => {
            let Some(credentials) = std::env::var_os("CREDENTIALS_DIRECTORY") else {
                return failed(
                    output,
                    "no CREDENTIALS_DIRECTORY: the signer runs as its unit, which opens the release key from the TPM",
                );
            };
            match sign::sign(&exchange, Path::new(&credentials)) {
                Ok(Answer::Nothing) => {
                    output.note("no request to sign");
                    ExitCode::SUCCESS
                }
                Ok(Answer::Signed) => {
                    output.note("signed");
                    ExitCode::SUCCESS
                }
                Ok(Answer::Refused(refusal)) => failed(output, &atomos_error::said(&refusal)),
                Err(error) => failed(output, &atomos_error::said(&error)),
            }
        }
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
    let asked = build::Asked {
        root,
        environment,
        tested_by,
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
            // process group (`process::Error::Interrupted`).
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

/// `release request`, run.
fn requested(
    output: &Output,
    root: &Path,
    keys: Option<PathBuf>,
    revision: &str,
    build: &Path,
    exchange: &Path,
) -> ExitCode {
    let keys = keys.unwrap_or_else(|| root.join("docs"));
    // What the commit cites that a release should look at again: named,
    // never a reason to hold it (CONTRIBUTING §7a rule 2).
    for line in cited::named(root, revision, crate::rules::today()) {
        output.note(&line);
    }
    let asked = Asked {
        root,
        keys: &keys,
        revision,
        build,
        exchange,
        within: sign::ANSWER_WITHIN,
    };
    match sign::request(&asked) {
        Ok(Outcome::Signed(answer)) => {
            output.note(&format!("signed: {}", answer.display()));
            ExitCode::SUCCESS
        }
        Ok(Outcome::Held(held)) => {
            output.error(&format!(
                "the build is attested, and nothing is signed: {}",
                atomos_error::said(&held)
            ));
            ExitCode::from(HELD)
        }
        Ok(Outcome::Refused(refusal)) => failed(output, &atomos_error::said(&refusal)),
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// `why` said, and failure.
/// `release store`'s `command`, in the checkout `root` finds where it reads
/// one: its status.
fn stored(
    output: &Output,
    command: &store::Command,
    root: &dyn Fn() -> Result<PathBuf, String>,
) -> ExitCode {
    match command {
        // `serve`, `build` and `check` read no checkout: the units run the
        // installed driver, and an account checks the store from anywhere.
        store::Command::Serve | store::Command::Build | store::Command::Check => {
            store::main(output, Path::new("/"), command)
        }
        store::Command::Key(_) | store::Command::Write(..) => match root() {
            Ok(root) => store::main(output, &root, command),
            Err(why) => failed(output, &why),
        },
    }
}

fn failed(output: &Output, why: &str) -> ExitCode {
    output.error(why);
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_output::Output;

    use super::{Command, Misused, built_programs, programs, read_command, set, store};
    use crate::release::build::Environment;

    fn read(words: &[&str]) -> Result<Command, Misused> {
        read_command(
            &words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    /// Verifies: REQ-CI-6256. Technique: decision table of `release
    /// store`'s commands and of a checkout found or none. Oracle:
    /// specification -- `key` and `write` read the checkout the driver runs
    /// in, and fail where there is none; `check` reads none.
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
        let _ = super::stored(&output, &store::Command::Check, &bare);
        assert_eq!(asked.get(), 1, "`check` found no checkout");
        // As `cargo xtask release` reads the words.
        let _ = super::main(&["store".to_owned(), "check".to_owned()], &output);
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
                exchange: PathBuf::from("/x"),
            })
        );
        assert_eq!(
            read(&["sign", "/x"]),
            Ok(Command::Sign {
                exchange: PathBuf::from("/x")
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
            Err("release takes build, compare, request, sign, programs or store".to_owned())
        );
        assert_eq!(
            said(&["publish"]),
            Err(
                "release takes build, compare, request, sign, programs or store, not publish"
                    .to_owned()
            )
        );
        let usage = |command: &str| Err(format!("usage: cargo xtask release {command}"));
        assert_eq!(said(&["build", "main"]), usage(super::BUILD));
        assert_eq!(said(&["compare", "/1"]), usage(super::COMPARE));
        assert_eq!(said(&["request", "main", "/1"]), usage(super::REQUEST));
        assert_eq!(
            said(&["request", "main", "/1", "/2", "/x"]),
            usage(super::REQUEST)
        );
        assert_eq!(said(&["sign"]), usage(super::SIGN));
        assert_eq!(said(&["sign", "/x", "/y"]), usage(super::SIGN));
        assert_eq!(
            said(&["build", "main", "--environment", "changed", "/b"]),
            usage(super::BUILD)
        );
        assert_eq!(
            said(&["compare", "--keys", "/k", "/1"]),
            usage(super::COMPARE)
        );
        assert_eq!(said(&["sign", "--evidence"]), usage(super::SIGN));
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
                crate::process::Error::Interrupted {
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
