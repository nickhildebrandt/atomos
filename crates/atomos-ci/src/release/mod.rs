// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask release`: a release is built once and signed as that one
//! build ([decision 0115](../../../../docs/decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
//! as amended on 2026-12-24, D-20261224-0010; roadmap M2.14, M2.8, M2.10).
//!
//! - `release build [--environment reference|changed] [--tested-by RUN]
//!   --into DIRECTORY COMMIT` ([`BUILD`]) -- a build, its artefacts listed
//!   and attested ([`build`]): the release VM packages the programs stage 3
//!   tested, in stage 3's own checkout, compiling nothing; a rebuild
//!   compiles the commit anew alone, in surroundings changed on purpose,
//!   to show that builds are repeatable;
//! - `release verify [--evidence DIRECTORY] FIRST SECOND` ([`VERIFY`]) --
//!   two builds' directories compared byte for byte, the first artefact
//!   that differs named and `diffoscope`'s report on it kept ([`compare`],
//!   [`evidence`]): a test of repeatability, scheduled by no job;
//! - `__release request [--keys DIRECTORY] REVISION BUILD EXCHANGE`
//!   ([`REQUEST`]) -- the lane on the signing machine, started by its unit:
//!   the release build checked, held to the publication's precondition
//!   ([`held`]), handed to the signer, its answer verified
//!   ([`sign::request`]);
//! - `__release sign EXCHANGE` ([`SIGN`]) -- the signer, the one program
//!   the release key is opened for, started by its unit ([`sign::sign`]).
//!
//! Exit: 0 built, agreed or signed; 1 refused or failed; 2 attested and held
//! (not signed, and why); 3 a usage error; 128 and the signal where a build
//! was asked to end. No release is published here:
//! the publication waits for the release set to be a root of the epoch
//! generator (the coordinator, 2026-12-22), which [`held`] reads.

pub mod build;
pub mod checks;
pub mod compare;
pub mod evidence;
pub mod held;
pub mod provenance;
pub mod sign;
pub mod sums;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::{
    Argument, Arity, Command, Example, Exit, Flag, Invocation, Kind, Operand, Relation,
};
use atomos_output::Output;

use crate::release::build::{Built, Environment};
use crate::release::sign::{Answer, Outcome};
use crate::task::grammar::{
    DONE, FAILED, HANGUP, INTERRUPTED, INTO, PARTLY_EXITS, TASK_EXITS, TERMINATED, USAGE,
};
use crate::task::{Misread, operand, optional, path_of, required};

/// `--environment`: the surroundings a build runs in.
pub static ENVIRONMENT: Flag = Flag::long(
    "environment",
    "the surroundings the build runs in: reference, the release VM's own, or changed, a rebuild's",
)
.takes(Argument::choice::<Environment>("ENVIRONMENT"))
.default("reference");

/// `--tested-by`: the stage-3 run that tested what the release VM packages.
pub static TESTED_BY: Flag = Flag::long(
    "tested-by",
    "the stage-3 run that tested what the release VM packages, named as a file is (reference alone)",
)
.takes(Argument::new("RUN", Kind::Text).read_as::<String>());

/// `--evidence`: where `diffoscope`'s report on two builds is kept.
pub static EVIDENCE: Flag = Flag::long(
    "evidence",
    "keep diffoscope's report on the first artefact that differs in DIRECTORY",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `--keys`: the directory of the release key's public halves.
pub static KEYS: Flag = Flag::long(
    "keys",
    "the directory of the release key's public halves (the repository's docs/ where not named)",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// What a build exits with: a signal to it ends it with `128 + n`.
static BUILD_EXITS: &[&Exit] = &[&DONE, &FAILED, &USAGE, &HANGUP, &INTERRUPTED, &TERMINATED];

/// `release build`: a release of a commit built once, listed and attested.
pub static BUILD: Command = Command {
    description: "In the reference surroundings, the release VM's: the programs stage 3 tested \
                  packaged in stage 3's own checkout, compiling nothing, the stage-3 run named \
                  by --tested-by. In the changed ones: the commit compiled anew alone, to show \
                  that builds are repeatable, naming no run. The build is kept in a directory \
                  of the commit's own beneath --into's; a commit built already is not built \
                  again.",
    flags: &[&ENVIRONMENT, &TESTED_BY, &INTO],
    operands: &[Operand::new(
        Argument::new("COMMIT", Kind::Text).read_as::<String>(),
        Arity::One,
        "the commit built, as Git names it",
    )],
    relations: &[Relation::AtLeastOne(&[&INTO])],
    examples: &[
        Example {
            line: "cargo xtask release build --tested-by 2026-12-27-01 --into ~/.local/state/atomos-release/builds develop",
            says: "the release VM's build of develop, tested by that stage-3 run",
        },
        Example {
            line: "cargo xtask release build --environment changed --into /srv/rebuilds develop",
            says: "a rebuild of develop, in surroundings changed on purpose",
        },
    ],
    exits: BUILD_EXITS,
    ..Command::named(
        "build",
        "Build a release of a commit once, listed and attested",
    )
};

/// `release verify`: two builds of a commit compared byte for byte.
pub static VERIFY: Command = Command {
    description: "Two builds' directories compared byte for byte, the first artefact that \
                  differs named: a test of repeatability, scheduled by no job.",
    flags: &[&EVIDENCE],
    operands: &[
        Operand::new(
            Argument::new("FIRST", Kind::Path),
            Arity::One,
            "the first build's directory",
        ),
        Operand::new(
            Argument::new("SECOND", Kind::Path),
            Arity::One,
            "the second build's directory",
        ),
    ],
    examples: &[Example {
        line: "cargo xtask release verify --evidence /srv/evidence builds/one builds/other",
        says: "two builds compared, diffoscope's report kept where they differ",
    }],
    exits: TASK_EXITS,
    ..Command::named("verify", "Compare two builds of a commit byte for byte")
};

/// The noun `release`.
pub static RELEASE: Command = Command {
    description: "A release is built once and signed as that one build (decision 0115 as \
                  amended on 2026-12-24); its signature is the release's machines' own step.",
    commands: &[&BUILD, &VERIFY],
    ..Command::named("release", "A release built once and signed as that build")
};

/// `__release request`: the lane on the signing machine.
pub static REQUEST: Command = Command {
    flags: &[&KEYS],
    operands: &[
        Operand::new(
            Argument::new("REVISION", Kind::Text).read_as::<String>(),
            Arity::One,
            "the commit the release build is of",
        ),
        Operand::new(
            Argument::new("BUILD", Kind::Path),
            Arity::One,
            "the release build's directory",
        ),
        Operand::new(
            Argument::new("EXCHANGE", Kind::Path),
            Arity::One,
            "the directory the signer's unit watches",
        ),
    ],
    exits: PARTLY_EXITS,
    ..Command::named(
        "request",
        "Hand the release build to the signer and verify its answer",
    )
};

/// `__release sign`: the signer.
pub static SIGN: Command = Command {
    operands: &[Operand::new(
        Argument::new("EXCHANGE", Kind::Path),
        Arity::One,
        "the directory the request is in",
    )],
    exits: TASK_EXITS,
    ..Command::named("sign", "Sign the release build a request hands over")
};

/// `__release`: the release's steps its machines' units start.
pub static RELEASE_INTERNAL: Command = Command {
    shown: false,
    commands: &[&REQUEST, &SIGN],
    ..Command::named(
        "__release",
        "Do the release's steps its machines' units start",
    )
};

/// The status of a release build attested and held.
pub const HELD: u8 = 2;

/// What a command of `release` or `__release` is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// `release build`.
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
    /// `__release sign`.
    Sign {
        /// The exchange directory.
        exchange: PathBuf,
    },
}

/// A command line of `release build` its tree takes and the release does
/// not: what `--environment` and `--tested-by` say of each other.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// The release VM's build names no stage-3 run, or a rebuild names one.
    #[error(
        "the release VM's build names the stage-3 run that tested it, as a file is named (--tested-by RUN), and a rebuild (--environment changed) names none"
    )]
    Tested,
}

/// What the command line `invocation` reads asks of `release` or
/// `__release`.
///
/// # Errors
///
/// [`Misused`], what `--environment` and `--tested-by` say of each other,
/// which the tree cannot say; [`Misread`], a fault of the tree.
pub fn asked(invocation: &Invocation) -> Result<Result<Asked, Misused>, Misread> {
    let command = invocation.command();
    if std::ptr::eq(command, &raw const BUILD) {
        let environment: Environment = required(invocation, &ENVIRONMENT)?;
        let tested_by: Option<String> = optional(invocation, &TESTED_BY)?;
        let fitting = match environment {
            Environment::Reference => tested_by.as_deref().is_some_and(sums::valid_name),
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
        }));
    }
    if std::ptr::eq(command, &raw const VERIFY) {
        return Ok(Ok(Asked::Verify {
            evidence: optional(invocation, &EVIDENCE)?,
            first: operand(invocation, 0)?,
            second: operand(invocation, 1)?,
        }));
    }
    if std::ptr::eq(command, &raw const REQUEST) {
        return Ok(Ok(Asked::Request {
            keys: optional(invocation, &KEYS)?,
            revision: operand(invocation, 0)?,
            build: operand(invocation, 1)?,
            exchange: operand(invocation, 2)?,
        }));
    }
    Ok(Ok(Asked::Sign {
        exchange: operand(invocation, 0)?,
    }))
}

/// The command of `release` or `__release` `invocation` names, run: its
/// status.
pub(crate) fn run(invocation: &Invocation) -> Result<ExitCode, Misread> {
    let output = crate::task::output(invocation);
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
    // As `cargo xtask tools` finds it: a directory that is gone is no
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
        } => match root() {
            Ok(root) => built(
                &output,
                &root,
                (environment, tested_by.as_deref()),
                &revision,
                &builds,
            ),
            Err(why) => failed(&output, &why),
        },
        Asked::Verify {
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
                failed(
                    &output,
                    &format!("{}{report}", atomos_error::said(&refusal)),
                )
            }
        },
        Asked::Request {
            keys,
            revision,
            build,
            exchange,
        } => match root() {
            Ok(root) => requested(&output, &root, keys, &revision, &build, &exchange),
            Err(why) => failed(&output, &why),
        },
        Asked::Sign { exchange } => {
            let Some(credentials) = std::env::var_os("CREDENTIALS_DIRECTORY") else {
                return Ok(failed(
                    &output,
                    "no CREDENTIALS_DIRECTORY: the signer runs as its unit, which opens the release key from the TPM",
                ));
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
                Ok(Answer::Refused(refusal)) => failed(&output, &atomos_error::said(&refusal)),
                Err(error) => failed(&output, &atomos_error::said(&error)),
            }
        }
    })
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
        Err(build::Error::Interrupted(signal)) => {
            output.error(&atomos_error::said(&build::Error::Interrupted(signal)));
            ExitCode::from(u8::try_from(128 + signal).unwrap_or(u8::MAX))
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// `__release request`, run.
fn requested(
    output: &Output,
    root: &Path,
    keys: Option<PathBuf>,
    revision: &str,
    build: &Path,
    exchange: &Path,
) -> ExitCode {
    let keys = keys.unwrap_or_else(|| root.join("docs"));
    let asked = sign::Asked {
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
fn failed(output: &Output, why: &str) -> ExitCode {
    output.error(why);
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use atomos_arguments::{Environment as Variables, Refusal, Why};

    use super::{Asked, Misused, asked};
    use crate::release::build::Environment;

    /// `words`, the program's name left out, read by the driver's tree:
    /// what the reader refuses, or what `release` or `__release` is asked.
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
        };
        let reference = build(Environment::Reference, Some("run-1"));
        for words in [
            &[
                "release",
                "build",
                "--tested-by",
                "run-1",
                "--into",
                "/b",
                "main",
            ][..],
            &["release", "build", "main", "--into=/b", "--tested-by=run-1"],
            &[
                "release",
                "build",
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
                "release", "build", "--env", "ref", "--tested", "run-1", "--in", "/b", "main",
            ],
        ] {
            assert_eq!(asked(words), reference, "{words:?}");
        }
        assert_eq!(
            asked(&[
                "release",
                "build",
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
                exchange: PathBuf::from("/x"),
            }
        );
        assert_eq!(
            asked(&["__release", "request", "main", "/1", "/x"]),
            Asked::Request {
                keys: None,
                revision: "main".to_owned(),
                build: PathBuf::from("/1"),
                exchange: PathBuf::from("/x"),
            }
        );
        assert_eq!(
            asked(&["__release", "sign", "/x"]),
            Asked::Sign {
                exchange: PathBuf::from("/x")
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
        for word in ["publish", "compare", "request", "sign"] {
            assert!(
                matches!(
                    refused(&["release", word]),
                    Refusal::UnknownCommand { word: said, .. } if said == word
                ),
                "{word}"
            );
        }
        assert_eq!(
            refused(&["release", "build", "--tested-by", "r", "main"]),
            Refusal::Missing(vec!["--into".to_owned()])
        );
        assert_eq!(
            refused(&["release", "build", "--into", "/b"]),
            Refusal::MissingOperand("COMMIT")
        );
        assert_eq!(
            refused(&["release", "build", "--into", "/b", "main", "/c"]),
            Refusal::ExtraOperand("/c".into())
        );
        assert_eq!(
            refused(&["release", "verify", "/1"]),
            Refusal::MissingOperand("SECOND")
        );
        assert_eq!(
            refused(&["release", "verify", "/1", "/2", "/3"]),
            Refusal::ExtraOperand("/3".into())
        );
        assert_eq!(
            refused(&["__release", "request", "main", "/1"]),
            Refusal::MissingOperand("EXCHANGE")
        );
        assert_eq!(
            refused(&["__release", "sign"]),
            Refusal::MissingOperand("EXCHANGE")
        );
        assert_eq!(
            refused(&["__release", "sign", "/x", "/y"]),
            Refusal::ExtraOperand("/y".into())
        );
        assert!(matches!(
            refused(&["release", "verify", "--keys", "/k", "/1", "/2"]),
            Refusal::Scan(_)
        ));
        assert!(matches!(
            refused(&["__release", "sign", "--evidence", "/e", "/x"]),
            Refusal::Scan(_)
        ));
        assert!(matches!(
            refused(&["release", "build", "--environment", "warm", "--into", "/b", "main"]),
            Refusal::InvalidArgument { of, why: Why::Choices { .. }, .. } if of == "--environment"
        ));
        assert!(matches!(
            refused(&["release", "build", "--into", "", "main"]),
            Refusal::InvalidArgument { of, .. } if of == "--into"
        ));
        // Decision 0115 §1: the release VM's build names the stage-3 run
        // that tested it, as a file is named; a rebuild names none.
        for words in [
            &["release", "build", "--into", "/b", "main"][..],
            &[
                "release",
                "build",
                "--tested-by",
                "a run",
                "--into",
                "/b",
                "main",
            ],
            &[
                "release",
                "build",
                "--tested-by",
                "",
                "--into",
                "/b",
                "main",
            ],
            &[
                "release",
                "build",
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
}
