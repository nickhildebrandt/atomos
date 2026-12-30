// SPDX-License-Identifier: Apache-2.0

//! The router's continuous testing and the way its finds come back
//! (decision 0059): fuzzing and mutation run on the router's VM around the
//! clock, and the sanitizers once a day ([`crate::sanitizers`]), in none of
//! the three stages, and keep what they find in a results directory
//! ([`results`]); `cargo xtask __continuous import` reads it against the
//! repository and makes the repository's own files of it ([`import`]) --
//! crashes as regressions and tasks, new seeds into the corpora, surviving
//! mutants, the sanitizers' reports and the jobs' state as tracked tables
//! ([`tables`]), which the dashboard and a release read.
//!
//! - `cargo xtask __continuous import RESULTS` ([`IMPORT`]) -- the results
//!   directory read, the fuzz targets built as AFL runs them, each crash
//!   and each new seed tried, and the tables and files written in the
//!   checkout; 0 nothing new was found, 4 something was -- each find said
//!   as an error, as loudly as a red test -- 1 the import failed, 3 a
//!   usage error;
//! - `cargo xtask __continuous record RESULTS TARGET REVISION
//!   completed|failed` ([`RECORD`]) -- a campaign that ended, recorded in
//!   the results' `fuzzing.tsv` ([`campaigns`]): what the fuzzing job's
//!   state is read from;
//! - `cargo xtask campaign verify --repository DIRECTORY --revision COMMIT`
//!   ([`VERIFY`]) -- each of the router's jobs' last good run said with its
//!   age from the table at a commit, and a job without one in the last 24
//!   hours warned of by name ([`watch`], rule C-CONTINUOUS-1); 0 none
//!   warned of, 4 one or more, 1 what it reads could not be read, 3 a usage
//!   error.
//!
//! The import reads the results and writes only into the checkout; where
//! they come from -- a copy of the router VM's, read over SSH -- is the
//! schedule's, which runs the import as a job of its own.

pub mod campaigns;
pub mod import;
pub mod mutants;
pub mod outcomes;
pub mod programs;
pub mod results;
pub mod runs;
pub mod sanitizer_record;
pub mod tables;
pub mod watch;

use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::{
    Argument, Arity, Command, Example, Exit, Flag, Invocation, Kind, Operand, Relation,
};
use atomos_output::Output;
use jiff::Timestamp;

use self::campaigns::{Campaign, Ended};
use self::import::{Judge, Repository};
use self::programs::Programs;
use self::tables::Second;
use crate::model::Stage;
use crate::process::Program;
use crate::task::grammar::{self, TASK_EXITS};
use crate::task::{Misread, operand, path_of, required};
use crate::tools;

/// `--revision`: the commit of the repository whose table is read.
pub static REVISION: Flag = Flag::long(
    "revision",
    "the commit whose table of jobs is read, as Git names it",
)
.takes(Argument::new("COMMIT", Kind::Text).read_as::<String>());

/// What a command exits with that names what a person must look at.
static FINDING_EXITS: &[&Exit] = &[
    &grammar::DONE,
    &grammar::FAILED,
    &grammar::USAGE,
    &grammar::FOUND,
];

/// `campaign verify`: the router's jobs' last good runs, held to a day.
pub static VERIFY: Command = Command {
    description: "Reads ci/continuous-jobs.tsv as the commit of the repository holds it, and \
                  says each of the router's jobs, fuzzing and mutation, with the age of its \
                  last good run; a job whose last good run ended more than a day ago, or that \
                  has none, is warned of by name (rule C-CONTINUOUS-1). It fails no gate: no \
                  change of a block mends a job's age.",
    flags: &[&grammar::REPOSITORY, &REVISION],
    relations: &[
        Relation::AtLeastOne(&[&grammar::REPOSITORY]),
        Relation::AtLeastOne(&[&REVISION]),
    ],
    examples: &[Example {
        line: "cargo xtask campaign verify --repository . --revision develop",
        says: "each router job's last good run, as develop records it",
    }],
    exits: FINDING_EXITS,
    ..Command::named(
        "verify",
        "Name each router job whose last good run is older than a day",
    )
};

/// The noun `campaign`.
pub static CAMPAIGN: Command = Command {
    description: "Fuzzing and mutation run on the router's VM around the clock, in none of \
                  the three stages (decision 0059); what they find comes back into the \
                  repository by their own job.",
    commands: &[&VERIFY],
    ..Command::named("campaign", "The router's campaigns of fuzzing and mutation")
};

/// The results directory a command of the router's reads.
const RESULTS: Operand = Operand::new(
    Argument::new("RESULTS", Kind::Path),
    Arity::One,
    "the router's results directory",
);

/// `__continuous import`: the router's finds brought into the checkout.
pub static IMPORT: Command = Command {
    operands: &[RESULTS],
    exits: FINDING_EXITS,
    ..Command::named("import", "Bring the router's finds into the checkout")
};

/// `__continuous record`: a campaign that ended, recorded.
pub static RECORD: Command = Command {
    operands: &[
        RESULTS,
        Operand::new(
            Argument::new("TARGET", Kind::Text).read_as::<String>(),
            Arity::One,
            "the fuzz target the campaign ran",
        ),
        Operand::new(
            Argument::new("REVISION", Kind::Text).read_as::<String>(),
            Arity::One,
            "the revision of the targets it ran, seven to forty hexadecimal digits",
        ),
        Operand::new(
            Argument::choice::<Ended>("OUTCOME"),
            Arity::One,
            "how it ended",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named("record", "Record a campaign that ended in the results")
};

/// `__continuous`: what the router's units start.
pub static CONTINUOUS: Command = Command {
    shown: false,
    commands: &[&IMPORT, &RECORD],
    ..Command::named(
        "__continuous",
        "Bring the router's finds in, and record its campaigns",
    )
};

// How a campaign ended, named on the command line by the word its record
// writes ([`Ended::word`]).
atomos_arguments::choice!(Ended {
    ["completed"] => Completed,
    ["failed"] => Failed,
});

/// The status of an import that found something new.
pub const FOUND: u8 = 4;

/// How long the fuzz targets' build may take.
const BUILD: Duration = Duration::from_secs(3600);

/// Whether `word` names a revision: seven to forty hexadecimal digits, as
/// Git abbreviates a commit's name.
#[must_use]
pub fn is_revision(word: &str) -> bool {
    (7..=40).contains(&word.len())
        && word
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether `name` is a fuzz target's or an input's name: lower-case
/// letters, digits, `_`, `-` and `.`, not beginning with `.` -- a file's
/// name, never a path.
#[must_use]
pub fn is_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.')
        })
}

/// Whether `name` is the name of an input of a corpus on the router: a
/// file's name of printable ASCII, no `/` in it and not beginning with
/// `.` -- AFL names an input of its queue `id:000001,src:000000,...`.
#[must_use]
pub fn is_input_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'/')
}

/// What `cargo xtask campaign` or `__continuous` is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// The results directory imported into the checkout.
    Import(PathBuf),
    /// A campaign recorded in the results directory.
    Record {
        /// The results directory.
        results: PathBuf,
        /// The campaign, ended now.
        target: String,
        /// The revision of the targets it ran.
        revision: String,
        /// How it ended.
        ended: Ended,
    },
    /// The router's long-running jobs watched at a commit.
    Watch(watch::Asked),
}

/// A command line of `__continuous record` its tree takes and the record
/// does not.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// A target that is no target's name.
    #[error("{0:?} names no fuzz target")]
    Target(String),
    /// A revision that is no commit's name.
    #[error("{0:?} is no revision of seven to forty hexadecimal digits")]
    Revision(String),
}

/// What the command line `invocation` reads asks of `campaign` or
/// `__continuous`.
///
/// # Errors
///
/// [`Misused`], a target or a revision the record does not take, which the
/// tree cannot say; [`Misread`], a fault of the tree.
pub fn asked(invocation: &Invocation) -> Result<Result<Asked, Misused>, Misread> {
    let command = invocation.command();
    if std::ptr::eq(command, &raw const VERIFY) {
        // A commit Git takes by any name.
        return Ok(Ok(Asked::Watch(watch::Asked {
            repository: required(invocation, &grammar::REPOSITORY)?,
            revision: required(invocation, &REVISION)?,
        })));
    }
    if std::ptr::eq(command, &raw const IMPORT) {
        return Ok(Ok(Asked::Import(operand(invocation, 0)?)));
    }
    let target: String = operand(invocation, 1)?;
    let revision: String = operand(invocation, 2)?;
    if !is_name(&target) {
        return Ok(Err(Misused::Target(target)));
    }
    if !is_revision(&revision) {
        return Ok(Err(Misused::Revision(revision)));
    }
    Ok(Ok(Asked::Record {
        results: operand(invocation, 0)?,
        target,
        revision,
        ended: operand(invocation, 3)?,
    }))
}

/// Why a command of `continuous` failed.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The current directory could not be read.
    #[error("the current directory could not be read")]
    Here(#[source] std::io::Error),
    /// The current directory is in no checkout.
    #[error("the current directory is in no checkout")]
    Checkout(#[source] crate::repository::Error),
    /// The list of the host's tools could not be read.
    #[error("the list of the host's tools could not be read")]
    Tools(#[source] tools::Error),
    /// The machine lacks what the fuzz targets' build needs.
    #[error("{said}")]
    Missing {
        /// What it lacks, said as every run of the CI says it.
        said: String,
    },
    /// Git could not be asked for the revision.
    #[error("git could not be asked for the revision of HEAD")]
    Git(#[source] crate::process::Error),
    /// Git named no revision.
    #[error("git names no revision of HEAD")]
    NoRevision,
    /// The campaigns' record could not be written.
    #[error("{} could not be written", path.display())]
    Record {
        /// It.
        path: PathBuf,
        /// What the file system answered.
        #[source]
        source: std::io::Error,
    },
    /// The campaign is no line of the record.
    #[error("the campaign could not be written as a line of the campaigns' record")]
    Unrecorded(#[source] atomos_tsv::Unwritable),
    /// The import could not be made.
    #[error("the import could not be made")]
    Import(#[from] import::Error),
}

/// The command of `campaign` or `__continuous` `invocation` names, run,
/// saying what it does on `output`: what the process exits with.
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
    let ran = match asked {
        Asked::Import(results) => std::env::current_dir()
            .map_err(Failure::Here)
            .and_then(|here| crate::repository::root(&here).map_err(Failure::Checkout))
            .and_then(|root| {
                let cargo = std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
                imported(&root, &results, &cargo, output)
            }),
        Asked::Record {
            results,
            target,
            revision,
            ended,
        } => recorded(
            &results,
            &Campaign {
                ended_at: Second::now(),
                revision,
                target,
                ended,
            },
        )
        .map(|()| ExitCode::SUCCESS),
        Asked::Watch(asked) => return Ok(watch::answered(&asked, output)),
    };
    Ok(ran.unwrap_or_else(|failure| {
        output.error(&atomos_error::said(&failure));
        ExitCode::FAILURE
    }))
}

/// `campaign` appended to the record of the results directory `results`,
/// in one write, as `O_APPEND` keeps it whole beside another's.
///
/// # Errors
///
/// The campaign is no line of the record ([`Campaign::line`]), or what the
/// file system answered.
pub fn recorded(results: &Path, campaign: &Campaign) -> Result<(), Failure> {
    let path = results.join("fuzzing.tsv");
    let line = campaign.line().map_err(Failure::Unrecorded)?;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .and_then(|mut file| file.write_all(line.as_bytes()))
        .map_err(|source| Failure::Record { path, source })
}

/// The revision `HEAD` of the checkout at `root` names, abbreviated.
fn revision(root: &Path) -> Result<String, Failure> {
    let said = Program::new("git")
        .args(["rev-parse", "--short=8", "HEAD"])
        .current_dir(root)
        .output(Duration::from_secs(60))
        .map_err(Failure::Git)?;
    if !said.exit.success() {
        return Err(Failure::NoRevision);
    }
    Ok(String::from_utf8_lossy(&said.output).trim().to_owned())
}

/// The import of `results` into the checkout at `root`, judged by its
/// targets built with `cargo`.
///
/// # Errors
///
/// A tool of the fuzz stage the machine lacks, the targets' build, git, or
/// the import.
pub fn imported(
    root: &Path,
    results: &Path,
    cargo: &std::ffi::OsStr,
    output: &Output,
) -> Result<ExitCode, Failure> {
    let listed = tools::read_file(&root.join(tools::LIST)).map_err(Failure::Tools)?;
    let missing = tools::missing(&listed, &[Stage::Fuzz]);
    if !missing.is_empty() {
        return Err(Failure::Missing {
            said: tools::said_missing(&missing),
        });
    }
    let revision = revision(root)?;
    let mut programs = Programs::built(root, cargo, BUILD)?;
    run_import(
        root,
        results,
        revision,
        &mut programs,
        Timestamp::now(),
        output,
    )
}

/// The import of `results` into the checkout at `root`, at `revision`,
/// judged by `judge`, `now`: its plan made and applied, and said.
///
/// # Errors
///
/// What kept it from being made or applied.
pub fn run_import(
    root: &Path,
    results: &Path,
    revision: String,
    judge: &mut dyn Judge,
    now: Timestamp,
    output: &Output,
) -> Result<ExitCode, Failure> {
    let snapshot = results::read(results).map_err(import::Error::from)?;
    let repository = Repository::read(root, revision, &import::named(&snapshot))?;
    let plan = import::plan(&snapshot, &repository, judge, import::day_of(now))?;
    import::apply(root, &plan)?;
    for line in &plan.said {
        output.note(line);
    }
    for find in &plan.found {
        output.error(find);
    }
    output.note(&format!(
        "imported: {} survivor row(s), {} open crash(es), {} file(s) added to the corpora, {} \
         sanitizer report row(s)",
        plan.survivors.len(),
        plan.crashes.len(),
        plan.added.len(),
        plan.sanitizer_finds.len()
    ));
    Ok(if plan.found.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(FOUND)
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_arguments::{Choice, Environment, Refusal, Why};
    use atomos_output::Output;
    use atomos_testkit::timeout::Timeout;
    use jiff::Timestamp;

    use super::{
        Asked, FOUND, Failure, Misused, asked, imported, is_input_name, is_name, is_revision,
        recorded, revision,
    };
    use crate::continuous::campaigns::{self, Campaign, Ended};
    use crate::continuous::tables::Second;
    use crate::process::Program;

    /// `line`'s words, the program's name left out, read by the driver's
    /// tree: what the reader refuses, or what is asked.
    fn read(line: &str) -> Result<Result<Asked, Misused>, atomos_arguments::Error> {
        let words: Vec<OsString> = line.split(' ').map(OsString::from).collect();
        match atomos_arguments::read(
            &crate::task::grammar::PROGRAM,
            &words,
            &Environment::default(),
        )? {
            atomos_arguments::Asked::Run(invocation) => {
                Ok(asked(&invocation).expect("read as the tree declares it"))
            }
            other => panic!("{line}: {other:?}"),
        }
    }

    /// What the reader refuses `line` with, at the usage status.
    fn refused(line: &str) -> Refusal {
        let error = read(line).map(|_| ()).expect_err(line);
        assert_eq!(error.status, crate::task::USAGE, "{line}");
        error.refusal
    }

    /// A list of the host's tools every machine has: `/dev/null`.
    const TOOLS: &str = "# kind: data\n# columns:\tkind\tname\tversion\tstages\twhy\n\
                         device\t/dev/null\t-\tall\tthe tests' one need\n";

    /// A cargo that builds the one target `edit` as AFL's program: one
    /// that crashes on an input that says `crash`.
    const CARGO: &str = r#"#!/bin/sh
case "$1 $2" in
'afl build')
    [ "$3 $6" = '--locked --target-dir' ] || exit 9
    mkdir -p "$7/debug"
    printf '#!/bin/sh\ncase "$(cat)" in *crash*) echo "panicked at edit.rs:1:1: boom" >&2; exit 101 ;; esac\n' > "$7/debug/edit"
    chmod +x "$7/debug/edit" ;;
'afl showmap')
    shift 2
    [ "$AFL_NO_FORKSRV $1 $2 $3 $4 $5 $6 $8" = '1 -Z -e -q -t 5000 -i -o' ] || exit 9
    mkdir -p "$9"
    for f in "$7"/*; do
        if grep -q crash "$f"; then : > "$9/$(basename "$f")"
        else sort -u "$f" > "$9/$(basename "$f")"; fi
    done ;;
*) exit 9 ;;
esac
"#;

    /// The stage's own measurement of a seed, as the repository holds it.
    const MEASURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/fuzz-seeds.py");

    fn put(root: &Path, path: &str, bytes: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, bytes).expect("written");
    }

    /// Git asked in `root`: what it said.
    fn git(root: &Path, arguments: &[&str]) -> String {
        let said = Program::new("git")
            .args(arguments)
            .current_dir(root)
            .output(Timeout::Answer.duration())
            .expect("git ran");
        assert!(said.exit.success(), "git {arguments:?}: {said:?}");
        String::from_utf8_lossy(&said.output).trim().to_owned()
    }

    /// `root` made a checkout of one commit.
    fn committed(root: &Path) {
        git(root, &["init", "-q"]);
        git(root, &["add", "."]);
        git(
            root,
            &[
                "-c",
                "user.name=atomos",
                "-c",
                "user.email=",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "a fixture",
            ],
        );
    }

    fn said(failure: &Failure) -> String {
        atomos_error::said(failure)
    }

    /// Partition of names: a file's name, never a path or a hidden file;
    /// boundaries of a revision's length.
    #[test]
    fn names_are_file_names_and_revisions_abbreviated_commits() {
        assert!(is_name("read_tar"));
        assert!(is_name("2026-12-22-01.bin"));
        for refused in ["", ".x", "../x", "a/b", "A", "a b"] {
            assert!(!is_name(refused), "{refused:?}");
        }
        assert!(is_revision("73472ec"));
        assert!(is_revision(&"a".repeat(40)));
        for refused in ["73472e", "73472ecX", "73472EC"] {
            assert!(!is_revision(refused), "{refused:?}");
        }
        assert!(!is_revision(&"a".repeat(41)));
        assert!(is_input_name("id:000001,src:000000,op:havoc,rep:2,+cov"));
        for refused in ["", ".x", "a/b", "a b", "a\tb", "\u{e4}"] {
            assert!(!is_input_name(refused), "{refused:?}");
        }
    }

    /// Verifies: REQ-CI-6, C-CONTINUOUS-1. Technique: equivalence
    /// partitioning over each command -- its operands and flag given, each
    /// missing, one too many, a flag of no command, an outcome of neither
    /// word -- and over the record's target and revision, each a name and
    /// none. Oracle: specification -- the grammar of `docs/cli/standard.md`
    /// (decision 0285) as the statics declare it, the former `continuous
    /// watch` refused, and a refusal at the usage status, 3; a target is a
    /// file's name and a revision seven to forty hexadecimal digits.
    #[test]
    fn the_command_line_is_read_or_refused_with_why() {
        let asked = |line: &str| read(line).expect(line);
        assert_eq!(
            asked("__continuous import /srv/results"),
            Ok(Asked::Import(PathBuf::from("/srv/results")))
        );
        assert_eq!(
            asked("__continuous record /r read_tar 73472ece failed"),
            Ok(Asked::Record {
                results: PathBuf::from("/r"),
                target: "read_tar".to_owned(),
                revision: "73472ece".to_owned(),
                ended: Ended::Failed,
            })
        );
        assert!(matches!(
            asked("__continuous record /r read_tar 73472ece completed"),
            Ok(Asked::Record {
                ended: Ended::Completed,
                ..
            })
        ));
        assert_eq!(
            asked("__continuous record /r ../x 73472ece failed"),
            Err(Misused::Target("../x".to_owned()))
        );
        assert_eq!(
            asked("__continuous record /r read_tar HEAD failed"),
            Err(Misused::Revision("HEAD".to_owned()))
        );
        let watched = Ok(Asked::Watch(super::watch::Asked {
            repository: PathBuf::from("/r"),
            revision: "develop".to_owned(),
        }));
        for line in [
            "campaign verify --repository /r --revision develop",
            "campaign verify --revision=develop --repository=/r",
            "campaign verify --repo /r --rev develop",
        ] {
            assert_eq!(asked(line), watched, "{line}");
        }
        assert!(matches!(
            refused("__continuous record /r read_tar 73472ece stopped"),
            Refusal::InvalidArgument { of, why: Why::Choices { .. }, .. } if of == "OUTCOME"
        ));
        assert_eq!(
            refused("__continuous import"),
            Refusal::MissingOperand("RESULTS")
        );
        assert_eq!(
            refused("__continuous record /r read_tar 73472ece"),
            Refusal::MissingOperand("OUTCOME")
        );
        assert_eq!(
            refused("campaign verify --revision develop"),
            Refusal::Missing(vec!["--repository".to_owned()])
        );
        assert_eq!(
            refused("campaign verify --repository /r"),
            Refusal::Missing(vec!["--revision".to_owned()])
        );
        // Its inputs are named, never in their places (CLI-020).
        assert_eq!(
            refused("campaign verify --repository /r --revision develop x"),
            Refusal::ExtraOperand("x".into())
        );
        assert_eq!(
            refused("campaign verify --repository /r develop"),
            Refusal::ExtraOperand("develop".into())
        );
        assert!(matches!(
            refused("campaign verify --repository /r --all --revision develop"),
            Refusal::Scan(_)
        ));
        assert!(matches!(
            refused("campaign verify --re /r --revision develop"),
            Refusal::Scan(_)
        ));
        assert_eq!(refused("campaign"), Refusal::MissingCommand);
        assert!(matches!(
            refused("continuous watch /r develop"),
            Refusal::UnknownCommand { word, .. } if word == "continuous"
        ));
        assert!(matches!(
            refused("campaign watch --repository /r --revision develop"),
            Refusal::UnknownCommand { word, .. } if word == "watch"
        ));
        // The record's words are the words it writes, in order.
        let named: Vec<&[&str]> = Ended::NAMES.to_vec();
        let written: Vec<[&str; 1]> = Ended::VALUES.iter().map(|ended| [ended.word()]).collect();
        assert_eq!(named, written);
    }

    /// Verifies: REQ-CI-6082. Technique: scenario. Oracle: relation (the
    /// clock read before and after). `record` appends the campaign it is
    /// told of, ended at the second the clock is in as the CI reads it
    /// ([`Second::now`]), no earlier than the second before and no later
    /// than the one after.
    #[test]
    fn a_campaign_recorded_ends_at_the_second_the_clock_is_in() {
        let directory = tempfile::tempdir().expect("a directory");
        let results = directory.path().to_string_lossy().into_owned();
        let words = [
            "__continuous",
            "record",
            &results,
            "edit",
            "73472ece",
            "completed",
        ]
        .map(OsString::from);
        let atomos_arguments::Asked::Run(invocation) = atomos_arguments::read(
            &crate::task::grammar::PROGRAM,
            &words,
            &Environment::default(),
        )
        .expect("read") else {
            panic!("a command to run")
        };
        let before = Second::now();
        let exit = super::run(&invocation, &Output::kept(false).0).expect("read as declared");
        let after = Second::now();
        assert_eq!(format!("{exit:?}"), format!("{:?}", ExitCode::SUCCESS));
        let text = std::fs::read_to_string(directory.path().join("fuzzing.tsv")).expect("written");
        let [campaign] = campaigns::read(&text)
            .expect("read")
            .try_into()
            .expect("one");
        assert!(
            before <= campaign.ended_at && campaign.ended_at <= after,
            "{}",
            campaign.ended_at
        );
        assert_eq!(
            (
                campaign.target.as_str(),
                campaign.revision.as_str(),
                campaign.ended
            ),
            ("edit", "73472ece", Ended::Completed)
        );
    }

    /// Specification of the record: each campaign appended as its own
    /// line, read back as it was written; a record that cannot be written
    /// says where.
    #[test]
    fn a_campaign_is_appended_to_the_record_as_a_line_of_its_own() {
        let directory = tempfile::tempdir().expect("a directory");
        let campaign = |target: &str, ended: Ended| Campaign {
            ended_at: crate::continuous::tables::Second::read("2026-12-22T09:00:00Z")
                .expect("a second"),
            revision: "73472ece".to_owned(),
            target: target.to_owned(),
            ended,
        };
        let both = [
            campaign("edit", Ended::Completed),
            campaign("read_tar", Ended::Failed),
        ];
        for one in &both {
            recorded(directory.path(), one).expect("recorded");
        }
        let text = std::fs::read_to_string(directory.path().join("fuzzing.tsv")).expect("written");
        assert_eq!(campaigns::read(&text).expect("read"), both);
        let failure =
            recorded(&directory.path().join("absent"), &both[0]).expect_err("no directory");
        assert!(
            said(&failure).contains("absent/fuzzing.tsv could not be written"),
            "{}",
            said(&failure)
        );
        // A campaign no line may hold is refused, the record as it was.
        let tabbed = campaign("a\tb", Ended::Failed);
        assert!(matches!(
            recorded(directory.path(), &tabbed),
            Err(Failure::Unrecorded(_))
        ));
        let again = std::fs::read_to_string(directory.path().join("fuzzing.tsv")).expect("read");
        assert_eq!(again, text);
    }

    /// Partition: a checkout names its `HEAD` as Git abbreviates it, a
    /// directory of no checkout names none.
    #[test]
    fn the_revision_is_head_s_abbreviated_and_none_outside_a_checkout() {
        let directory = tempfile::tempdir().expect("a directory");
        assert!(matches!(
            revision(directory.path()),
            Err(Failure::NoRevision)
        ));
        committed(directory.path());
        let named = revision(directory.path()).expect("a revision");
        assert!(is_revision(&named), "{named}");
        assert_eq!(
            named,
            git(directory.path(), &["rev-parse", "--short=8", "HEAD"])
        );
    }

    /// The import as the CI runs it, step by step: a tool the fuzz stage
    /// needs and the machine lacks ends it first, then a checkout without
    /// a commit, then a build that fails; with all of them it builds the
    /// targets, judges by them, writes the tables, and says a find by its
    /// status -- and a second import of the same results finds nothing.
    #[test]
    fn an_import_stands_on_the_fuzz_stage_s_tools_a_revision_and_the_build() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().join("checkout");
        let results = directory.path().join("results");
        let cargo = directory.path().join("cargo");
        let (output, _kept) = Output::kept(false);
        put(
            &root,
            "ci/tools.tsv",
            &TOOLS.replace("/dev/null", "/dev/atomos-no-such-device"),
        );
        put(&root, "fuzz/targets/edit.rs", "");
        put(&root, "fuzz/corpus/edit/a", "seed");
        // The processor the targets are built for, which the build reads.
        put(
            &root,
            ".cargo/config.toml",
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n",
        );
        std::fs::copy(MEASURE, root.join("ci/fuzz-seeds.py")).expect("copied");
        put(&results, "crashes/edit/c1", "crash one");
        put(&results, "corpus/edit/s1", "new seed");
        let failure = imported(&root, &results, cargo.as_os_str(), &output).expect_err("lacks");
        assert!(
            matches!(failure, Failure::Missing { .. }),
            "{}",
            said(&failure)
        );
        assert!(said(&failure).contains("/dev/atomos-no-such-device"));

        put(&root, "ci/tools.tsv", TOOLS);
        let failure = imported(&root, &results, cargo.as_os_str(), &output).expect_err("no git");
        assert!(matches!(failure, Failure::NoRevision), "{}", said(&failure));

        committed(&root);
        atomos_testkit::executable::write(
            &cargo,
            "#!/bin/sh\necho 'error: no' >&2\nexit 1\n",
            0o755,
        );
        let failure = imported(&root, &results, cargo.as_os_str(), &output).expect_err("failed");
        assert!(
            said(&failure).ends_with("failed: error: no"),
            "{}",
            said(&failure)
        );

        atomos_testkit::executable::write(&cargo, CARGO, 0o755);
        let status = |code: ExitCode| format!("{code:?}");
        let first = imported(&root, &results, cargo.as_os_str(), &output).expect("imported");
        assert_eq!(status(first), status(ExitCode::from(FOUND)));
        let crashes = std::fs::read_to_string(root.join("ci/fuzz-crashes.tsv")).expect("written");
        assert!(
            crashes.contains("\tcrashes/edit/c1\t")
                && crashes.contains("panicked at edit.rs:1:1: boom"),
            "{crashes}"
        );
        let day = super::import::day_of(Timestamp::now()).to_string();
        assert_eq!(
            std::fs::read(root.join("fuzz/corpus/edit").join(&day)).expect("a new seed"),
            b"new seed"
        );
        let second = imported(&root, &results, cargo.as_os_str(), &output).expect("imported");
        assert_eq!(status(second), status(ExitCode::SUCCESS));
    }
}
