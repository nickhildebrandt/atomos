// SPDX-License-Identifier: Apache-2.0

//! The router's continuous testing and the way its finds come back
//! (decision 0059): fuzzing and mutation run on the router's VM around the
//! clock, in none of the three stages, and keep what they find in a
//! results directory ([`results`]); `cargo xtask continuous import` reads
//! it against the repository and makes the repository's own files of it
//! ([`import`]) -- crashes as regressions and tasks, new seeds into the
//! corpora, surviving mutants and the jobs' state as tracked tables
//! ([`tables`]), which the dashboard and a release read.
//!
//! - `cargo xtask continuous import <results>` -- the results directory
//!   read, the fuzz targets built as AFL runs them, each crash and each
//!   new seed tried, and the tables and files written in the checkout;
//!   0 nothing new was found, 4 something was -- each find said as an
//!   error, as loudly as a red test -- 1 the import failed, 3 a usage
//!   error;
//! - `cargo xtask continuous record <results> <target> <revision>
//!   completed|failed` -- a campaign that ended, recorded in the results'
//!   `fuzzing.tsv` ([`campaigns`]): what the fuzzing job's state is read
//!   from;
//! - `cargo xtask continuous mutate <results> [<i>/<n>]` -- the mutation
//!   job's step: the next part of the workspace's mutants its plan names,
//!   run and recorded in the results' `mutation.tsv` ([`mutate`]); 0 it
//!   tested, 5 ([`DONE`]) every crate is done at its key, 1 it could not,
//!   or the crate's baseline failed;
//! - `cargo xtask continuous yield <claims>` -- the mutation job's units
//!   frozen while a gate claims the machine, thawed once none does
//!   ([`claims`]); 0 done, 1 it could not.
//!
//! The import reads the results and writes only into the checkout; where
//! they come from -- a copy of the router VM's, read over SSH -- is the
//! schedule's, which runs the import as a job of its own.

pub mod campaigns;
pub mod claims;
pub mod import;
pub mod mutants;
pub mod mutate;
pub mod outcomes;
pub mod programs;
pub mod results;
pub mod runs;
pub mod tables;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::Output;
use jiff::Timestamp;

use self::campaigns::{Campaign, Ended};
use self::import::{Judge, Repository};
use self::programs::Programs;
use crate::model::Stage;
use crate::process::Program;
use crate::tools;

/// The status of an import that found something new.
pub const FOUND: u8 = 4;

/// The status of a mutation step that found every crate done at its key:
/// its unit keeps from starting again (`RestartPreventExitStatus=5`) until
/// the checkout it follows moves (docs/ci.md, "Mutation").
pub const DONE: u8 = 5;

/// How long the fuzz targets' build may take.
const BUILD: Duration = Duration::from_secs(3600);

/// The clock's bound on the contract stage's guard of removed components
/// over the checkout ([`stale`]).
const GUARD: Duration = Duration::from_mins(10);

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

/// What `cargo xtask continuous` is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// The results directory imported into the checkout.
    Import(PathBuf),
    /// The mutation job's next step, its results in the directory, the
    /// share of the plan where one is named: `i` of `n`.
    Mutate {
        /// The results directory.
        results: PathBuf,
        /// The share.
        machine: Option<(usize, usize)>,
    },
    /// The mutation job yielded to the claims in the directory.
    Yield(PathBuf),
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
}

/// A command line `continuous` does not take.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// Words of no command.
    #[error(
        "continuous takes `import <results>`, `mutate <results> [<i>/<n>]`, `yield <claims>` or `record <results> <target> <revision> completed|failed`, not: {0}"
    )]
    Words(String),
    /// A target that is no target's name.
    #[error("{0:?} names no fuzz target")]
    Target(String),
    /// A revision that is no commit's name.
    #[error("{0:?} is no revision of seven to forty hexadecimal digits")]
    Revision(String),
}

/// `arguments` read as a command of `continuous`.
///
/// # Errors
///
/// What is wrong with them.
pub fn read_command(arguments: &[String]) -> Result<Command, Misused> {
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["import", results] => Ok(Command::Import(PathBuf::from(results))),
        ["yield", claims] => Ok(Command::Yield(PathBuf::from(claims))),
        ["mutate", results] => Ok(Command::Mutate {
            results: PathBuf::from(results),
            machine: None,
        }),
        ["mutate", results, share] => share
            .split_once('/')
            .and_then(|(index, count)| Some((index.parse().ok()?, count.parse().ok()?)))
            .filter(|(index, count): &(usize, usize)| index < count)
            .map(|machine| Command::Mutate {
                results: PathBuf::from(results),
                machine: Some(machine),
            })
            .ok_or_else(|| Misused::Words(words.join(" "))),
        ["record", results, target, revision, ended] => {
            let ended = match *ended {
                "completed" => Ended::Completed,
                "failed" => Ended::Failed,
                _ => return Err(Misused::Words(words.join(" "))),
            };
            if !is_name(target) {
                return Err(Misused::Target((*target).to_owned()));
            }
            if !is_revision(revision) {
                return Err(Misused::Revision((*revision).to_owned()));
            }
            Ok(Command::Record {
                results: PathBuf::from(results),
                target: (*target).to_owned(),
                revision: (*revision).to_owned(),
                ended,
            })
        }
        _ => Err(Misused::Words(words.join(" "))),
    }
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
    /// The import could not be made.
    #[error("the import could not be made")]
    Import(#[from] import::Error),
    /// The mutation job's step could not be made.
    #[error("the mutation job's step could not be made")]
    Mutate(#[from] mutate::Failure),
    /// The mutation job could not yield, or go on.
    #[error("the mutation job could not yield to the gates' claims")]
    Yield(#[from] claims::Failure),
}

/// `cargo xtask continuous`: what the process exits with.
pub fn main(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    let command = match read_command(arguments) {
        Ok(command) => command,
        Err(misused) => {
            output.error(&atomos_error::said(&misused));
            return ExitCode::from(crate::task::USAGE);
        }
    };
    let ran = match command {
        Command::Import(results) => std::env::current_dir()
            .map_err(Failure::Here)
            .and_then(|here| crate::repository::root(&here).map_err(Failure::Checkout))
            .and_then(|root| {
                let cargo = std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
                imported(&root, &results, &cargo, &output)
            }),
        Command::Mutate { results, machine } => std::env::current_dir()
            .map_err(Failure::Here)
            .and_then(|here| crate::repository::root(&here).map_err(Failure::Checkout))
            .and_then(|root| {
                // A signal -- its unit stopped -- is noted, not obeyed: the
                // copies' scope, a unit beside the job's, is stopped and
                // their directory taken away before the step ends.
                let _ = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON);
                let cores = std::thread::available_parallelism().map_or(1, usize::from);
                let checkout = mutate::Checkout {
                    root: &root,
                    environment: &[],
                };
                Ok(mutate::step(&checkout, &results, machine, cores)?)
            })
            .map(|stepped| match stepped {
                mutate::Stepped::Ran(said) => {
                    output.note(&said);
                    ExitCode::SUCCESS
                }
                mutate::Stepped::Done(said) => {
                    output.note(&said);
                    ExitCode::from(DONE)
                }
            }),
        Command::Yield(directory) => claims::yielded(&directory, &[])
            .map(|said| {
                output.note(&said);
                ExitCode::SUCCESS
            })
            .map_err(Failure::from),
        Command::Record {
            results,
            target,
            revision,
            ended,
        } => recorded(
            &results,
            &Campaign {
                ended_at: Timestamp::now(),
                revision,
                target,
                ended,
            },
        )
        .map(|()| ExitCode::SUCCESS),
    };
    ran.unwrap_or_else(|failure| {
        output.error(&atomos_error::said(&failure));
        ExitCode::FAILURE
    })
}

/// `campaign` appended to the record of the results directory `results`,
/// in one write, as `O_APPEND` keeps it whole beside another's.
///
/// # Errors
///
/// What the file system answered.
pub fn recorded(results: &Path, campaign: &Campaign) -> Result<(), Failure> {
    let path = results.join("fuzzing.tsv");
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .and_then(|mut file| file.write_all(campaign.line().as_bytes()))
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

/// Of the seeds `added` -- written into the checkout at `root` -- those
/// the contract stage's guard of removed components names
/// (`ci/stale-components.py`, CONTRIBUTING §5c), as it reads the checkout
/// with them: taken out again, each said. A corpus is no history, so a
/// seed names no component atomos removed; the guard is asked as the stage
/// asks it, until its port to Rust gives the import its reading as a
/// function.
///
/// # Errors
///
/// The guard could not run or failed, or a seed could not be taken out.
fn stale(root: &Path, added: &[(String, Vec<u8>)]) -> Result<Vec<String>, import::Error> {
    if added.is_empty() {
        return Ok(Vec::new());
    }
    let guard = Program::new("python3")
        .arg("-I")
        .arg(root.join("ci/stale-components.py"))
        .arg(root)
        .current_dir(root);
    let said = guard.output(GUARD)?;
    if !said.exit.success() {
        return Err(import::Error::Failed {
            said: guard.said(),
            why: programs::last_line(&said.output),
        });
    }
    let wanted: BTreeSet<&str> = added.iter().map(|(path, _)| path.as_str()).collect();
    let mut named = BTreeMap::new();
    let text = String::from_utf8_lossy(&said.output);
    for line in text.lines() {
        let mut fields = line.split('\t');
        if let (Some("NAMED"), Some(place), Some(what)) =
            (fields.next(), fields.next(), fields.next())
            && let Some((path, _)) = place.rsplit_once(':')
            && wanted.contains(path)
        {
            named.entry(path).or_insert(what);
        }
    }
    let mut refused = Vec::new();
    for (path, what) in named {
        let file = root.join(path);
        std::fs::remove_file(&file).map_err(|source| import::Error::File { path: file, source })?;
        refused.push(format!(
            "{path}: names {what}, which atomos removed (CONTRIBUTING 5c), and is taken out again"
        ));
    }
    Ok(refused)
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
    let refused = stale(root, &plan.added)?;
    for line in plan.said.iter().chain(&refused) {
        output.note(line);
    }
    for find in &plan.found {
        output.error(find);
    }
    output.note(&format!(
        "imported: {} survivor row(s), {} open crash(es), {} file(s) added to the corpora",
        plan.survivors.len(),
        plan.crashes.len(),
        plan.added.len() - refused.len()
    ));
    Ok(if plan.found.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(FOUND)
    })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_output::Output;
    use atomos_testkit::timeout::Timeout;
    use jiff::Timestamp;

    use super::{
        Command, FOUND, Failure, Misused, imported, is_input_name, is_name, is_revision,
        read_command, recorded, revision,
    };
    use crate::continuous::campaigns::{self, Campaign, Ended};
    use crate::process::Program;

    /// A list of the host's tools every machine has: `/dev/null`.
    const TOOLS: &str =
        "# kind\tname\tversion\tstages\twhy\ndevice\t/dev/null\t-\tall\tthe tests' one need\n";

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

    /// The contract stage's guard of removed components and its tables:
    /// each its path in a checkout, and where the repository the tests are
    /// built from holds it.
    const GUARD_FILES: [(&str, &str); 3] = [
        (
            "ci/stale-components.py",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/stale-components.py"),
        ),
        (
            "ci/stale-components.tsv",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/stale-components.tsv"),
        ),
        (
            "ci/stale-components-allowed.tsv",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../ci/stale-components-allowed.tsv"
            ),
        ),
    ];

    /// The file the guard's breaker is put back into, as the guard names it
    /// (`BREAKER`), written with the line the breaker follows and no more:
    /// its path in a checkout.
    fn breaker(root: &Path) -> PathBuf {
        let guard = std::fs::read_to_string(GUARD_FILES[0].1).expect("the guard");
        let line = guard
            .lines()
            .find(|line| line.starts_with("BREAKER = (\""))
            .expect("its breaker");
        let quoted: Vec<&str> = line.split('"').collect();
        let file = root.join(quoted[1]);
        std::fs::create_dir_all(file.parent().expect("a parent")).expect("made");
        std::fs::write(&file, format!("{}}}\n", quoted[3].replace("\\n", "\n"))).expect("written");
        file
    }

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

    fn words(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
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

    /// Partition of the command lines: each command, and each way out of
    /// its form.
    #[test]
    fn the_command_line_is_read_or_refused_with_why() {
        assert_eq!(
            read_command(&words("import /srv/results")),
            Ok(Command::Import(PathBuf::from("/srv/results")))
        );
        assert_eq!(
            read_command(&words("record /r read_tar 73472ece failed")),
            Ok(Command::Record {
                results: PathBuf::from("/r"),
                target: "read_tar".to_owned(),
                revision: "73472ece".to_owned(),
                ended: Ended::Failed,
            })
        );
        assert!(matches!(
            read_command(&words("record /r read_tar 73472ece completed")),
            Ok(Command::Record {
                ended: Ended::Completed,
                ..
            })
        ));
        assert_eq!(
            read_command(&words("record /r read_tar 73472ece stopped")),
            Err(Misused::Words(
                "record /r read_tar 73472ece stopped".to_owned()
            ))
        );
        assert_eq!(
            read_command(&words("record /r ../x 73472ece failed")),
            Err(Misused::Target("../x".to_owned()))
        );
        assert_eq!(
            read_command(&words("record /r read_tar HEAD failed")),
            Err(Misused::Revision("HEAD".to_owned()))
        );
        assert_eq!(
            read_command(&words("import")),
            Err(Misused::Words("import".to_owned()))
        );
    }

    /// Specification of the record: each campaign appended as its own
    /// line, read back as it was written; a record that cannot be written
    /// says where.
    #[test]
    fn a_campaign_is_appended_to_the_record_as_a_line_of_its_own() {
        let directory = tempfile::tempdir().expect("a directory");
        let campaign = |target: &str, ended: Ended| Campaign {
            ended_at: "2026-12-22T09:00:00Z".parse().expect("a time"),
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
        let output = Output::new(false);
        put(
            &root,
            "ci/tools.tsv",
            &TOOLS.replace("/dev/null", "/dev/atomos-no-such-device"),
        );
        put(&root, "fuzz/targets/edit.rs", "");
        put(&root, "fuzz/corpus/edit/a", "seed");
        std::fs::copy(MEASURE, root.join("ci/fuzz-seeds.py")).expect("copied");
        for (guard, from) in GUARD_FILES {
            let to = root.join(guard);
            std::fs::create_dir_all(to.parent().expect("a parent")).expect("made");
            std::fs::copy(from, to).expect("copied");
        }
        let breaker = breaker(&root);
        put(&results, "crashes/edit/c1", "crash one");
        put(&results, "corpus/edit/s1", "new seed");
        // A seed naming a component atomos removed: the first term of the
        // guard's own table, read, as no source may name one itself.
        let table = std::fs::read_to_string(root.join(GUARD_FILES[1].0)).expect("the table");
        let removed = table
            .lines()
            .find(|line| !line.starts_with('#'))
            .and_then(|line| line.split('\t').nth(1))
            .and_then(|terms| terms.split('|').next())
            .expect("a term");
        put(&results, "corpus/edit/s2", &format!("a {removed} seed"));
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
        // A seed that names a component atomos removed is taken out again
        // (CONTRIBUTING §5c), as the contract stage's guard reads it.
        assert!(
            !root
                .join("fuzz/corpus/edit")
                .join(format!("{day}-2"))
                .exists()
        );
        let second = imported(&root, &results, cargo.as_os_str(), &output).expect("imported");
        assert_eq!(status(second), status(ExitCode::SUCCESS));
        // A guard that cannot read what it needs fails the import, said.
        std::fs::remove_file(&breaker).expect("removed");
        let failure = imported(&root, &results, cargo.as_os_str(), &output).expect_err("no guard");
        assert!(
            said(&failure).contains("stale-components.py"),
            "{}",
            said(&failure)
        );
    }
}
