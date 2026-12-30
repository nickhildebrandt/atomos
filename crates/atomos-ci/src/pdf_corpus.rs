// SPDX-License-Identifier: Apache-2.0

//! The PDF engine's corpus laid before the tests that read it, as a job of
//! the driver's own with a deadline and a time of its own (decision 0254
//! section 8, REQ-PDF-247; roadmap M0.608; the coordinator's ruling of
//! 2026-12-29 on review corpuslaid 2).
//!
//! The corpus gates -- the parse-level gate (`atomos-pdf-syntax`'s
//! `tests/corpus.rs`) and the interpretation gate (`atomos-pdf-interpret`'s)
//! -- read the files the lab pins offline, from a store the stage lays
//! before them (`atomos_pdf_lab::gate`); the release tier's are 7,177
//! files, 3.2 GB, laid cold in 355 to 452 s on a build VM (measurement
//! 0515), while the bound the bytes give a lay at the slowest line the
//! fetch scheduler waits out is near seven hours -- longer than
//! the stage the network suite runs in may take. So the lay is a job of its
//! own, as the acceptance tests' recipes are (`__recipes warm`), a hidden
//! command of the driver's that the stage's script asks ([`PDF_CORPUS`]):
//!
//! - **`__corpus list`** says the workspace's crates whose tests read
//!   the corpus: those whose tests take `atomos-pdf-lab`, which pins it, as
//!   Cargo says their manifests -- never a list -- one a line. Where Cargo
//!   cannot be asked, it fails, saying why, and so does the stage.
//! - **`__corpus lay HISTORY KEPT [TIER]`** lays the tier's files
//!   into `pdf-corpus` in the target directory as Cargo states it, by
//!   `cargo xtask setup corpus`, within [`BOUNDS`]: the lay is told its
//!   share, so that where the line is slower than the job's deadline allows
//!   it says where it stood, and the next run goes on where it stopped,
//!   before the job is ended at the whole. What the lay says goes to the
//!   job's standard error as it is said, each minute of a slow one among
//!   it; the store's place is answered on the standard output, which the
//!   gate is named in `ATOMOS_PDF_CORPUS`. Its time is written down in its
//!   history under `pdf-corpus` and shown, never judged: a run that fetches
//!   the corpus and one that finds it laid take two times by construction.
//!
//! The tests job of the affected and the mechanism stages asks both itself
//! ([`readers_among`], [`laid`]): the corpus laid once, before the first
//! step of a reader's tests over the network, and only where one runs
//! ([`crate::test_steps::corpus::handed`]).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_arguments::{Argument, Arity, Command, Invocation, Kind, Operand};
use atomos_output::Output;

use crate::deps::metadata;
use crate::model::Tier;
use crate::process::Program;
use crate::task::grammar::TASK_EXITS;
use crate::task::{Misread, operand, operands};

/// The name the job's runs are kept under in its history.
pub const NAME: &str = "pdf-corpus";

/// The store's place in the target directory, where `cargo xtask setup
/// corpus` lays it by default too.
pub const STORE: &str = "pdf-corpus";

/// The crate that pins the corpus: a crate whose tests take it reads it.
pub const LAB: &str = "atomos-pdf-lab";

/// How long each step of the job may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// `cargo xtask` building the task before the lay starts: the lab and
    /// the manual's builder, from nothing on a loaded build VM.
    pub building: Duration,
    /// The lay itself, which it is told: eight times the slower of the
    /// release tier's cold lays on a build VM (452 s, measurement 0515).
    pub laying: Duration,
    /// What the lay may take past its share to say where it stood and end,
    /// before the job ends it.
    pub ending: Duration,
}

impl Bounds {
    /// The job's deadline: every step's together.
    #[must_use]
    pub fn within(&self) -> Duration {
        self.building
            .saturating_add(self.laying)
            .saturating_add(self.ending)
    }
}

/// The job's bounds: an hour and three quarters together, below the two
/// hours the stages that run the network suite are given at the least
/// (`crate::deadline::bounds_of`).
pub const BOUNDS: Bounds = Bounds {
    building: Duration::from_mins(30),
    laying: Duration::from_hours(1),
    ending: Duration::from_mins(5),
};

/// `__corpus list`: the crates whose tests read the corpus.
pub static READERS: Command = Command {
    exits: TASK_EXITS,
    ..Command::named(
        "list",
        "Name the workspace's crates whose tests read the PDF corpus",
    )
};

/// `__corpus lay`: the tier's files laid before the tests that read
/// them.
pub static LAY: Command = Command {
    operands: &[
        Operand::new(
            Argument::new("HISTORY", Kind::Path),
            Arity::One,
            "the history the job's time is kept in",
        ),
        Operand::new(
            Argument::new("KEPT", Kind::Text).read_as::<String>(),
            Arity::One,
            "the tier the time is kept under",
        ),
        Operand::new(
            Argument::choice::<Tier>("TIER"),
            Arity::Optional,
            "the tier whose files are laid: none lays the sample",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "lay",
        "Lay the PDF corpus's files of a tier within the job's deadline",
    )
};

/// `__corpus`: what the stage's script asks before the corpus gates.
pub static PDF_CORPUS: Command = Command {
    shown: false,
    commands: &[&READERS, &LAY],
    ..Command::named(
        "__corpus",
        "Name the PDF corpus's readers, and lay it before them",
    )
};

/// What the job is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// The crates whose tests read the corpus.
    Readers,
    /// The corpus laid.
    Lay {
        /// The history its time is written down in.
        history: PathBuf,
        /// The tier the time is kept under.
        kept: String,
        /// The tier whose files are laid: none lays the sample.
        tier: Option<Tier>,
    },
}

/// What the command line `invocation` asks of the job.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub fn asked(invocation: &Invocation) -> Result<Asked, Misread> {
    if std::ptr::eq(invocation.command(), &raw const READERS) {
        return Ok(Asked::Readers);
    }
    Ok(Asked::Lay {
        history: operand(invocation, 0)?,
        kept: operand(invocation, 1)?,
        tier: operands(invocation, 2)?.into_iter().next(),
    })
}

/// `cargo xtask __corpus list|lay`, as `invocation` asks, Cargo
/// being `cargo`: what the process exits with.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    Ok(main(&asked(invocation)?, &Program::cargo(), output))
}

/// What the job could not do.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The working directory could not be read.
    #[error("the working directory could not be read")]
    Here(#[source] std::io::Error),
    /// The repository the job runs in could not be found.
    #[error("the repository could not be found")]
    Unplaced(#[source] crate::repository::Error),
    /// Cargo could not say the workspace's crates.
    #[error("the crates whose tests read the PDF corpus could not be said")]
    Unlisted(#[source] metadata::Error),
    /// The lay could not be run, or ran past its deadline.
    #[error("{program} could not be run within its deadline")]
    Unrun {
        /// The command, as a person would type it.
        program: String,
        /// Why.
        #[source]
        source: crate::process::Error,
    },
    /// The lay failed, and said why.
    #[error("{program} ended with {status}; it said why above")]
    Unlaid {
        /// The command, as a person would type it.
        program: String,
        /// What it ended with.
        status: i32,
    },
    /// The run's time could not be written down.
    #[error("the time of the lay could not be written down")]
    Unkept(#[source] crate::history::Error),
}

/// What `asked` asks of the repository the job runs in done, Cargo being
/// `cargo`: what the process exits with.
pub fn main(asked: &Asked, cargo: &Program, output: &Output) -> ExitCode {
    let done = std::env::current_dir()
        .map_err(Error::Here)
        .and_then(|here| crate::repository::root(&here).map_err(Error::Unplaced))
        .and_then(|root| done(asked, (&root, cargo), output));
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// What `asked` asks of the repository at `root`, done by `cargo`.
fn done(asked: &Asked, (root, cargo): (&Path, &Program), output: &Output) -> Result<(), Error> {
    match asked {
        Asked::Readers => {
            for reader in readers(root, cargo)? {
                output.answer(&format!("{reader}\n"));
            }
            Ok(())
        }
        Asked::Lay {
            history,
            kept,
            tier,
        } => {
            let into = laid(
                &Setting {
                    root,
                    cargo,
                    history,
                    kept,
                    tier: *tier,
                },
                BOUNDS,
            )?;
            output.answer(&format!("{}\n", into.display()));
            Ok(())
        }
    }
}

/// The workspace's crates at `root` whose tests take [`LAB`], as `cargo`
/// says their manifests, in Cargo's order.
///
/// # Errors
///
/// [`Error::Unlisted`]: Cargo could not be asked, refused, or answered out
/// of its form.
pub fn readers(root: &Path, cargo: &Program) -> Result<Vec<String>, Error> {
    let members = metadata::members(root, "the workspace", cargo).map_err(Error::Unlisted)?;
    Ok(readers_among(&members))
}

/// The crates of `members` whose tests take [`LAB`], in Cargo's order: the
/// one answer of [`readers`] and of the tests job, which reads the
/// workspace's crates once ([`crate::test_steps`]).
#[must_use]
pub fn readers_among(members: &metadata::Members) -> Vec<String> {
    members
        .members()
        .filter(|package| {
            package
                .dependencies
                .iter()
                .any(|declared| declared.name == LAB && declared.kind.as_deref() == Some("dev"))
        })
        .map(|package| package.name.clone())
        .collect()
}

/// Where and how a lay runs.
#[derive(Debug, Clone, Copy)]
pub struct Setting<'a> {
    /// The repository.
    pub root: &'a Path,
    /// Cargo.
    pub cargo: &'a Program,
    /// The history its time is written down in.
    pub history: &'a Path,
    /// The tier the time is kept under.
    pub kept: &'a str,
    /// The tier whose files are laid: none lays the sample.
    pub tier: Option<Tier>,
}

/// The files of `setting`'s tier laid into [`STORE`] in the target
/// directory as Cargo states it, within `bounds`, what the lay says on the
/// job's own standard error as it says it, which the lay inherits: where
/// the store is.
///
/// # Errors
///
/// The target directory could not be said; the lay could not be run, ran
/// past the job's deadline or failed -- having said why -- or its time
/// could not be written down.
pub fn laid(setting: &Setting<'_>, bounds: Bounds) -> Result<PathBuf, Error> {
    let target = metadata::members(setting.root, "the workspace", setting.cargo)
        .map_err(Error::Unlisted)?
        .target_directory;
    let into = Path::new(&target).join(STORE);
    let lay = setting
        .cargo
        .clone()
        .args(["xtask", "setup", "corpus", "--into"])
        .arg(&into)
        .arg("--within")
        .arg(bounds.laying.as_secs().to_string())
        .args(
            setting
                .tier
                .into_iter()
                .flat_map(|tier| ["--tier", tier.word()]),
        )
        .env("CARGO_TARGET_DIR", &target)
        .current_dir(setting.root);
    let unrun = |source| Error::Unrun {
        program: lay.said(),
        source,
    };
    let started = Instant::now();
    let exit = lay
        .start_saying_to_the_caller()
        .and_then(|mut running| running.finished(bounds.within(), None))
        .map_err(unrun)?;
    if !exit.success() {
        return Err(Error::Unlaid {
            program: lay.said(),
            status: exit.status(),
        });
    }
    let seconds = started.elapsed().as_secs_f64();
    crate::recipes::kept(setting.history, NAME, setting.kept, seconds).map_err(Error::Unkept)?;
    Ok(into)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;
    use std::path::PathBuf;
    use std::time::Duration;

    use atomos_arguments::{Environment, Refusal};
    use atomos_output::Output;

    use super::{
        Asked, BOUNDS, Bounds, Error, NAME, STORE, Setting, asked, done, laid, main, readers,
    };
    use crate::model::Tier;
    use crate::process::Program;

    /// `line`'s words, the program's name left out, read by the driver's
    /// tree: what the reader refuses, or what the job is asked.
    fn read(line: &str) -> Result<Asked, Refusal> {
        let words: Vec<OsString> = line.split(' ').map(OsString::from).collect();
        match atomos_arguments::read(
            &crate::task::grammar::PROGRAM,
            &words,
            &Environment::default(),
        ) {
            Ok(atomos_arguments::Asked::Run(invocation)) => Ok(asked(&invocation).expect(line)),
            Ok(other) => panic!("{line}: {other:?}"),
            Err(error) => {
                assert_eq!(error.status, crate::task::USAGE, "{line}");
                Err(error.refusal)
            }
        }
    }

    /// A Cargo of the test's own in `directory`: asked `metadata`, it
    /// answers a workspace of three members whose target directory is
    /// `directory`'s `target` -- `reads`, whose tests take the lab, `links`,
    /// which links it, and `plain` -- or fails where `directory` holds
    /// `refuse`; asked anything else, it writes its arguments and the
    /// target directory it was handed to `asked`, says `noted` on its
    /// standard error, and sleeps where `directory` holds `sleep`, then
    /// exits with what `directory`'s `exit` holds.
    fn cargo(directory: &Path) -> Program {
        let target = directory.join("target");
        let metadata = format!(
            r#"{{"packages": [
                {{"id": "plain 1", "name": "plain", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/plain/Cargo.toml"}},
                {{"id": "reads 1", "name": "reads", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/reads/Cargo.toml",
                 "dependencies": [{{"name": "atomos-pdf-lab", "req": "*", "kind": "dev"}}]}},
                {{"id": "links 1", "name": "links", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/links/Cargo.toml",
                 "dependencies": [{{"name": "atomos-pdf-lab", "req": "*", "kind": null}}]}}
            ],
            "workspace_members": ["reads 1", "links 1", "plain 1"],
            "workspace_root": "/r",
            "target_directory": "{}"}}"#,
            target.display()
        );
        let here = directory.display();
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = metadata ]; then\n\
             \x20   [ -e {here}/refuse ] && {{ echo 'error: refused' >&2; exit 101; }}\n\
             \x20   cat <<'EOF'\n{metadata}\nEOF\n\
             \x20   exit 0\n\
             fi\n\
             printf '%s\\n' \"$@\" \"CARGO_TARGET_DIR=$CARGO_TARGET_DIR\" > {here}/asked\n\
             echo noted >&2\n\
             [ -e {here}/sleep ] && exec sleep 600\n\
             exit \"$(cat {here}/exit)\"\n"
        );
        let path = directory.join("cargo");
        atomos_testkit::executable::write(&path, script, 0o755);
        std::fs::write(directory.join("exit"), "0").expect("written");
        Program::new(path)
    }

    /// Verifies: REQ-PDF-247. Technique: partition -- a crate whose tests
    /// take the lab, one that links it, one that does not, and a Cargo that
    /// refuses. Oracle: the job's definition -- the readers are the members
    /// whose tests take the lab, in Cargo's order, and a Cargo that cannot
    /// say them fails the job, never an empty list.
    #[test]
    fn the_readers_are_the_crates_whose_tests_take_the_lab() {
        let directory = tempfile::tempdir().expect("a directory");
        let cargo = cargo(directory.path());
        assert_eq!(readers(directory.path(), &cargo).expect("said"), ["reads"]);
        let (output, kept) = Output::kept(false);
        assert!(done(&Asked::Readers, (directory.path(), &cargo), &output).is_ok());
        assert_eq!(kept.answered(), "reads\n");
        // Through the task, in the repository the tests run in.
        let (output, kept) = Output::kept(false);
        assert_eq!(
            main(&Asked::Readers, &cargo, &output),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(kept.answered(), "reads\n");
        std::fs::write(directory.path().join("refuse"), "").expect("written");
        let refused = readers(directory.path(), &cargo);
        assert!(matches!(refused, Err(Error::Unlisted(_))), "{refused:?}");
        // Through the task: it fails, saying why.
        let (output, kept) = Output::kept(false);
        assert_eq!(
            main(&Asked::Readers, &cargo, &output),
            std::process::ExitCode::FAILURE
        );
        assert!(
            kept.status()
                .contains("the crates whose tests read the PDF corpus could not be said"),
            "{}",
            kept.status()
        );
    }

    /// Verifies: REQ-PDF-247. Technique: scenario. Oracle: the job's
    /// definition -- the lay is run in the target directory Cargo states,
    /// told the tier and its share of the deadline, the store's place
    /// answered and the time written down under the job's name; a lay that
    /// fails fails the job, nothing written down.
    #[test]
    fn a_lay_is_told_its_tier_and_share_and_its_time_is_written_down() {
        let directory = tempfile::tempdir().expect("a directory");
        let cargo = cargo(directory.path());
        let history = directory.path().join("history.tsv");
        let target = directory.path().join("target");
        let (output, kept) = Output::kept(false);
        let task = Asked::Lay {
            history: history.clone(),
            kept: "release".to_owned(),
            tier: Some(Tier::Release),
        };
        done(&task, (directory.path(), &cargo), &output).expect("laid");
        assert_eq!(
            kept.answered(),
            format!("{}\n", target.join(STORE).display())
        );
        let lay = std::fs::read_to_string(directory.path().join("asked")).expect("asked");
        assert_eq!(
            lay,
            format!(
                "xtask\nsetup\ncorpus\n--into\n{}\n--within\n{}\n--tier\nrelease\nCARGO_TARGET_DIR={}\n",
                target.join(STORE).display(),
                BOUNDS.laying.as_secs(),
                target.display()
            )
        );
        let written = std::fs::read_to_string(&history).expect("written down");
        let row: Vec<&str> = written.lines().last().expect("a row").split('\t').collect();
        assert_eq!(
            (row[1], row[4], row[5]),
            ("release", "ok", NAME),
            "{written}"
        );
        // No tier: the sample, as a run by hand lays it.
        let setting = Setting {
            root: directory.path(),
            cargo: &cargo,
            history: &history,
            kept: "feature",
            tier: None,
        };
        laid(&setting, BOUNDS).expect("laid");
        let lay = std::fs::read_to_string(directory.path().join("asked")).expect("asked");
        assert!(!lay.contains("--tier"), "{lay}");
        // A lay that fails, having said why: the job fails, its time unkept.
        std::fs::write(directory.path().join("exit"), "3").expect("written");
        let rows = std::fs::read_to_string(&history)
            .expect("written down")
            .lines()
            .count();
        let failed = laid(&setting, BOUNDS);
        assert!(
            matches!(&failed, Err(Error::Unlaid { status: 3, .. })),
            "{failed:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&history)
                .expect("written down")
                .lines()
                .count(),
            rows
        );
    }

    /// Verifies: REQ-PDF-247. Technique: fault injection. Oracle: the job's
    /// definition -- a lay that outlives the job's deadline is ended and
    /// named; the job's deadline is every step's together.
    #[test]
    fn a_lay_past_the_job_s_deadline_is_ended_and_named() {
        let directory = tempfile::tempdir().expect("a directory");
        let cargo = cargo(directory.path());
        std::fs::write(directory.path().join("sleep"), "").expect("written");
        let history = directory.path().join("history.tsv");
        let setting = Setting {
            root: directory.path(),
            cargo: &cargo,
            history: &history,
            kept: "release",
            tier: Some(Tier::Release),
        };
        let none = Bounds {
            building: Duration::ZERO,
            laying: Duration::ZERO,
            ending: Duration::ZERO,
        };
        let overran = laid(&setting, none);
        assert!(
            matches!(
                &overran,
                Err(Error::Unrun {
                    source: crate::process::Error::Overran { .. },
                    ..
                })
            ),
            "{overran:?}"
        );
        assert!(!history.exists());
        assert_eq!(
            BOUNDS.within(),
            BOUNDS.building + BOUNDS.laying + BOUNDS.ending
        );
    }

    /// Verifies: REQ-PDF-247, CLI-006. Technique: partition -- each
    /// command, its operands each given, missing and one too many, a tier
    /// of no tier's word, a verb of none, and the former spelling. Oracle:
    /// the job's definition as its tree declares it -- a refusal at the
    /// usage status, 3.
    #[test]
    fn the_command_line_is_read_or_refused() {
        assert_eq!(read("__corpus list"), Ok(Asked::Readers));
        assert_eq!(
            read("__corpus lay h release release"),
            Ok(Asked::Lay {
                history: PathBuf::from("h"),
                kept: "release".to_owned(),
                tier: Some(Tier::Release),
            })
        );
        assert_eq!(
            read("__corpus lay h none"),
            Ok(Asked::Lay {
                history: PathBuf::from("h"),
                kept: "none".to_owned(),
                tier: None,
            })
        );
        assert_eq!(read("__corpus"), Err(Refusal::MissingCommand));
        assert_eq!(read("__corpus lay h"), Err(Refusal::MissingOperand("KEPT")));
        assert_eq!(
            read("__corpus lay h k release x"),
            Err(Refusal::ExtraOperand("x".into()))
        );
        assert_eq!(
            read("__corpus list x"),
            Err(Refusal::ExtraOperand("x".into()))
        );
        assert!(matches!(
            read("__corpus lay h k sample"),
            Err(Refusal::InvalidArgument { of, .. }) if of == "TIER"
        ));
        for line in ["__corpus more", "pdf-corpus readers"] {
            assert!(
                matches!(read(line), Err(Refusal::UnknownCommand { .. })),
                "{line}"
            );
        }
    }
}
