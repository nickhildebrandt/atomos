// SPDX-License-Identifier: Apache-2.0

//! The findings one run of `atomos validate`, `atomos build` or `atomos
//! test` said: every finding it said, every finding it stopped at and every
//! refusal at a line of a file it read, each where it is raised and how it
//! is answered ([decision 0154](../../../docs/decisions/0154-one-taxonomy-of-findings.md)).
//!
//! One collection, kept on every run and read by all that says them again:
//! whether a finding of a line of the project's file was said already by
//! another machine of the run, and is said once (Q-617); the one block that
//! acknowledges every finding of the project's file its machines stopped at;
//! and the report of them, written as SARIF where one is asked for
//! ([`crate::sarif`]). It is shared between the threads that judge a run's
//! machines, each finding kept under its lock.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use anyhow::Error;
use atomos_catalogue::{Entry, Severity};
use atomos_config::error::Location;
use atomos_config::project::FromTheProject;
use atomos_config::warnings::{Said, Stop, Stopped, Warning};

/// The files the findings of one machine are raised in: its own, and its
/// project's for a value it takes from the project.
#[derive(Debug, Clone, Default)]
pub(crate) struct Files {
    /// The machine's own file.
    pub(crate) machine: PathBuf,
    /// Its project's file, where it is a machine of one.
    pub(crate) project: Option<PathBuf>,
    /// The values it takes from its project, by their places there
    /// ([`atomos_config::warnings::raised_in_the_project`]).
    pub(crate) from_the_project: Vec<FromTheProject>,
}

impl Files {
    /// The files of the machine at `place`, whose configuration is
    /// `config`.
    pub(crate) fn of(
        place: &crate::reading::Place,
        config: &atomos_config::schema::Config,
    ) -> Self {
        Self {
            machine: place.file().to_path_buf(),
            project: place.project().map(Path::to_path_buf),
            from_the_project: config.from_the_project.clone(),
        }
    }

    /// The project's file alone, `file`: what the findings of the project's
    /// own lines are raised in.
    pub(crate) fn project(file: &Path) -> Self {
        Self {
            machine: file.to_path_buf(),
            project: Some(file.to_path_buf()),
            from_the_project: Vec::new(),
        }
    }

    /// The file `warning` is raised in.
    fn of_warning(&self, warning: &Warning) -> &Path {
        match &self.project {
            Some(project)
                if atomos_config::warnings::raised_in_the_project(
                    &self.from_the_project,
                    warning,
                ) =>
            {
                project
            }
            _ => &self.machine,
        }
    }
}

/// One finding a command said, where it is raised and how it is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Found {
    /// Its entry.
    pub(crate) entry: &'static Entry,
    /// What it says.
    pub(crate) text: String,
    /// The file it is raised in.
    pub(crate) file: PathBuf,
    /// Its line and column there, where it has them.
    pub(crate) at: Option<Location>,
    /// The field that raised it, where it is one.
    pub(crate) field: Option<String>,
    /// Its subject, where its entry has subjects.
    pub(crate) subject: Option<String>,
    /// The digest of the facts it is raised for, where it has them
    /// ([`Warning::digest`]): with its identifier and subject, what an
    /// acknowledgement answers.
    pub(crate) digest: Option<String>,
    /// What the risk analysis weighed it as, where it did.
    pub(crate) severity: Option<Severity>,
    /// The configuration's reason, where an acknowledgement answers it.
    pub(crate) because: Option<String>,
    /// Whether an acknowledgement can answer it: a held finding not said
    /// alone.
    pub(crate) answerable: bool,
    /// Whether the command stopped at it: said as an error, whatever its
    /// entry's kind (`finding-not-acknowledged`).
    pub(crate) stops: bool,
    /// The finding of the catalogue the command stopped at, as its stop
    /// said it, where it is one: what the block that acknowledges its
    /// file's findings is written of.
    pub(crate) stop: Option<Stop>,
    /// The other places it is about, each with what it contributes.
    pub(crate) related: Vec<(PathBuf, Option<Location>, Option<String>)>,
}

impl Found {
    /// `warning`, raised in `file`.
    fn of(warning: &Warning, file: &Path) -> Self {
        Self {
            entry: warning.entry,
            text: warning.text.clone(),
            file: file.to_path_buf(),
            at: warning.at.as_ref().map(|(_, location)| *location),
            field: warning.at.as_ref().map(|(field, _)| field.clone()),
            subject: warning.subject.clone(),
            digest: warning.digest(),
            severity: warning.severity,
            because: None,
            answerable: warning.holds(),
            stops: false,
            stop: None,
            related: Vec::new(),
        }
    }

    /// `said`, said of the machine whose files are `files`: answered with
    /// its reason, where it is, and said with why its acknowledgement
    /// answers it no more, where one lapsed.
    fn said(files: &Files, said: &Said) -> Self {
        Self {
            because: said.because.clone(),
            text: lapsed(&said.warning.text, said.lapsed.as_ref()),
            ..Self::of(&said.warning, files.of_warning(&said.warning))
        }
    }

    /// Its level: an error where the command stopped at it, else the word
    /// its entry is labelled with.
    pub(crate) fn level(&self) -> atomos_security_documents::sarif::Level {
        if self.stops {
            atomos_security_documents::sarif::Level::Error
        } else {
            crate::sarif::level(self.entry.kind)
        }
    }

    /// The order results are written in: the most severe first, then by
    /// file and line -- and then by everything else of it, so that two
    /// findings in the same place are one only where they are the same.
    pub(crate) fn order(&self) -> impl Ord + '_ {
        (
            (
                std::cmp::Reverse(self.level()),
                std::cmp::Reverse(self.severity),
                &self.file,
                self.at,
                self.entry.id,
                &self.subject,
            ),
            (
                &self.text,
                &self.field,
                &self.because,
                self.answerable,
                &self.related,
            ),
        )
    }
}

/// The findings one run of a command said, kept for all that says them
/// again: the run's machines, the project's block to copy, its report.
#[derive(Debug, Default)]
pub(crate) struct Findings {
    /// Each, as it was said.
    kept: Mutex<Vec<Found>>,
    /// The project's file of the machines the command read, once it read
    /// them: where a stop raised at a line of the project's is.
    pub(crate) project: Mutex<Option<PathBuf>>,
    /// How many machines the command read, once it read them.
    pub(crate) read: Mutex<Option<usize>>,
    /// How many of them it judged: built.
    judged: AtomicUsize,
    /// Whether it said every finding it will: once it judged its machines
    /// and its project.
    said_all: AtomicBool,
    /// What it refused of the project at no line and by no entry of the
    /// catalogue: each need of a module no machine meets.
    pub(crate) unplaced: Mutex<Vec<String>>,
}

/// What a build of a machine that ran through said, `said` of the machine
/// whose files are `files`, kept where its command keeps a run's findings
/// -- every command that finds does -- and the machine judged.
pub(crate) fn built(findings: Option<&Findings>, files: &Files, said: &[Said]) {
    if let Some(findings) = findings {
        findings.said(files, said);
        findings.judged();
    }
}

impl Findings {
    /// What was kept, to add to.
    pub(crate) fn kept(&self) -> MutexGuard<'_, Vec<Found>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The machines the command read, `places`: of a project, whose file
    /// is then where a stop raised at a line of the project's is.
    pub(crate) fn located(&self, places: &[crate::reading::Place]) {
        let project = places.iter().find_map(|place| place.project());
        *self.project.lock().unwrap_or_else(PoisonError::into_inner) =
            project.map(Path::to_path_buf);
        *self.read.lock().unwrap_or_else(PoisonError::into_inner) = Some(places.len());
    }

    /// One more of the machines it read judged -- built, every finding of
    /// it said.
    pub(crate) fn judged(&self) {
        // Ordering: Relaxed -- a count, read by `whole` only once `run`
        // returned and every thread that judged was joined: the join orders it.
        self.judged.fetch_add(1, Ordering::Relaxed);
    }

    /// Every finding the command will say said: of its machines, and of
    /// its project.
    pub(crate) fn said_all(&self) {
        // Ordering: Relaxed -- read by `whole` only once `run` returned and
        // every thread that said a finding was joined: the join orders it.
        self.said_all.store(true, Ordering::Relaxed);
    }

    /// Whether what the command found is whole, whatever failed after:
    /// it said all, or judged every machine it read.
    pub(crate) fn whole(&self) -> bool {
        // Ordering: Relaxed -- read once `run` returned, its threads joined:
        // the join orders every write before it.
        self.said_all.load(Ordering::Relaxed)
            || self
                .read
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                // Ordering: Relaxed -- read once `run` returned, its threads
                // joined: the join orders every count before it.
                .is_some_and(|read| self.judged.load(Ordering::Relaxed) >= read)
    }

    /// The findings `said`, said of the machine whose files are `files`.
    pub(crate) fn said(&self, files: &Files, said: &[Said]) {
        self.kept()
            .extend(said.iter().map(|one| Found::said(files, one)));
    }

    /// Keeps `said`, said of the machine whose files are `files`, where it
    /// is to be said: a finding raised at a line of the project's file,
    /// which every machine of the project raises alike, is said once in a
    /// run -- by its identifier, its subject, its facts' digest and the
    /// reason it is answered with, if any (Q-617, the review's finding 1):
    /// sixty machines of a large project say its one owner once, not sixty
    /// times. One machine's answer is no other's: another's reason, or
    /// another's stop, is said all the same. Whether it is to be said.
    pub(crate) fn said_once(&self, files: &Files, said: &Said) -> bool {
        let found = Found::said(files, said);
        let mut kept = self.kept();
        let again = files.project.as_deref() == Some(found.file.as_path())
            && kept.iter().any(|before| {
                !before.stops
                    && (
                        &before.file,
                        before.entry.id,
                        &before.subject,
                        &before.digest,
                        &before.because,
                    ) == (
                        &found.file,
                        found.entry.id,
                        &found.subject,
                        &found.digest,
                        &found.because,
                    )
            });
        if !again {
            kept.push(found);
        }
        !again
    }

    /// The findings of the project's file the command stopped at, of every
    /// machine it judged, each once -- by its identifier, its subject and
    /// its facts' digest -- in the order they were kept: none before it read
    /// the machines of a project.
    pub(crate) fn stopped_in_the_project(&self) -> Vec<Stop> {
        let Some(project) = self
            .project
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        else {
            return Vec::new();
        };
        let mut stops: Vec<Stop> = Vec::new();
        for stop in self
            .kept()
            .iter()
            .filter(|found| found.file == project)
            .filter_map(|found| found.stop.as_ref())
        {
            if !stops.iter().any(|kept| kept.named() == stop.named()) {
                stops.push(stop.clone());
            }
        }
        stops
    }

    /// `warning`, said of the machine whose files are `files`, answered by
    /// nothing: information, which nothing answers.
    pub(crate) fn told(&self, files: &Files, warning: &Warning) {
        self.kept()
            .push(Found::of(warning, files.of_warning(warning)));
    }

    /// Each refusal of `waiting` at its place, waiting for the build
    /// (R139-7): information of the catalogue, as it is said
    /// ([`crate::reading::said_waiting`]) -- no refusal.
    pub(crate) fn waited(&self, waiting: &[crate::reading::Waiting]) {
        self.kept().extend(waiting.iter().filter_map(|one| {
            let (file, at) = one.place.as_ref()?;
            Some(Found {
                entry: &atomos_config::warnings::WAITS_FOR_THE_BUILD,
                text: one.said(),
                file: PathBuf::from(file),
                at: Some(*at),
                field: None,
                subject: None,
                digest: None,
                severity: None,
                because: None,
                answerable: false,
                stops: false,
                stop: None,
                related: Vec::new(),
            })
        }));
    }

    /// The findings `stopped` a command stopped at, each file's: in the
    /// project's file where they are acknowledged there, else in the file
    /// they name.
    pub(crate) fn stopped(&self, stopped: &[Stopped]) {
        let project = self
            .project
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        self.kept().extend(stopped.iter().flat_map(|one| {
            let file = match (&project, one.in_the_project) {
                (Some(project), true) => project.clone(),
                _ => PathBuf::from(&one.path),
            };
            one.stops.iter().map(move |stop| Found {
                text: lapsed(&stop.warning.text, stop.lapsed.as_ref()),
                stops: true,
                stop: Some(stop.clone()),
                ..Found::of(&stop.warning, &file)
            })
        }));
    }

    /// What `error` refused at the lines of the files it read: each
    /// finding it stopped at -- the configuration's, or the build's of its
    /// tree -- and each refusal of a configuration at its place; each need
    /// of a module no machine of the project meets, a refusal of the
    /// project at no line; and whether it is such a refusal. Nothing of an
    /// error of anything else, which is at no line.
    pub(crate) fn refused(&self, error: &Error) -> bool {
        if let Some(unmet) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<atomos_modulekit::registry::Unmet>())
        {
            self.unplaced
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(unmet.0.iter().map(ToString::to_string));
            return true;
        }
        let refused = error.chain().find_map(|cause| {
            cause
                .downcast_ref::<atomos_config::error::Error>()
                .or_else(
                    || match cause.downcast_ref::<atomos_engine::build::Error>() {
                        Some(
                            atomos_engine::build::Error::Held(held)
                            | atomos_engine::build::Error::Accounts(held),
                        ) => Some(&**held),
                        _ => None,
                    },
                )
        });
        if let Some(refused) = refused {
            self.refusal(refused);
        }
        refused.is_some()
    }

    /// What `refused`, a refusal of a configuration, holds.
    fn refusal(&self, refused: &atomos_config::error::Error) {
        match refused {
            atomos_config::error::Error::Unacknowledged(unacknowledged) => {
                self.stopped(&unacknowledged.files);
            }
            atomos_config::error::Error::Refusals(refusals) => {
                for one in refusals {
                    self.refusal(one);
                }
            }
            atomos_config::error::Error::Unwritten(unwritten) => {
                // A choice not written has no place of its own: it is
                // shown at the line it goes after, the words saying where.
                let placed: Vec<Found> = unwritten
                    .missing
                    .iter()
                    .map(|missing| {
                        let said = missing.diagnostic();
                        Found {
                            entry: said.entry,
                            text: format!(
                                "{} ({})",
                                said.message,
                                said.at.as_deref().unwrap_or(&missing.path)
                            ),
                            file: PathBuf::from(&missing.path),
                            at: Some(Location {
                                line: missing.after.max(1),
                                column: 1,
                            }),
                            field: Some(missing.field.clone()),
                            subject: None,
                            digest: None,
                            severity: None,
                            because: None,
                            answerable: false,
                            stops: true,
                            stop: None,
                            related: Vec::new(),
                        }
                    })
                    .collect();
                self.kept().extend(placed);
            }
            other => {
                // Every other refusal names its place.
                let placed: Vec<Found> = other
                    .diagnostics()
                    .into_iter()
                    .filter_map(|diagnostic| {
                        let primary = diagnostic.primary?;
                        Some(Found {
                            entry: diagnostic.entry,
                            text: diagnostic.message,
                            file: PathBuf::from(primary.path),
                            at: primary.location,
                            field: None,
                            subject: None,
                            digest: None,
                            severity: None,
                            because: None,
                            answerable: false,
                            stops: true,
                            stop: None,
                            related: diagnostic
                                .related
                                .into_iter()
                                .map(|place| {
                                    (PathBuf::from(place.path), place.location, place.note)
                                })
                                .collect(),
                        })
                    })
                    .collect();
                self.kept().extend(placed);
            }
        }
    }
}

/// `text`, and why the acknowledgement that names it answers it no more,
/// where one lapsed.
fn lapsed(text: &str, lapse: Option<&atomos_config::warnings::Lapsed>) -> String {
    match lapse {
        Some(lapse) => format!("{text}\n\nIts acknowledgement answers it no more: {lapse}."),
        None => text.to_owned(),
    }
}
