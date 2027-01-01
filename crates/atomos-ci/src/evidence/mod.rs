// SPDX-License-Identifier: Apache-2.0

//! A run's evidence, as every verdict over runs reads it (decision 0424
//! point 1): what every run of the driver opens its events with
//! ([`Opening`]) -- the tree it gates by the name Git gives it, its tier,
//! whether it is the tier's whole run, its part where it runs one, its
//! revision, the machine it was planned for, its jobs, the jobs its tier's
//! whole run plans there, what narrows it -- its stage's arguments and
//! the inputs it was handed -- and the commit its checks judge the change
//! against -- closes them with ([`Closing`]) its tree read
//! again once every job has ended, and ends them with the status the run
//! exited with ([`exited_line`]), which its times, a second run of a slow
//! stage and the cases its property tests kept weigh in beside its jobs.
//! Between the opening and the closing stand each job's start and end, an
//! end with what it skipped and which of its failed tests it classified,
//! and, in a part's run, its record of the images its tests built
//! ([`ImageRecord`]), which lies beside the events in the run's directory
//! ([`atomos_concordance::RUN_DIRECTORY`], decision 0318).
//!
//! A run's events are read here once ([`read`]), and judged by what every
//! verdict asks of a run ([`each_judged`]): that it opened, closed on the tree
//! it opened on, exited 0, 2 or 4, and ended every job it planned, passed
//! -- or skipped, or failed by classified failures alone, each said. The verdict over a
//! stage's parts adds its division ([`crate::partition`]); the verdict a
//! landing moves develop by adds the tier's plan ([`crate::landing`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_concordance::{Entered, RUN_DIRECTORY};

use crate::machine::Machine;

/// The event a run's events open with.
pub const OPENED: &str = "opened";

/// The event a run's events close with, once every job has ended.
pub const CLOSED: &str = "closed";

/// The event a part's run names its record of the images its tests built
/// with, once every job has ended, before its closing.
pub const CARRIED: &str = "carried";

/// The event a run's events end with: the status it exited with.
pub const EXITED: &str = "exited";

/// The file of a run's events.
pub const EVENTS: &str = "events.jsonl";

/// What every run opens its events with: `{"event":"opened", ...}`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Opening {
    /// The name Git gives the tree the run gates (`ATOMOS_CI_TREE`): every
    /// file it tracks or would track, as the working directory held it as
    /// the run started ([`crate::repository::tree_name`]); `-` where it
    /// could not be said ([`crate::history::UNSAID`]).
    pub tree: String,
    /// The tier it runs as: the one named, or the commit tier.
    pub tier: String,
    /// Whether it is the tier's whole run, named by no stage.
    pub whole: bool,
    /// Its part's number, where it runs a part of the effect stage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part: Option<usize>,
    /// How many parts there are, where it runs one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of: Option<usize>,
    /// The revision it builds, as `ci/revision.py` states it (decision
    /// 0068): a commit, `-dirty` after it where the tree is not it; none in
    /// the commit hook's run, which builds nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    /// The machine it was planned for: its cores and memory, which the
    /// tier's plan is made for, and its key.
    pub machine: Machine,
    /// Whether a skip fails it (`--strict`).
    pub strict: bool,
    /// Its jobs, by their names.
    pub jobs: Vec<String>,
    /// The jobs its tier's whole run plans on its machine, by their names,
    /// as its own driver plans them ([`crate::plan::plan`]): what a verdict
    /// over runs of its tree holds their jobs to.
    pub planned: Vec<String>,
    /// The arguments its stage was handed (`test commit --commits
    /// <range>`): a check told what to look at.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<String>,
    /// The inputs its jobs were handed ([`crate::inputs::INPUTS`]), each
    /// with its value.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inputs: BTreeMap<String, String>,
    /// The commit its checks judged the change against
    /// ([`crate::base::resolved`]), as Git names it in full; none where it
    /// names no commit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
}

impl Opening {
    /// What a run of `plan` opens with, on the tree Git names `tree`,
    /// building `revision`.
    #[must_use]
    pub fn of(plan: &crate::plan::Plan, tree: &str, revision: Option<String>) -> Self {
        let tier = crate::plan::plan(
            &crate::plan::Asked {
                tier: Some(plan.tier),
                ..crate::plan::Asked::default()
            },
            &plan.machine,
            crate::inputs::Inputs::default(),
        );
        Self {
            tree: tree.to_owned(),
            tier: plan.tier.word().to_owned(),
            whole: plan.whole,
            part: plan.part.map(crate::partition::Part::index),
            of: plan.part.map(crate::partition::Part::count),
            revision,
            machine: plan.machine.clone(),
            strict: plan.strict,
            jobs: plan.jobs.iter().map(crate::plan::Job::id).collect(),
            planned: tier.jobs.iter().map(crate::plan::Job::id).collect(),
            arguments: plan
                .jobs
                .iter()
                .flat_map(|job| job.work.handed())
                .cloned()
                .collect(),
            inputs: plan
                .inputs
                .taken
                .iter()
                .map(|(input, value)| (input.name.to_owned(), value.clone()))
                .collect(),
            base: None,
        }
    }

    /// The opening with the commit its checks judge the change against,
    /// `base`, where it names one.
    #[must_use]
    pub fn based(self, base: Option<String>) -> Self {
        Self { base, ..self }
    }

    /// The opening as a line of the events: `{"event":"opened", ...}`.
    ///
    /// # Errors
    ///
    /// What `atomos-json` answered, which an opening of names and numbers
    /// never makes.
    pub fn line(&self) -> Result<String, atomos_json::Error> {
        /// The opening as a line of the events.
        #[derive(serde::Serialize)]
        struct Opened<'a> {
            event: &'static str,
            #[serde(flatten)]
            opening: &'a Opening,
        }
        atomos_json::to_string(&Opened {
            event: OPENED,
            opening: self,
        })
    }

    /// Its part, `<index>/<count>`, where it runs one.
    #[must_use]
    pub fn parted(&self) -> Option<(usize, usize)> {
        self.part.zip(self.of)
    }
}

/// What every run closes its events with once every job has ended:
/// `{"event":"closed","tree":...}`, its tree read again, or why it could
/// not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Closing {
    /// The name Git gives the tree the working directory held at the end.
    Tree(String),
    /// Why it could not be read.
    Unread(String),
}

impl Closing {
    /// The closing as a line of the events.
    ///
    /// # Errors
    ///
    /// What `atomos-json` answered, which a closing of a name never makes.
    pub fn line(&self) -> Result<String, atomos_json::Error> {
        /// The closing line.
        #[derive(serde::Serialize)]
        struct Closed<'a> {
            event: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            tree: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            why: Option<&'a str>,
        }
        atomos_json::to_string(&match self {
            Self::Tree(tree) => Closed {
                event: CLOSED,
                tree: Some(tree),
                why: None,
            },
            Self::Unread(why) => Closed {
                event: CLOSED,
                tree: None,
                why: Some(why),
            },
        })
    }
}

/// What a part's run names, once every job has ended, of the images its
/// tests entered into its directory ([`RUN_DIRECTORY`]):
/// `{"event":"carried","images":[...]}`, each by the name of its file
/// ([`atomos_concordance::every_image_entered`]), none where they built
/// none -- or why the directory could not be read. The verdict over the
/// parts reads the images it names beside the events and holds every
/// part's to one concordance (decision 0318): a part whose events name no
/// record is no pass, nor one whose record lacks an image they name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageRecord {
    /// Each image entered, by the name of its file.
    Named(Vec<String>),
    /// Why the run's directory of them could not be read.
    Unread(String),
}

impl ImageRecord {
    /// The record of the images entered into the run's directory
    /// `directory`, as it reads as the run ends.
    #[must_use]
    pub fn of(directory: &Path) -> Self {
        match atomos_concordance::every_image_entered(&directory.join(RUN_DIRECTORY)) {
            Ok(images) => Self::Named(images.into_iter().map(|image| image.name).collect()),
            Err(error) => Self::Unread(atomos_error::said(&error)),
        }
    }

    /// The record as a line of the events.
    ///
    /// # Errors
    ///
    /// What `atomos-json` answered, which a record of names never makes.
    pub fn line(&self) -> Result<String, atomos_json::Error> {
        /// The record's line.
        #[derive(serde::Serialize)]
        struct Carried<'a> {
            event: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            images: Option<&'a [String]>,
            #[serde(skip_serializing_if = "Option::is_none")]
            why: Option<&'a str>,
        }
        atomos_json::to_string(&match self {
            Self::Named(images) => Carried {
                event: CARRIED,
                images: Some(images),
                why: None,
            },
            Self::Unread(why) => Carried {
                event: CARRIED,
                images: None,
                why: Some(why),
            },
        })
    }
}

/// The line a run's events end with: `{"event":"exited","status":...}`,
/// the status the run exited with.
///
/// # Errors
///
/// What `atomos-json` answered, which a line of a word and a number never
/// makes.
pub fn exited_line(status: u8) -> Result<String, atomos_json::Error> {
    /// The line.
    #[derive(serde::Serialize)]
    struct Exited {
        event: &'static str,
        status: u8,
    }
    atomos_json::to_string(&Exited {
        event: EXITED,
        status,
    })
}

/// The line [`exited_line`] written at the end of the events of the run
/// whose directory is `directory`.
///
/// # Errors
///
/// The events that could not be opened or written to, or the line that
/// could not be made ([`exited_line`]).
pub fn exited(directory: &Path, status: u8) -> Result<(), std::io::Error> {
    let line = exited_line(status).map_err(std::io::Error::other)?;
    appended(
        &directory.join(EVENTS),
        Absent::Refused,
        &format!("{line}\n"),
    )
}

/// What [`appended`] does where no file is at its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Absent {
    /// The record begins with this text: a history, a job's times.
    Made,
    /// The record is gone, and what is added to it has nowhere to stand:
    /// a run's events, which its opening made.
    Refused,
}

/// `text` added at the end of the file at `path`: the CI's one way to add
/// to a record of its own -- a run's events, a history of runs, a job's
/// times -- a line or lines at a time on the build host, read whole by the
/// CI alone, no state of a machine and in no image. A program's state is
/// appended in rule 52's append form, `atomos-append`'s, never here.
///
/// # Errors
///
/// What the file system said where the file could not be opened, or made
/// where `absent` is [`Absent::Made`], or `text` not written whole.
#[expect(
    clippy::disallowed_methods,
    reason = "the CI's own record, appended a line at a time on the build host: no state of a machine, in no image (§5d rule 52)"
)]
pub fn appended(path: &Path, absent: Absent, text: &str) -> Result<(), std::io::Error> {
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .create(absent == Absent::Made)
        .append(true)
        .open(path)?
        .write_all(text.as_bytes())
}

/// A line of a run's events, as a verdict reads it: every field it may
/// have, none required.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
struct Line {
    event: String,
    job: Option<String>,
    outcome: Option<String>,
    why: Option<String>,
    skips: Option<Vec<String>>,
    classified: Option<Vec<String>>,
    part: Option<usize>,
    of: Option<usize>,
    tree: Option<String>,
    target: Option<String>,
    parts: Option<Vec<Vec<String>>>,
    ran: Option<Vec<String>>,
    status: Option<u8>,
    images: Option<Vec<String>>,
}

/// The evidence of one run: where it was read, its events, and the images
/// its tests entered beside them.
#[derive(Debug, Clone)]
pub struct Evidence {
    /// Where it was read, as the verdict names it.
    pub place: String,
    /// The text of its `events.jsonl`.
    pub events: String,
    /// Every image its tests entered into the run's directory, beside its
    /// events in [`RUN_DIRECTORY`], by the name of its file
    /// ([`atomos_concordance::every_image_entered`]), none where there is
    /// no such directory -- or why they do not read.
    pub entered: Result<Vec<Entered>, String>,
}

/// How a job of a run ended, as its events say it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    /// Its outcome's word ([`crate::run::Outcome::word`]).
    pub outcome: String,
    /// How it failed, where it did.
    pub why: Option<String>,
    /// What it skipped, each said.
    pub skips: Vec<String>,
    /// Its failed tests classified, each said with its classification.
    pub classified: Vec<String>,
}

/// A target's division as a run's events hold it: its parts, and the part
/// and count its line names, where it names them.
pub type Held = (Vec<Vec<String>>, Option<(usize, usize)>);

/// What one run's events say, read.
#[derive(Debug, Clone)]
pub struct Read {
    /// Where it was read.
    pub place: String,
    /// What it opened with.
    pub opening: Option<Opening>,
    /// Each target's division, where it ran a part.
    pub divisions: BTreeMap<String, Held>,
    /// The tests the run ran of each target it divided, to their end.
    pub ran: BTreeMap<String, Vec<String>>,
    /// How each job ended.
    pub ended: BTreeMap<String, Ended>,
    /// The jobs it started.
    pub started: BTreeSet<String>,
    /// Its tree read again at its end; none where its events never closed.
    pub closed: Option<Closing>,
    /// The status it exited with; none where its events never said it.
    pub exited: Option<u8>,
    /// Its record of the images its tests built, as its events name it;
    /// none where they name none.
    pub carried: Option<ImageRecord>,
    /// The images found beside its events ([`Evidence::entered`]).
    pub entered: Result<Vec<Entered>, String>,
}

impl Read {
    /// The record of the images the `number`-th line of the events names,
    /// counted from one: its `images`, or `why` they could not be read --
    /// neither or both, or a record named twice, is a red.
    fn carry(
        &mut self,
        images: Option<Vec<String>>,
        why: Option<String>,
        number: usize,
        reds: &mut Vec<String>,
    ) {
        let place = &self.place;
        let named = match (images, why) {
            (Some(images), None) => ImageRecord::Named(images),
            (None, Some(why)) => ImageRecord::Unread(why),
            _ => {
                reds.push(format!(
                    "{place}: line {number} names no record of its images"
                ));
                return;
            }
        };
        if self.carried.replace(named).is_some() {
            reds.push(format!("{place}: its events name its images' record twice"));
        }
    }
}

/// The run's events `evidence` read: what it opened with, its divisions,
/// its jobs started and how each ended, and how it closed; what is out of
/// form pushed onto `reds`, each named with its line.
#[must_use]
pub fn read(evidence: &Evidence, reds: &mut Vec<String>) -> Read {
    let mut read = Read {
        place: evidence.place.clone(),
        opening: None,
        divisions: BTreeMap::new(),
        ran: BTreeMap::new(),
        ended: BTreeMap::new(),
        started: BTreeSet::new(),
        closed: None,
        exited: None,
        carried: None,
        entered: evidence.entered.clone(),
    };
    let place = &evidence.place;
    for (number, text) in evidence.events.lines().enumerate() {
        let number = number + 1;
        let Ok(line) = atomos_json::from_str::<Line>(text) else {
            reds.push(format!("{place}: line {number} of its events is no event"));
            continue;
        };
        match line.event.as_str() {
            OPENED => match (atomos_json::from_str::<Opening>(text), &read.opening) {
                (Ok(opening), None) => read.opening = Some(opening),
                (Ok(_), Some(_)) => reds.push(format!("{place}: its events open twice")),
                (Err(_), _) => reds.push(format!(
                    "{place}: line {number} opens the run without all it is"
                )),
            },
            "divided" => match (line.target, line.parts) {
                (Some(target), Some(parts)) => {
                    let named = line.part.zip(line.of);
                    if read
                        .divisions
                        .insert(target.clone(), (parts, named))
                        .is_some()
                    {
                        reds.push(format!("{place}: {target} is divided twice"));
                    }
                }
                _ => reds.push(format!("{place}: line {number} divides no target")),
            },
            "ran" => match (line.target, line.ran) {
                (Some(target), Some(tests)) => {
                    if read.ran.insert(target.clone(), tests).is_some() {
                        reds.push(format!(
                            "{place}: the tests it ran of {target} are said twice"
                        ));
                    }
                }
                _ => reds.push(format!(
                    "{place}: line {number} says the tests of no target"
                )),
            },
            CLOSED => {
                if read.closed.is_some() {
                    reds.push(format!("{place}: its events close twice"));
                }
                read.closed = Some(match (line.tree, line.why) {
                    (_, Some(why)) => Closing::Unread(why),
                    (Some(tree), None) => Closing::Tree(tree),
                    (None, None) => Closing::Unread("its closing names no tree".to_owned()),
                });
            }
            CARRIED => read.carry(line.images, line.why, number, reds),
            EXITED => match (line.status, read.exited) {
                (Some(status), None) => read.exited = Some(status),
                (Some(_), Some(_)) => reds.push(format!("{place}: its events say its exit twice")),
                (None, _) => reds.push(format!("{place}: line {number} says no status")),
            },
            "started" => match line.job {
                Some(job) => {
                    read.started.insert(job);
                }
                None => reds.push(format!("{place}: line {number} starts no job")),
            },
            "ended" => match (line.job, line.outcome) {
                (Some(job), Some(outcome)) => {
                    let ended = Ended {
                        outcome,
                        why: line.why,
                        skips: line.skips.unwrap_or_default(),
                        classified: line.classified.unwrap_or_default(),
                    };
                    if read.ended.insert(job.clone(), ended).is_some() {
                        reds.push(format!("{place}: {job} ends twice"));
                    }
                }
                _ => reds.push(format!("{place}: line {number} ends no job")),
            },
            _ => {}
        }
    }
    read
}

/// The verdict over a set of runs: what fails it, what its runs skipped,
/// which failures their runs classified, and what it holds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Verdict {
    /// What fails it.
    pub reds: Vec<String>,
    /// What a run's jobs skipped.
    pub skips: Vec<String>,
    /// The failures a run classified (decision 0259 §9, decision 0424
    /// point 4), each named with its run, its job and its class.
    pub classified: Vec<String>,
    /// What it holds: a line a run.
    pub said: Vec<String>,
}

impl Verdict {
    /// Its status, as the driver's run says the same: 1 anything failed,
    /// [`crate::task::INCOMPLETE`] every job passed but something did not
    /// run, [`crate::task::CLASSIFIED`] every failure classified, 0 every
    /// job passed.
    #[must_use]
    pub fn status(&self) -> u8 {
        if !self.reds.is_empty() {
            1
        } else if !self.skips.is_empty() {
            crate::task::INCOMPLETE
        } else if !self.classified.is_empty() {
            crate::task::CLASSIFIED
        } else {
            0
        }
    }
}

/// The last line of a said verdict, by its status.
#[derive(Debug, Clone, Copy)]
pub struct Ends {
    /// Every job passed.
    pub passed: &'static str,
    /// Every failure classified.
    pub classified: &'static str,
    /// Something did not run.
    pub incomplete: &'static str,
    /// Anything failed.
    pub failed: &'static str,
}

/// The verdict said: a line a run, each skip, each classified failure and
/// each red, and the line of `ends` its status gives.
#[must_use]
pub fn said(verdict: &Verdict, ends: &Ends) -> String {
    let mut said = String::new();
    for line in &verdict.said {
        let _ = writeln!(said, "{line}");
    }
    for skip in &verdict.skips {
        let _ = writeln!(said, "skip: {skip}");
    }
    for failure in &verdict.classified {
        let _ = writeln!(said, "classified: {failure}");
    }
    for red in &verdict.reds {
        let _ = writeln!(said, "red: {red}");
    }
    let end = match verdict.status() {
        0 => ends.passed,
        crate::task::CLASSIFIED => ends.classified,
        crate::task::INCOMPLETE => ends.incomplete,
        _ => ends.failed,
    };
    let _ = writeln!(said, "{end}");
    said
}

/// What every verdict asks of each run of `read` that opened: that it
/// closed on the tree it opened on and exited 0, 2 or 4, and ended every
/// job it planned, passed or skipped or failed by classified failures
/// alone. A run that never opened is a red. The runs that opened, with
/// their openings.
pub fn each_judged<'a>(read: &'a [Read], verdict: &mut Verdict) -> Vec<(&'a Read, &'a Opening)> {
    let mut opened = Vec::new();
    for run in read {
        match &run.opening {
            Some(opening) => {
                closing_judged(run, opening, verdict);
                jobs_judged(run, opening, verdict);
                opened.push((run, opening));
            }
            None => verdict.reds.push(format!(
                "{}: its events never open: no run of the driver's, or one cut short before its \
                 first job",
                run.place
            )),
        }
    }
    opened
}

/// A run's tree as read at its end held to the one it opened with, and the
/// status it exited with. A run that never closed, or never said its
/// status, was cut short; one whose tree changed beneath it ran a tree it
/// may not have built whole; one that exited other than 0, 2 or 4 failed
/// as a whole, whatever its jobs say -- by its times, a second run of a
/// slow stage, a case its property tests kept that could not be read, a
/// skip where it was strict, or a signal.
fn closing_judged(run: &Read, opening: &Opening, verdict: &mut Verdict) {
    let place = &run.place;
    match run.exited {
        None => verdict.reds.push(format!(
            "{place}: its events end without the status the run exited with: the run was cut \
             short"
        )),
        Some(0 | crate::task::CLASSIFIED | crate::task::INCOMPLETE) => {}
        Some(status) => verdict.reds.push(format!(
            "{place}: the run exited {status}: it failed as a whole, as its summary says"
        )),
    }
    match &run.closed {
        None => verdict.reds.push(format!(
            "{place}: its events end without its tree read again at its end: the run was cut short"
        )),
        Some(Closing::Unread(why)) => verdict.reds.push(format!(
            "{place}: its tree could not be read again at its end: {why}"
        )),
        Some(Closing::Tree(tree)) => {
            if *tree != opening.tree {
                verdict.reds.push(format!(
                    "{place}: its tree was {} at its start and {tree} at its end: it ran a tree \
                     that changed beneath it",
                    opening.tree
                ));
            }
        }
    }
}

/// Every job `run` planned judged by how it ended: passed, or skipped --
/// each skip said -- or failed by tests its run classified alone, each
/// named; anything else, a job never started or never ended among it, a
/// red.
fn jobs_judged(run: &Read, opening: &Opening, verdict: &mut Verdict) {
    let place = &run.place;
    if opening.jobs.is_empty() {
        verdict.reds.push(format!("{place}: it planned no job"));
    }
    for job in &opening.jobs {
        let Some(ended) = run.ended.get(job) else {
            verdict.reds.push(if run.started.contains(job) {
                format!("{place}: {job} started and never ended: the run was cut short")
            } else {
                format!("{place}: {job} never started")
            });
            continue;
        };
        match ended.outcome.as_str() {
            "passed" => {}
            "skipped" | "quarantined" => {
                if ended.outcome == "quarantined" && ended.classified.is_empty() {
                    verdict.reds.push(format!(
                        "{place}: {job} failed by classified tests, and names none: a failure \
                         classified unnamed is no classified failure"
                    ));
                }
                if ended.outcome == "skipped" && ended.skips.is_empty() {
                    verdict.skips.push(format!("{place}: {job} skipped"));
                }
                for skip in &ended.skips {
                    verdict
                        .skips
                        .push(format!("{place}: {job} skipped: {skip}"));
                }
                for test in &ended.classified {
                    verdict.classified.push(format!("{place}: {job}: {test}"));
                }
            }
            outcome => verdict.reds.push(format!(
                "{place}: {job} {outcome}{}",
                ended
                    .why
                    .as_ref()
                    .map_or_else(String::new, |why| format!(": {why}"))
            )),
        }
    }
}

atomos_error::error! {
    /// Why no run's events were found where the verdict was pointed.
    #[derive(Debug)]
    pub enum Unfound {
        /// A directory or file that could not be read.
        #[error("{}", path.display())]
        Unread {
            /// It.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A directory that holds no run's events, nor a run that does.
        #[error("{}: no run's events are there", .0.display())]
        Eventless(PathBuf),
        /// A directory of several runs, none named.
        #[error(
            "{}: holds {} runs' events; name the run: {}",
            place.display(),
            runs.len(),
            runs.iter().map(|run| run.display().to_string()).collect::<Vec<_>>().join(", ")
        )]
        Several {
            /// The directory.
            place: PathBuf,
            /// Its runs.
            runs: Vec<PathBuf>,
        },
    }
}

/// The events of the run at `place`, and the images its tests entered
/// beside them ([`RUN_DIRECTORY`]): a run's directory, `events.jsonl` in
/// it; or a directory of runs holding exactly one, as `vm-gate.sh` brings
/// a gate's evidence home.
///
/// # Errors
///
/// A place that cannot be read, no events there, or several runs' with
/// none named.
pub fn at(place: &Path) -> Result<Evidence, Unfound> {
    let unread = |path: &Path| {
        let path = path.to_owned();
        move |source| Unfound::Unread { path, source }
    };
    let direct = place.join(EVENTS);
    let events = if direct.is_file() {
        direct
    } else {
        let mut found: Vec<PathBuf> = std::fs::read_dir(place)
            .map_err(unread(place))?
            .filter_map(Result::ok)
            .map(|entry| entry.path().join(EVENTS))
            .filter(|events| events.is_file())
            .collect();
        found.sort();
        match found.as_slice() {
            [one] => one.clone(),
            [] => return Err(Unfound::Eventless(place.to_owned())),
            several => {
                return Err(Unfound::Several {
                    place: place.to_owned(),
                    runs: several
                        .iter()
                        .filter_map(|events| events.parent())
                        .map(Path::to_owned)
                        .collect(),
                });
            }
        }
    };
    let text = std::fs::read_to_string(&events).map_err(unread(&events))?;
    let run = events.parent().unwrap_or(place);
    Ok(Evidence {
        place: run.display().to_string(),
        events: text,
        entered: atomos_concordance::every_image_entered(&run.join(RUN_DIRECTORY))
            .map_err(|unread| atomos_error::said(&unread)),
    })
}

/// The evidence of every run `places` names, and why each it could not
/// read could not be read, said.
#[must_use]
pub fn gathered(places: &[String]) -> (Vec<Evidence>, Vec<String>) {
    let mut unread = Vec::new();
    let mut evidence = Vec::new();
    for place in places {
        match at(Path::new(place)) {
            Ok(found) => evidence.push(found),
            Err(why) => unread.push(atomos_error::said(&why)),
        }
    }
    (evidence, unread)
}

#[cfg(test)]
mod tests;
