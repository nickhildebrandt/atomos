// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Each format's target, and the judgement of a run's readings against it
//! (roadmap M22.685; the study imagelibrary's targets, section 5.13): an
//! atomos engine's cost held to the cheapest reference engine's on the same
//! pictures, as a ratio no larger than a bound -- the speed of a decode at
//! least the fastest known engine's -- or a colour engine's output held to
//! the reference's within a bound in code values; or the gap named, with
//! its cause, the block that closes it and the ceiling it may not pass.
//!
//! `targets.tsv` holds a row a target: `target` (its name), `engine` (the
//! atomos engine held; `-` where atomos has none yet), `task` (a task's
//! word, or a word ending in `*` for every task it begins:
//! `transform-8-*`), `pictures` (`*` for every picture, or words apart by
//! commas, one of which a picture's path has as one of its parts between
//! `/`, `-`, `.` and `_`: `lossless`, `tif,tiff`), `output` (the output
//! compared, the same on both sides, so that a decoder's planes are never
//! weighed against another's finished pixels), `references` (the reference engines, apart by commas; `-`
//! only beside no atomos engine, where no reference is pinned yet either),
//! `reference_task` (the task of the references' readings compared: `=`
//! for the same task, or a task's word, so that an encoder's setting is
//! weighed against the reference's setting that makes files of its size),
//! `measure` ([`Measure`]), `bound` (the largest figure that meets it: a
//! ratio, or a deviation in code values), `ceiling` (`-`, or beside a gap
//! of a measured target the largest figure the gap covers: the figure
//! measured when the gap was named, so that a regression past it is no
//! longer the gap), `block` (the brief that owns it) and `gap` (`-`, or why
//! the bound is not met yet, written `<cause> -- <block>`: its cause and
//! the block that closes it). A target's engine is held to be atomos's and
//! its references reference engines ([`read`]).
//!
//! A target is judged ([`judge`]) on the pictures both sides measured with
//! one thread: on each, the atomos engine's figure over the least of the
//! references'; over all, their geometric mean ([`crate::measures`]). A
//! target of the deviation measure is judged on the run's deviations: the
//! largest of the atomos engine's against its references, in code values.
//! It holds ([`Verdict::holds`]) where the figure is within the bound and
//! no gap is named, where it is past the bound but within the ceiling of
//! the gap named, or where nothing is measured yet and the gap says why; a
//! target past its bound with no gap named or past its gap's ceiling, one
//! met while a gap is still named, one measured nowhere with nothing said,
//! and one whose engine the run measured with no reference beside it fail.
//!
//! The targets are judged on a run's tables, not by a codec's own test:
//! the figures are a loaded machine's, which only shares of paired runs on
//! one processor make comparable (CONTRIBUTING section 5d rule 45).

use std::collections::BTreeMap;

use atomos_pdf_lab::words::is_name;
use atomos_tsv::{Form, Misfit};

use crate::deviation::Deviated;
use crate::engines::{Engines, Kind};
use crate::measures::{Summary, figure, geometric_mean, ratio};
use crate::readings::{Output, Reading, Readings, Task};

/// The targets table as the crate carries it.
pub const TARGETS: &str = include_str!("../data/targets.tsv");

/// What a target holds to its bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Measure {
    /// `cpu`: the median processor time of a run.
    Processor,
    /// `peak`: the memory the first decode in a fresh process grew it by.
    Peak,
    /// `deviation`: how far a colour transform's output lies from the
    /// reference's, the largest difference of a sample in code values.
    Deviation,
}

impl Measure {
    /// The word a row writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Processor => "cpu",
            Self::Peak => "peak",
            Self::Deviation => "deviation",
        }
    }

    /// The measure `word` names.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        [Self::Processor, Self::Peak, Self::Deviation]
            .into_iter()
            .find(|measure| measure.word() == word)
    }

    /// `reading`'s figure of this measure: its median processor time, or
    /// its peak; none where it has none or it is nought -- a peak beneath
    /// the process's high-water mark says nothing to weigh -- and none of a
    /// deviation, which no reading holds.
    #[must_use]
    pub fn of(self, reading: &Reading) -> Option<f64> {
        match self {
            Self::Processor => Summary::of(&reading.cpu).map(|summary| summary.median),
            Self::Peak => reading.peak.map(figure),
            Self::Deviation => None,
        }
        .filter(|figure| *figure > 0.0)
    }
}

/// The tasks a target holds: one, or every task a word begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tasks {
    /// One task.
    One(Task),
    /// Every task whose word begins with this.
    Beginning(String),
}

impl Tasks {
    /// Whether `task` is one of them.
    #[must_use]
    pub fn hold(&self, task: &Task) -> bool {
        match self {
            Self::One(one) => one == task,
            Self::Beginning(beginning) => task.to_string().starts_with(beginning.as_str()),
        }
    }
}

/// The references' task: the atomos engine's own, or one named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReferenceTask {
    /// `=`: the same task as the atomos engine's reading.
    Same,
    /// A task of its own.
    Named(Task),
}

/// A target.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    /// Its name.
    pub name: String,
    /// The atomos engine it holds; none where atomos has none yet.
    pub engine: Option<String>,
    /// The tasks it holds.
    pub tasks: Tasks,
    /// The words, separated by commas, one of which a picture's path has
    /// as one of its parts to be one of its pictures; none for every
    /// picture.
    pub pictures: Option<String>,
    /// The output compared.
    pub output: Output,
    /// The reference engines.
    pub references: Vec<String>,
    /// The references' task.
    pub reference_task: ReferenceTask,
    /// What is held.
    pub measure: Measure,
    /// The largest figure that meets it.
    pub bound: f64,
    /// The largest figure its gap covers; none where no gap is named or
    /// nothing is measured yet.
    pub ceiling: Option<f64>,
    /// The brief that owns it.
    pub block: String,
    /// Why it is not met yet; none where nothing stands in its way.
    pub gap: Option<Gap>,
}

/// Why a target is not met yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    /// Its cause.
    pub cause: String,
    /// The block that closes it.
    pub block: String,
}

/// The targets table's columns, as its header declares them.
pub const FORM: Form<12> = Form::new([
    "target",
    "engine",
    "task",
    "pictures",
    "output",
    "references",
    "reference_task",
    "measure",
    "bound",
    "ceiling",
    "block",
    "gap",
]);

/// What parts a gap's cause from the block that closes it.
const CLOSED_BY: &str = " -- ";

/// Why the targets table does not read, at the line that says it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("targets.tsv, line {line}: {why}")]
pub struct Error {
    /// The line, counting from one.
    pub line: usize,
    /// What is wrong there.
    pub why: Why,
}

/// What is wrong with a row of the targets table.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Why {
    /// A row not of the table's form.
    #[error(transparent)]
    Form(#[from] Misfit),
    /// A name, an engine's or a block's, that is no name.
    #[error("{0:?} is not a name: lower-case letters, digits, hyphens and full stops")]
    Name(String),
    /// A target given twice.
    #[error("{0:?} is given twice")]
    Twice(String),
    /// An engine not of engines.tsv, or not of the kind its column asks
    /// for: the target's atomos's, a reference a reference engine.
    #[error("{engine:?} is no {kind} engine of engines.tsv")]
    Engine {
        /// The engine.
        engine: String,
        /// The kind its column asks for.
        kind: &'static str,
    },
    /// A target with no atomos engine and no gap that says why.
    #[error("a target with no atomos engine names the gap that says why")]
    Engineless,
    /// A target of an atomos engine with no reference engine to weigh it
    /// against.
    #[error("a target of an atomos engine names its reference engines")]
    Referenceless,
    /// A gap that does not name its cause and the block that closes it.
    #[error("{0:?} is no gap: write its cause, ` -- ` and the block that closes it")]
    Gap(String),
    /// A task, or a reference's task, the lab does not know.
    #[error("{0:?} is no task, nor the beginning of tasks ending in *")]
    Task(String),
    /// An output the lab does not know.
    #[error("{0:?} is no output")]
    Output(String),
    /// A measure the lab does not know.
    #[error("{0:?} is neither cpu, peak nor deviation")]
    Measure(String),
    /// A bound that is not a figure above nought.
    #[error("{0:?} is not a figure above nought")]
    Bound(String),
    /// A ceiling that is not a figure above the bound beside a gap of a
    /// measured target, or one where there is no such gap.
    #[error(
        "{0:?} is no ceiling: beside a gap of a target with an atomos engine, the figure measured, above the bound; else -"
    )]
    Ceiling(String),
}

/// The targets of the table `text`, in its order, their engines held to
/// `engines`.
///
/// # Errors
///
/// [`Error`] at the first row that does not read, that names a target
/// given before, or whose engines are not pinned or not of their kind.
pub fn read(text: &str, engines: &Engines) -> Result<Vec<Target>, Error> {
    let mut targets: Vec<Target> = Vec::new();
    for fields in FORM.rows(text) {
        let fields = fields.map_err(|refused| Error {
            line: refused.line,
            why: refused.misfit.into(),
        })?;
        let at = |why| Error {
            line: fields.line,
            why,
        };
        let target = row(fields.values, engines).map_err(at)?;
        if targets.iter().any(|before| before.name == target.name) {
            return Err(at(Why::Twice(target.name)));
        }
        targets.push(target);
    }
    Ok(targets)
}

/// The targets the crate carries, held to `engines`.
///
/// # Errors
///
/// As [`read`]; a test holds that they read.
pub fn pinned(engines: &Engines) -> Result<Vec<Target>, Error> {
    read(TARGETS, engines)
}

/// `word` as a name.
fn name(word: &str) -> Result<String, Why> {
    if is_name(word) {
        Ok(word.to_owned())
    } else {
        Err(Why::Name(word.to_owned()))
    }
}

/// The engine `word` names, held to be of `kind` in `engines`.
fn engine(word: &str, kind: Kind, engines: &Engines) -> Result<String, Why> {
    match engines.engine(word) {
        Some(engine) if engine.kind == kind => Ok(word.to_owned()),
        _ => Err(Why::Engine {
            engine: word.to_owned(),
            kind: kind.word(),
        }),
    }
}

/// The gap `written` says: `-` for none, else its cause and its block.
fn gap(written: &str) -> Result<Option<Gap>, Why> {
    if written == "-" {
        return Ok(None);
    }
    match written.rsplit_once(CLOSED_BY) {
        Some((cause, block)) if !cause.trim().is_empty() && is_name(block) => Ok(Some(Gap {
            cause: cause.to_owned(),
            block: block.to_owned(),
        })),
        _ => Err(Why::Gap(written.to_owned())),
    }
}

/// A row of the targets table.
fn row(values: [&str; 12], engines: &Engines) -> Result<Target, Why> {
    let [
        target,
        atomos,
        task,
        pictures,
        output,
        references,
        reference_task,
        measure,
        bound,
        ceiling,
        block,
        written_gap,
    ] = values;
    let tasks = match task.strip_suffix('*') {
        Some(beginning) if !beginning.is_empty() => Tasks::Beginning(beginning.to_owned()),
        Some(_) => return Err(Why::Task(task.to_owned())),
        None => Tasks::One(Task::read(task).ok_or_else(|| Why::Task(task.to_owned()))?),
    };
    let references = match references {
        "-" => Vec::new(),
        named => named
            .split(',')
            .map(|reference| engine(reference, Kind::Reference, engines))
            .collect::<Result<Vec<_>, _>>()?,
    };
    let reference_task = match reference_task {
        "=" => ReferenceTask::Same,
        word => ReferenceTask::Named(Task::read(word).ok_or_else(|| Why::Task(word.to_owned()))?),
    };
    let bound = bound
        .parse::<f64>()
        .ok()
        .filter(|bound| bound.is_finite() && *bound > 0.0)
        .ok_or_else(|| Why::Bound(bound.to_owned()))?;
    let gap = gap(written_gap)?;
    let engine = match atomos {
        "-" if gap.is_none() => return Err(Why::Engineless),
        "-" => None,
        _ if references.is_empty() => return Err(Why::Referenceless),
        word => Some(engine(word, Kind::Atomos, engines)?),
    };
    let ceiling = match ceiling {
        "-" if engine.is_none() || gap.is_none() => None,
        written if engine.is_some() && gap.is_some() => Some(
            written
                .parse::<f64>()
                .ok()
                .filter(|ceiling| ceiling.is_finite() && *ceiling > bound)
                .ok_or_else(|| Why::Ceiling(written.to_owned()))?,
        ),
        written => return Err(Why::Ceiling(written.to_owned())),
    };
    Ok(Target {
        name: name(target)?,
        engine,
        tasks,
        pictures: (pictures != "*").then(|| pictures.to_owned()),
        output: Output::named(output).ok_or_else(|| Why::Output(output.to_owned()))?,
        references,
        reference_task,
        measure: Measure::named(measure).ok_or_else(|| Why::Measure(measure.to_owned()))?,
        bound,
        ceiling,
        block: name(block)?,
        gap,
    })
}

/// What a target's judgement found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Within the bound, and no gap named.
    Met,
    /// Past the bound, and the gap named, within its ceiling.
    Gap,
    /// Measured nowhere yet, and the gap says why.
    Pending,
    /// Past the bound with no gap named, or past the ceiling of the gap
    /// named: a regression, or a target set past what was measured.
    Missed,
    /// Within the bound while a gap is still named: the gap closed, and
    /// its row must say so.
    Overstated,
    /// Measured nowhere, and nothing said.
    Unmeasured,
    /// The atomos engine measured on its pictures, but no picture judged:
    /// no reference measured beside it, or a figure of nought on either
    /// side -- a run that leaves the target pending while it could judge
    /// it.
    Unmatched,
}

impl Verdict {
    /// Whether the target holds: met, its gap named, or pending with its
    /// reason.
    #[must_use]
    pub fn holds(self) -> bool {
        matches!(self, Self::Met | Self::Gap | Self::Pending)
    }
}

/// A target judged.
#[derive(Debug, Clone, PartialEq)]
pub struct Judged {
    /// The figure judged: the geometric mean of the ratios, or the largest
    /// deviation; none where nothing was measured.
    pub figure: Option<f64>,
    /// Each picture's figure, by picture and task.
    pub pictures: BTreeMap<(String, String), f64>,
    /// The verdict.
    pub verdict: Verdict,
}

/// Whether `picture` is one of `target`'s: every picture, or one whose
/// path has one of the target's words, apart by commas, as one of its
/// parts.
fn holds_picture(target: &Target, picture: &str) -> bool {
    target.pictures.as_ref().is_none_or(|words| {
        picture
            .split(['/', '-', '.', '_'])
            .any(|part| words.split(',').any(|word| part == word))
    })
}

/// The least figure of `target`'s references on `picture` at `task`, one
/// thread; none where none measured it.
fn least(target: &Target, readings: &Readings, picture: &str, task: &Task) -> Option<f64> {
    readings
        .readings()
        .iter()
        .filter(|reading| {
            target.references.contains(&reading.engine)
                && reading.threads == 1
                && reading.output == target.output
                && reading.picture == picture
                && reading.task == *task
        })
        .filter_map(|reading| target.measure.of(reading))
        .reduce(f64::min)
}

/// The references' task beside the atomos engine's `task`.
fn reference_task<'t>(target: &'t Target, task: &'t Task) -> &'t Task {
    match &target.reference_task {
        ReferenceTask::Same => task,
        ReferenceTask::Named(named) => named,
    }
}

/// `target` judged on a run: on its `readings`, on each picture and task
/// both sides measured with one thread, the atomos engine's figure over the
/// least of the references'; over all of them, their geometric mean. A
/// target of the deviation measure on the run's `deviations`: on each
/// picture and task, the largest deviation of the atomos engine's output
/// from a reference's; over all of them, the largest.
#[must_use]
pub fn judge(target: &Target, readings: &Readings, deviations: &[Deviated]) -> Judged {
    let (pictures, measured_any) = if target.measure == Measure::Deviation {
        deviated(target, deviations)
    } else {
        ratios(target, readings)
    };
    let figures: Vec<f64> = pictures.values().copied().collect();
    let figure = if target.measure == Measure::Deviation {
        figures.iter().copied().reduce(f64::max)
    } else {
        geometric_mean(&figures)
    };
    let within = |found: f64, ceiling: Option<f64>| ceiling.is_some_and(|ceiling| found <= ceiling);
    let verdict = match (figure, target.gap.is_some()) {
        (None, _) if measured_any => Verdict::Unmatched,
        (None, true) => Verdict::Pending,
        (None, false) => Verdict::Unmeasured,
        (Some(found), false) if found <= target.bound => Verdict::Met,
        (Some(found), true) if found <= target.bound => Verdict::Overstated,
        (Some(found), true) if within(found, target.ceiling) => Verdict::Gap,
        (Some(_), _) => Verdict::Missed,
    };
    Judged {
        figure,
        pictures,
        verdict,
    }
}

/// Each picture's and task's ratio of `target` on `readings`, and whether
/// the atomos engine measured any of its pictures.
fn ratios(target: &Target, readings: &Readings) -> (BTreeMap<(String, String), f64>, bool) {
    let mut pictures = BTreeMap::new();
    let mut measured_any = false;
    for measured in readings.readings().iter().filter(|reading| {
        target.engine.as_ref() == Some(&reading.engine)
            && reading.threads == 1
            && reading.output == target.output
            && target.tasks.hold(&reading.task)
            && holds_picture(target, &reading.picture)
    }) {
        measured_any = true;
        let least = least(
            target,
            readings,
            &measured.picture,
            reference_task(target, &measured.task),
        );
        let found = target
            .measure
            .of(measured)
            .zip(least)
            .and_then(|(measured, least)| ratio(measured, least));
        if let Some(found) = found {
            pictures.insert((measured.picture.clone(), measured.task.to_string()), found);
        }
    }
    (pictures, measured_any)
}

/// Each picture's and task's largest deviation of `target`'s atomos engine
/// from its references in `deviations`, and whether the engine was
/// measured on any of its pictures.
fn deviated(target: &Target, deviations: &[Deviated]) -> (BTreeMap<(String, String), f64>, bool) {
    let mut pictures: BTreeMap<(String, String), f64> = BTreeMap::new();
    let mut measured_any = false;
    for row in deviations {
        let task = Task::Transform {
            depth: row.depth,
            intent: row.intent,
            source: row.source.clone(),
        };
        if target.engine.as_ref() != Some(&row.engine)
            || !target.tasks.hold(&task)
            || !holds_picture(target, &row.picture)
        {
            continue;
        }
        measured_any = true;
        if target.references.contains(&row.reference) {
            let found = f64::from(row.deviation.max);
            let largest = pictures
                .entry((row.picture.clone(), task.to_string()))
                .or_insert(found);
            *largest = largest.max(found);
        }
    }
    (pictures, measured_any)
}
