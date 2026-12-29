// SPDX-License-Identifier: Apache-2.0

//! `atomos diff [-p <path>] [-m <name>]... --baseline <path> [--json]`:
//! what a change of the project changes in each image, before anything is
//! built (the owner, 2026-12-24 14:34 and 14:40: what changes is shown
//! before the build, per image, in one tool with who reaches what).
//!
//! A top-level verb of its own (the command-line standard's CLI-002,
//! argued there): its object is the project, as `validate`'s and `build`'s
//! is, and what it answers is neither a check of one project nor a thing
//! shown in full but the difference of two -- git's, kubectl's and Nix's
//! word for it (`git diff`, `kubectl diff`, `nix store diff-closures`);
//! `plan` is the build's steps already (`validate --plan`), and Azure's
//! `what-if` is no one word. The earlier state is the project's
//! **baseline** (ISO 10007's and IEEE 828's word for the agreed state a
//! change is measured against): a directory, an earlier commit's checkout,
//! since no crate reads a Git repository (CONTRIBUTING §5).
//!
//! Each machine of either, by its name, is read and planned as `validate`
//! reads and plans it ([`crate::validate::read_and_planned`]) and compared
//! ([`compared`]), each side of a machine a step of the comparison's one
//! route. The route goes to standard error, and the summaries -- or, under
//! `--json`, one document -- to standard output (CLI-040, CLI-041). Each
//! change of a build is said once, numbered, and every step built on it
//! names its number; a place is said as the configuration's refusals say
//! theirs ([`atomos_config::diagnostic::At`]). It writes nothing.
//!
//! Both sides are bound by the project's keys: the public halves a build
//! wrote beside the project are the instance's, not a commit's, and a
//! checkout holds none -- what they bind is the same on both sides, and no
//! change. The baseline is read by this atomos: a machine either side of
//! which it refuses -- a checkout older than a change of the
//! configuration's form, say -- is said with what refused it, every other
//! machine is compared all the same, and the command fails at its end.
//!
//! Both sides are planned by this one atomos, so each module's epoch -- in
//! every step's own key -- is the same on both: a step whose own key is
//! another changed with the configuration, never with an epoch, and is
//! said once as a change of its own, numbered, with how many steps built on
//! it run again -- not in a build's words for why it ran a step
//! (`atomos_engine::miss::Miss`), which name one step's cause and number
//! none. Which part of an epoch moved is said by the build that ran under
//! it, from the record of the one before (REQ-ENGINE-11): only two builds
//! by two atomos have two epochs.
//!
//! Neither side runs a command a variable names (R139-7): each is said
//! as a command's value not run here, and its declaration compared across
//! the two sides. What such a value feeds is found by reading each side
//! with the one stand-in and with the other ([`compared::compared_apart`]):
//! a part one pairing of the readings changes and another does not
//! depends on the value, and is said so -- neither changed nor unchanged.

mod compared;

use std::path::Path;

use anyhow::{Context as _, Error};
use atomos_engine::variables::{Commands, StandIn};
use atomos_modulekit::proofs::Kept;
use atomos_output::envelope::{self, Finding};
use atomos_output::{Output, Route, Summary};
use serde::Serialize;

use crate::command_line::arguments::{DiffArguments, Project, Scope};
use crate::reading::{self, Keys, Located, Place};
use crate::validate::Planning;
use compared::{Anew, Changes, Files, Image, StepChange};

/// `atomos diff`: each machine of the project and of its baseline,
/// compared.
///
/// # Errors
///
/// A project or a baseline that is no project or does not read, a machine
/// named that neither has, or -- after every other machine is compared -- a
/// machine of either that `validate` refuses.
pub(crate) fn command(arguments: &DiffArguments, output: &Output) -> Result<(), Error> {
    let DiffArguments {
        scope: Scope {
            project: Project { project },
            machines,
        },
        baseline,
        json,
    } = arguments;
    // A side whose project's own file waits for the build has no machine to
    // compare here: said, as what waits is (R139-7), and nothing compared.
    let sides = match project {
        Some(project) => Side::Project.located(project),
        None => here(),
    }
    .and_then(|now| Side::Baseline.located(baseline).map(|was| (now, was)));
    let (now, was) = match sides {
        Err(error) if error.is::<reading::Waits>() => return waits_whole(&error, *json, output),
        sides => sides?,
    };
    // Each side read again with the other stand-in, the first time a
    // machine of either holds a command's value not run.
    let again = std::cell::OnceCell::new();
    // What waits in them is what waits in the sides as read first: kept
    // from them alone ([`reading::unkept`]).
    let read_again = || -> Result<(Located, Located), Error> {
        reading::unkept(|| {
            Ok((
                Side::Baseline.located_as(baseline, StandIn::Second)?,
                reading::located_with(project.as_deref(), Commands::NotRun(StandIn::Second))?,
            ))
        })
    };
    let pairs = paired(&was.places, &now.places, machines)?;
    // One route for the comparison, a step a machine and a side: put on it
    // before the first runs, so that it says how many there are.
    let route = output.route(format!(
        "Compare {} with {}",
        crate::program::directory_of(&now.home).display(),
        crate::program::directory_of(&was.home).display()
    ));
    let planned: Vec<Planned<'_>> = pairs
        .into_iter()
        .map(|(machine, before, after)| {
            let before = Side::Baseline.step(&route, before, &machine);
            let after = Side::Project.step(&route, after, &machine);
            (machine, before, after)
        })
        .collect();
    route.plan();
    let names = Names {
        project: now.name().map(str::to_owned),
        baseline: was.name().map(str::to_owned),
    };
    if !json && let Some(other) = names.another() {
        output.summary(&other);
    }
    let mut answered = Answered {
        names,
        machines: Vec::new(),
        waits: None,
    };
    // The command's own: a ruleset both sides write alike, with all it is
    // proved with, is proved once (D-20261230-0330).
    let proofs = Kept::new();
    for (machine, before, after) in planned {
        // The project's keys, the machine's own among them where it is gone
        // from the project.
        let keys = after.map_or_else(
            || Keys::of_machine(&now.home, &machine),
            |(place, _)| place.bound_by(),
        );
        let sides = (
            image(before, &keys, (&route, &proofs)),
            image(after, &keys, (&route, &proofs)),
        );
        let member = match sides {
            (Ok(before), Ok(after)) if before.waiting || after.waiting => {
                let (was_again, now_again) = if let Some(read) = again.get() {
                    read
                } else {
                    let read = read_again()?;
                    again.get_or_init(|| read)
                };
                reading::unkept(|| {
                    apart(
                        (&machine, &keys),
                        [&before, &after],
                        [&was_again.places, &now_again.places],
                        (&route, &proofs),
                    )
                })
            }
            (Ok(before), Ok(after)) => {
                Member::Compared(Box::new(compared::compared(&machine, &before, &after)))
            }
            (before, after) => not_compared(&machine, (before.err(), after.err())),
        };
        if !json {
            output.summary(&member.summary());
        }
        answered.machines.push(member);
    }
    said_whole(&answered, &now.reminders, *json, output)
}

/// `answered` said: as `--json`'s one document, or -- each machine's
/// summary said already -- what waits for the build and the project's
/// `reminders`; and the command failed where a machine was refused.
///
/// # Errors
///
/// The answer cannot be written, or a machine was refused.
fn said_whole(
    answered: &Answered,
    reminders: &[atomos_config::warnings::Warning],
    json: bool,
    output: &Output,
) -> Result<(), Error> {
    if json {
        // Each waiting refusal is in its machine's member: none is said
        // beside the answer.
        let _ = reading::waiting();
        output.answer(
            &envelope::written(answered, &found(reminders))
                .context("writing the answer as JSON")?,
        );
    } else {
        reading::said_waiting(output, None);
        reading::remind(output, reminders);
    }
    let refused: Vec<&str> = answered
        .machines
        .iter()
        .filter_map(|member| match member {
            Member::Compared(_) | Member::Waits(_) => None,
            Member::Refused(refused) => Some(refused.machine.as_str()),
        })
        .collect();
    anyhow::ensure!(
        refused.is_empty(),
        "{} not compared: each is said with what refused it, and every other machine was compared",
        refused.join(", ")
    );
    Ok(())
}

/// What is said where a side's project file waits for the build,
/// `error`: no machine is compared (R139-7), said in the summary or as
/// the answer `--json` gives, and nothing failed.
///
/// # Errors
///
/// The answer cannot be written.
fn waits_whole(error: &Error, json: bool, output: &Output) -> Result<(), Error> {
    let waits = atomos_error::said(error.as_ref());
    // Each refusal is in the text the answer gives: none is said again.
    let _ = reading::waiting();
    if json {
        output.answer(
            &envelope::written(
                &Answered {
                    names: Names {
                        project: None,
                        baseline: None,
                    },
                    machines: Vec::new(),
                    waits: Some(waits),
                },
                &[],
            )
            .context("writing the answer as JSON")?,
        );
    } else {
        let mut summary = Summary::new("Changes not compared");
        summary.row(["Waits", &waits]);
        output.summary(&summary);
        reading::said_waiting(output, None);
    }
    Ok(())
}

/// The machine `machine`, `sides` its images, a side or both of which
/// hold a command's value not run, compared apart
/// ([`compared::compared_apart`]): each such side planned again from its
/// place among `again`, the sides read with the other stand-in, within
/// the comparison's steps on `route` that planned it first, each proof of
/// a firewall's ruleset kept in `proofs`, the command's.
fn apart(
    (machine, keys): (&str, &Keys),
    [before, after]: [&Image; 2],
    [was_again, now_again]: [&[Place]; 2],
    (route, proofs): (&Route, &Kept),
) -> Member {
    let side_again = |image: &Image, places: &[Place]| -> Result<Image, Error> {
        if !image.waiting {
            return Ok(image.clone());
        }
        match places.iter().find(|place| place.name() == Some(machine)) {
            Some(place) => planned(place, keys, (route, proofs)),
            None => Ok(Image::default()),
        }
    };
    match (side_again(before, was_again), side_again(after, now_again)) {
        (Ok(before_again), Ok(after_again)) => Member::Compared(Box::new(
            compared::compared_apart(machine, [before, &before_again], [after, &after_again]),
        )),
        (before, after) => not_compared(machine, (before.err(), after.err())),
    }
}

/// A machine by its name, and on each side -- the baseline's, then the
/// project's -- its place and the step of the route that plans it, where the
/// side has it.
type Planned<'a> = (
    String,
    Option<(&'a Place, usize)>,
    Option<(&'a Place, usize)>,
);

/// The project in the working directory, where `-p` names none.
///
/// # Errors
///
/// A working directory that holds no project, said as that; a project
/// there that does not read.
fn here() -> Result<Located, Error> {
    let project = atomos_config::project::FILE;
    let here = Path::new(".");
    anyhow::ensure!(
        here.join(project).is_file(),
        "nothing is named with -p, and the working directory holds no {project}: -p names a \
         project, by its directory or its {project}, or `atomos init` makes one here"
    );
    reading::located(Some(here)).context("the project in the working directory")
}

/// A side of the comparison: the project, or its baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    /// The project as it is, `-p`.
    Project,
    /// The project as it was, `--baseline`.
    Baseline,
}

impl Side {
    /// Its word: what a refusal of it begins with.
    const fn word(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Baseline => "baseline",
        }
    }

    /// The flag that names it.
    const fn flag(self) -> &'static str {
        match self {
            Self::Project => "-p",
            Self::Baseline => "--baseline",
        }
    }

    /// What makes a project of this side at `at`, as it is there now: where
    /// nothing is, the directory made first, as `atomos init` reads the one
    /// it makes a project in; a checkout only where nothing is or an empty
    /// directory, as Git makes one nowhere else.
    fn made(self, at: &Path) -> String {
        let shown = at.display();
        let absent = std::fs::symlink_metadata(at).is_err();
        let empty = std::fs::read_dir(at).is_ok_and(|mut entries| entries.next().is_none());
        match self {
            Self::Project if absent => {
                format!("`mkdir {shown}` and then `atomos init {shown}` make one there")
            }
            Self::Project => format!("`atomos init {shown}` makes one there"),
            Self::Baseline if absent || empty => format!(
                "`git worktree add {shown} <COMMIT>` makes a commit's checkout there, the last \
                 release's or any other"
            ),
            Self::Baseline => "`git worktree add <PATH> <COMMIT>` makes a commit's checkout at a \
                               path of its own, the last release's or any other"
                .to_owned(),
        }
    }

    /// The step on `route` that plans the machine called `machine` of this
    /// side, at `place`; none where the side has no such machine.
    fn step<'a>(
        self,
        route: &Route,
        place: Option<&'a Place>,
        machine: &str,
    ) -> Option<(&'a Place, usize)> {
        place.map(|place| {
            let step = route.add(format!("Plan the {}'s {machine}", self.word()));
            (place, step)
        })
    }

    /// The project `named` names on this side, every machine of it, read as
    /// every command reads one, but for the baseline's administrators' keys:
    /// the baseline is never built, and a key renewed since is no reason to
    /// refuse its past.
    ///
    /// # Errors
    ///
    /// What [`Side::project`] refuses, and a project that does not read,
    /// each said as this side's.
    fn located(self, named: &Path) -> Result<Located, Error> {
        self.located_as(named, StandIn::First)
    }

    /// [`Side::located`], each command's value not run read as
    /// `stand_in` names it: the second, to read the side again for what
    /// such a value feeds (R139-7).
    ///
    /// # Errors
    ///
    /// As [`Side::located`].
    fn located_as(self, named: &Path, stand_in: StandIn) -> Result<Located, Error> {
        self.project(named)?;
        match self {
            Self::Project => reading::located_with(Some(named), Commands::NotRun(stand_in)),
            Self::Baseline => reading::located_without_reminders(named, stand_in),
        }
        .with_context(|| format!("the {}, {}", self.word(), named.display()))
    }

    /// That `named` names a project, by its directory or its file: what is
    /// compared is two projects, and `-m` names a machine of them.
    ///
    /// # Errors
    ///
    /// Anything else, said as this side's with the step that names one: a
    /// path that does not exist, a directory that holds no project, a
    /// machine's file -- whose project and name it says -- or any other
    /// file.
    fn project(self, named: &Path) -> Result<(), Error> {
        let (word, flag, shown) = (self.word(), self.flag(), named.display());
        let project = atomos_config::project::FILE;
        let named_file = named.file_name() == Some(project.as_ref());
        let metadata = match std::fs::metadata(named) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let at = if named_file {
                    crate::program::directory_of(named)
                } else {
                    named
                };
                anyhow::bail!(
                    "the {word}, {shown}, does not exist: {flag} names a project, by its \
                     directory or its {project}; {}",
                    self.made(at)
                )
            }
            read => read.with_context(|| {
                format!(
                    "the {word}, {shown}, cannot be read: {flag} names a project, by its \
                     directory or its {project}"
                )
            })?,
        };
        if metadata.is_dir() {
            if named.join(project).is_file() {
                return Ok(());
            }
            anyhow::bail!(
                "the {word}, {shown}, holds no project: {flag} names a directory with an \
                 {project} in it; {}",
                self.made(named)
            );
        }
        if named_file {
            return Ok(());
        }
        // A machine's file: one of the project's files beside it, which is
        // what names the machine it describes.
        let beside = crate::program::directory_of(named);
        let a_machine_s = named
            .file_name()
            .and_then(|file| file.to_str())
            .is_some_and(|file| file.ends_with(".atomos.yaml"))
            && beside.join(project).is_file();
        if a_machine_s {
            let located = reading::located_without_reminders(named, StandIn::First)
                .with_context(|| format!("the {word}, {shown}"))?;
            let machines: Vec<&str> = located.places.iter().filter_map(Place::name).collect();
            anyhow::bail!(
                "the {word}, {shown}, is a machine's file, not a project: give {flag} its \
                 project, {}, and -m {} to compare that machine alone",
                beside.display(),
                machines.join(" -m ")
            );
        }
        anyhow::bail!(
            "the {word}, {shown}, is no project: {flag} names a project, by its directory or its \
             {project}"
        )
    }
}

/// The two projects' names, which tell one project from another.
#[derive(Debug, Serialize)]
struct Names {
    /// The project's.
    #[serde(skip_serializing_if = "Option::is_none")]
    project: Option<String>,
    /// The baseline's.
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline: Option<String>,
}

impl Names {
    /// Where the baseline is another project -- named otherwise -- what the
    /// answer says first.
    fn another(&self) -> Option<Summary> {
        let (Some(project), Some(baseline)) = (&self.project, &self.baseline) else {
            return None;
        };
        if project == baseline {
            return None;
        }
        let mut summary = Summary::new("The baseline is another project");
        summary
            .row(["Project", project.as_str()])
            .row(["Baseline", baseline.as_str()])
            .row([
                "Compared",
                "all the same, each machine by its name in both: a machine of one is new or \
                 gone in the other, and one of a name both have is compared as one machine",
            ]);
        Some(summary)
    }
}

/// What is said of the project's administrators' keys and its recovery
/// key, `reminders`, as the findings of `--json`'s answer: what the summary
/// says at its end.
fn found(reminders: &[atomos_config::warnings::Warning]) -> Vec<Finding<'_>> {
    reminders
        .iter()
        .map(|reminder| Finding {
            entry: reminder.entry,
            subject: reminder.subject.as_deref(),
            severity: reminder.severity,
            text: &reminder.text,
            because: None,
        })
        .collect()
}

/// What `--json` answers: the two projects' names, and each machine's
/// changes, or what refused it.
#[derive(Serialize)]
struct Answered {
    /// The project's name and the baseline's: another where the baseline is
    /// another project.
    names: Names,
    /// In the project's order, then the machines only the baseline has.
    machines: Vec<Member>,
    /// Where a side's project file waits for the build, what waits: no
    /// machine is compared.
    #[serde(skip_serializing_if = "Option::is_none")]
    waits: Option<String>,
}

/// One machine, compared, waiting for the build or refused: the answer's
/// member of it.
#[derive(Serialize)]
#[serde(untagged)]
enum Member {
    /// Both its sides read and planned.
    Compared(Box<Changes>),
    /// A side's checks wait for the build, which runs a command whose
    /// value it holds, and no side is refused (R139-7).
    Waits(Waits),
    /// A side refused.
    Refused(Refused),
}

impl Member {
    /// What it says to a person.
    fn summary(&self) -> Summary {
        match self {
            Self::Compared(changes) => summary(changes),
            Self::Waits(waits) => waits.summary(),
            Self::Refused(refused) => refused.summary(),
        }
    }
}

/// The machine `machine`, a side or both of which did not read, `sides`:
/// waiting for the build where each side that did not read waits
/// ([`reading::Waits`]), refused otherwise.
fn not_compared(machine: &str, sides: (Option<Error>, Option<Error>)) -> Member {
    let waited = |side: &Option<Error>| {
        side.as_ref().map(|error| {
            error.downcast_ref::<reading::Waits>().map(|waits| Waited {
                said: waits.named(),
                variables: waits.variables(),
                refusals: waits.waiting.iter().map(reading::Waiting::said).collect(),
            })
        })
    };
    match (waited(&sides.0), waited(&sides.1)) {
        (Some(None), _) | (_, Some(None)) => Member::Refused(Refused::of(machine, sides)),
        (baseline, project) => Member::Waits(Waits {
            machine: machine.to_owned(),
            waits: WaitingSides {
                baseline: baseline.flatten(),
                project: project.flatten(),
            },
        }),
    }
}

/// A machine a side or both of which wait for the build: what waits of
/// each -- a check of a value only its build has, never a refusal.
#[derive(Debug, Serialize)]
struct Waits {
    /// The machine's name.
    machine: String,
    /// What waits, by its side.
    waits: WaitingSides,
}

/// What waits of each side of a machine, where it waits.
#[derive(Debug, Serialize)]
struct WaitingSides {
    /// The baseline's.
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline: Option<Waited>,
    /// The project's.
    #[serde(skip_serializing_if = "Option::is_none")]
    project: Option<Waited>,
}

/// What a side's reading waits for ([`reading::Waits`]): the commands, by
/// their variables, and each refusal that waits, whole.
#[derive(Debug, Serialize)]
struct Waited {
    /// What a person is told of it, beside each refusal said apart.
    #[serde(skip)]
    said: String,
    /// The variables whose commands it waits for, each `${name}`.
    variables: Vec<String>,
    /// Each refusal that waits, as the catalogue's note says it.
    refusals: Vec<String>,
}

impl Waits {
    /// What it says to a person: each side that waits, and for what -- each
    /// refusal said after, as the catalogue's note.
    fn summary(&self) -> Summary {
        let mut summary = Summary::new(format!("Changes to {}", self.machine));
        let WaitingSides { baseline, project } = &self.waits;
        for (side, waits) in [("Baseline", baseline), ("Project", project)] {
            if let Some(waits) = waits {
                summary.row([side.to_owned(), format!("waits for {}", waits.said)]);
            }
        }
        summary.row([
            "Changes",
            "not compared here: what it holds depends on a command's value, not run here -- its \
             build runs the command",
        ]);
        summary
    }
}

/// A machine one side or both of which `validate` refuses: what refused
/// each.
#[derive(Debug, Serialize)]
struct Refused {
    /// The machine's name.
    machine: String,
    /// What refused it, by its side.
    refused: Sides,
}

/// What refused each side of a machine, where it was refused.
#[derive(Debug, Serialize)]
struct Sides {
    /// The baseline's.
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline: Option<String>,
    /// The project's.
    #[serde(skip_serializing_if = "Option::is_none")]
    project: Option<String>,
}

impl Refused {
    /// The machine `machine`, whose baseline's and project's sides were
    /// refused by these errors, where they were.
    fn of(machine: &str, (baseline, project): (Option<Error>, Option<Error>)) -> Self {
        let said = |error: Error| atomos_error::said(error.as_ref());
        Self {
            machine: machine.to_owned(),
            refused: Sides {
                baseline: baseline.map(said),
                project: project.map(said),
            },
        }
    }

    /// What it says to a person: each side refused, and why.
    fn summary(&self) -> Summary {
        let mut summary = Summary::new(format!("Changes to {}", self.machine));
        let Sides { baseline, project } = &self.refused;
        for (side, refused) in [("Baseline", baseline), ("Project", project)] {
            if let Some(refused) = refused {
                summary.row([side.to_owned(), format!("refused: {refused}")]);
            }
        }
        summary.row([
            "Changes",
            "not compared: a side that does not read under this atomos is no image to compare",
        ]);
        summary
    }
}

/// The machine of `side` -- its place, and its step on `route` -- read,
/// bound by `keys` and planned in that step, its firewall's proof the one
/// `proofs`, the command's, kept where it kept one; none where there is no
/// place, the side a machine is not on.
fn image(
    side: Option<(&Place, usize)>,
    keys: &Keys,
    (route, proofs): (&Route, &Kept),
) -> Result<Image, Error> {
    let Some((place, step)) = side else {
        return Ok(Image::default());
    };
    route.run(step, || planned(place, keys, (route, proofs)))
}

/// The machine at `place` read, bound by `keys` and planned as [`image`]
/// plans it, within whichever step of `route` runs it.
fn planned(place: &Place, keys: &Keys, (route, proofs): (&Route, &Kept)) -> Result<Image, Error> {
    let planned =
        crate::validate::read_and_planned(place, (keys, None), route, proofs, &Planning::WITHIN)?;
    let project = place.home().display().to_string();
    let files = Files {
        machine: &planned.display,
        project: &project,
    };
    let mut image = Image::of(
        files,
        (&planned.read.config, &planned.read.variables),
        &planned.plan,
        &planned.read.warnings(),
    );
    // What it is told of the other machines may hold another's stand-in.
    image.waiting |= place.waiting();
    Ok(image)
}

/// A machine by its name, and its place in the baseline and in the
/// project, where each has it.
type Pair<'a> = (String, Option<&'a Place>, Option<&'a Place>);

/// The machines of the project, `now`, and of its baseline, `was`, by
/// their names: each of the project's, in its order, with the baseline's
/// of that name where it has one, then each the baseline alone has --
/// those `machines` names alone, where it names any. A project's places
/// are its machines, each with its name.
///
/// # Errors
///
/// A name neither has, which says the names both have.
fn paired<'a>(
    was: &'a [Place],
    now: &'a [Place],
    machines: &[String],
) -> Result<Vec<Pair<'a>>, Error> {
    let named = |places: &'a [Place]| -> Vec<(&'a str, &'a Place)> {
        places
            .iter()
            .filter_map(|place| Some((place.name()?, place)))
            .collect()
    };
    let (was, now) = (named(was), named(now));
    let mut pairs: Vec<Pair<'a>> = now
        .iter()
        .map(|(name, place)| {
            let before = was
                .iter()
                .find(|(earlier, _)| earlier == name)
                .map(|(_, place)| *place);
            ((*name).to_owned(), before, Some(*place))
        })
        .collect();
    for (name, place) in was {
        if !pairs.iter().any(|(paired, _, _)| paired == name) {
            pairs.push((name.to_owned(), Some(place), None));
        }
    }
    if let Some(unknown) = machines
        .iter()
        .find(|machine| !pairs.iter().any(|(name, _, _)| name == *machine))
    {
        anyhow::bail!(
            "neither the project nor its baseline has a machine called {unknown:?}; theirs are {}",
            pairs
                .iter()
                .map(|(name, _, _)| name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !machines.is_empty() {
        pairs.retain(|(name, _, _)| machines.contains(name));
    }
    Ok(pairs)
}

/// What changes in one machine's image, as a person reads it: its files and
/// counts; then each change of its build once, with how many steps run again
/// because of it, and each such step naming it by its number; then a section
/// for each other kind of change it has.
fn summary(changes: &Changes) -> Summary {
    let mut summary = Summary::new(format!("Changes to {}", changes.machine));
    let file = |file: &Option<String>| {
        file.clone()
            .unwrap_or_else(|| "no machine of this name".to_owned())
    };
    summary.row(["Baseline", &file(&changes.baseline)]);
    summary.row(["Project", &file(&changes.project)]);
    if changes.is_empty() {
        summary.row([
            "Changes",
            "none: the project makes the image its baseline makes",
        ]);
        return summary;
    }
    summary.row(["Build steps".to_owned(), counted(changes)]);
    if let Some(risk) = &changes.risk {
        summary.row([
            "Risk".to_owned(),
            format!(
                "{}, was {}",
                risk.now.unwrap_or("none"),
                risk.was.unwrap_or("none")
            ),
        ]);
    }
    let (causes, again) = laid(&changes.steps);
    if !causes.is_empty() {
        summary.section("Steps changed");
        let mut table = summary.table(["Change", "Does", "What", "From"]);
        for row in causes {
            table.row(row);
        }
    }
    if !again.is_empty() {
        summary.section("Built again");
        let mut table = summary.table(["Step", "Does", "Why"]);
        for row in again {
            table.row(row);
        }
    }
    if !changes.packages.is_empty() {
        summary.section("Packages");
        let mut table = summary.table(["Change", "Package", "From"]);
        for package in &changes.packages {
            table.row([
                package.change.word().to_owned(),
                package.name.clone(),
                from(package.from.as_ref()),
            ]);
        }
    }
    decided(&mut summary, changes);
    if !changes.openings.is_empty() {
        summary.section("Openings");
        let mut table = summary.table(["Change", "Opening", "Why", "From"]);
        for opening in &changes.openings {
            table.row([
                opening.change.word().to_owned(),
                format!(
                    "{}/{} from {}",
                    opening.protocol, opening.port, opening.network
                ),
                opening.because.clone(),
                from(Some(&opening.from)),
            ]);
        }
    }
    claimed(&mut summary, changes);
    reached(&mut summary, changes);
    not_run(&mut summary, changes);
    summary
}

/// The summary's section of who reaches what: each claim of it the
/// ruleset answers otherwise, new or gone, with the answer and what decides
/// it (D-20261224-1434-19).
fn reached(summary: &mut Summary, changes: &Changes) {
    if changes.reaches.is_empty() {
        return;
    }
    summary.section("Reaches");
    let mut table = summary.table(["Change", "Claim", "Answer", "Before", "From"]);
    let said = |reached: &compared::Reached| {
        let when = if reached.assumed.is_empty() {
            String::new()
        } else {
            format!(", when {}", reached.assumed.join(" and "))
        };
        format!(
            "{}, {} by {}{when}",
            reached.verdict, reached.fate, reached.by
        )
    };
    for reach in &changes.reaches {
        table.row([
            reach.change.word().to_owned(),
            reach.claim.clone(),
            reach.now.as_ref().map_or_else(|| "gone".to_owned(), said),
            reach.was.as_ref().map_or_else(|| "new".to_owned(), said),
            from(Some(&reach.from)),
        ]);
    }
}

/// Where `written` is, as a cell of the column `From`: its place, or
/// nothing.
fn from(written: Option<&compared::Written>) -> String {
    written.map_or_else(String::new, ToString::to_string)
}

/// `count` of `one`, in the plural `many` where it is not 1: `1 change`,
/// `24 steps`.
fn counting(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// How many steps of the build run again and why, in one cell: the changes
/// themselves, the steps that run only because they are built on one, those
/// whose steps before them are only in another order, and those kept.
fn counted(changes: &Changes) -> String {
    let causes = changes
        .steps
        .iter()
        .filter(|step| step.why.cause().is_some())
        .count();
    let built_on = |on: bool| {
        changes
            .steps
            .iter()
            .filter(|step| matches!(step.why, Anew::BuiltOn { on: named } if named.is_some() == on))
            .count()
    };
    let mut said = vec![if causes == 0 {
        "none changed".to_owned()
    } else {
        counting(causes, "change", "changes")
    }];
    let again = built_on(true);
    if again > 0 {
        // Each change counts every step after it; a step after two is
        // counted under both, and said so once, here.
        let counted: usize = changes
            .steps
            .iter()
            .filter_map(|step| step.runs_again)
            .sum();
        said.push(format!(
            "{} built on {} {} again{}",
            counting(again, "step", "steps"),
            if causes == 1 { "it" } else { "them" },
            if again == 1 { "runs" } else { "run" },
            if counted > again {
                ", and a step can be counted under more than one change"
            } else {
                ""
            }
        ));
    }
    let reordered = built_on(false);
    if reordered > 0 {
        said.push(format!(
            "{} again, the steps before {} in another order",
            counting(reordered, "step runs", "steps run"),
            if reordered == 1 { "it" } else { "them" }
        ));
    }
    said.push(if changes.kept == 1 {
        "1 keeps its key, and a build takes its result from the cache where it holds it".to_owned()
    } else {
        format!(
            "{} keep their keys, and a build takes their results from the cache where it holds \
             them",
            changes.kept
        )
    });
    said.join("; ")
}

/// The rows of the steps a build takes anew, or that are gone: each change
/// once -- its number, what it does, what became of it and how many steps
/// built on it run again, and where it is written -- then each step that
/// runs only because of what it is built on, by its place in the plan,
/// naming the change by its number.
fn laid(steps: &[StepChange]) -> (Vec<[String; 4]>, Vec<[String; 3]>) {
    let mut causes = Vec::new();
    let mut again = Vec::new();
    for step in steps {
        let position = step
            .position
            .map_or_else(String::new, |position| format!("{position}."));
        match step.why {
            Anew::BuiltOn { on: Some(on) } => {
                again.push([
                    position,
                    step.summary.clone(),
                    format!("built on change {on}"),
                ]);
            }
            Anew::BuiltOn { on: None } => again.push([
                position,
                step.summary.clone(),
                "built on the steps before it, in another order".to_owned(),
            ]),
            Anew::Added { cause } | Anew::Changed { cause } | Anew::Removed { cause } => {
                // Where it is in the plan, as the steps built on it are
                // said by theirs: a step gone is in none.
                let placed = step
                    .position
                    .map_or_else(String::new, |position| format!(" at step {position}"));
                let mut what = vec![match (step.why, &step.was) {
                    (Anew::Added { .. }, _) => format!("new{placed}"),
                    (Anew::Removed { .. }, _) => "gone".to_owned(),
                    (_, Some(was)) => format!("changed{placed}, was {was:?}"),
                    (_, None) => format!("changed{placed}"),
                }];
                let built = step.runs_again.unwrap_or_default();
                if built > 0 {
                    what.push(format!(
                        "{} built on it {} again",
                        counting(built, "step", "steps"),
                        if built == 1 { "runs" } else { "run" }
                    ));
                }
                causes.push([
                    cause.to_string(),
                    step.summary.clone(),
                    what.join("; "),
                    from(step.declared.as_ref()),
                ]);
            }
        }
    }
    (causes, again)
}

/// The summary's sections of the commands its variables name, which
/// neither side runs (R139-7): each declared otherwise, and each part of
/// the image a value not run feeds.
fn not_run(summary: &mut Summary, changes: &Changes) {
    if !changes.commands.is_empty() {
        summary.section("Commands of variables");
        let mut table = summary.table(["Variable", "Command", "Before"]);
        for command in &changes.commands {
            table.row([
                command.name.clone(),
                command.now.clone().unwrap_or_else(|| "gone".to_owned()),
                command.was.clone().unwrap_or_else(|| "new".to_owned()),
            ]);
        }
    }
    if !changes.depending.is_empty() {
        summary.section(format!(
            "Depending on {}",
            atomos_engine::variables::NOT_RUN
        ));
        let mut table = summary.table(["Part", "Which"]);
        for depending in &changes.depending {
            table.row([depending.part.to_owned(), depending.what.clone()]);
        }
    }
}

/// The summary's section of the decisions answered otherwise, new or gone.
fn decided(summary: &mut Summary, changes: &Changes) {
    if changes.decisions.is_empty() {
        return;
    }
    summary.section("Decisions");
    let mut table = summary.table(["Decision", "Decided", "Before", "Why"]);
    for decision in &changes.decisions {
        table.row([
            decision.about.to_owned(),
            decision.now.clone().unwrap_or_else(|| "gone".to_owned()),
            decision.was.clone().unwrap_or_else(|| "new".to_owned()),
            decision.because.clone(),
        ]);
    }
}

/// The summary's sections of the claims and the findings.
fn claimed(summary: &mut Summary, changes: &Changes) {
    if !changes.claims.is_empty() {
        summary.section("Claims");
        let mut table = summary.table(["Change", "Claim", "From"]);
        for claim in &changes.claims {
            table.row([
                claim.change.word().to_owned(),
                claim.id.clone(),
                from(Some(&claim.from)),
            ]);
        }
    }
    if !changes.findings.is_empty() {
        summary.section("Findings");
        let mut table = summary.table(["Change", "Finding", "Says", "From"]);
        for finding in &changes.findings {
            let named = finding.subject.as_ref().map_or_else(
                || finding.id.to_owned(),
                |subject| format!("{} ({subject})", finding.id),
            );
            table.row([
                finding.change.word().to_owned(),
                named,
                finding.text.clone(),
                from(finding.at.as_ref()),
            ]);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_output::Summary;
    use proptest::prelude::*;

    use super::{compared, laid, paired, summary};
    use crate::reading::Place;

    fn machine(name: &str) -> Place {
        crate::reading::machine_at(
            Path::new("atomos.project.yaml"),
            name,
            Path::new(&format!("{name}.atomos.yaml")),
        )
    }

    fn names(pairs: &[super::Pair<'_>]) -> Vec<(String, bool, bool)> {
        pairs
            .iter()
            .map(|(name, was, now)| (name.clone(), was.is_some(), now.is_some()))
            .collect()
    }

    /// Verifies: REQ-BUILD-16. Technique: one reminder, its subject set. Oracle: the envelope's
    /// members.
    ///
    /// Under `--json` the reminders the summary says at its end are the envelope's findings
    /// (CLI-041), in the catalogue's shape.
    #[test]
    fn what_the_summary_says_of_the_project_s_keys_is_the_answer_s_findings() {
        let mut reminder = atomos_config::warnings::Warning::new(
            &atomos_config::warnings::VAULT_ENTRY_UNUSED,
            "the vault holds old-key",
        );
        reminder.subject = Some("old-key".to_owned());
        let reminders = [reminder];
        let written =
            atomos_output::envelope::written(&(), &super::found(&reminders)).expect("written");
        let answer: atomos_json::Value = atomos_json::from_str(&written).expect("JSON");
        assert_eq!(
            answer["findings"],
            atomos_json::json!([{
                "id": "vault-entry-unused",
                "kind": "operational",
                "subject": "old-key",
                "text": "the vault holds old-key",
            }])
        );
    }

    /// Verifies: REQ-BUILD-16. Technique: partition -- in both, only the project's, only the
    /// baseline's. Oracle: by hand.
    ///
    /// Each machine of either is compared by its name, a new one and a gone one among them;
    /// `-m` narrows to those named.
    #[test]
    fn machines_are_paired_by_name_the_project_s_first_and_those_named_alone() {
        let was = [machine("gw"), machine("old")];
        let now = [machine("web"), machine("gw")];
        assert_eq!(
            names(&paired(&was, &now, &[]).expect("paired")),
            [
                ("web".to_owned(), false, true),
                ("gw".to_owned(), true, true),
                ("old".to_owned(), true, false),
            ]
        );
        assert_eq!(
            names(&paired(&was, &now, &["old".to_owned()]).expect("paired")),
            [("old".to_owned(), true, false)]
        );
    }

    /// Verifies: REQ-BUILD-16. Technique: error guessing. Oracle: the message.
    ///
    /// A name that is no machine's is an error naming those there are (§6).
    #[test]
    fn a_machine_neither_has_is_refused_with_the_names_both_have() {
        let error =
            paired(&[machine("gw")], &[machine("web")], &["db".to_owned()]).expect_err("refused");
        assert_eq!(
            error.to_string(),
            "neither the project nor its baseline has a machine called \"db\"; theirs are web, gw"
        );
    }

    /// Verifies: REQ-BUILD-16. Technique: partition -- one name, two names, neither known.
    /// Oracle: the summary by hand.
    ///
    /// A baseline named otherwise than the project is another project, and the answer says so
    /// first; one of the project's name, or a side whose name is not known, says nothing.
    #[test]
    fn a_baseline_of_another_name_is_said_to_be_another_project() {
        let named = |project: Option<&str>, baseline: Option<&str>| super::Names {
            project: project.map(str::to_owned),
            baseline: baseline.map(str::to_owned),
        };
        let mut expected = Summary::new("The baseline is another project");
        expected
            .row(["Project", "office"])
            .row(["Baseline", "studio"])
            .row([
                "Compared",
                "all the same, each machine by its name in both: a machine of one is new or gone \
                 in the other, and one of a name both have is compared as one machine",
            ]);
        assert_eq!(
            named(Some("office"), Some("studio")).another(),
            Some(expected)
        );
        assert_eq!(named(Some("office"), Some("office")).another(), None);
        assert_eq!(named(None, Some("office")).another(), None);
        assert_eq!(
            atomos_json::to_value(named(Some("office"), Some("studio"))).expect("JSON"),
            atomos_json::json!({"project": "office", "baseline": "studio"})
        );
    }

    /// Verifies: REQ-CONFIG-724. Technique: partition over what each side
    /// that did not read ended with -- a wait for the build alone, a wait
    /// and a refusal, a refusal alone. Oracle: R139-7's rule, by hand -- a
    /// check that waits is no refusal: a machine whose every side that did
    /// not read waits is said as waiting, in the summary and as the
    /// answer's member `{"machine", "waits"}`, and is not among the refused,
    /// while one refusal beside a wait refuses it.
    #[test]
    fn a_machine_that_waits_for_its_build_is_neither_compared_nor_refused() {
        let waits = || {
            anyhow::anyhow!(crate::reading::Waits {
                waiting: vec![crate::reading::Waiting {
                    names: vec!["port".to_owned()],
                    refusal: "gw.atomos.yaml:3:9: not a port".to_owned(),
                    place: None,
                }],
            })
        };
        let member = super::not_compared("gw", (None, Some(waits())));
        assert!(matches!(member, super::Member::Waits(_)));
        // Each refusal whole in the answer, with the command it waits for:
        // nothing of it said elsewhere.
        assert_eq!(
            atomos_json::to_value(&member).expect("JSON"),
            atomos_json::json!({
                "machine": "gw",
                "waits": {"project": {
                    "variables": ["`${port}`"],
                    "refusals": ["a value holds `${port}`, a command's value, not run here: what \
                        it is checked by waits for the build, which runs the command -- \
                        gw.atomos.yaml:3:9: not a port"],
                }},
            })
        );
        let summary = member.summary();
        assert!(
            format!("{summary:?}").contains("not compared here"),
            "{summary:?}"
        );
        assert!(matches!(
            super::not_compared("gw", (Some(waits()), Some(anyhow::anyhow!("unreadable")))),
            super::Member::Refused(_)
        ));
        assert!(matches!(
            super::not_compared("gw", (Some(anyhow::anyhow!("unreadable")), None)),
            super::Member::Refused(_)
        ));
    }

    /// Verifies: REQ-BUILD-16. Technique: partition -- the baseline's side refused, then the
    /// project's. Oracle: the summary's rows and the answer's member, by hand.
    ///
    /// A machine a side of which does not read is said with what refused that side, to a person
    /// and in the answer, apart from a compared machine's members.
    #[test]
    fn a_side_refused_is_said_with_what_refused_it() {
        let refused = super::Refused::of("gw", (Some(anyhow::anyhow!("no field formerly")), None));
        let mut expected = Summary::new("Changes to gw");
        expected
            .row(["Baseline", "refused: no field formerly"])
            .row([
                "Changes",
                "not compared: a side that does not read under this atomos is no image to compare",
            ]);
        assert_eq!(super::Member::Refused(refused).summary(), expected);
        let refused = super::Refused::of("gw", (None, Some(anyhow::anyhow!("unreadable"))));
        assert_eq!(
            atomos_json::to_value(&refused).expect("JSON"),
            atomos_json::json!({"machine": "gw", "refused": {"project": "unreadable"}})
        );
    }

    /// Verifies: REQ-BUILD-16. Technique: partition -- no change, a new machine. Oracle: the
    /// summaries by hand.
    ///
    /// The summary says each change in its section, and a machine without one says that in a
    /// row.
    #[test]
    fn an_unchanged_machine_says_so_and_a_changed_one_says_each_change_where_it_is() {
        let same = compared::Image {
            file: Some("gw.atomos.yaml".to_owned()),
            risk: Some("low"),
            ..compared::Image::default()
        };
        let mut expected = Summary::new("Changes to gw");
        expected
            .row(["Baseline", "gw.atomos.yaml"])
            .row(["Project", "gw.atomos.yaml"])
            .row([
                "Changes",
                "none: the project makes the image its baseline makes",
            ]);
        assert_eq!(summary(&compared::compared("gw", &same, &same)), expected);

        let new = compared::Image {
            openings: vec![compared::Open {
                network: "lan".to_owned(),
                protocol: "tcp",
                port: 22,
                because: "ssh, which this file asked for".to_owned(),
                from: at("ssh.reachable_from", 12),
            }],
            ..same.clone()
        };
        let mut expected = Summary::new("Changes to gw");
        expected
            .row(["Baseline", "no machine of this name"])
            .row(["Project", "gw.atomos.yaml"])
            .row([
                "Build steps",
                "none changed; 0 keep their keys, and a build takes their results from the \
                 cache where it holds them",
            ])
            .row(["Risk", "low, was none"])
            .section("Openings")
            .table(["Change", "Opening", "Why", "From"])
            .row([
                "added",
                "tcp/22 from lan",
                "ssh, which this file asked for",
                "gw.atomos.yaml:12: ssh.reachable_from",
            ]);
        assert_eq!(
            summary(&compared::compared("gw", &compared::Image::default(), &new)),
            expected
        );
    }

    fn at(field: &str, line: u64) -> compared::Written {
        compared::Written {
            field: field.to_owned(),
            at: Some(compared::FileLine {
                file: "gw.atomos.yaml".to_owned(),
                line,
                column: None,
            }),
        }
    }

    fn step(module: &'static str, summary: &str, key: &str) -> compared::Step {
        compared::Step {
            module,
            summary: summary.to_owned(),
            key: key.to_owned(),
            own: key.to_owned(),
            declared: Some(at("files", 3)),
        }
    }

    fn decision(about: &'static str, decided: &str) -> atomos_config::decisions::Decision {
        atomos_config::decisions::Decision {
            about,
            decided: decided.to_owned(),
            because: "line 9".to_owned(),
        }
    }

    fn claim(id: &str) -> compared::Claim {
        compared::Claim {
            id: id.to_owned(),
            level: atomos_config::expectations::Level::One,
            check: atomos_config::expectations::Check::FileEquals {
                path: "/etc/motd".to_owned(),
                content: id.to_owned(),
            },
            from: at("files", 4),
        }
    }

    fn noted(subject: Option<&str>, place: Option<compared::Written>) -> compared::Noted {
        compared::Noted {
            id: "data-without-backup",
            subject: subject.map(str::to_owned),
            digest: None,
            text: "no hub".to_owned(),
            at: place,
            because: None,
        }
    }

    fn reach(claim: &str, verdict: &'static str, by: &str, assumed: &[&str]) -> compared::Reach {
        let (fate, by) = by.split_once(" by ").expect("a fate and what decided it");
        compared::Reach {
            claim: claim.to_owned(),
            answer: compared::Reached {
                verdict,
                fate: match fate {
                    "accepted" => "accepted",
                    _ => "dropped",
                },
                by: by.to_owned(),
                assumed: assumed.iter().map(|said| (*said).to_owned()).collect(),
            },
            from: at("firewall.routes", 5),
        }
    }

    /// The baseline's claims of who reaches what.
    fn reaches_before() -> Vec<compared::Reach> {
        vec![
            reach(
                "firewall:closed/a->b",
                "unreached",
                "dropped by the policy of the chain forward of the table atomos",
                &[],
            ),
            reach("firewall:routes/a->c", "reached", "accepted by `z`", &[]),
            reach("firewall:echo/a", "reached", "accepted by `e`", &[]),
        ]
    }

    /// The project's claims of who reaches what.
    fn reaches_now() -> Vec<compared::Reach> {
        vec![
            reach("firewall:echo/a", "reached", "accepted by `e`", &[]),
            reach(
                "firewall:closed/a->b",
                "depends",
                "accepted by `x`",
                &["the set s, filled at run time, does not hold its ip saddr"],
            ),
            reach("tests:new", "partly", "accepted by `y`", &[]),
        ]
    }

    /// The Reaches section between [`reaches_before`] and [`reaches_now`].
    fn reaches_rows(expected: &mut Summary) {
        expected
            .section("Reaches")
            .table(["Change", "Claim", "Answer", "Before", "From"])
            .row([
                "changed",
                "firewall:closed/a->b",
                "depends, accepted by `x`, when the set s, filled at run time, does not hold its \
             ip saddr",
                "unreached, dropped by the policy of the chain forward of the table atomos",
                "gw.atomos.yaml:5: firewall.routes",
            ])
            .row([
                "added",
                "tests:new",
                "partly, accepted by `y`",
                "new",
                "gw.atomos.yaml:5: firewall.routes",
            ])
            .row([
                "removed",
                "firewall:routes/a->c",
                "gone",
                "reached, accepted by `z`",
                "gw.atomos.yaml:5: firewall.routes",
            ]);
    }

    fn package(name: &str) -> compared::Package {
        compared::Package {
            name: name.to_owned(),
            from: Some(at("packages", 7)),
        }
    }

    /// Verifies: REQ-BUILD-16. Technique: one of each kind, a machine that is gone. Oracle: the
    /// rows by hand.
    ///
    /// Each change of the build once, numbered, with every later step that runs again because
    /// of it -- one step after three changes counted under each, which the count row says once
    /// -- and where it is written; each step built on one naming the first by its number;
    /// then packages, decisions, claims, findings and who reaches what each in their section,
    /// with the line each comes from; an answer the same on both sides is no change.
    #[test]
    fn every_kind_of_change_is_a_row_of_its_section() {
        let baseline = compared::Image {
            file: Some("gw.atomos.yaml".to_owned()),
            steps: vec![
                step("files", "Write files", "k1"),
                step("keys", "Lay keys", "k2"),
                step("journal", "Configure the journal: 90 days", "k3"),
                step("motd", "Write motd", "k5"),
            ],
            decisions: vec![decision("journal", "90 days"), decision("timezone", "UTC")],
            packages: vec![package("vim"), package("htop")],
            claims: vec![claim("files:a")],
            findings: vec![noted(Some("tank"), Some(at("backup", 2)))],
            reaches: reaches_before(),
            risk: Some("low"),
            ..compared::Image::default()
        };
        let mut motd = step("motd", "Write motd", "x5");
        motd.own = "k5".to_owned();
        let project = compared::Image {
            steps: vec![
                step("files", "Write files", "x1"),
                step("journal", "Configure the journal: 30 days", "x3"),
                motd,
            ],
            decisions: vec![decision("journal", "30 days"), decision("forwarding", "on")],
            packages: vec![package("htop"), package("tcpdump")],
            claims: vec![claim("files:b")],
            findings: vec![noted(None, None)],
            reaches: reaches_now(),
            ..baseline.clone()
        };
        let mut expected = Summary::new("Changes to gw");
        expected
            .row(["Baseline", "gw.atomos.yaml"])
            .row(["Project", "gw.atomos.yaml"])
            .row([
                "Build steps",
                "3 changes; 1 step built on them runs again, and a step can be counted under \
                 more than one change; 0 keep their keys, and a build takes their results from \
                 the cache where it holds them",
            ])
            .section("Steps changed")
            .table(["Change", "Does", "What", "From"])
            .row([
                "1",
                "Write files",
                "changed at step 1; 1 step built on it runs again",
                "gw.atomos.yaml:3: files",
            ])
            .row([
                "2",
                "Configure the journal: 30 days",
                "changed at step 2, was \"Configure the journal: 90 days\"; 1 step built on it \
                 runs again",
                "gw.atomos.yaml:3: files",
            ])
            .row([
                "3",
                "Lay keys",
                "gone; 1 step built on it runs again",
                "gw.atomos.yaml:3: files",
            ]);
        expected
            .section("Built again")
            .table(["Step", "Does", "Why"])
            .row(["3.", "Write motd", "built on change 1"]);
        expected
            .section("Packages")
            .table(["Change", "Package", "From"])
            .row(["added", "tcpdump", "gw.atomos.yaml:7: packages"])
            .row(["removed", "vim", "gw.atomos.yaml:7: packages"]);
        expected
            .section("Decisions")
            .table(["Decision", "Decided", "Before", "Why"])
            .row(["journal", "30 days", "90 days", "line 9"])
            .row(["forwarding", "on", "new", "line 9"])
            .row(["timezone", "gone", "UTC", "line 9"]);
        expected
            .section("Claims")
            .table(["Change", "Claim", "From"])
            .row(["removed", "files:a", "gw.atomos.yaml:4: files"])
            .row(["added", "files:b", "gw.atomos.yaml:4: files"]);
        expected
            .section("Findings")
            .table(["Change", "Finding", "Says", "From"])
            .row(["added", "data-without-backup", "no hub", ""])
            .row([
                "removed",
                "data-without-backup (tank)",
                "no hub",
                "gw.atomos.yaml:2: backup",
            ]);
        reaches_rows(&mut expected);
        assert_eq!(
            summary(&compared::compared("gw", &baseline, &project)),
            expected
        );
        let gone = compared::compared("gw", &baseline, &compared::Image::default());
        assert_eq!(gone.project, None);
        assert_eq!(gone.risk.as_ref().map(|risk| risk.now), Some(None));
    }

    /// Verifies: REQ-BUILD-16. Technique: partition of the counts -- one change and many steps
    /// on it, a new step, steps only in another order. Oracle: the words by hand.
    ///
    /// The count row says the changes, the steps built on them, those in another order and
    /// those kept, each in its number.
    #[test]
    fn the_count_says_the_changes_and_the_steps_that_run_again_because_of_them() {
        let one = compared::compared(
            "gw",
            &compared::Image {
                steps: vec![
                    step("a", "A", "k1"),
                    step("b", "B", "k2"),
                    step("c", "C", "k3"),
                    step("d", "D", "k4"),
                ],
                ..compared::Image::default()
            },
            &compared::Image {
                steps: vec![
                    step("a", "A", "k1"),
                    step("b", "B", "x2"),
                    {
                        let mut built = step("c", "C", "x3");
                        built.own = "k3".to_owned();
                        built
                    },
                    {
                        let mut built = step("d", "D", "x4");
                        built.own = "k4".to_owned();
                        built
                    },
                ],
                ..compared::Image::default()
            },
        );
        assert_eq!(
            super::counted(&one),
            "1 change; 2 steps built on it run again; 1 keeps its key, and a build takes its \
             result from the cache where it holds it"
        );
        let (causes, again) = laid(&one.steps);
        assert_eq!(
            causes,
            [[
                "1".to_owned(),
                "B".to_owned(),
                "changed at step 2; 2 steps built on it run again".to_owned(),
                "gw.atomos.yaml:3: files".to_owned()
            ]]
        );
        assert_eq!(
            again,
            [
                [
                    "3.".to_owned(),
                    "C".to_owned(),
                    "built on change 1".to_owned()
                ],
                [
                    "4.".to_owned(),
                    "D".to_owned(),
                    "built on change 1".to_owned()
                ],
            ]
        );
    }

    /// Verifies: REQ-BUILD-16. Technique: partition of the counts -- steps only in another
    /// order, one of them alone, a machine all new. Oracle: the words by hand.
    ///
    /// A step whose steps before it are only in another order is counted apart from the
    /// changes, and a new machine's steps are each a change.
    #[test]
    fn the_count_says_the_steps_in_another_order_apart_and_a_new_machine_s_as_changes() {
        let swapped = |order: &[(&'static str, &str)]| compared::Image {
            steps: order
                .iter()
                .map(|(summary, key)| {
                    let mut built = step(summary, summary, key);
                    built.own = (*summary).to_owned();
                    built
                })
                .collect(),
            ..compared::Image::default()
        };
        let reordered = compared::compared(
            "gw",
            &swapped(&[("a", "k1"), ("b", "k2")]),
            &swapped(&[("b", "x1"), ("a", "x2")]),
        );
        assert_eq!(
            super::counted(&reordered),
            "none changed; 2 steps run again, the steps before them in another order; 0 keep \
             their keys, and a build takes their results from the cache where it holds them"
        );
        assert_eq!(
            laid(&reordered.steps).1[0][2],
            "built on the steps before it, in another order"
        );
        let first = compared::compared(
            "gw",
            &swapped(&[("a", "k1"), ("b", "k2")]),
            &swapped(&[("b", "x1"), ("a", "k1")]),
        );
        assert_eq!(
            super::counted(&first),
            "none changed; 1 step runs again, the steps before it in another order; 1 keeps its \
             key, and a build takes its result from the cache where it holds it"
        );
        let new = compared::compared(
            "gw",
            &compared::Image::default(),
            &compared::Image {
                steps: vec![step("a", "A", "k1"), step("b", "B", "k2")],
                ..compared::Image::default()
            },
        );
        assert_eq!(
            super::counted(&new),
            "2 changes; 0 keep their keys, and a build takes their results from the cache where \
             it holds them"
        );
        assert_eq!(laid(&new.steps).0[1][2], "new at step 2");
    }

    fn steps_strategy() -> impl Strategy<Value = Vec<compared::Step>> {
        prop::collection::vec((0..5_usize, 0..3_usize, 0..3_usize), 0..10).prop_map(|drawn| {
            drawn
                .into_iter()
                .map(|(name, key, own)| {
                    let mut drawn = step("files", &format!("s{name}"), &format!("k{key}"));
                    drawn.own = format!("o{own}");
                    drawn
                })
                .collect()
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-BUILD-16. Technique: property over generated plans. Oracle: the model's
        /// changes, in order, and the reference form.
        ///
        /// Each change is said in one row of its own, numbered 1, 2, ... in the order said; every
        /// step built on one says `built on change N` and nothing else, N a change's row.
        #[test]
        fn a_change_is_said_once_and_each_step_built_on_it_names_it_by_its_number(
            before in steps_strategy(),
            after in steps_strategy(),
        ) {
            let changes = compared::compared(
                "gw",
                &compared::Image { steps: before, ..compared::Image::default() },
                &compared::Image { steps: after, ..compared::Image::default() },
            );
            let (causes, again) = laid(&changes.steps);
            // Each change has its one row, in the order said, numbered 1, 2, ...: what it is
            // is said there.
            let said: Vec<(String, String)> = causes
                .iter()
                .map(|row| (row[0].clone(), row[1].clone()))
                .collect();
            let expected: Vec<(String, String)> = changes
                .steps
                .iter()
                .filter_map(|step| Some((step.why.cause()?.to_string(), step.summary.clone())))
                .collect();
            prop_assert_eq!(&said, &expected);
            let numbers: Vec<String> = said.iter().map(|(number, _)| number.clone()).collect();
            let counted: Vec<String> =
                (1..=causes.len()).map(|number| number.to_string()).collect();
            prop_assert_eq!(&numbers, &counted);
            // Each step built on one says its number alone, a number of a change's row; one on
            // none says the order.
            for row in &again {
                let named = &row[2];
                match named.strip_prefix("built on change ") {
                    Some(number) => {
                        prop_assert!(numbers.iter().any(|said| said == number), "{again:?}");
                    }
                    None => {
                        prop_assert_eq!(named, "built on the steps before it, in another order");
                    }
                }
            }
            prop_assert_eq!(causes.len() + again.len(), changes.steps.len());
        }
    }
}
