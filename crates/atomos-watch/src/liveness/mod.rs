// SPDX-License-Identifier: Apache-2.0

//! Every scheduled job's liveness, a dated fact of the one watch (decision
//! 0147 as decision 0412 point 3 amends it: "a job whose last good run is
//! older than twice its period is a date item"; the brief jobsalive): each
//! job `develop` declares ([`atomos_ci::schedule::JOBS`]) read on the
//! machine its place names, and each that has stopped or never started an item of
//! the watch's, opened once, said once, and closed when the job is good
//! again.
//!
//! - **The reading** is each machine's own ([`reading`]): the scheduled job
//!   `jobs-read` takes it on every machine that runs stages 1 and 2 -- each
//!   job's service and timer as systemd keeps them, its last run's end and
//!   its last good run's ([`atomos_ci::liveness::ends`], written by each run's own
//!   `ExecStopPost=`), and the schedule's code the program its timers run
//!   was built from -- and keeps it beneath the person's state. The watch
//!   takes its own machine's as it runs ([`gathered`]): the router's VM
//!   is no gate machine, runs no `jobs-read`, and holds the router's jobs
//!   alone, so that no job of every gate machine is owed there. The
//!   watch's machine holds no credential of another: every other
//!   machine's reading is pulled beside the watch's state, `readings/<machine>.tsv`, by the
//!   installation (decision 0412 point 3, the same pull its items are
//!   published for). A reading that cannot be read is said as a source
//!   not read is, with the day it was last read, and fails the watch's
//!   run; the items of its machine stay as they were.
//! - **The judging** is a pure function of the readings, the ones the watch
//!   judged before, the checkout's code and the moment ([`judged`]): no
//!   machine is asked there. A job is an item where it is not installed on
//!   the machine its place names -- or on none, for the idle class --,
//!   where it runs on a machine its place does not name, where its timer is
//!   not enabled, its service failed, systemd restarted it more often than
//!   when the watch read before after a run that did not end well -- a
//!   service restarted by its `Restart=` after good runs is none --, its
//!   last run did not end well while
//!   nothing runs it again -- the shutdown of its machine among the ways --
//!   or its last good run ended more than twice its period ago, or never; a
//!   machine is one where its program was built from other schedule code
//!   than the checkout's, and where its reading is older than twice the
//!   reading job's period -- its jobs then not judged, their items kept.
//!
//! An item's key is the machine, the job and [`RELEASE`]: what a job lacks
//! is said in its work, all of it in one item, so that a job that stops
//! one way and then another is one item until it is good again. A job of
//! an event's time (`release-build`) has no period and is no job of this
//! judging: its event is another's, the stage-3 run's; nor is one whose
//! place is the test laptop, which holds no job since D-20261229-1147-8.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_ci::liveness::reading::{self, Reading, Seen};
use atomos_ci::liveness::{Stands, age, results, stands};
use atomos_ci::schedule::{JOBS, Job};
use jiff::civil::Date;
use jiff::{SignedDuration, Timestamp};

use crate::items::{Found, Key, Part, Trigger, URGENT_DAYS, Urgency};

/// The directory of the readings pulled from other machines, in the
/// watch's state: `<machine>.tsv` each.
pub const READINGS: &str = "readings";

/// The directory of the readings the watch judged last, in its state: each
/// job's restarts are held to them.
pub const JUDGED: &str = "judged";

/// The third part of a liveness item's key, where an upstream's item names
/// its release: no release of an upstream is this word.
pub const RELEASE: &str = "liveness";

/// What a machine's item that is of no single job is of: the program its
/// timers run.
pub const PROGRAM: &str = "program";

/// Whether the item of `key` is a liveness item.
#[must_use]
pub fn is_of(key: &Key) -> bool {
    key.release == RELEASE
}

/// The name the watch's record of sources read gives a machine's
/// reading: said unread, and stale, as every source is.
#[must_use]
pub fn source(machine: &str) -> String {
    format!("jobs of {machine}")
}

/// What the watch has of the jobs at a moment: the readings it could read,
/// and those it could not, each by its machine with why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jobs {
    /// The readings read.
    pub taken: Vec<Taken>,
    /// The readings that could not be read: the machine -- or, for the
    /// watch's own where it is not there, what it is -- and why.
    pub unread: BTreeMap<String, String>,
    /// The moment judged at.
    pub now: Timestamp,
}

impl Jobs {
    /// No reading at all, at `now`: nothing judged.
    #[must_use]
    pub fn none(now: Timestamp) -> Self {
        Self {
            taken: Vec::new(),
            unread: BTreeMap::new(),
            now,
        }
    }
}

/// The machine the watch runs on, as its reading is named where the
/// reading is not there to name it.
pub const WATCHING: &str = "the-watch-s-machine";

/// What an item of a job of some machine of a class names where no machine
/// read holds it.
pub const EVERY_MACHINE: &str = "every-machine-read";

atomos_error::error! {
    /// Why a reading the watch has is none.
    #[derive(Debug)]
    pub enum Unpulled {
        /// The file could not be read.
        #[error("{} could not be read", path.display())]
        File {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The file is out of a reading's form.
        #[error("{} is out of its form", path.display())]
        Form {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: reading::Malformed,
        },
        /// The file is a reading of another machine than it is named for.
        #[error("{} is a reading of {machine}, not of {named}", path.display())]
        Other {
            /// The file.
            path: PathBuf,
            /// The machine it is a reading of.
            machine: String,
            /// The machine it is named for.
            named: String,
        },
    }
}

/// The reading pulled to `path`, of the machine `named`: or why it is
/// none.
fn taken(path: &Path, named: &str) -> Result<Taken, Unpulled> {
    let text = std::fs::read_to_string(path).map_err(|source| Unpulled::File {
        path: path.to_owned(),
        source,
    })?;
    let reading = reading::read(&text).map_err(|source| Unpulled::Form {
        path: path.to_owned(),
        source,
    })?;
    if reading.machine == named {
        Ok(Taken {
            reading,
            watching: false,
        })
    } else {
        Err(Unpulled::Other {
            path: path.to_owned(),
            machine: reading.machine,
            named: named.to_owned(),
        })
    }
}

/// The readings the watch has at `now`: its own machine's, `own`, taken
/// as it runs ([`reading::take`]), and every other's pulled into
/// [`READINGS`] beneath the watch's `state`, a file `<machine>.tsv` each --
/// one that names another machine than its file, or that cannot be read,
/// said unread, as its own where it could not be taken.
#[must_use]
pub fn gathered(state: &Path, own: Result<Reading, reading::Untaken>, now: Timestamp) -> Jobs {
    let mut jobs = Jobs::none(now);
    match own {
        Ok(reading) => jobs.taken.push(Taken {
            reading,
            watching: true,
        }),
        Err(why) => {
            jobs.unread
                .insert(WATCHING.to_owned(), atomos_error::said(&why));
        }
    }
    let mut asked = Vec::new();
    let pulled = state.join(READINGS);
    match std::fs::read_dir(&pulled) {
        Ok(entries) => {
            let mut files: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .collect();
            files.sort();
            for file in files {
                let machine = file
                    .file_name()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.strip_suffix(".tsv"))
                    .filter(|machine| reading::is_machine(machine))
                    .map(str::to_owned);
                match machine {
                    Some(machine) => asked.push((file, machine)),
                    None => {
                        jobs.unread.insert(
                            file.display().to_string(),
                            "no machine's reading: its name is no `<machine>.tsv`".to_owned(),
                        );
                    }
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            jobs.unread.insert(
                pulled.display().to_string(),
                format!(
                    "the pulled readings could not be listed: {}",
                    atomos_error::said(&error)
                ),
            );
        }
    }
    for (path, named) in asked {
        match taken(&path, &named) {
            Ok(taken) => jobs.taken.push(taken),
            Err(why) => {
                jobs.unread.insert(named, atomos_error::said(&why));
            }
        }
    }
    jobs
}

/// The readings the watch judged last, by machine, as it kept them in
/// [`JUDGED`] beneath its `state`: one that cannot be read is none, its
/// restarts then counted from nought.
#[must_use]
pub fn before(state: &Path) -> BTreeMap<String, Reading> {
    let mut before = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(state.join(JUDGED)) else {
        return before;
    };
    for entry in entries.filter_map(Result::ok) {
        if let Some(reading) = std::fs::read_to_string(entry.path())
            .ok()
            .and_then(|text| reading::read(&text).ok())
        {
            before.insert(reading.machine.clone(), reading);
        }
    }
    before
}

/// A reading as the watch has it, and whether it is of the watch's own
/// machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taken {
    /// The reading.
    pub reading: Reading,
    /// Whether it is of the machine the watch runs on.
    pub watching: bool,
}

/// What the judging made: the items found, and the machines whose items
/// stay as they were -- read too long ago to be judged.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Judged {
    /// The items found.
    pub found: Vec<Found>,
    /// The machines not judged.
    pub kept: BTreeSet<String>,
}

/// The day `now` falls on, in UTC as the watch counts its days.
fn day_of(now: Timestamp) -> Date {
    jiff::tz::Offset::UTC.to_datetime(now).date()
}

/// An item of `machine`'s `subject` saying `what`, due at once: a job
/// that stopped tests nothing until it runs again. It is a date item of
/// what the project runs on (decision 0412 point 3): the fact that the job
/// runs lapsed, its deadline an urgent item's days after the day found.
fn item(machine: &str, subject: &str, what: String, now: Timestamp) -> Found {
    let due = day_of(now);
    Found {
        key: Key::new(machine, subject, RELEASE),
        part: Part::Service,
        trigger: Trigger::Date {
            lapses: crate::items::after(due, URGENT_DAYS + 1),
        },
        urgency: Urgency::Urgent,
        due,
        what,
    }
}

/// What `seen`, `job`'s on its machine, lacks at `now`, a phrase each:
/// `period` the job's, `restarts_before` the restarts the watch read of it
/// last, `line` `develop`'s, which a campaign's programs are held to
/// ([`results::lacks`]).
fn lacks(
    job: &Job,
    period: SignedDuration,
    seen: &Seen,
    restarts_before: u32,
    line: &[results::Landed],
    now: Timestamp,
) -> Vec<String> {
    let mut lacks = Vec::new();
    let unit = job.unit();
    if job.schedule.calendar().is_some() {
        let timer = &seen.timer;
        if !timer.loaded() {
            lacks.push(format!("its timer {unit}.timer is not installed"));
        } else if !matches!(timer.enabled.as_str(), "enabled" | "static" | "linked") {
            lacks.push(format!("its timer {unit}.timer is {}", timer.enabled));
        } else if timer.active != "active" {
            lacks.push(format!("its timer {unit}.timer is {}", timer.active));
        }
    }
    let service = &seen.service;
    if service.active == "failed" {
        lacks.push(format!(
            "its service failed, systemd's result {}",
            service.result
        ));
    }
    // A service systemd restarts by its own `Restart=` counts each start
    // again, a good run's too: a rise is a loop where the newest run did
    // not end well.
    let failing = seen.ended.as_ref().is_some_and(|end| !end.good());
    if service.restarts > restarts_before && failing {
        lacks.push(format!(
            "systemd restarted it {} time(s) since its last start, {restarts_before} when the \
             watch read it before, and its newest run did not end well",
            service.restarts
        ));
    }
    if let Some(end) = seen.ended.as_ref().filter(|end| !end.good())
        && !service.running()
    {
        lacks.push(format!(
            "its last run, recorded at {}, {}",
            end.at,
            end.how_in_public()
        ));
    }
    let bound = period.saturating_mul(2);
    match seen.good {
        None if seen.ended.is_none() => lacks.push("it has no run on record".to_owned()),
        None => lacks.push("it has no good run on record".to_owned()),
        Some(good) if now.duration_since(good) > bound => lacks.push(format!(
            "its last good run ended {good}, {} ago: more than twice its period of {}",
            age(now.duration_since(good)),
            age(period)
        )),
        Some(good) if good.duration_since(now) > atomos_ci::snapshot::SKEW => lacks.push(format!(
            "its last good run is said to have ended {good}, {} ahead of the watch's clock: one \
             of the two clocks is wrong, and its age says nothing",
            age(good.duration_since(now))
        )),
        Some(_) => {}
    }
    // A run systemd saw end well is no good run where the job's own result
    // is none.
    lacks.extend(results::lacks(job, period, &seen.produced, line, now));
    lacks
}

/// What a job is judged by beyond its readings: the readings judged
/// last, by machine, and `develop`'s line.
struct Beside<'a> {
    /// The readings judged last.
    before: &'a BTreeMap<String, Reading>,
    /// `develop`'s line, newest first.
    line: &'a [results::Landed],
}

/// `job`'s items, judged at `now` by the `fresh` readings, its `period`
/// and its place `stands`: one a machine, its every lack joined -- where it
/// is owed and not installed, where it stands and is not its place, and what
/// its runs and its own results lack --, one where no machine of some holds
/// it, and one for a named machine of no reading (none whose reading is
/// `kept`); `beside` what else it is judged by.
fn job_judged(
    job: &Job,
    period: SignedDuration,
    stands: Stands,
    fresh: &[&Taken],
    kept: &BTreeSet<String>,
    beside: &Beside<'_>,
    now: Timestamp,
) -> Vec<Found> {
    let mut found = Vec::new();
    for one in fresh {
        let machine = one.reading.machine.as_str();
        let seen = one
            .reading
            .jobs
            .iter()
            .find(|seen| seen.job == job.name)
            .filter(|seen| seen.service.loaded());
        // The watch's own machine, the router's VM, is no build machine: it
        // holds the router's jobs alone (decision 0059 as amended
        // 2026-12-28, "the router's disk holds fuzzing alone").
        let owed = match stands {
            Stands::EveryMachine => Some(!one.watching),
            Stands::SomeMachine if one.watching => Some(false),
            Stands::SomeMachine => None,
            Stands::WatchingMachine => Some(one.watching),
            Stands::Machine(name) => Some(machine == name),
        };
        let mut said = Vec::new();
        match (owed, seen) {
            (Some(true), None) => said.push(format!(
                "it is not installed on {machine}, where its place is: {} ({}.service not found)",
                job.place.said(),
                job.unit()
            )),
            (Some(false), Some(_)) => said.push(format!(
                "it runs on {machine}, which is not its place: {}",
                job.place.said()
            )),
            _ => {}
        }
        if let Some(seen) = seen {
            let restarts_before = beside
                .before
                .get(machine)
                .and_then(|reading| reading.jobs.iter().find(|before| before.job == job.name))
                .map_or(0, |before| before.service.restarts);
            said.extend(lacks(job, period, seen, restarts_before, beside.line, now));
        }
        if !said.is_empty() {
            found.push(item(machine, job.name, said.join("; "), now));
        }
    }
    let installed = |one: &&Taken| {
        one.reading
            .jobs
            .iter()
            .any(|seen| seen.job == job.name && seen.service.loaded())
    };
    let builders: Vec<&Taken> = fresh.iter().copied().filter(|one| !one.watching).collect();
    match stands {
        // No gate machine read, none kept: what is owed on them is not known
        // -- said, never taken for done (the brief's first failure, jobs
        // never installed where their place says, unsaid).
        Stands::EveryMachine | Stands::SomeMachine if builders.is_empty() && kept.is_empty() => {
            found.push(item(
                EVERY_MACHINE,
                job.name,
                format!(
                    "no gate machine's reading is pulled beside the watch's state, so whether it \
                     runs there, its place, is not known: {}",
                    job.place.said()
                ),
                now,
            ));
        }
        Stands::SomeMachine if !builders.iter().any(installed) => {
            let machines: Vec<&str> = builders
                .iter()
                .map(|one| one.reading.machine.as_str())
                .collect();
            found.push(item(
                EVERY_MACHINE,
                job.name,
                format!(
                    "it is installed on no machine read ({}), where its place is: {}",
                    machines.join(", "),
                    job.place.said()
                ),
                now,
            ));
        }
        Stands::Machine(name)
            if !fresh.iter().any(|one| one.reading.machine == name) && !kept.contains(name) =>
        {
            found.push(item(
                name,
                job.name,
                format!(
                    "no reading of {name}'s jobs is pulled beside the watch's state, so \
                     whether it runs there, its place, is not known"
                ),
                now,
            ));
        }
        _ => {}
    }
    found
}

/// The jobs `taken` -- every reading the watch has, each judged where it
/// is no older than twice the reading job's period, kept from judging else --
/// judged at `now`: `before` the readings judged last, by machine, `code`
/// the SHA-256 of the checkout's schedule code ([`reading::code_of`]) and
/// `line` its first-parent line, `develop`'s ([`results::line_of`]).
#[must_use]
pub fn judged(
    taken: &[Taken],
    before: &BTreeMap<String, Reading>,
    code: &str,
    line: &[results::Landed],
    now: Timestamp,
) -> Judged {
    let mut judged = Judged::default();
    let read_bound = atomos_ci::schedule::JOBS_READ
        .schedule
        .period()
        .unwrap_or(SignedDuration::ZERO)
        .saturating_mul(2);
    let mut fresh: Vec<&Taken> = Vec::new();
    for one in taken {
        let reading = &one.reading;
        if now.duration_since(reading.read) > read_bound {
            judged.found.push(item(
                &reading.machine,
                atomos_ci::schedule::JOBS_READ.name,
                format!(
                    "its reading of its jobs was taken {}, {} ago: more than twice the reading \
                     job's period, so its jobs are not judged and their items stay as they were",
                    reading.read,
                    age(now.duration_since(reading.read))
                ),
                now,
            ));
            judged.kept.insert(reading.machine.clone());
        } else {
            fresh.push(one);
        }
    }
    // No machine's jobs to judge: nothing is known of any job's place.
    if fresh.is_empty() {
        return judged;
    }
    for job in &JOBS {
        if let (Some(period), Some(stands)) = (job.schedule.period(), stands(job.place)) {
            judged.found.extend(job_judged(
                job,
                period,
                stands,
                &fresh,
                &judged.kept,
                &Beside { before, line },
                now,
            ));
        }
    }
    for one in &fresh {
        if one.reading.code != code {
            judged.found.push(item(
                &one.reading.machine,
                PROGRAM,
                "its scheduled jobs run a program built from other schedule code than the \
                 watch's checkout holds: cargo xtask schedule install, from a checkout of develop"
                    .to_owned(),
                now,
            ));
        }
    }
    judged
}

#[cfg(test)]
mod tests;
