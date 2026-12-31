// SPDX-License-Identifier: Apache-2.0

//! What the upstream watch judges every scheduled job's liveness by, where
//! each job runs (decision 0147 as decision 0412 point 3 amends it: "a job
//! whose last good run is older than twice its period is a date item"; the
//! brief jobsalive): each run's start and end recorded where it runs
//! ([`ends`], by the service's own `ExecCondition=` and `ExecStopPost=`),
//! each job's newest result by its own record ([`results`]), and each
//! machine's reading of its jobs as systemd keeps them ([`reading`]),
//! taken by the scheduled job `jobs-read` and kept beneath the person's
//! state. The judging itself is the watch's, a program of its own that
//! links this library (`atomos-watch`'s `liveness`); what is here is what
//! the driver's own commands write and read -- `cargo xtask __schedule began`,
//! `ended` and `run jobs-read` --, in the one form each record has.

pub mod ends;
pub mod reading;
pub mod results;

use jiff::SignedDuration;

use crate::schedule::{Job, Place};

/// The mode of every record kept here: the account's alone. A run's last
/// line is kept in its record of ends and in the machine's reading, and
/// may hold what only that machine keeps -- a crash's place not yet
/// mended, an address, an advisory still embargoed --, so no other account
/// of a machine several lanes share reads it; the watch, whose account
/// pulls the readings, publishes none of it.
pub const RECORDS: u32 = 0o600;

/// Which machines' readings a job's place names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stands {
    /// Every machine read: each installs it.
    EveryMachine,
    /// One machine read at least: a class each member of which takes a
    /// share.
    SomeMachine,
    /// The machine the watch runs on, the router's VM.
    WatchingMachine,
    /// The machine of this name.
    Machine(&'static str),
}

/// Which machines' readings `place` names: the router's VM is the machine
/// the upstream watch runs on, its job's place; the test laptop none, whose
/// job D-20261229-1147-8 ended; a VM of the landing pool none, whose jobs a
/// landing starts, of no period.
#[must_use]
pub fn stands(place: Place) -> Option<Stands> {
    match place {
        Place::GateMachines => Some(Stands::EveryMachine),
        Place::IdleBuildMachines | Place::OneIdleBuildMachine => Some(Stands::SomeMachine),
        Place::RouterVm => Some(Stands::WatchingMachine),
        Place::ReleaseVm | Place::GuardVm => place.machine().map(Stands::Machine),
        Place::TestLaptop | Place::LandingPool => None,
    }
}

/// Whether the watch judges `job`'s liveness: a job of a period, at a
/// place that holds jobs.
#[must_use]
pub fn judges(job: &Job) -> bool {
    job.schedule.period().is_some() && stands(job.place).is_some()
}

/// A duration as a person reads an age: days and hours, hours and
/// minutes, or minutes, whole; a negative one as nought.
#[must_use]
pub fn age(age: SignedDuration) -> String {
    // Whole hours and minutes of the duration, jiff's; a day of an age is
    // 24 of its hours, not a date's.
    let (hours, minutes) = (age.as_hours().max(0), age.as_mins().max(0));
    let (days, hours, minutes) = (hours / 24, hours % 24, minutes % 60);
    match (days, hours) {
        (0, 0) => format!("{minutes} min"),
        (0, _) => format!("{hours} h {minutes} min"),
        _ => format!("{days} d {hours} h"),
    }
}

#[cfg(test)]
mod tests;
