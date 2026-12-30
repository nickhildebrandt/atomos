// SPDX-License-Identifier: Apache-2.0

//! The executor of a rollout (roadmap M16.7; atomos-migrations §2.7): a
//! level-triggered reconciler that compares the signed plan with what it
//! observes and takes the next admissible step, keeping nothing it cannot
//! derive again (decision 0098: a run cut off goes on where the machine
//! is).
//!
//! Every unit of the plan is at one stage of the per-unit state machine
//! ([`machine`]), derived from one observation ([`course`]); the stage says
//! the step the executor asks of the world -- an isolation, a hop, a
//! rejoin -- and the wait it then makes, with its limit and the
//! consequence §2.7's table declares for it. A wait that ran out is the
//! whole decision: its halt, recorded by the world; once the world shows
//! the rollout halted, the admissions of the units released before they
//! migrated, or fallen back by their own assessment, are given back, and
//! nothing else moves until an act of the `rollout` right resumes it
//! (decision 0096). Every effect is fenced by the plan's digest and the
//! lease this incarnation holds, and written against the version it was
//! decided from.
//!
//! Part 1 of the row is the unit's course: the admission of units against
//! their groups' budgets, the groups' migrations, the halt on the fleet's
//! signals and its resume, the re-plan hold and the start by the schedule
//! are its part 2 (`migrateexec2`), finalisation roadmap M16.10's; until
//! then the executor admits nothing and never says the plan complete.

pub mod course;
pub mod machine;

use crate::contract::{
    Action, Context, Decision, Effect, Fence, Halt, Observation, Plan, Precondition, Reconciler,
    Service,
};
use crate::executor::course::Course;
use crate::executor::machine::Stage;

/// The executor. It keeps nothing: every decision is derived from the
/// plan, one observation and the context alone, so that an incarnation
/// started again decides as the one before it would have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Executor;

impl Executor {
    /// The executor.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Reconciler for Executor {
    fn reconcile(
        &mut self,
        context: &mut dyn Context,
        plan: &Plan,
        observed: &Observation,
    ) -> Decision {
        let now = context.now();
        // A unit the plan does not account for -- out of service without
        // an admission -- is no step of it: nothing is asked of it.
        let courses: Vec<Course> = plan
            .units
            .iter()
            .filter_map(|&unit| Course::of(plan, observed, unit, now)?.ok())
            .collect();
        let releases: Vec<Action> = courses.iter().filter_map(release).collect();
        if let (Some(halt), true) = (observed.halted, releases.is_empty()) {
            return Decision::Halt(halt);
        }
        let me = context.incarnation();
        let Some(lease) = observed.lease.filter(|lease| lease.holder == me) else {
            let wait = plan.lease_wait(me, context.started());
            if now >= wait.until() {
                return Decision::Halt(Halt::Expired(wait.waiting()));
            }
            return Decision::Acquire(wait);
        };
        let fence = Fence {
            plan: plan.digest,
            lease: lease.generation,
            holder: me,
        };
        let fenced = |action| Effect { fence, action };
        if observed.halted.is_some() {
            return Decision::Act {
                effects: releases.into_iter().map(fenced).collect(),
                waits: Vec::new(),
            };
        }
        // A wait run out, or a unit fallen back: the halt alone, so that no
        // effect lost or late leaves a unit given back and the rollout
        // going on.
        if let Some(cause) = courses.iter().find_map(halt) {
            return Decision::Act {
                effects: vec![fenced(Action::Halt { cause })],
                waits: Vec::new(),
            };
        }
        Decision::Act {
            effects: courses
                .iter()
                .filter_map(|course| step(plan, course))
                .map(fenced)
                .collect(),
            waits: courses.iter().filter_map(Course::wait).collect(),
        }
    }
}

/// What `course` asks of the world to move its unit to its next stage:
/// nothing of a unit that does not answer, nor of one whose next stage is
/// the world's own to reach -- its isolation's end, its hop's, its trial's
/// -- or another part's to ask.
fn step(plan: &Plan, course: &Course) -> Option<Action> {
    let state = course.state();
    let unit = state.unit;
    let precondition = Precondition::Version(state.version);
    match (course.stage(), state.service) {
        (_, Service::Down) => None,
        (Stage::Admitted, _) => Some(Action::Isolate { unit, precondition }),
        (Stage::Isolated, _) => Some(Action::Hop {
            unit,
            to: plan.target,
            precondition,
        }),
        (Stage::Rejoining, Service::Isolating | Service::Isolated) => {
            Some(Action::Rejoin { unit, precondition })
        }
        _ => None,
    }
}

/// Why `course` halts the rollout, where it does: the wait that led its
/// unit to an exit ran out, or the unit fell back by its own assessment
/// while it holds its admission.
fn halt(course: &Course) -> Option<Halt> {
    match course.stage() {
        Stage::FallenBack if course.admission().is_some() => {
            Some(Halt::FellBack(course.state().unit))
        }
        Stage::Released | Stage::Held => course.wait().map(|wait| Halt::Expired(wait.waiting())),
        _ => None,
    }
}

/// The release of `course`'s admission, where its unit left the rollout
/// before it migrated or fell back, and still holds it: it rejoins as it
/// was.
fn release(course: &Course) -> Option<Action> {
    match (course.stage(), course.admission()) {
        (Stage::Released | Stage::FallenBack, Some(admission)) => Some(Action::Release {
            unit: admission.unit,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
