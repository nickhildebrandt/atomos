// SPDX-License-Identifier: Apache-2.0

//! A unit's course: where it stands in its rollout, derived again from the
//! plan and one observation alone (roadmap M16.7; atomos-migrations §2.7;
//! decision 0098, "a run cut off goes on where the machine is").
//!
//! What the world shows of a unit -- its admission, whether it serves, the
//! generation it runs, has blessed or tries, its groups' marks and
//! effective generation -- implies the events it went through. They are
//! read in the order of the diagram and moved through
//! [`Machine::after`], the one function that moves a unit; so a unit's
//! stage is the end of a path the diagram admits, or the unit is one the
//! plan does not account for ([`Deviation`]). An admission the world does
//! not show was never granted: the line passes through it only where the
//! unit holds one, or has given it back by leaving the line or rejoining.
//! Then the wait of the stage it reached is begun where the world says it
//! began, and where that has run out by now, its consequence is the last
//! event.

use atomos_modulekit::migration::names::Generation;

use crate::contract::{
    Admission, Consequence, Moment, Observation, Plan, Progress, Service, System, Unit, UnitState,
    Wait, Waiting,
};
use crate::executor::machine::{Event, Inadmissible, Machine, Stage};

/// The events of the diagram's line, in order: the `n`th leads to the
/// `n + 1`th stage.
const LINE: [Event; 9] = [
    Event::Prepared,
    Event::Admitted,
    Event::Isolating,
    Event::Isolated,
    Event::Hopping,
    Event::OnTrial,
    Event::Blessed,
    Event::Rejoined,
    Event::Finalised,
];

atomos_error::error! {
    /// What the world shows of a unit that the plan does not account for:
    /// nothing is asked of it. The halt on it is the halt on the fleet's
    /// signals, the executor's second part (roadmap M16.7, its note of
    /// 2026-12-25: a deviation the plan did not intend is warned of and halts,
    /// never reconciled).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Deviation {
        /// Its facts are no path of the diagram: out of service, writing or on
        /// trial without an admission.
        #[error(transparent)]
        Path(#[from] Inadmissible),
        /// It writes or tries a generation the plan does not move it to.
        #[error("{unit} tries {generation}, which the plan does not move it to")]
        Generation {
            /// The unit.
            unit: Unit,
            /// The generation it writes or tries.
            generation: Generation,
        },
    }
}

/// A unit's course, as one observation shows it at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Course {
    /// The unit, as the world shows it.
    state: UnitState,
    /// Its admission for the plan, where it holds one.
    admission: Option<Admission>,
    /// Where it stands.
    machine: Machine,
    /// What it waits for in its stage -- or, in an exit a wait led to, the
    /// wait that ended unmet.
    wait: Option<Wait>,
}

impl Course {
    /// The course of `unit` under `plan`, from `observed`, at `now`; none
    /// where the observation does not show the unit.
    ///
    /// # Errors
    ///
    /// [`Deviation`] where what the world shows of it is no step of the
    /// plan: out of service, writing or on trial without an admission, or
    /// writing or trying another generation than the plan's target.
    #[must_use]
    pub fn of(
        plan: &Plan,
        observed: &Observation,
        unit: Unit,
        now: Moment,
    ) -> Option<Result<Self, Deviation>> {
        let state = *observed.unit(unit)?;
        let admission = observed
            .admissions
            .of(unit)
            .filter(|admission| admission.plan == plan.digest)
            .copied();
        Some(Self::derived(plan, observed, state, admission, now))
    }

    /// The course of a unit shown as `state`, admitted by `admission`.
    fn derived(
        plan: &Plan,
        observed: &Observation,
        state: UnitState,
        admission: Option<Admission>,
        now: Moment,
    ) -> Result<Self, Deviation> {
        if let System::Writing { to: generation } | System::OnTrial { to: generation } =
            state.system
            && generation != plan.target
        {
            return Err(Deviation::Generation {
                unit: state.unit,
                generation,
            });
        }
        let events = history(plan, observed, &state, admission.is_some());
        let mut machine = Machine::along(events)?;
        let wait = waited(plan, &state, admission, machine.stage());
        if let Some(wait) = wait.filter(|wait| now >= wait.until()) {
            // Never refused: `waited` gives the stages before migrating
            // only waits that release (an isolation, an admission), and
            // those from migrating to rejoining only waits that hold, which
            // is what the machine admits in each.
            machine = machine.after(Event::Expired(wait.consequence()))?;
        }
        Ok(Self {
            state,
            admission,
            machine,
            wait,
        })
    }

    /// The unit, as the world shows it.
    #[must_use]
    pub fn state(&self) -> &UnitState {
        &self.state
    }

    /// Its admission for the plan, where it holds one.
    #[must_use]
    pub fn admission(&self) -> Option<Admission> {
        self.admission
    }

    /// Where it stands.
    #[must_use]
    pub fn stage(&self) -> Stage {
        self.machine.stage()
    }

    /// What it waits for in its stage, or the wait that ended unmet and
    /// led it to its exit.
    #[must_use]
    pub fn wait(&self) -> Option<Wait> {
        self.wait
    }
}

/// The events what the world shows of a unit implies it went through, in
/// the order of the diagram.
fn history(plan: &Plan, observed: &Observation, state: &UnitState, admitted: bool) -> Vec<Event> {
    let target = plan.target;
    // How far along the line the facts reach, and the exit it left by.
    let (reached, exit) = match state.system {
        System::Blessed if state.blessed >= target => {
            // Once blessed, its admission is given back by its rejoining
            // alone: without one, and in service or failed since, it is
            // back.
            let back = !admitted && matches!(state.service, Service::Serving | Service::Down);
            let finalised = plan.groups_of(state.unit).all(|group| {
                observed
                    .group(group.group)
                    .is_some_and(|group| group.effective >= target)
            });
            (7 + usize::from(back) + usize::from(back && finalised), None)
        }
        System::FellBack { from } if from == target => (5, Some(Event::FellBack)),
        System::OnTrial { .. } => (6, None),
        System::Writing { .. } => (5, None),
        // Its system as it was: where it stands is its admission's and
        // its service's to say.
        System::Blessed | System::FellBack { .. } => match state.service {
            Service::Serving | Service::Down if !admitted => {
                (usize::from(prepared(plan, observed, state.unit)), None)
            }
            Service::Serving | Service::Down => (2, None),
            Service::Isolating => (3, None),
            Service::Isolated => (4, None),
            // Coming back before it migrated while it still holds its
            // admission: no path of the plan, since a release gives the
            // admission back as it brings the unit back (§2.7) -- an
            // uncordon by hand, or by a store that writes the two apart,
            // does not -- so that the admission would hold its budget with
            // no deadline.
            Service::Rejoining if admitted => (2, Some(Event::Rejoined)),
            // Coming back before it migrated: its admission given back.
            Service::Rejoining => (2, Some(Event::Expired(Consequence::Release))),
        },
    };
    // The admission the world does not show was never granted, unless the
    // unit gave it back: by an exit, or by rejoining once blessed.
    let granted = admitted || exit.is_some() || reached > 7;
    LINE.iter()
        .copied()
        .take(reached)
        .filter(|&event| granted || event != Event::Admitted)
        .chain(exit)
        .collect()
}

/// Whether `unit` is ready to leave service: the expands of every group it
/// is a member of done, as their marks show (§2.5 point 3; §2.6, "prepare,
/// then isolate").
fn prepared(plan: &Plan, observed: &Observation, unit: Unit) -> bool {
    plan.groups_of(unit).all(|group| {
        observed.group(group.group).is_some_and(|state| {
            group.expands().all(|(place, _)| {
                state
                    .mark(place)
                    .is_some_and(|mark| mark.progress == Progress::Done)
            })
        })
    })
}

/// What a unit whose course reached the stage `reached` waits for, begun
/// where the world says it began: until it migrated, its admission bounds
/// its isolation from the grant and its hop's beginning by the end the
/// grant recorded, whether it answers or not; from then on, a unit that
/// does not answer waits for its repair, one that does for its stage's
/// step. None where it waits for nothing of its own.
fn waited(
    plan: &Plan,
    state: &UnitState,
    admission: Option<Admission>,
    reached: Stage,
) -> Option<Wait> {
    let unit = state.unit;
    let (waiting, since) = match reached {
        // The isolation is asked at the admission, and counted from it.
        // The `?` never returns: `history` reaches admitted, isolating and
        // isolated only where the unit holds its admission.
        Stage::Admitted | Stage::Isolating => (Waiting::Isolation(unit), admission?.since),
        // The hop is asked once the unit is isolated, and begins before
        // its admission ends, where the grant recorded the end: the
        // deadline is in one place. The `?` never returns, as above.
        Stage::Isolated => {
            let admission = admission?;
            let waiting = Waiting::Admission(unit);
            return Some(Wait::ending(waiting, admission.since, admission.until));
        }
        Stage::Migrating | Stage::Verifying | Stage::Rejoining
            if state.service == Service::Down =>
        {
            (Waiting::Repair(unit), state.service_since)
        }
        // The hop is counted from its beginning: the moment its system
        // began writing the target into its free slot.
        Stage::Migrating => (Waiting::Hop(unit), state.system_since),
        Stage::Verifying => (Waiting::Trial(unit), state.system_since),
        Stage::Rejoining => (Waiting::Rejoin(unit), state.system_since),
        Stage::Planned
        | Stage::Prepared
        | Stage::Observed
        | Stage::Done
        | Stage::Released
        | Stage::FallenBack
        | Stage::Held => return None,
    };
    plan.wait(waiting, since)
}
