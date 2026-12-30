// SPDX-License-Identifier: Apache-2.0

//! The contract of a rollout: a planner's with the fleet, and a
//! reconciler's with the world (roadmap M16.12; atomos-migrations §2.5,
//! §2.7, §2.11 level 1).
//!
//! A [`Planner`] is handed the [`Fleet`] -- its groups as they are and the
//! migrations their modules declare -- and answers with the [`Plan`]: the
//! groups' budgets, their migrations in order, the limit of every wait.
//! Roadmap M16.2 builds the planner; the simulation runs it with every
//! reconciler.
//!
//! A [`Reconciler`] is handed the signed [`Plan`], the latest
//! [`Observation`] of the world and a [`Context`], and answers with a
//! [`Decision`]. It does no input or output: what it asks of the world is
//! an [`Effect`], carrying a [`Fence`] and written under a
//! [`Precondition`];
//! what it waits for is a [`Wait`], with its limit and its consequence.
//! Its only time is [`Context::now`], its only chance [`Context::draw`].
//!
//! What the world promises it, and nothing more:
//!
//! - an observation reaches it at most [`Limits::observation`] after it was
//!   read, in any order and perhaps twice;
//! - an effect reaches the world late or never, and is applied only if
//!   its precondition holds when it arrives and its fence -- the plan it
//!   was decided for and the lease it was decided under, the lease's
//!   generation and the incarnation it was granted to -- is the plan and
//!   the lease as they stand, judged by the fence alone, as an API server
//!   judges a write ([`write()`], the one judgement of every store
//!   the effects are written to); a reconciler fences an effect by a
//!   lease only while it holds it, which the invariants judge, not the
//!   world;
//! - the reconciler is taken down between any two effects of a decision,
//!   and the incarnation started after it sees nothing until its first
//!   observation, and holds the lease only once it has taken it again;
//! - a reconciler cut off may be taken for dead and another started while
//!   it still decides.
//!
//! What it promises the world (the invariants `atomos-migrate-simulator`
//! holds every run to): no budget exceeded for one tick; no irreversible
//! step before its group's finalisation; no finalisation while a member
//! runs an older binary generation; no effect that is not idempotent
//! repeated after a resume; every wait ended by its deadline; repair
//! admitted first while a group runs below its redundancy; no unit
//! isolated without an admission; complete only when the plan is carried
//! out; no effect under a lease its sender does not hold; and no halt
//! without a cause the world shows.

mod decision;
mod effect;
mod fleet;
mod identity;
mod observation;
mod plan;
mod time;

pub use decision::{Consequence, Decision, Halt, Wait, Waiting};
pub use effect::{Action, Effect, Fence, Judged, Precondition, Refusal, Standing, Store, write};
pub use fleet::{Fleet, FleetGroup};
pub use identity::{Group, Incarnation, LeaseGeneration, PlanDigest, Unit, Version};
pub use observation::{
    Admission, Admissions, GroupState, Lease, Mark, Observation, Progress, Service, System,
    UnitState,
};
pub use plan::{GroupPlan, Limits, Plan};
pub use time::Moment;

/// What the caller hands a reconciler besides the plan and the world:
/// its time, its life and its chance.
pub trait Context {
    /// Now, on the caller's clock.
    fn now(&self) -> Moment;

    /// The reconciler's life: another after every start.
    fn incarnation(&self) -> Incarnation;

    /// When this incarnation started, on the same clock.
    fn started(&self) -> Moment;

    /// A number drawn uniformly below `bound`, for jitter (§2.7: every
    /// retry is jittered); zero where `bound` is zero.
    fn draw(&mut self, bound: u64) -> u64;
}

/// A planner: the plan for a fleet (§2.5).
pub trait Planner {
    /// The plan that moves `fleet` to its target.
    fn plan(&mut self, fleet: &Fleet) -> Plan;
}

/// A reconciler: the next admissible step from the plan and what is
/// observed (§2.7).
pub trait Reconciler {
    /// The decision for `plan` from `observed`, at `context`'s now.
    fn reconcile(
        &mut self,
        context: &mut dyn Context,
        plan: &Plan,
        observed: &Observation,
    ) -> Decision;
}
