// SPDX-License-Identifier: Apache-2.0

//! The planner and the executor of migrations, and the contract they keep
//! with the fleet (roadmap M16.2, M16.7, M16.12; atomos-migrations §2.5,
//! §2.7, §2.11).
//!
//! The planner ([`planner`]) is a pure function from the fleet as it is
//! observed, the signed target and the modules' declarations to the plan:
//! a directed acyclic graph of migration instances, the same to the byte
//! for the same inputs.
//!
//! The executor is a level-triggered reconciler: at every moment it
//! compares the signed plan with what it observes of the fleet, and takes
//! the next admissible step. It keeps nothing it cannot derive again from
//! the plan and an observation (decision 0098: a run cut off goes on where
//! the machine is). [`contract`] is the boundary it has with the world, and
//! the one the deterministic simulation (`atomos-migrate-simulator`) drives
//! it through: an [`Observation`](contract::Observation) in, a
//! [`Decision`](contract::Decision) out -- effects fenced by the plan's
//! digest and the lease's generation, each written with its optimistic
//! precondition, and every wait with its limit and its declared
//! consequence -- and time and chance only from the
//! [`Context`](contract::Context) the caller hands in. The library does no
//! input or output of its own, so that the device's updater, the cluster
//! controller and the driver host it alike (§2.7, "one library, three
//! hosts"), and so that a simulation can run it whole.
//!
//! The executor ([`executor`]) is that reconciler: every unit's stage of
//! the per-unit state machine derived from the plan and one observation,
//! its next step asked under the fence, every wait with its limit and the
//! consequence its kind declares.
//!
//! A reconciler is written against [`Reconciler`](contract::Reconciler):
//!
//! ```
//! use atomos_migrate::contract::{
//!     Context, Decision, Observation, Plan, Reconciler,
//! };
//!
//! /// A reconciler that only ever takes the rollout's lease.
//! #[derive(Debug)]
//! struct Patient;
//!
//! impl Reconciler for Patient {
//!     fn reconcile(
//!         &mut self,
//!         context: &mut dyn Context,
//!         plan: &Plan,
//!         _observed: &Observation,
//!     ) -> Decision {
//!         Decision::Acquire(plan.lease_wait(context.incarnation(), context.started()))
//!     }
//! }
//! ```

#![forbid(unsafe_code)]

pub mod contract;
pub mod executor;
pub mod planner;
