// SPDX-License-Identifier: Apache-2.0

//! The deterministic simulation of the planner and the executor of
//! migrations (roadmap M16.12; atomos-migrations §2.11 level 1): a
//! reconciler run against an in-memory fleet of units, groups, budgets
//! and a clock, with an adversary between them that crashes units, holds
//! back, reorders and repeats observations, fails steps, cuts the driver
//! off, takes the reconciler down between any two of its effects and
//! takes it for dead while it decides on -- and every run held to the
//! invariants, judged against the fleet. Test code, never shipped.
//!
//! - [`scenario`]: what one run simulates, drawn from one seed.
//! - [`run`]: the scheduler, one queue in one deterministic order.
//! - [`trace`]: the run's record, the same bytes for the same scenario.
//! - [`invariants`]: the rules every trace is judged by.
//! - [`planner`]: the planner of roadmap M16.2, the plan for a scenario's
//!   fleet, each group's budget from its redundancy by the structure
//!   function.
//! - [`reference`](mod@reference): the smallest reconciler that keeps
//!   the contract, and the breakers that prove each invariant's checker.
//! - [`entropy`]: the one source of chance.
//!
//! The planner (roadmap M16.2) runs under it as a
//! [`Planner`](atomos_migrate::contract::Planner), and the executor
//! (roadmap M16.7) will as a
//! [`Reconciler`](atomos_migrate::contract::Reconciler):
//!
//! ```
//! use atomos_migrate_simulator::planner::planner;
//! use atomos_migrate_simulator::reference::Reference;
//! use atomos_migrate_simulator::run::simulate;
//! use atomos_migrate_simulator::scenario::Scenario;
//!
//! let scenario = Scenario::generate(7);
//! let simulation = simulate(&scenario, planner(), Reference::new);
//! assert!(simulation.violations.is_empty(), "{}", simulation.trace);
//! // The same seed, the same trace to the byte.
//! let again = simulate(&scenario, planner(), Reference::new);
//! assert_eq!(simulation.trace.to_string(), again.trace.to_string());
//! ```

#![forbid(unsafe_code)]

pub mod entropy;
pub mod invariants;
pub mod planner;
pub mod reference;
pub mod run;
pub mod scenario;
pub mod trace;
mod world;
