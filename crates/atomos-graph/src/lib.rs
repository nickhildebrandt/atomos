// SPDX-License-Identifier: Apache-2.0

//! The one dependency model's engine (decision 0159).
//!
//! atomos reads many graphs: the order its modules run in, what a module's
//! cache epoch reaches, the order a build's steps and a machine's units
//! start in, what a change affects, and whether a service survives a
//! machine, a power feed or a site. Each used to be a walk written for the
//! place, with an order and a cycle report of its own -- five orders, five
//! ways of saying a cycle, eleven closures. This crate is the one place
//! they are written: one representation, one vocabulary of relations, one
//! algorithm for each question.
//!
//! - [`Builder`] and [`Graph`]: nodes of the caller's own type -- a
//!   module's name, an enum of a project's kinds -- groups that need `k` of
//!   their members, and edges that each say their [`Relation`] and the
//!   reason they were drawn.
//! - [`Graph::order`]: every node after what it depends on, in levels, or
//!   [`Cyclic`]: each cycle as the edges that make it.
//! - [`Graph::closure`] and [`Graph::chain`]: what a node reaches, and the
//!   shortest why -- [`Graph::chain_within`] through the nodes a caller
//!   admits, the way a failure took.
//! - [`Graph::scheduler`] and [`Graph::schedule`]: list scheduling -- which
//!   node to start next by a priority of the caller's, under the
//!   resources each holds, and a plan's length beside its lower bounds;
//!   [`Graph::bottom_levels`] and [`Graph::carried`] work out the
//!   priorities, the critical path's among them (roadmap M3.109).
//! - [`Graph::structure`]: the structure function -- what is down when
//!   some things fail -- and the minimal cut sets of order one and two.
//! - [`Graph::canonical`] and [`Graph::read`]: the graph in one stable
//!   text, the same bytes for the same graph, and read back from exactly
//!   that text (roadmap M3.108); a caller digests the bytes.
//!
//! **Deterministic to the byte.** A node's handle is its rank in the nodes'
//! own order and every walk visits neighbours in the edges' order, so the
//! same graph gives the same answer however it was handed over: a plan is
//! signed by its digest (Q-358). Measured against Datalog engines on a
//! project of 96,460 nodes, this crate took 6.5 ms for the order and 68 ms
//! for the cut sets, where ascent took seconds and changed its output
//! order with its threads ([measurement
//! 0146](../../../docs/measurements/0146-the-dependency-model-s-engine.md)).
//!
//! It is pure: no file, no process, no clock -- what the build script
//! derives a cache epoch with, the registry its order and, later, the
//! command line a project's risks read it alike.

#![forbid(unsafe_code)]

mod canonical;
mod closure;
mod graph;
mod order;
mod relation;
mod schedule;
mod structure;

pub use canonical::{Canonical, Malformed, NoRelation};
pub use closure::Direction;
pub use graph::{Builder, Error, Graph, Node, Step};
pub use order::{Cycle, Cyclic, Order};
pub use relation::{Relation, Strength};
pub use schedule::{
    Capacity, Exceeds, Machine, Resources, Running, Schedule, Scheduler, Span, TOKENS,
    Unschedulable, Work,
};
pub use structure::{CutSet, Structure};
