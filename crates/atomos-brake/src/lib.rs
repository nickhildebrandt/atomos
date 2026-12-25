// SPDX-License-Identifier: Apache-2.0

//! The velocity brake (decision 0097): one mechanism for every
//! security-critical act atomos executes, wherever it takes effect.
//!
//! A single act never brakes. What is counted is many acts of one
//! [`class`](class::Class) by one actor -- an administrator, by name, never a
//! key -- in two sliding windows, an hour and a day, each weighted by its
//! effect: a publish that adds 300 administrators counts 300, not one. At
//! half a class's [`limit`](limits::Limit) an alert goes out; an act that
//! would take the count past the limit is **blocked**, whole, and stays
//! blocked until administrators **approve** it -- unless its actor holds
//! full rights, whom no count ever blocks: their act passes, is said, and
//! stays an alert until a second administrator acknowledges it (the owner,
//! 2026-12-24 14:52). There is no waiting time anywhere: a blocked act does
//! not pass by being left alone, and an approved one passes at once (the
//! owner, 2026-12-16).
//!
//! - [`class`]: the closed catalogue of classes, each with what one act is,
//!   its absolute default limits and the executors that count it.
//! - [`limits`]: the limits an executor holds acts to, as the image carries
//!   them.
//! - [`kept`]: the entries a version keeps workloads' data in, as the image
//!   carries them -- each one a newer version no longer keeps a deletion.
//! - [`clock`]: how long ago an entry was made -- the least the wall clock,
//!   the boot's monotonic clock and the TPM's clock say, so that no clock
//!   set forward shortens a window.
//! - [`ledger`]: the executor's own record of every act it decided, the
//!   leaves of a log of `atomos-ledger` (decision 0307), kept for the
//!   security evidence's period by authenticated time; the counts are a
//!   function of it, never a number of their own that a restart could lose.
//! - [`approval`]: what administrators sign to let named statements pass --
//!   a plan before an executor sees them, a release after one blocked them;
//!   four eyes where the project has several administrators, the one alone
//!   where it has one.
//! - [`critical`]: the closed list of acts that want four eyes where
//!   several administrators are trusted, whatever their number.
//! - [`declaration`]: what a version declares of whom its machine trusts
//!   and how it brakes, written one way and digested into its image.
//! - [`decision`]: an act judged against the ledger, the limits and the
//!   clock: passed, alerted, exceeded -- an administrator of full rights,
//!   whom no count blocks -- or blocked.
//! - [`metrics`]: the whole evaluation in the exposition format monitoring
//!   reads, every class and window present at every reading.
//!
//! It does no I/O: each executor adapts its ledger, its clock and its
//! statements to it, and the command line computes the same functions only
//! to show and to warn, never to decide -- the limiter stands apart from
//! what it limits.

#![forbid(unsafe_code)]

pub mod approval;
pub mod class;
pub mod clock;
pub mod critical;
pub mod decision;
pub mod declaration;
pub mod kept;
pub mod ledger;
pub mod limits;
pub mod metrics;
mod names;
