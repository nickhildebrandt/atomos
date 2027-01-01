// SPDX-License-Identifier: Apache-2.0

//! atomos's own replication of the volumes that do not replicate
//! themselves -- each a volume its workload's configuration acknowledges,
//! a single-instance application's local volume or a virtual machine's
//! disk -- decided alike by every party (decision 0127 as amended
//! 2026-12-30; the owner's F10 of 2026-12-20, D-20261226-1644 and
//! D-20261227-2253; replication-review §2).
//!
//! Such a volume has copies on the other machines its configuration names,
//! each pulled from its home by an incremental raw ZFS send, still
//! encrypted on the wire and at the copy. Exactly one machine serves it and
//! writes it: its **home**, the one the volume's record names. A planned
//! move takes it elsewhere without loss -- the source released before the
//! target takes it, one generation on -- and nothing moves by itself after
//! an unplanned failure: a lost machine's volume is started from a copy
//! only by one administrator's declaration. The generation, the fencing
//! token every copy checks before it pulls, keeps a machine that comes back
//! from writing into what moved on without it.
//!
//! - [`generation`]: the fencing token -- the site's, then the count of
//!   the volume's homes -- and its one written form.
//! - [`home`]: the machine the volume's record names, at its generation.
//! - [`moves`]: the planned move of a volume set, its eight steps and its
//!   way back, as a state machine that decides and does nothing.
//! - [`copies`]: what a copy pulls from whom, a former home's tail set
//!   aside, and how a copy's datasets stand.
//! - [`hub`]: what a site's backup hub pulls of a volume -- its newest
//!   snapshot, from the home alone -- and whose signatures it takes.
//! - [`resumption`]: whether a home resumes a cut send for a copy at
//!   another site: the remainder it asks held to its scope.
//! - [`retention`]: the thinning grid a home and its copies keep their
//!   snapshots by, a date judged only where its boot clock vouches for it.
//! - [`interval`]: how often a copy is made, and what a loss may cost.
//! - [`clock`] and [`timing`]: the boot clock a belief in a Lease rests on,
//!   and a Lease's times with the reasoning that makes two holders
//!   impossible, checked -- kept for the stores' Lease, which the sites'
//!   agreement builds on (D-20261229-2152-7).
//!
//! ## Why it is a crate of its own
//!
//! The programs that carry a move out and pull the copies, the build that
//! derives a volume's interval and prints its recovery point, and the model
//! check that proves the move's rules together take the same decisions.
//! §5 lets no crate both sides reach hold that (§5d rule 28), as with the
//! velocity brake. It does no I/O and reads no clock: its caller hands it
//! what it read and does what it answers, so that every rule is tested
//! without a cluster.

#![forbid(unsafe_code)]

pub mod clock;
pub mod copies;
pub mod generation;
pub mod home;
pub mod hub;
pub mod interval;
pub mod moves;
pub mod resumption;
pub mod retention;
pub mod timing;
