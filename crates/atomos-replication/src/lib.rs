// SPDX-License-Identifier: Apache-2.0

//! atomos's own replication of the volumes that do not replicate
//! themselves -- each a volume its workload's configuration acknowledges,
//! a single-instance application's local volume or a virtual machine's
//! disk -- decided alike by every party (decision 0127; the owner's F10
//! and its addendum of 2026-12-20; replication-review §2).
//!
//! Such a volume has copies on the other machines its configuration names,
//! each pulled from its holder by an incremental raw ZFS send, still
//! encrypted on the wire and at the copy. Exactly one machine holds it --
//! serves it and writes it -- at a time: the machine its Kubernetes Lease
//! names, which renews the Lease, fences itself before its belief ends
//! when it cannot -- quiescing the volume, so that no copy is ever received
//! over writes nobody snapshotted -- and is
//! taken over only by a copy holder that waited out the Lease, holds the
//! newest copy, and raised the volume's generation, the fencing token every
//! copy checks before it pulls.
//!
//! - [`generation`]: the fencing token -- the site's, then the Lease's
//!   transitions -- and its one written form.
//! - [`clock`]: the boot clock every belief rests on.
//! - [`timing`]: the Lease's times, and the reasoning that makes two
//!   holders impossible, checked.
//! - [`lease`]: the node agent's decisions for one volume -- holding,
//!   fencing, taking over, starting, draining -- as a state machine that
//!   decides and does nothing.
//! - [`copies`]: what a copy pulls from whom, a former holder's tail set
//!   aside, and how a copy's datasets stand.
//! - [`hub`]: what a site's backup hub pulls of a volume -- its newest
//!   snapshot, from the holder alone -- and whose signatures it takes.
//! - [`resumption`]: whether a holder resumes a cut send for a copy at
//!   another site: the resume token held to its scope.
//! - [`retention`]: the thinning grid a holder and its copies keep their
//!   snapshots by, a date judged only where its boot clock vouches for it.
//! - [`interval`]: how often a copy is made, and what a loss may cost.
//!
//! ## Why it is a crate of its own
//!
//! The node agent on every machine with a copy holds the Lease and decides the
//! pulls; the build derives a volume's interval and prints its recovery point;
//! the model check proves the rules together. §5 lets no crate both sides reach
//! hold that (§5d rule 28), as with the velocity brake. It does no I/O and
//! reads no clock: the agent hands it what it read and does what it answers, so
//! that every rule is tested without a cluster.

#![forbid(unsafe_code)]

pub mod clock;
pub mod copies;
pub mod generation;
pub mod hub;
pub mod interval;
pub mod lease;
pub mod resumption;
pub mod retention;
pub mod timing;
