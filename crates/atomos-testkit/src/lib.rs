// SPDX-License-Identifier: Apache-2.0

//! What every test of the workspace takes: a program it [`run`]s to its
//! end, typed its input, what it says kept, within a [`timeout`] of its
//! own time that ends its whole process group -- the one way a test starts
//! a program, which gives it no bus and no state of the machine's; and the
//! configuration every property test runs by, its failing cases kept beside
//! the test that finds them again: [`properties`]; the one way a property
//! test draws a float from a range: [`floats`]; and whether a run compares
//! with its golden files or blesses them, the one reading of
//! `ATOMOS_BLESS`: [`golden`].
//!
//! And what a run needs of the machine it runs on: the [`own_time`] of a
//! piece of work, the clock less what its thread waited for a processor;
//! the [`processes`] a test's process started, and theirs, by which a test
//! finds its own and ends them; a state of the file system
//! [`watched`] for, looked at again as the kernel says its directory
//! changed; the builds a test runs weighed below the test and its
//! machines, and the load a timed bound met: [`contention`]; room for a
//! test's open [`descriptors`]; and a directory in the system's temporary
//! directory whose path does not depend on where the checkout lies, for a
//! test's sockets reached by their paths: [`shallow`]; and the system call
//! a thread is [`blocked`] in, as the kernel says it, looked at until it
//! says what a test waits for.
//!
//! And what a refusal withholds -- no part of a secret seeded where it
//! follows, no run of the input that is no word of the reader's -- judged
//! by the one oracle of every reader's property tests and fuzz targets:
//! [`withheld`]; and a binding's header [`probe`]: the C side its
//! generator wrote, compiled by clang over the library's headers and run,
//! its lines held to the Rust side's (decision 0422 section 7.2).
//!
//! And what a test makes on the file system: a second name it gives a file
//! -- a program run under another name, a hard link laid as data -- the
//! one place of the kit's that links: [`links`]; a tree of directories
//! made [`read_only`] for a while, every one of them, so that a store a
//! test makes unwritable keeps nothing anywhere; and a Git [`repository`]
//! a test makes, Git's housekeeping off in its own configuration, so that
//! no command run in it leaves a process behind.
//!
//! And a test's place in the run of the CI driver it is part of: the
//! [`case`] it picked as it ran, told to the run that times it, and the
//! directory of that run, [`driver_run`]; a verdict's [`decision_table`]
//! judged whole against its specification; and the [`workspace`]'s crates
//! as a test of the repository itself finds them in its checkout, and the
//! sources among them that compile a file of the tree in.
//! And a kept answer's key held to every input of the answer, each changed
//! alone: [`cache_key`].
//! And the one table of a confined program's breaker of memory it could
//! run, asked of its probe under its own layers and without its filter:
//! [`runnable`].
//!
//! The harness's jobs beyond these are crates of their own, built on this
//! one, each a development dependency of the crates whose tests use it
//! (CONTRIBUTING §5d rule 3): the programs a test writes, reads and
//! measures (`atomos-testkit-programs`), the machines it boots under QEMU
//! (`atomos-testkit-machines`), the buses and sessions of its own
//! (`atomos-testkit-bus`), its networks and ports (`atomos-testkit-network`),
//! the servers it stands up (`atomos-testkit-servers`), Debian's programs
//! it asks as oracles (`atomos-testkit-oracles`), and the deterministic
//! simulation of atomos's distributed parts (`atomos-testkit-simulation`).
//!
//! Level 1 is never proof on its own. Everything exposing a port, a user or a file
//! is proven at level 3 or 4 against a running system (§7).

#![forbid(unsafe_code)]

pub mod blocked;
pub mod cache_key;
pub mod case;
pub mod contention;
pub mod decision_table;
pub mod descriptors;
pub mod driver_run;
pub mod floats;
pub mod golden;
pub mod links;
pub mod observed;
pub mod own_time;
pub mod polled;
pub mod probe;
pub mod processes;
pub mod properties;
pub mod read_only;
pub mod repository;
pub mod run;
mod run_streams;
mod run_waits;
pub mod runnable;
pub mod shallow;
pub mod timeout;
pub mod watched;
pub mod withheld;
pub mod workspace;
