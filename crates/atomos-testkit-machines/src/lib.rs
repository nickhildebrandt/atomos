// SPDX-License-Identifier: Apache-2.0

//! The machines a test boots under QEMU, and what they said: the harness's
//! acceptance tests are the only place this project finds out whether an
//! image boots. The claims a machine is booted for are made in
//! `atomos-config` and answered on the machine by `atomos-testd`; this is
//! what gets them there.
//!
//! One machine, booted, and everything it said on its serial line:
//! [`qemu`]; what is on its screen, and keys pressed on its keyboard:
//! [`screen`]; the writes to a QEMU VGA card's registers its trace kept,
//! which time a mode set's black by QEMU's own events: [`vbe`]; a point of a
//! boot, its time by the kernel's clock, waited for within a liveness
//! bound, and a boot that hangs said with its whole console and its slowest
//! stretch: [`timed`]; and a software [`tpm`] a test asks as a program asks
//! the machine's, with an image's PCR-policy key of the run's own.
//!
//! A QEMU test's [`evidence`]: its phases' times and its machines'
//! consoles, kept whether it passed or failed, and every answer its
//! machines said of a claim, as [`claims`]; the journal its machines hand
//! out, in journald's export format as journald forwards it, read by the
//! format's one reader (`atomos_journal_export::forwarded`), and each stop
//! of a machine judged from that journal as its start is: [`stops`]; and a
//! run of the acceptance
//! tests [`measured`] for coverage, each machine's programs counting onto a
//! share of its own, and a directory of atomos's programs a test hands
//! `--programs`, each a link: [`programs`]; and the run of QEMU acceptance
//! tests whose image steps a test shares with the run's others, or compares
//! with them (D-20261229-1656): [`steps_of_the_run`].
//!
//! And what real terminals send a program for every key, and their
//! answers to its queries, recorded in a machine of their own:
//! [`terminal_peers`].
//!
//! What a machine boots from: a [`uki`] as small as systemd-boot takes for
//! an entry of its menu, the one every test of an ESP lays on it; the
//! Secure Boot db keys a test signs one with: [`secure_boot`]; a whole disk
//! of the machine a test runs on, which a test that is not root is refused
//! writing onto: [`disks`]; and whether two files hold the same bytes, a
//! raw disk of twenty gigabytes compared a mebibyte at a time for what it
//! holds: [`sparse`].
//!
//! And the configurations tests build: the schema's pairwise
//! [`variants`], each the project of one machine a command reads, in rows
//! that between them hold every pair of levels of every two factors:
//! [`pairwise`].
//!
//! Two factors of two levels each, every pair of their levels in a row of
//! its own:
//!
//! ```
//! use atomos_testkit_machines::pairwise;
//!
//! let rows = pairwise::rows(&[2, 2], &|_| false).expect("every pair fits");
//! assert_eq!(rows.len(), 4);
//! ```

#![forbid(unsafe_code)]

pub mod claims;
pub mod disks;
pub mod evidence;
pub mod measured;
pub mod pairwise;
pub mod programs;
pub mod qemu;
pub mod screen;
pub mod secure_boot;
pub mod sparse;
pub mod steps_of_the_run;
pub mod stops;
pub mod terminal_peers;
pub mod timed;
pub mod tpm;
pub mod uki;
pub mod variants;
pub mod vbe;
