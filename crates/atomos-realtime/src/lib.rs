// SPDX-License-Identifier: Apache-2.0

//! The grant of realtime scheduling (decision 0253, R22.47, M22.150): the
//! one process that holds `CAP_SYS_NICE`.
//!
//! A thread that must keep a deadline -- the compositor's KMS thread,
//! committing a frame before the screen's next refresh, and the sound
//! server's data threads, filling the card's buffer before it runs dry --
//! is scheduled ahead of every ordinary thread once it holds a realtime
//! policy. No person's program may set one for itself: the units of the
//! desktop's services are run with `RestrictRealtime=yes`, and nobody's
//! realtime priority limit is raised. Instead the thread asks this service
//! on the system bus, over RealtimeKit's interface, which PipeWire and
//! Mutter speak already ([`service`]); the service judges who asks by the
//! bus's pidfd of the caller ([`caller`]) and grants a bounded policy to a
//! thread of the caller's own ([`grant`]), within a limit of calls per user
//! ([`rate`]) and of threads a user holds at realtime ([`held`]), demoted
//! where they starve ordinary threads ([`canary`]).
//!
//! It is a process of its own, apart from the login daemon, which R22.47
//! first named for it: the login daemon runs PAM, reads the passwords'
//! hashes as a member of `shadow`, and holds no capability, and keeps every
//! other user's processes out of its `/proc`. This service holds one
//! capability, reads the callers' `/proc/<pid>/limits` and task lists, and
//! answers every user on the system bus -- what neither should share with
//! the other (decision 0253).
//!
//! A library for what else links it: the program's own `main`, the tests
//! in `tests/`, the fuzz target `read_realtime_files`, and the module that
//! writes its unit. Its command line's tree, by which `main` reads its
//! words, is [`command_line`].

#![forbid(unsafe_code)]

pub mod caller;
pub mod canary;
pub mod command_line;
pub mod grant;
pub mod held;
pub mod journal;
pub mod limits;
pub mod rate;
pub mod service;

/// The shared objects the program is linked against, beside the loader:
/// Debian's, by the names decision 0039 gives them.
pub const LINKED: [&str; 2] = ["libc.so.6", "libgcc_s.so.1"];
