// SPDX-License-Identifier: Apache-2.0

//! `atomos-hotplug`'s parts, a library beside the program for its
//! integration tests alone (§5d rule 4): the service that decides which
//! interface of a USB device gets its driver, and when (decision 0310; the
//! owner, 2026-12-23 06:24). The decision itself is
//! [`atomos_init::peripherals`], which PID 1 makes too.
//!
//! - [`kernel`]: the kernel's announcements that make a round due;
//! - [`presence`]: whether a person is at the machine, from logind, and the
//!   latch on its `Lock`;
//! - [`service`]: the rounds that bring the bus into line;
//! - [`opening`]: every gate opened where the service cannot run;
//! - [`program`]: the run, round after round;
//! - [`journal`]: the messages more than one place says;
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   words;
//! - [`media`]: the media service, a second program of the same
//!   announcements and presence: a person's stick or card mounted for the
//!   person at the seat (the coordinator's R31-11).

#![forbid(unsafe_code)]

pub mod command_line;
pub mod journal;
pub mod kernel;
pub mod media;
pub mod opening;
pub mod presence;
pub mod program;
pub mod service;
