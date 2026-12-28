// SPDX-License-Identifier: Apache-2.0

//! The broker that wakes a suspended machine for a person's alarm
//! (decision 0138): the one process that holds `CAP_WAKE_ALARM`.
//!
//! A person's alarm service, `atomos-clocks-alarms`, asks it on a socket of
//! systemd's for one moment of the boot clock; the broker keeps a
//! `CLOCK_BOOTTIME_ALARM` timer per person set to it, and the kernel
//! programs the real-time clock with the earliest of every such timer when
//! the machine suspends. Nothing else of the broker's takes part in the
//! wake, and it decides nothing about sleep.
//!
//! A library for its own `main` and the tests in `tests/`. Where it
//! listens, whom it answers and the request and answer it reads and writes
//! are `atomos-wake-interface`'s, which the alarm service, the module that
//! writes the units and the fuzz target `read_wake_request` link in its
//! place (CONTRIBUTING §5d rule 4).
//!
//! - [`peer`]: who may ask -- the one unit it allows, judged by
//!   `atomos_peer`.
//! - [`wakes`]: the wakes held, one per person, and the bounds.
//! - [`serving`]: the socket, the timers and the loop.
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   words.

#![forbid(unsafe_code)]

pub mod command_line;
pub mod peer;
pub mod serving;
pub mod wakes;
