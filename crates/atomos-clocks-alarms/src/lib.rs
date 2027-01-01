// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `atomos-clocks-alarms`, the Clocks' alarm service of the atomos Desktop
//! (decision 0138): a person's alarms and timers, kept and rung while
//! Clocks is closed, the machine woken for them through `atomos-wake`.
//!
//! The program is `src/main.rs`; this library holds what it is made of,
//! so that its tests reach it (CONTRIBUTING §5d rule 4). The interface
//! Clocks asks it over is `atomos-clocks-interface`'s, which both programs
//! share. Its command line's tree, by which `main` reads its words before
//! GLib starts, is [`command_line`].

#![forbid(unsafe_code)]

pub mod bell;
pub mod clocks;
pub mod command_line;
pub mod engine;
pub mod journal;
pub mod live;
pub mod messages;
pub mod program;
pub mod service;
pub mod store;
pub mod wake;
