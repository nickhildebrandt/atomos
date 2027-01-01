// SPDX-License-Identifier: GPL-3.0-or-later

//! The settings daemon of the atomos Desktop (decision 0215, roadmap
//! M22.19), its first slice: the person's session's power -- the panel's
//! brightness with a step and a floor, the dim, the lock, the dark display
//! and the suspend of an absence, logind's inhibitors honoured, the lid
//! and the battery's warnings --, Bluetooth (decision 0226) and the sound's
//! volumes (decision 0241) -- one process without GLib, speaking D-Bus
//! through `atomos-dbus`, ported from gnome-settings-daemon's power plugin.
//!
//! A library for what else links it: the program's own `main` and the
//! tests in `tests/`.
//!
//! - [`idle`]: the phases of an absence and their delays, GNOME's.
//! - [`backlight`]: the panel's backlight, its levels, steps and floor.
//! - [`power`]: the power service's state, and the battery's warnings.
//! - [`state`]: what the daemon knows, and what each event makes it do.
//! - [`logind`]: what it asks of logind and reads of it.
//! - [`notices`]: its notifications.
//! - [`interface`]: its object on the session bus.
//! - [`idling`]: the compositor's count of the person's absence.
//! - [`lock`]: whether the session is locked, as the compositor says.
//! - [`bluetooth`]: Bluetooth, hosted for Settings and the shell.
//! - [`sound`]: the sound server's volumes, for the shell (decision 0241).
//! - [`program`]: its connections and its loop.
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   words.

#![forbid(unsafe_code)]

pub mod backlight;
pub mod bluetooth;
pub mod command_line;
pub mod idle;
pub mod idling;
pub mod interface;
mod journal;
pub mod lock;
pub mod logind;
pub mod notices;
pub mod power;
pub mod program;
pub mod sound;
pub mod state;
