// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The System Monitor of the atomos Desktop: GNOME System Monitor's window,
//! its Processes, Resources and File Systems pages, its settings and its
//! translations, ported to Rust on GTK 4 and libadwaita. What it decides
//! without a screen -- the kernel's files read, the processes' table, the
//! graphs' series, the file systems listed and a signal sent -- is
//! `atomos-system-monitor-model`.
//!
//! The program is `src/main.rs`, which only runs [`application::run`]. The
//! rest is a library so that the UI tests in `tests/window.rs` (a
//! `harness = false` target on a headless display) build the same widgets
//! the program does, fed by a source of their own; `tests/translations.rs`
//! links it too, for the messages.

#![forbid(unsafe_code)]

pub mod application;
pub mod columns;
pub mod dates;
pub mod file_system;
pub mod file_systems_page;
pub mod graph;
pub mod journal;
pub mod keys;
pub mod messages;
pub mod preferences;
pub mod process;
pub mod process_dialog;
pub mod process_listing;
pub mod process_properties;
pub mod processes_page;
pub mod resources_page;
pub mod sampler;
pub mod settings;
pub mod window;
