// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Camera of the atomos Desktop: GNOME Camera's (Snapshot's) viewfinder,
//! pictures and videos, ported to Rust on GTK 4, libadwaita and
//! `GStreamer`. What it decides without a screen -- which camera and which
//! of its modes, the files' names and profiles, the orientation and the
//! states of capture -- is `atomos-camera-model`.
//!
//! The camera is reached only through the Camera portal and `PipeWire`
//! (the rulebook, R22.22): the [`portal`] grants the access and opens the
//! `PipeWire` remote, the [`devices`] list the cameras on it, and the
//! [`pipeline`] shows and captures one -- handing GTK the camera's own
//! DMA-BUF wherever it can, through an element of its own ([`dmadrm`]),
//! and reading the QR [`codes`] its frames hold in the code mode.
//! The program never opens a video device itself.
//!
//! The program is `src/main.rs`, which only runs [`application::run`]. The
//! rest is a library so that the UI tests in `tests/window.rs` (a
//! `harness = false` target on a headless display) build the same widgets
//! the program does.

#![forbid(unsafe_code)]

pub mod application;
pub mod codes;
pub mod devices;
pub mod dmadrm;
pub mod gallery;
pub mod journal;
pub mod keys;
pub mod messages;
pub mod modes;
pub mod pipeline;
pub mod places;
pub mod portal;
pub mod preferences;
pub mod settings;
pub mod sound;
pub mod window;
