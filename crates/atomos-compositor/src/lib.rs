// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The atomos Desktop's compositor: one program for the desktop, the login
//! screen and the kiosk, drawing on the GPU.
//!
//! It is the port of Mutter and gnome-shell to Rust that the owner
//! decided, on Smithay's protocol frontend, adopted as `atomos-wayland`
//! (decision 0112), calloop's event loop, adopted as `atomos-event-loop`
//! (decision 0149), and atomos's one graphics crate
//! (`atomos-graphics`, decision 0113). This first part holds what shows a
//! window: Clutter's frame clock ([`frame_clock`]), the desktop's Wayland
//! state ([`desktop`]), its painting ([`paint`]) through a scene that draws
//! only what changed ([`scene`]) and a frame that checks it when asked
//! ([`compose`]), a headless screen ([`headless`]) and a DRM one
//! ([`kms`]), the session that turns them ([`session`]) and gives every
//! window back its last layout ([`restoration`]), counts its frames
//! ([`statistics`]), keeps each output's frame record ([`frame_record`]),
//! starts the person's graphical session ([`starting`]) and ends it
//! ([`ending`]), says whom its frames are for ([`attribution`]), the
//! shell's components it
//! grants their roles by their units ([`shell`]), its half of what it says
//! with the login daemon as its session's leader -- the protected dialog's
//! connections among it ([`questions`]) --, the kiosk it is instead of a
//! desktop on a kiosk machine ([`kiosk`]), the login screen it is in
//! greeter mode, serving the greeter's unit and nobody else
//! ([`shell::grant`]), the lock it
//! keeps across its own restart ([`lock_record`]), and the filter it puts
//! itself under first on a device's screen, against switching the consoles
//! ([`console`]), and what the session shows, told to the test agent
//! alone where a test image declares the session road
//! ([`observation`]). The map
//! of what follows, and of what of Mutter each part ports, is
//! `docs/desktop/ports/compositor.md`.
//!
//! Every entry it says is an instance of a message of the journal's
//! catalogue, `atomos_journal::message::compositor` (decision 0256, §5d rule
//! 27): said at once where its code holds the process's journal, or kept as
//! a [`atomos_journal::Said`] where a part of it runs inside the session's
//! loop, and said once the loop comes round to it.

#![forbid(unsafe_code)]

pub mod attribution;
pub mod capture;
pub mod compose;
pub mod console;
pub mod cursor;
pub mod desktop;
pub mod drawing;
pub mod ending;
pub mod firmware_logo;
pub mod frame_clock;
pub mod frame_record;
pub mod headless;
pub mod input;
pub mod interfaces;
pub mod journal;
pub mod kiosk;
pub mod kms;
pub mod lock_record;
pub mod logind;
pub mod observation;
pub mod paint;
pub mod questions;
pub mod restoration;
pub mod scene;
pub mod screen_lock;
pub mod session;
pub mod shell;
pub mod starting;
pub mod statistics;
pub mod time;
pub mod timing;
