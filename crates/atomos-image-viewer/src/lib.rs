// SPDX-License-Identifier: GPL-3.0-or-later

//! The Image Viewer of the atomos Desktop: Loupe 48.1's view mode ported to
//! Rust on GTK 4 and libadwaita (roadmap M22.27). What it decides without
//! a screen -- the zoom, where the picture lies, its turns and the pictures
//! of its folder in their order -- is `atomos-image-viewer-model`'s
//! `view`; every picture it shows is decoded by the confined decode helper
//! through `atomos-picture` (decision 0247), never in its own process.
//!
//! Model, `ViewModel` and View (the rulebook, §4):
//!
//! - [`viewer`]: the `ViewModel` of a window's picture -- the file shown, its
//!   frame, its folder, its view -- as properties a template binds and
//!   commands its actions run;
//! - [`decoding`]: the helper asked for a frame on a thread of its own, the
//!   screen's size first and the whole picture when the view needs it;
//! - [`picture_view`]: the widget that draws the frame where the view puts
//!   it and turns the pointer's and the fingers' gestures into the view's
//!   commands;
//! - [`window`]: the window, its pages and its actions.
//!
//! The program is `src/main.rs`, which only runs [`application::run`]. The
//! rest is a library so that the UI tests in `tests/window.rs` and
//! `tests/memory.rs` (`harness = false` targets on a headless display)
//! build the same widgets the program does, decoding by the helper the test
//! program is under the helper's name; `tests/translations.rs` links it
//! too, for the messages.

#![forbid(unsafe_code)]

pub mod application;
pub mod decoding;
pub mod keys;
pub mod messages;
pub mod picture_view;
pub mod settings;
pub mod viewer;
pub mod window;
