// SPDX-License-Identifier: GPL-3.0-or-later

//! The Sound Recorder of the atomos Desktop: GNOME Sound Recorder's window,
//! recorder, list of recordings, waveforms, settings and translations,
//! ported to Rust on GTK 4, libadwaita and `GStreamer`. What it decides
//! without a screen -- clocks, ages, names, profiles, waveforms, states --
//! is `atomos-sound-recorder-model`.
//!
//! The program is `src/main.rs`, which only runs [`application::run`]. The
//! rest is a library so that the UI tests in `tests/window.rs` (a
//! `harness = false` target on a headless display) build the same widgets
//! the program does; `tests/recorder.rs` and `tests/translations.rs` link
//! it too, for the recorder without a window and the messages.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod accessible;
pub mod application;
pub mod devices;
pub mod keys;
pub mod messages;
pub mod meter;
pub mod microphones;
pub mod places;
pub mod player;
pub mod preferences;
pub mod recorder;
pub mod recorder_page;
pub mod recording;
pub mod recording_list;
pub mod row;
pub mod settings;
pub mod waveform;
pub mod window;
