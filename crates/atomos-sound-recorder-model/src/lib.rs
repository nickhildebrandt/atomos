// SPDX-License-Identifier: GPL-3.0-or-later

//! The Sound Recorder's model, without a screen: what GNOME Sound Recorder
//! (Vocalis, `main` at 902c7ee) decides without `GStreamer`, GIO or GTK,
//! ported to Rust.
//!
//! Upstream decides these inside its widgets and its `GStreamer` code; here
//! each is a value or a pure function the program (`atomos-sound-recorder`)
//! asks, tested without a display:
//!
//! - what a person reads: the [`clock`] of a duration and the [`text`] of
//!   every message, untranslated -- a recording's age is written by the
//!   desktop's one scheme of ages (`atomos_time_notation::age`, roadmap
//!   M22.352), which the program asks;
//! - what a recording is: its [`naming`] -- the next free name, whether a
//!   name the person typed can be a file's, and the file's extension --
//!   and its [`profile`], the container, codec, quality and channels it is
//!   recorded in;
//! - where it goes: the [`location`] it is kept in (the microphone it
//!   captures from is `atomos-microphones`', shared with the Camera);
//! - its waveform: the [`peaks`] a level measured and the cache file they
//!   are kept in, and the [`waveform`]'s geometry, which bar is drawn where;
//! - what may happen next: the [`recorder`]'s states and the commands each
//!   allows, the [`playback`]'s seeking, the [`listing`]'s files, order and
//!   search, and the [`deletions`] an undo may still take back;
//! - what the program is started with: its [`command_line`].
//!
//! The crate translates nothing: every message is upstream's untranslated
//! `msgid`, which the program looks up in the catalogues it inherits.

#![forbid(unsafe_code)]

pub mod clock;
pub mod command_line;
pub mod deletions;
pub mod listing;
pub mod location;
pub mod naming;
pub mod peaks;
pub mod playback;
pub mod profile;
pub mod recorder;
pub mod text;
pub mod waveform;
