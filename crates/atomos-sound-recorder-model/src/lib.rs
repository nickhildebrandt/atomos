// SPDX-License-Identifier: GPL-3.0-or-later

//! The Sound Recorder's model, without a screen: what GNOME Sound Recorder
//! (Vocalis, `main` at 902c7ee) decides without `GStreamer`, GIO or GTK,
//! ported to Rust.
//!
//! Upstream decides these inside its widgets and its `GStreamer` code; here
//! each is a value or a pure function the program (`atomos-sound-recorder`)
//! asks, tested without a display:
//!
//! - what a person reads: the [`clock`] of a duration, the [`age`] of a
//!   recording, the [`text`] of every message, untranslated;
//! - what a recording is: its [`naming`] -- the next free name, whether a
//!   name the person typed can be a file's, and the file's extension --
//!   and its [`encoding`], the codec, quality step and channels it is
//!   recorded in, the one catalogue of encodings', and the graph that
//!   encodes it; an [`mp3`]'s first frame, which says its length;
//! - where it goes: the [`location`] it is kept in (the microphone it
//!   captures from is `atomos-microphones`', shared with the Camera);
//! - its waveform: the [`peaks`] a level measured and the cache file they
//!   are kept in, and the [`waveform`]'s geometry, which bar is drawn where;
//! - what may happen next: the [`recorder`]'s states and the commands each
//!   allows, the [`playback`]'s seeking, the [`listing`]'s files, order and
//!   search, and the [`deletions`] an undo may still take back.
//!
//! The crate translates nothing: every message is upstream's untranslated
//! `msgid`, which the program looks up in the catalogues it inherits.

#![forbid(unsafe_code)]

pub mod age;
pub mod clock;
pub mod deletions;
pub mod encoding;
pub mod listing;
pub mod location;
pub mod mp3;
pub mod naming;
pub mod peaks;
pub mod playback;
pub mod recorder;
pub mod text;
pub mod waveform;
