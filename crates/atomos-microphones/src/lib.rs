// SPDX-License-Identifier: Apache-2.0

//! The microphones of the atomos Desktop's apps that record sound -- the
//! Sound Recorder and the Camera: one reader of what a source of the
//! sound server is, one follower of the sound server's sources, and one
//! choice of what a recording captures from, so that both apps list,
//! offer and fall back alike (decision 0266).
//!
//! - [`choice`]: which sources a person may choose, what a recording
//!   captures from -- the chosen one where it is connected, else the
//!   default, said as missing -- and whether one can be made at all;
//!   pure, without `GStreamer`.
//! - [`Found`]: a source read from the sound server's own words, shown by
//!   the name its active port has in the desktop's one list of devices.
//! - [`Microphones`]: the sound server's sources, followed, the view model
//!   a window and its preferences share.
//! - [`server`]: the sound server read over the `PulseAudio` protocol.
//!
//! The sources are read over the `PulseAudio` protocol by atomos's own
//! client (`atomos-pulseaudio`, decision 0241), on a connection of the
//! apps' own beside the one `pulsesrc` records on (decision 0266, amended
//! 2026-12-28): `GStreamer`'s `pulsedeviceprovider` says no source's port
//! and no card, and a microphone is shown by the name its active port has
//! where Settings and the quick settings show it.

#![forbid(unsafe_code)]

pub mod choice;
mod follower;
mod found;
pub mod server;

pub use follower::{Listed, Microphones};
pub use found::{Captured, Found};

/// The session's sound server's socket: `pulse/native` in the person's
/// runtime directory ([`atomos_pulseaudio::socket`]).
#[must_use]
pub fn socket() -> std::path::PathBuf {
    atomos_pulseaudio::socket(&glib::user_runtime_dir())
}
