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
//! - [`Found`]: a source read from its `GStreamer` device.
//! - [`Microphones`]: the sources a device provider lists, followed on
//!   its bus, the view model a window and its preferences share.
//!
//! The sources are read from `GStreamer`'s `pulsedeviceprovider`, the
//! plugin whose `pulsesrc` records them, and not by a client of the
//! `PulseAudio` protocol of atomos's own (`atomos-pulseaudio`, decision
//! 0241): a recorder's process speaks the protocol through that plugin
//! already, and the reader adds no second connection (decision 0266).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod choice;
mod found;
mod provider;

pub use found::{Captured, Found};
pub use provider::{Error, Microphones, RETRY};
