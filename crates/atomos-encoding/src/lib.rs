// SPDX-License-Identifier: Apache-2.0

//! The one catalogue of encodings (decision 0296, roadmap M22.213): what
//! the desktop can write, how, and what each choice does -- without GTK or
//! `GStreamer`, so that it is tested to every line and read alike by the
//! Camera and the Sound Recorder, which record by it, and by Files'
//! converting window, which converts by it.
//!
//! - the [`codec`]s, each with its consent class (decision 0118) and the
//!   purposes it serves;
//! - the [`container`]s, what each accepts, and the [`container::Format`]
//!   a file is, with its extension and media type;
//! - each codec's [`encoder`]s in order, the graphics card first, and
//!   their settings, with what the machine has read at run time;
//! - the one table of quality [`step`]s, measured at equal perceived
//!   quality;
//! - a recording's table ([`recording`], decision 0330) and a picture's
//!   formats ([`picture`]);
//! - who does the work ([`mod@unit`]) and the [`explanation`] of every choice.
//!
//! Nothing outside this crate names an encoder's property: a program asks
//! for a step and gets the settings.
//!
//! ```
//! use atomos_encoding::codec::{SoundCodec, VideoCodec};
//! use atomos_encoding::recording::{self, Frames, Recording};
//! use atomos_encoding::step::Step;
//!
//! // A machine whose card encodes nothing: libvpx records, and plays
//! // where a decoder of VP9 is ranked.
//! let present = |element: &str| ["vp9enc", "webmmux", "opusenc"].contains(&element);
//! let chosen = recording::encoders(present, |codec| codec == VideoCodec::Vp9, None);
//! let rows: Vec<&str> = chosen.iter().map(|chosen| chosen.row.encoder.element).collect();
//! assert_eq!(rows, ["vp9enc"]);
//!
//! // A minute of 1280 x 720 at 30 frames a second, at the standard step.
//! let frames = Frames { width: 1280, height: 720, frames: 30, seconds: 1 };
//! for chosen in chosen {
//!     let steps = (Step::Standard, Step::Standard);
//!     let sound = chosen.row.sound(present(SoundCodec::Aac.encoder()));
//!     let video = Recording::new(chosen.row, sound, steps, &frames, 4);
//!     assert!(video.settings().contains(&("target-bitrate", video.bitrate.to_string())));
//! }
//! ```

#![forbid(unsafe_code)]

pub mod codec;
pub mod container;
pub mod encoder;
pub mod explanation;
pub mod picture;
pub mod recording;
pub mod step;
pub mod unit;

/// The word a setting holds where the person leaves the choice to the
/// machine: every setting of an encoding has it, and it comes first.
pub const AUTOMATIC: &str = "automatic";
