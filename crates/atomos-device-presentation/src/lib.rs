// SPDX-License-Identifier: Apache-2.0

//! A device's state as a person is shown it, made once for every part of
//! the desktop that shows it -- the desktop shell's quick settings,
//! Settings and the apps -- so that one device looks and is named alike
//! wherever it appears (clarity round 3, root D1). Without GTK, and free
//! of any reader: each part reads the device from its own owner, as its
//! decisions say, and hands this crate what it read.
//!
//! - [`sound`]: a sound device's icon by its level and muting, its name
//!   among the others of its direction, and the nouns of devices and
//!   their volume.
//!
//! ```
//! use atomos_device_presentation::sound::{self, Card, Direction, Entry};
//!
//! assert_eq!(sound::icon(Direction::Output, 0, false), "audio-volume-low-symbolic");
//! assert_eq!(sound::icon(Direction::Output, 50, true), "audio-volume-muted-symbolic");
//!
//! let built_in = Some(Card { description: "Built-in Audio", built_in: true });
//! let entry = |port| Entry { identity: port, device: "Built-in Audio Analog Stereo", port: Some(port), card: built_in };
//! assert_eq!(sound::names(&[entry("Speakers"), entry("Headphones")]), ["Speakers", "Headphones"]);
//! ```

#![forbid(unsafe_code)]

pub mod sound;
