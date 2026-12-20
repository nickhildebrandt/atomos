// SPDX-License-Identifier: GPL-3.0-or-later

//! The Clocks' engine, without a screen: GNOME Clocks 51.0's places,
//! times, alarms, timers and stopwatch ported to Rust, the sun's elevation
//! and every place's zone computed over the system's tz database.
//!
//! Upstream (`src/` of GNOME Clocks) kept its state in `GObject` instances and a
//! singleton wall clock, asked libgweather for its places and the sun, and
//! formatted durations with ICU. Here nothing is static and nothing draws:
//! the program (`atomos-clocks`) hands in the time -- an instant and a zone
//! for the wall clock, the time since boot for the timer and the
//! stopwatch -- and the locale's words, and shows what comes back. The
//! crate translates nothing either: every message is GNOME Clocks'
//! untranslated `msgid` ([`text`]), which the program looks up in the
//! translations it inherits; a place's name is libgweather's `msgid`, looked
//! up in libgweather's own catalogue ([`locations::DOMAIN`]).
//!
//! The modules, from the text a clock shows to the state machines:
//!
//! - [`text`] is what the crate says, [`locale`] the locale's words the
//!   program reads for it;
//! - [`clock_face`] writes a time, [`difference`] a place's offset from
//!   here, [`span`] the time until an alarm rings, [`weekdays`] the days an
//!   alarm repeats on;
//! - [`sun`] is the sun's elevation and a day's sunrise and sunset,
//!   [`locations`] the table of places and its search, [`world`] what a
//!   world clock shows;
//! - [`sound`], [`alarm`] and [`record`] are the alarms, their sounds and
//!   the records alarms, timers and stopwatches are kept in; [`timer`] and
//!   [`stopwatch`] are the two state machines over the time since boot, and
//!   [`moment`] the moment on both clocks they are kept by across a restart;
//!   [`export`] writes a stopwatch's laps for a spreadsheet and a file.
//!
//! Upstream has no tests: its `meson.build` declares none and its tree has
//! no test directory. Every test of this crate is the port's own, its rows
//! naming the upstream line they derive from. The upstream files each
//! module ports are named in its documentation and in `ATTRIBUTION.md`
//! beside the manifest.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod alarm;
pub mod clock_face;
pub mod difference;
pub mod export;
pub mod locale;
pub mod locations;
pub mod moment;
pub mod record;
pub mod schedule;
pub mod sound;
pub mod span;
pub mod stopwatch;
pub mod sun;
pub mod text;
pub mod timer;
pub mod weekdays;
pub mod world;

// The instants, dates, times and zones of the public signatures are jiff's
// (decision 0107): re-exported once, here, so that a caller names the very
// types this crate was built against.
// Dates, wall-clock times and weekdays: an alarm's time and days, the sun's
// day and the world clock's day label take and give them.
pub use jiff::civil::{Date, Time, Weekday};
// A place's zone: a caller hands it to the world clock and the sun's day.
pub use jiff::tz::TimeZone;
// Instants, spans and zoned times: every alarm, timer and stopwatch counts
// in them, and the program's clock hands them in.
pub use jiff::{SignedDuration, Timestamp, ZonedDateTime};
