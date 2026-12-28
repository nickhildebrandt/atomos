// SPDX-License-Identifier: GPL-3.0-or-later

//! The Clocks' engine, without a screen: GNOME Clocks 51.0's world clocks,
//! times, alarms, timers and stopwatch ported to Rust, every place's time
//! computed over the system's tz database. The places and the sun are
//! those of `atomos-places`, which the Weather reads too (decision 0206).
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
//! up in libgweather's own catalogue ([`atomos_places::DOMAIN`]).
//!
//! The modules, from the text a clock shows to the state machines:
//!
//! - [`text`] is what the crate says, [`locale`] the locale's words the
//!   program reads for it;
//! - [`clock_face`] writes a time, [`difference`] a place's offset from
//!   here, [`span`] the time until an alarm rings, [`weekdays`] the days an
//!   alarm repeats on;
//! - [`world`] is what a world clock shows, at a place of
//!   `atomos-places` and in its sun's light, and [`search`] the places the
//!   shell's search asks the time of;
//! - [`sound`], [`alarm`] and [`record`] are the alarms, their sounds and
//!   the records alarms, timers and stopwatches are kept in, with the
//!   colour a person may give their names (`atomos-palette`'s accent, by its
//!   word); [`timer`] and
//!   [`stopwatch`] are the two state machines over the time since boot, and
//!   [`moment`] the moment on both clocks they are kept by across a restart;
//!   [`export`] writes a stopwatch's laps for a spreadsheet and a file;
//! - [`command_line`] is what the program is started with.
//!
//! Upstream has no tests: its `meson.build` declares none and its tree has
//! no test directory. Every test of this crate is the port's own, its rows
//! naming the upstream line they derive from. The upstream files each
//! module ports are named in its documentation and in `ATTRIBUTION.md`
//! beside the manifest.

#![forbid(unsafe_code)]

pub mod alarm;
pub mod clock_face;
pub mod command_line;
pub mod difference;
pub mod export;
pub mod locale;
pub mod moment;
pub mod origin;
pub mod record;
pub mod schedule;
pub mod search;
pub mod sound;
pub mod span;
pub mod stopwatch;
pub mod text;
pub mod timer;
pub mod weekdays;
pub mod world;

// The instants, dates, times and zones of the public signatures are jiff's
// (decision 0107): re-exported once, here, so that a caller names the very
// types this crate was built against.
// Dates, wall-clock times and weekdays: an alarm's time and days and the
// world clock's day label take and give them.
pub use jiff::civil::{Date, Time, Weekday};
// A place's zone: a caller hands it to the world clock.
pub use jiff::tz::TimeZone;
// Instants, spans and zoned times: every alarm, timer and stopwatch counts
// in them, and the program's clock hands them in.
pub use jiff::{SignedDuration, Timestamp, ZonedDateTime};
