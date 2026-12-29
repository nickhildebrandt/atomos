// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/city.ts`; ported to Rust, counted from the service's fetch.
//!
//! How long ago the forecast was fetched: GNOME Weather's
//! `formatUpdatedTime` (`src/app/city.ts:283-329`).
//!
//! Upstream counted from the moment its window received the data, which
//! said "just now" of a forecast libgweather had cached for hours. Here it
//! counts from when the service fetched it, the forecast's `fetched` (the
//! porting specification's F8). Upstream's thresholds and messages are
//! kept: under a minute "just now", then whole minutes under an hour, hours
//! under a day, days under a week, weeks under 30 days, months of 30 days
//! after; each count is the whole units elapsed, as `%d` writes upstream's
//! quotient. A fetch after `now`, a clock set back, is "just now", as
//! upstream's negative difference is.

use jiff::Timestamp;

use crate::text::{
    Text, UPDATED_DAYS, UPDATED_HOURS, UPDATED_JUST_NOW, UPDATED_MINUTES, UPDATED_MONTHS,
    UPDATED_WEEKS,
};

/// The text of a forecast fetched at `fetched`, read at `now`.
#[must_use]
pub fn updated(fetched: Timestamp, now: Timestamp) -> Text {
    let seconds = now.as_second().saturating_sub(fetched.as_second());
    let minutes = seconds / 60;
    let hours = minutes / 60;
    let days = hours / 24;
    let (message, count) = if seconds < 60 {
        return Text::of(UPDATED_JUST_NOW);
    } else if minutes < 60 {
        (UPDATED_MINUTES, minutes)
    } else if hours < 24 {
        (UPDATED_HOURS, hours)
    } else if days < 7 {
        (UPDATED_DAYS, days)
    } else if days < 30 {
        (UPDATED_WEEKS, days / 7)
    } else {
        (UPDATED_MONTHS, days / 30)
    };
    let count = count.unsigned_abs();
    Text::counted(message, count, vec![Text::Literal(count.to_string())])
}
