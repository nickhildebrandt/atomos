// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/dailyForecast.ts`, `data/day-entry.ui`, `src/misc/util.ts`;
//! ported to Rust, the days from today split in the place's zone and each part the step nearest its
//! hour.
//!
//! The daily view: GNOME Weather's `DailyForecastBox` and `DayEntry`
//! (`src/app/dailyForecast.ts:77-203`), its days split in the place's zone.
//!
//! Upstream began the days tomorrow (`dailyForecast.ts:80-81`; gw#444,
//! gw#313, gw#453), split them in the reader's zone rather than the
//! place's (`Util.getDateTime`, `new_from_unix_local`; gw#23), took a day's
//! range from its instants alone and showed a last day of one instant with
//! its low equal to its high (gw#388, lg#345). Here:
//!
//! - the days begin today, the date of `now` in the place's zone, and are
//!   split there; at most [`LIMIT`] days;
//! - a step belongs to the day its time falls in; each step stands for the
//!   period that starts at it and lasts until the next step -- its longest
//!   period that ends by then, the step's *tile* -- so that a day's periods
//!   cover it once, hour by hour while MET gives hours and six hours by six
//!   after;
//! - a day's high and low are the highest and lowest of its instants' and
//!   its tiles' six-hour extremes (MET's `air_temperature_max` and `_min`),
//!   its precipitation the sum of its tiles', its probability their
//!   highest;
//! - a day's symbol is the six-hour period that covers its noon, the one
//!   whose middle is nearest to it -- the conditions of the day's middle,
//!   as a day's forecast names them -- and where none of the day's periods
//!   covers noon (today, after it), the most severe of the day's periods
//!   ([`Symbol::severity`](crate::condition::Symbol::severity), below
//!   which a symbol MET added and this port does not know stands);
//! - the four parts upstream's popover shows (`dailyForecast.ts:163-188`;
//!   `src/misc/util.ts:126-179`: night at 02:00, morning at 07:00,
//!   afternoon at 17:00, evening at 22:00) are each the step nearest to its
//!   hour, within three hours -- half of MET's six-hour spacing, so that
//!   every hour MET's six-hourly steps cover finds one in every zone --
//!   with the six-hour period starting at it, else its shortest. The step
//!   may lie on the day before or after: MET's steps at 00, 06, 12 and 18
//!   UTC leave 22:00 four hours from any step of its own date in London,
//!   and 02:00 in Kolkata, as upstream's nearest sample did not see;
//! - a day after today is shown only with all four parts and only the day
//!   after the one before it: the days end at the first that lacks a part
//!   or follows a gap, so that a trailing day of one instant is dropped and
//!   the days are consecutive. Today keeps the parts still ahead.

use std::collections::BTreeMap;

use atomos_gettext::Message;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp, ZonedDateTime};

use crate::condition::Symbol;
use crate::forecast::{Forecast, Length, Period, Step};
use crate::text;

/// The days shown at most.
pub const LIMIT: usize = 10;

/// How far a part's step may lie from the part's hour.
const NEAR: SignedDuration = SignedDuration::from_hours(3);

/// A part of a day, as upstream's popover shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PartOfDay {
    /// The night, at 02:00.
    Night,
    /// The morning, at 07:00.
    Morning,
    /// The afternoon, at 17:00.
    Afternoon,
    /// The evening, at 22:00.
    Evening,
}

/// A part of a day: the step nearest its hour.
#[derive(Debug, Clone, PartialEq)]
pub struct Part {
    /// Which part.
    pub part: PartOfDay,
    /// The step's time, in the place's zone.
    pub time: ZonedDateTime,
    /// The temperature, in degrees Celsius.
    pub temperature: f64,
    /// The symbol of the six-hour period from the step, else its shortest.
    pub symbol: Option<Symbol>,
    /// The relative humidity, in percent.
    pub humidity: Option<f64>,
    /// The wind's speed, in metres per second.
    pub wind_speed: Option<f64>,
    /// The direction it blows from, in degrees.
    pub wind_from_direction: Option<f64>,
}

/// A day of the forecast.
#[derive(Debug, Clone, PartialEq)]
pub struct Day {
    /// Its date in the place's zone.
    pub date: Date,
    /// The highest temperature, in degrees Celsius.
    pub high: f64,
    /// The lowest temperature, in degrees Celsius.
    pub low: f64,
    /// The day's symbol.
    pub symbol: Option<Symbol>,
    /// The precipitation of its periods together, in millimetres; none
    /// where a period does not say it.
    pub precipitation: Option<f64>,
    /// The highest probability of precipitation of its periods, in percent.
    pub probability: Option<f64>,
    /// Its night, morning, afternoon and evening, where forecast.
    pub parts: [Option<Part>; 4],
}

/// The days, and the range of them all, which their bars share as one
/// scale (`src/app/dailyForecast.ts:110-116`).
#[derive(Debug, Clone, PartialEq)]
pub struct Week {
    /// The days, today first.
    pub days: Vec<Day>,
    /// The lowest of the days' lows; none without a day.
    pub lowest: Option<f64>,
    /// The highest of the days' highs; none without a day.
    pub highest: Option<f64>,
}

impl PartOfDay {
    /// The four, in the day's order.
    pub const ALL: [PartOfDay; 4] = [Self::Night, Self::Morning, Self::Afternoon, Self::Evening];

    /// The hour upstream takes the part at (`src/misc/util.ts:126-179`).
    #[must_use]
    pub fn hour(self) -> i8 {
        match self {
            Self::Night => 2,
            Self::Morning => 7,
            Self::Afternoon => 17,
            Self::Evening => 22,
        }
    }

    /// Its label (`data/day-entry.ui`).
    #[must_use]
    pub fn message(self) -> Message {
        match self {
            Self::Night => text::NIGHT,
            Self::Morning => text::MORNING,
            Self::Afternoon => text::AFTERNOON,
            Self::Evening => text::EVENING,
        }
    }
}

/// The days of `forecast` from the date of `now` in `zone`.
#[must_use]
pub fn days(forecast: &Forecast, now: Timestamp, zone: &TimeZone) -> Week {
    let today = now.to_zoned_datetime(zone.clone()).date();
    let tiles = tiles(&forecast.steps);
    let mut dated: BTreeMap<Date, Vec<(&Step, Option<&Period>)>> = BTreeMap::new();
    for (step, tile) in forecast.steps.iter().zip(tiles) {
        let date = step.time.to_zoned_datetime(zone.clone()).date();
        if date >= today {
            dated.entry(date).or_default().push((step, tile));
        }
    }
    let mut days = Vec::new();
    for (date, steps) in dated {
        let day = day(date, &steps, &forecast.steps, zone);
        let whole = day.parts.iter().all(Option::is_some);
        let follows = days
            .last()
            .is_none_or(|before: &Day| before.date.tomorrow().ok() == Some(date));
        if date != today && !(whole && follows) {
            break;
        }
        days.push(day);
        if days.len() == LIMIT {
            break;
        }
    }
    let lowest = days.iter().map(|day| day.low).reduce(f64::min);
    let highest = days.iter().map(|day| day.high).reduce(f64::max);
    Week {
        days,
        lowest,
        highest,
    }
}

/// Each step's tile: its longest period that ends by the next step, and
/// for the last step its shortest.
pub(crate) fn tiles(steps: &[Step]) -> Vec<Option<&Period>> {
    steps
        .iter()
        .enumerate()
        .map(|(index, step)| match steps.get(index + 1) {
            Some(next) => {
                let gap = next.time.duration_since(step.time);
                step.periods
                    .iter()
                    .filter(|period| period.length.duration() <= gap)
                    .max_by_key(|period| period.length)
            }
            None => step.shortest(),
        })
        .collect()
}

/// The day of `date`, from its steps and their tiles; its parts from
/// `all` the forecast's steps.
fn day(date: Date, steps: &[(&Step, Option<&Period>)], all: &[Step], zone: &TimeZone) -> Day {
    let instants = steps.iter().map(|(step, _)| step.temperature);
    let maxima = steps
        .iter()
        .filter_map(|(_, tile)| tile.and_then(|period| period.temperature_maximum));
    let minima = steps
        .iter()
        .filter_map(|(_, tile)| tile.and_then(|period| period.temperature_minimum));
    let high = instants
        .clone()
        .chain(maxima)
        .fold(f64::NEG_INFINITY, f64::max);
    let low = instants.chain(minima).fold(f64::INFINITY, f64::min);
    let precipitation = steps
        .iter()
        .filter_map(|(_, tile)| tile.map(|period| period.precipitation))
        .sum::<Option<f64>>()
        .filter(|_| steps.iter().any(|(_, tile)| tile.is_some()));
    let probability = steps
        .iter()
        .filter_map(|(_, tile)| tile.and_then(|period| period.precipitation_probability))
        .reduce(f64::max);
    let parts = PartOfDay::ALL.map(|part| self::part(part, date, all, zone));
    Day {
        date,
        high,
        low,
        symbol: symbol(date, steps, zone),
        precipitation,
        probability,
        parts,
    }
}

/// The instant of `hour`:00 of `date` in `zone`; none where the zone
/// cannot place it.
fn at(date: Date, hour: i8, zone: &TimeZone) -> Option<Timestamp> {
    date.at(hour, 0, 0, 0)
        .to_zoned_datetime(zone.clone())
        .ok()
        .map(|zoned| zoned.timestamp())
}

/// The day's symbol: the six-hour period covering noon whose middle is
/// nearest it, else the most severe of the day's periods.
fn symbol(date: Date, steps: &[(&Step, Option<&Period>)], zone: &TimeZone) -> Option<Symbol> {
    let noon = at(date, 12, zone);
    let periods = || {
        steps
            .iter()
            .flat_map(|(step, _)| step.periods.iter().map(move |period| (*step, period)))
    };
    let covering = noon.and_then(|noon| {
        periods()
            .filter(|(_, period)| period.length == Length::SixHours)
            .filter_map(|(step, period)| {
                let end = step.time.checked_add(period.length.duration()).ok()?;
                (step.time <= noon && noon < end).then(|| {
                    let middle = step.time.checked_add(SignedDuration::from_hours(3)).ok();
                    let distance = middle.map(|middle| middle.duration_since(noon).abs());
                    (distance, step.time, period.symbol)
                })
            })
            .min_by_key(|(distance, time, _)| (*distance, *time))
            .map(|(_, _, symbol)| symbol)
    });
    covering.or_else(|| {
        periods()
            .max_by_key(|(step, period)| (period.symbol.severity(), std::cmp::Reverse(step.time)))
            .map(|(_, period)| period.symbol)
    })
}

/// A part of the day: the step of the whole forecast nearest its hour,
/// within [`NEAR`]; the earlier of two as near.
fn part(part: PartOfDay, date: Date, steps: &[Step], zone: &TimeZone) -> Option<Part> {
    let target = at(date, part.hour(), zone)?;
    let (step, _) = steps
        .iter()
        .map(|step| (step, step.time.duration_since(target).abs()))
        .filter(|(_, distance)| *distance <= NEAR)
        .min_by_key(|(step, distance)| (*distance, step.time))?;
    let symbol = step
        .period(Length::SixHours)
        .or_else(|| step.shortest())
        .map(|period| period.symbol);
    Some(Part {
        part,
        time: step.time.to_zoned_datetime(zone.clone()),
        temperature: step.temperature,
        symbol,
        humidity: step.relative_humidity,
        wind_speed: step.wind_speed,
        wind_from_direction: step.wind_from_direction,
    })
}
