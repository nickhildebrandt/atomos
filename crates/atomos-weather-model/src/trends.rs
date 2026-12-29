// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The forecast's trends, new in the port (the owner's wish, decision 0206,
//! the porting specification's D4): a short list of what changes, read from
//! the steps, most pressing first.
//!
//! 1. **Precipitation beginning or ending** within [`HORIZON`]: the
//!    symbols of the step in force and of each step after it, each of its
//!    shortest period. Where it is dry now, the first step whose symbol
//!    has precipitation begins it -- rain, sleet or snow, as that symbol
//!    says; where it falls now, the first dry step ends it. A forecast
//!    beyond the horizon says nothing: a change is only named while its
//!    hour is close enough to plan by. An unknown symbol, a code MET added
//!    ([`crate::condition`]), says neither dry nor wet: no trend is read
//!    from the step in force with one, and none at or after the first
//!    step ahead with one -- rain before a new code is not said to end,
//!    nor a dry spell to last through it.
//! 2. **Frost tonight**: the lowest of the coming night's instants and
//!    six-hour minima at or below 0 °C -- air frost, as the World
//!    Meteorological Organization defines it -- while the temperature now
//!    is above it, so that a frost that holds all day is not named again.
//!    The night is from 18:00, or now where later, to 09:00 the next
//!    morning; before 06:00 it is the night under way.
//! 3. **Tomorrow warmer or colder**: tomorrow's high at least
//!    [`DIFFERENCE`] degrees above or below today's. Today's high is known
//!    only while the forecast still holds today's noon; after it, nothing
//!    is compared.
//! 4. **The coming days' highs rising or falling**: the least-squares line
//!    through the highs of the days after today (at least [`FIT`] days),
//!    whose change over them is at least [`DIFFERENCE`] degrees. The same
//!    three degrees as tomorrow's: a change a person notices between two
//!    days, and above the day-to-day spread of a forecast's highs; a fitted
//!    line rather than the first and the last day, so that one warm day at
//!    either end does not make a trend.
//!
//! Everything is computed from the forecast, `now` and the place's zone, in
//! degrees Celsius: the list is the same for the same input, whatever the
//! reader's units.

use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp, ZonedDateTime};

use crate::condition::Kind;
use crate::days::{self, Day};
use crate::forecast::{Forecast, Length, Step};
use crate::text::{self, Clock, Text};
use crate::units::Units;

/// How far ahead precipitation beginning or ending is named.
pub const HORIZON: SignedDuration = SignedDuration::from_hours(12);

/// The change in degrees Celsius that makes a trend of temperature.
pub const DIFFERENCE: f64 = 3.0;

/// The days after today a trend of the highs needs at least.
pub const FIT: usize = 4;

/// What changes.
#[derive(Debug, Clone, PartialEq)]
pub enum Trend {
    /// Precipitation begins.
    Begins {
        /// What falls.
        kind: Kind,
        /// When, in the place's zone.
        at: ZonedDateTime,
    },
    /// Precipitation ends.
    Ends {
        /// What falls now.
        kind: Kind,
        /// When it stops, in the place's zone.
        at: ZonedDateTime,
    },
    /// Frost tonight.
    FrostTonight {
        /// The night's lowest temperature, in degrees Celsius.
        lowest: f64,
    },
    /// Tomorrow warmer than today.
    WarmerTomorrow {
        /// Tomorrow's high, in degrees Celsius.
        high: f64,
    },
    /// Tomorrow colder than today.
    ColderTomorrow {
        /// Tomorrow's high, in degrees Celsius.
        high: f64,
    },
    /// The coming days' highs rising.
    HighsRising,
    /// The coming days' highs falling.
    HighsFalling,
}

impl Trend {
    /// The trend's text: its time as `clock` writes it, its temperature in
    /// `units`.
    #[must_use]
    pub fn text(&self, clock: &Clock, units: Units) -> Text {
        let time = |at: &ZonedDateTime| Text::Time {
            time: at.time(),
            clock: clock.clone(),
        };
        match self {
            Self::Begins { kind, at } => {
                let message = match kind {
                    Kind::Rain => text::RAIN_FROM,
                    Kind::Sleet => text::SLEET_FROM,
                    Kind::Snow => text::SNOW_FROM,
                };
                Text::with(message, vec![time(at)])
            }
            Self::Ends { kind, at } => {
                let message = match kind {
                    Kind::Rain => text::RAIN_UNTIL,
                    Kind::Sleet => text::SLEET_UNTIL,
                    Kind::Snow => text::SNOW_UNTIL,
                };
                Text::with(message, vec![time(at)])
            }
            Self::FrostTonight { lowest } => {
                Text::with(text::FROST_TONIGHT, vec![units.temperature(Some(*lowest))])
            }
            Self::WarmerTomorrow { high } => {
                Text::with(text::WARMER_TOMORROW, vec![units.temperature(Some(*high))])
            }
            Self::ColderTomorrow { high } => {
                Text::with(text::COLDER_TOMORROW, vec![units.temperature(Some(*high))])
            }
            Self::HighsRising => Text::of(text::HIGHS_RISING),
            Self::HighsFalling => Text::of(text::HIGHS_FALLING),
        }
    }
}

/// The trends of `forecast` at `now`, in `zone`, most pressing first.
#[must_use]
pub fn trends(forecast: &Forecast, now: Timestamp, zone: &TimeZone) -> Vec<Trend> {
    let week = days::days(forecast, now, zone);
    let today = now.to_zoned_datetime(zone.clone()).date();
    [
        precipitation(forecast, now, zone),
        frost(forecast, now, zone, today),
        tomorrow(forecast, &week.days, zone, today),
        highs(&week.days, today),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// What falls in the step's shortest period; none where it is dry, its
/// symbol is unknown or MET gives no period.
fn falling(step: &Step) -> Option<Kind> {
    step.shortest()
        .and_then(|period| period.symbol.precipitation())
        .map(|precipitation| precipitation.kind)
}

/// Whether the step says dry or wet: its shortest period's symbol is one
/// of MET's conditions, or it gives no period.
fn told(step: &Step) -> bool {
    step.shortest()
        .is_none_or(|period| period.symbol.condition().is_some())
}

/// Precipitation beginning or ending within the horizon.
fn precipitation(forecast: &Forecast, now: Timestamp, zone: &TimeZone) -> Option<Trend> {
    let in_force = forecast.step_at(now).filter(|step| told(step))?;
    let horizon = now.checked_add(HORIZON).ok()?;
    let mut ahead = forecast
        .steps
        .iter()
        .filter(|step| step.time > in_force.time && step.time <= horizon)
        .take_while(|step| told(step));
    let local = |step: &Step| step.time.to_zoned_datetime(zone.clone());
    match falling(in_force) {
        Some(kind) => ahead
            .find(|step| falling(step).is_none())
            .map(|step| Trend::Ends {
                kind,
                at: local(step),
            }),
        None => ahead
            .find_map(|step| falling(step).map(|kind| (step, kind)))
            .map(|(step, kind)| Trend::Begins {
                kind,
                at: local(step),
            }),
    }
}

/// The instant of `hour`:00 of `date` in `zone`.
fn at(date: Date, hour: i8, zone: &TimeZone) -> Option<Timestamp> {
    date.at(hour, 0, 0, 0)
        .to_zoned_datetime(zone.clone())
        .ok()
        .map(|zoned| zoned.timestamp())
}

/// Frost in the coming night, where it is above freezing now.
fn frost(forecast: &Forecast, now: Timestamp, zone: &TimeZone, today: Date) -> Option<Trend> {
    let temperature = forecast.step_at(now)?.temperature;
    if temperature <= 0.0 {
        return None;
    }
    let local = now.to_zoned_datetime(zone.clone());
    let (start, end) = if local.hour() < 6 {
        (now, at(today, 9, zone)?)
    } else {
        let evening = at(today, 18, zone)?;
        (now.max(evening), at(today.tomorrow().ok()?, 9, zone)?)
    };
    let night = || {
        forecast
            .steps
            .iter()
            .filter(move |step| start <= step.time && step.time < end)
    };
    let minima = night()
        .filter_map(|step| step.period(Length::SixHours))
        .filter_map(|period| period.temperature_minimum);
    let lowest = night()
        .map(|step| step.temperature)
        .chain(minima)
        .reduce(f64::min)?;
    (lowest <= 0.0).then_some(Trend::FrostTonight { lowest })
}

/// Tomorrow's high against today's, where the forecast holds today's noon;
/// the days are consecutive, so the second is tomorrow.
fn tomorrow(forecast: &Forecast, days: &[Day], zone: &TimeZone, today: Date) -> Option<Trend> {
    let noon = at(today, 12, zone)?;
    let first = forecast.steps.first()?;
    if first.time > noon {
        return None;
    }
    let [this, next, ..] = days else {
        return None;
    };
    if this.date != today {
        return None;
    }
    let difference = next.high - this.high;
    if difference >= DIFFERENCE {
        Some(Trend::WarmerTomorrow { high: next.high })
    } else if difference <= -DIFFERENCE {
        Some(Trend::ColderTomorrow { high: next.high })
    } else {
        None
    }
}

/// The coming days' highs: the change of their least-squares line.
fn highs(days: &[Day], today: Date) -> Option<Trend> {
    let highs: Vec<f64> = days
        .iter()
        .filter(|day| day.date > today)
        .map(|day| day.high)
        .collect();
    if highs.len() < FIT {
        return None;
    }
    let positions: Vec<f64> = std::iter::successors(Some(0.0), |position| Some(position + 1.0))
        .take(highs.len())
        .collect();
    let count = positions.iter().map(|_| 1.0).sum::<f64>();
    let mean_position = (count - 1.0) / 2.0;
    let mean_high = highs.iter().sum::<f64>() / count;
    let covariance: f64 = positions
        .iter()
        .zip(&highs)
        .map(|(position, high)| (position - mean_position) * (high - mean_high))
        .sum();
    let variance: f64 = positions
        .iter()
        .map(|position| (position - mean_position).powi(2))
        .sum();
    let change = covariance / variance * (count - 1.0);
    if change >= DIFFERENCE {
        Some(Trend::HighsRising)
    } else if change <= -DIFFERENCE {
        Some(Trend::HighsFalling)
    } else {
        None
    }
}
