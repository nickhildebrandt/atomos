// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/hourlyForecast.ts`; ported to Rust, 48 hours from the step in
//! force with MET's percentile band.
//!
//! The hourly view as one graph: GNOME Weather's `HourlyForecastBox`
//! (`src/app/hourlyForecast.ts:65-122`, its curve `:177-305`), over 48 hours.
//!
//! Upstream showed 24 hours from half an hour ago (`:78-80`), the first
//! labelled "Now" from libgweather's current conditions -- an airport's
//! report, not the forecast (gw#252) -- and scaled its curve from the
//! lowest to the highest temperature, flat where they were equal. Here the
//! points are the step in force at `now`, labelled "Now", and every step
//! after it within [`HOURS`] hours, each with its time in the place's zone,
//! its temperature with MET's 10th to 90th percentile, and the symbol, the
//! precipitation and its probability of the hour that starts at it.
//!
//! The graph is hours alone: it ends at the last step that has an hour's
//! period, so that every bar stands for one hour and amounts of six hours
//! never stand beside amounts of one. MET gives hours for about two and a
//! half days, so the 48 hours are hourly but for a held forecast near the
//! end of its hourly range, which shows the hours it has left -- none where
//! the step in force has no hour of its own, when the daily view still
//! shows the days. The [`Scale`] is in the reader's degrees, whole, a
//! degree beyond the band at each end.

use atomos_quantity_notation::Measurement;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp, ZonedDateTime};

use crate::condition::Symbol;
use crate::forecast::{Forecast, Length};
use crate::text::{self, Clock, Text};
use crate::units;

/// The hours the graph shows at most.
pub const HOURS: i64 = 48;

/// The least the precipitation's scale reaches, in millimetres, so that a
/// drizzle does not fill the graph.
const WETTEST_AT_LEAST: f64 = 1.0;

/// A point of the graph.
#[derive(Debug, Clone, PartialEq)]
pub struct Point {
    /// Whether it is the step in force now, labelled "Now".
    pub now: bool,
    /// Its time, in the place's zone.
    pub time: ZonedDateTime,
    /// The temperature, in degrees Celsius.
    pub temperature: f64,
    /// Its 10th percentile.
    pub temperature_percentile_10: Option<f64>,
    /// Its 90th percentile.
    pub temperature_percentile_90: Option<f64>,
    /// The hour's symbol.
    pub symbol: Symbol,
    /// The hour's precipitation, in millimetres.
    pub precipitation: Option<f64>,
    /// Its probability, in percent.
    pub probability: Option<f64>,
}

/// The ranges a graph draws its points against, in the reader's units.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Scale {
    /// The lowest degree, whole: a degree below the lowest temperature or
    /// percentile.
    pub lowest: f64,
    /// The highest degree, whole: a degree above the highest.
    pub highest: f64,
    /// The precipitation the bars' full height stands for: the most of a
    /// period, at least a millimetre (in inches for the United States').
    pub wettest: f64,
}

/// The graph's points and its scale; no scale without a point.
#[derive(Debug, Clone, PartialEq)]
pub struct Hours {
    /// The points, in order of time.
    pub points: Vec<Point>,
    /// The scale.
    pub scale: Option<Scale>,
}

impl Point {
    /// The point's label: "Now" for the step in force, else its time as
    /// the clock is set (`src/app/hourlyForecast.ts:138-150`).
    #[must_use]
    pub fn label(&self, clock: &Clock) -> Text {
        if self.now {
            Text::of(text::NOW)
        } else {
            Text::Time {
                time: self.time.time(),
                clock: clock.clone(),
            }
        }
    }
}

/// The hours of `forecast` from `now`, in `zone`, scaled in
/// `measurement`'s units.
#[must_use]
pub fn hours(
    forecast: &Forecast,
    now: Timestamp,
    zone: &TimeZone,
    measurement: Measurement,
) -> Hours {
    let in_force = forecast.step_at(now).map(|step| step.time);
    let end = now.checked_add(SignedDuration::from_hours(HOURS)).ok();
    let points: Vec<Point> = forecast
        .steps
        .iter()
        .filter(|step| Some(step.time) == in_force || step.time > now)
        .take_while(|step| end.is_none_or(|end| step.time < end))
        .map_while(|step| {
            let hour = step.period(Length::OneHour)?;
            Some(Point {
                now: Some(step.time) == in_force,
                time: step.time.to_zoned_datetime(zone.clone()),
                temperature: step.temperature,
                temperature_percentile_10: step.temperature_percentile_10,
                temperature_percentile_90: step.temperature_percentile_90,
                symbol: hour.symbol,
                precipitation: hour.precipitation,
                probability: hour.precipitation_probability,
            })
        })
        .collect();
    let scale = scale(&points, measurement);
    Hours { points, scale }
}

/// The scale of `points` in `measurement`'s units.
fn scale(points: &[Point], measurement: Measurement) -> Option<Scale> {
    let temperatures = points.iter().flat_map(|point| {
        [
            Some(point.temperature),
            point.temperature_percentile_10,
            point.temperature_percentile_90,
        ]
        .into_iter()
        .flatten()
        .map(move |celsius| measurement.degrees(celsius))
    });
    let lowest = temperatures.clone().reduce(f64::min)?;
    let highest = temperatures.reduce(f64::max)?;
    let wettest = points
        .iter()
        .filter_map(|point| point.precipitation)
        .fold(WETTEST_AT_LEAST, f64::max);
    Some(Scale {
        lowest: lowest.floor() - 1.0,
        highest: highest.ceil() + 1.0,
        wettest: units::precipitation_in(measurement, wettest),
    })
}
