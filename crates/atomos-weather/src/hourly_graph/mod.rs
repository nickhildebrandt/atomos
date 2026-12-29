// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/hourlyForecast.ts`, `data/hour-entry.ui`; ported to Rust as
//! one graph over 48 hours, the band and the bars new.
//!
//! The hourly view as one graph (GNOME Weather's
//! `HourlyForecastBox`, `src/app/hourlyForecast.ts:65-305`): a column for
//! each point of the engine's hours -- its time, "Now" for the first, the
//! condition's small picture and the temperature -- the temperature's
//! curve through the columns with MET's 10th to 90th percentile as a band
//! around it, and under it a bar for each hour's precipitation, as full as
//! its probability, with that probability written under it. The engine's
//! points are hours alone, one apart, so the columns are spaced equally
//! and every bar stands for one hour: the graph ends where MET's hourly
//! steps end, and the daily view shows the days beyond.
//!
//! Upstream drew 24 hourly entries as widgets above a Cairo curve; here the
//! graph is one widget drawn with GSK's paths, over 48 hours, and the band
//! and the bars are new (decision 0206 point 7). Its colours are the
//! stylesheet's (two style nodes, `temperature-line` and
//! `precipitation-bar`, read and never shown), its text the widget's own
//! colour and font, so that the dark style changes it. Its rows are as tall
//! as the font's lines, so that a larger text does not overlap.
//!
//! Time runs from the start of the text: from right to left where the
//! text does (R5).
//!
//! The graph is a picture to the accessibility tree (role `img`), named
//! "Hourly Forecast", and its description says every column in words.

mod imp;

use atomos_weather_model::hours::{Point, Scale};
use atomos_weather_model::text;
use atomos_weather_model::units::{self, Units};
use glib::subclass::prelude::*;
use gtk::prelude::*;

use crate::messages;
use crate::report::Report;

glib::wrapper! {
    /// The hourly view.
    pub struct HourlyGraph(ObjectSubclass<imp::HourlyGraph>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Default for HourlyGraph {
    fn default() -> Self {
        glib::Object::new()
    }
}

/// A column of the graph, written.
#[derive(Debug, Clone, PartialEq)]
pub struct Column {
    /// Its time, or "Now".
    pub label: String,
    /// The hour's condition, its small picture.
    pub icon: &'static str,
    /// The hour's condition, in words, for the description.
    pub condition: String,
    /// The temperature, written.
    pub temperature: String,
    /// The temperature, in the reader's degrees.
    pub degrees: f64,
    /// The 10th and 90th percentiles, in the reader's degrees, where MET
    /// gives both.
    pub band: Option<(f64, f64)>,
    /// The precipitation, in the reader's units.
    pub precipitation: Option<f64>,
    /// The probability of precipitation, 0 to 1.
    pub probability: Option<f64>,
    /// The probability, written; none where it is nil or not given.
    pub chance: Option<String>,
}

impl Column {
    /// The column of `point`, written in `units` and `clock`.
    #[must_use]
    pub fn of(point: &Point, units: Units, clock: &text::Clock) -> Self {
        let measurement = units.measurement;
        let band = point
            .temperature_percentile_10
            .zip(point.temperature_percentile_90)
            .map(|(low, high)| (measurement.degrees(low), measurement.degrees(high)));
        let chance = point
            .probability
            // A chance that rounds to none is not written.
            .filter(|probability| *probability >= 0.5)
            .map(|probability| messages::text(&units.percentage(Some(probability))));
        Self {
            label: messages::text(&point.label(clock)),
            icon: point.symbol.icon().small(),
            condition: messages::text(&point.symbol.text()),
            temperature: messages::text(&units.temperature(Some(point.temperature))),
            degrees: measurement.degrees(point.temperature),
            band,
            precipitation: point
                .precipitation
                .map(|millimetres| units::precipitation_in(measurement, millimetres)),
            probability: point
                .probability
                .map(|percent| (percent / 100.0).clamp(0.0, 1.0)),
            chance,
        }
    }

    /// What the column says to the accessibility tree: its time, its
    /// temperature, its condition and its chance of precipitation.
    #[must_use]
    pub fn description(&self) -> String {
        [
            Some(self.label.clone()),
            Some(self.temperature.clone()),
            Some(self.condition.clone()),
            self.chance.clone(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ")
    }
}

/// The rows of the graph, from the top, in pixels, for text whose lines
/// are `line` pixels tall.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rows {
    /// The top of the time's label.
    pub label: f64,
    /// The top of the picture.
    pub icon: f64,
    /// The top of the temperature's label.
    pub temperature: f64,
    /// The top of the curve's area.
    pub curve: f64,
    /// The bottom of the curve's area.
    pub curve_bottom: f64,
    /// The top of the bars' area.
    pub bars: f64,
    /// The bottom of the bars' area.
    pub bars_bottom: f64,
    /// The top of the probability's label.
    pub chance: f64,
    /// The graph's height.
    pub height: f64,
}

/// The side of a condition's picture, in pixels.
pub const ICON: f64 = 24.0;

/// The narrowest column, in pixels.
pub const COLUMN: f64 = 64.0;

/// The room beside a column's widest label, in pixels.
pub const COLUMN_PADDING: f64 = 12.0;

impl Rows {
    /// The rows for lines `line` pixels tall.
    #[must_use]
    pub fn of(line: f64) -> Self {
        let label = 8.0;
        let icon = label + line + 6.0;
        let temperature = icon + ICON + 6.0;
        let curve = temperature + line + 8.0;
        let curve_bottom = curve + 56.0;
        let bars = curve_bottom + 12.0;
        let bars_bottom = bars + 32.0;
        let chance = bars_bottom + 2.0;
        Self {
            label,
            icon,
            temperature,
            curve,
            curve_bottom,
            bars,
            bars_bottom,
            chance,
            height: chance + line + 8.0,
        }
    }
}

/// The centre of column `index` of `count` columns `column` wide, from the
/// start of the text: mirrored where it runs from right to left.
#[must_use]
#[expect(
    clippy::cast_precision_loss,
    reason = "a column's index and count, at most the forecast's 200 steps"
)]
pub fn centre(index: usize, count: usize, column: f64, mirrored: bool) -> f64 {
    let from_start = (index as f64 + 0.5) * column;
    if mirrored {
        count as f64 * column - from_start
    } else {
        from_start
    }
}

/// Where `value` lies on `scale`'s degrees, 0 at the lowest and 1 at the
/// highest.
#[must_use]
pub fn height(value: f64, scale: &Scale) -> f64 {
    let range = scale.highest - scale.lowest;
    if range > 0.0 {
        ((value - scale.lowest) / range).clamp(0.0, 1.0)
    } else {
        0.5
    }
}

impl HourlyGraph {
    /// The columns drawn.
    #[must_use]
    pub fn columns(&self) -> Vec<Column> {
        self.imp().columns.borrow().clone()
    }

    /// Writes the columns of `report`'s hours, and describes them.
    fn written(&self, report: Option<&Report>) {
        let imp = self.imp();
        imp.scale.set(None);
        let columns: Vec<Column> = report
            .and_then(|report| Some((report.hours()?, report.units()?, report.clock()?)))
            .map_or_default(|(hours, units, clock)| {
                imp.scale.set(hours.scale);
                hours
                    .points
                    .iter()
                    .map(|point| Column::of(point, units, clock))
                    .collect()
            });
        let description = columns
            .iter()
            .map(Column::description)
            .collect::<Vec<_>>()
            .join("; ");
        self.update_property(&[gtk::accessible::Property::Description(&description)]);
        imp.columns.replace(columns);
        self.queue_resize();
    }
}

#[cfg(test)]
mod tests {
    use atomos_weather_model::hours::Scale;

    use super::{Rows, centre, height};

    #[test]
    fn the_rows_follow_the_line_and_the_columns_the_direction() {
        let rows = Rows::of(20.0);
        assert!(rows.icon > rows.label + 20.0);
        assert!(rows.curve > rows.temperature + 20.0);
        assert!(rows.height > rows.chance + 20.0);
        assert!(Rows::of(30.0).height > rows.height);
        assert!((centre(0, 3, 64.0, false) - 32.0).abs() < 1e-9);
        assert!((centre(0, 3, 64.0, true) - 160.0).abs() < 1e-9);
        assert!((centre(2, 3, 64.0, true) - 32.0).abs() < 1e-9);
    }

    #[test]
    fn a_temperature_lies_on_the_scale() {
        let scale = Scale {
            lowest: 0.0,
            highest: 10.0,
            wettest: 1.0,
        };
        assert!((height(5.0, &scale) - 0.5).abs() < 1e-9);
        assert!((height(20.0, &scale) - 1.0).abs() < 1e-9);
        let flat = Scale {
            lowest: 3.0,
            highest: 3.0,
            wettest: 1.0,
        };
        assert!((height(3.0, &flat) - 0.5).abs() < 1e-9);
    }
}
