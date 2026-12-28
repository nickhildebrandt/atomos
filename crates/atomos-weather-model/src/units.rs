// SPDX-License-Identifier: GPL-3.0-or-later

//! The units a value is shown in, and the value written in them.
//!
//! Upstream showed degrees Celsius or Fahrenheit by a switch in its menu,
//! the wind in the unit of a setting with the label of the locale's (gw#311),
//! the hyphen-minus for a negative number and "-0°" (lg#145, gw#374), and a
//! zero where the value was missing (gw#516). Here the units are the
//! locale's measurement system ([`Measurement`], glibc's `LC_MEASUREMENT`,
//! R23.10, decision 0206 §6), read by atomos's one writer of a quantity,
//! one source for the number and its unit; a value MET did not give is an
//! em dash.
//!
//! Every quantity is written as atomos writes a quantity for a person
//! (CONTRIBUTING §5d rule 53): a temperature in one form, with its unit --
//! "2 °C" for the reading now, a day's and an hour's alike, where upstream
//! wrote the big number `%d°` without a unit (`src/app/city.ts:254`) -- and
//! a humidity, a cloud cover or a probability as a share in whole percent,
//! each by the one writer, [`atomos_quantity_notation`], in the reader's
//! language ([`Quantity`]); and every other figure -- a wind's speed, an
//! amount of precipitation, a pressure, an ultraviolet index -- by that
//! writer's figure, to its precision: one decimal below 100, none from 100
//! on, none where the value is a whole number (`Figure::measured`), with U+2212
//! MINUS SIGN for a negative one and never a negative nought. The wind's,
//! the pressure's and precipitation's units are the Weather's own: the
//! wind's and the pressure's libgweather's messages, which GNOME Weather
//! showed (`gweather-info.c`), in libgweather's catalogue; precipitation's,
//! which libgweather never showed, messages new in the port.

use atomos_gettext::Message;
use atomos_quantity_notation::{Figure, Measurement, Numbers};

use crate::text::{self, Quantity, Text};

/// Metres per second in a kilometre per hour.
const KILOMETRES_PER_HOUR: f64 = 3.6;
/// Metres per second in a mile per hour: 3600 s over a mile's 1609.344 m.
const MILES_PER_HOUR: f64 = 3600.0 / 1609.344;
/// Hectopascals in an inch of mercury.
const HECTOPASCALS_PER_INCH: f64 = 33.863_886_666_667;
/// Millimetres in an inch.
const MILLIMETRES_PER_INCH: f64 = 25.4;

/// A wind's speed in metres per second, in `measurement`'s unit:
/// kilometres or miles per hour.
#[must_use]
pub fn wind_speed_in(measurement: Measurement, metres_per_second: f64) -> f64 {
    match measurement {
        Measurement::Metric => metres_per_second * KILOMETRES_PER_HOUR,
        Measurement::UnitedStates => metres_per_second * MILES_PER_HOUR,
    }
}

/// An amount of precipitation in millimetres, in `measurement`'s unit:
/// millimetres or inches.
#[must_use]
pub fn precipitation_in(measurement: Measurement, millimetres: f64) -> f64 {
    match measurement {
        Measurement::Metric => millimetres,
        Measurement::UnitedStates => millimetres / MILLIMETRES_PER_INCH,
    }
}

/// An air pressure in hectopascals, in `measurement`'s unit: hectopascals
/// or inches of mercury.
#[must_use]
pub fn pressure_in(measurement: Measurement, hectopascals: f64) -> f64 {
    match measurement {
        Measurement::Metric => hectopascals,
        Measurement::UnitedStates => hectopascals / HECTOPASCALS_PER_INCH,
    }
}

/// How values are written for a reader: the measurement system and the
/// locale's numbers, which the program reads (`LC_MEASUREMENT`,
/// `LC_NUMERIC`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Units {
    /// The measurement system.
    pub measurement: Measurement,
    /// The locale's radix and digit group separator.
    pub numbers: Numbers,
}

impl Units {
    /// `value` as `Figure::measured` writes it, in the locale's numbers; an em dash
    /// where it is no number.
    fn number(self, value: f64) -> Text {
        Figure::measured(value).map_or_else(Text::missing, |figure| {
            Text::Literal(figure.written(self.numbers))
        })
    }

    /// `value` in a unit whose tenth is coarser than its readings -- an
    /// inch of rain, an inch of mercury, which the National Weather Service
    /// reports in hundredths -- to the hundredth, whole where it is a whole
    /// number: "0.04 in", "29.92 inHg", "0 in"; an em dash where it is no
    /// number.
    fn hundredths(self, value: f64) -> Text {
        let figure = if value.fract() == 0.0 {
            Figure::measured(value)
        } else {
            Figure::rounded(value, 2)
        };
        figure.map_or_else(Text::missing, |figure| {
            Text::Literal(figure.written(self.numbers))
        })
    }

    /// A temperature with its unit, in whole degrees of the measurement
    /// system: "14 °C", "−3 °C", "57 °F" -- the one form of the
    /// reading now, a day's, an hour's and a trend's.
    #[must_use]
    pub fn temperature(self, celsius: Option<f64>) -> Text {
        celsius.map_or_else(Text::missing, |celsius| {
            Text::Quantity(Quantity::Temperature {
                celsius,
                measurement: self.measurement,
                numbers: self.numbers,
            })
        })
    }

    /// Whether two temperatures read alike: written the same, in whole
    /// degrees of the measurement system.
    #[must_use]
    pub fn read_alike(self, celsius: f64, other: f64) -> bool {
        self.temperature(Some(celsius)).to_string() == self.temperature(Some(other)).to_string()
    }

    /// The apparent temperature: "Feels like 2 °C".
    #[must_use]
    pub fn feels_like(self, celsius: f64) -> Text {
        Text::with(text::FEELS_LIKE, vec![self.temperature(Some(celsius))])
    }

    /// A wind's speed in kilometres or miles per hour, to the rule's
    /// precision; "Calm" where it is none to a tenth.
    #[must_use]
    pub fn wind_speed(self, metres_per_second: Option<f64>) -> Text {
        let Some(speed) = metres_per_second else {
            return Text::missing();
        };
        let value = wind_speed_in(self.measurement, speed);
        if value < 0.05 {
            return Text::libgweather(text::CALM, Vec::new());
        }
        let message = match self.measurement {
            Measurement::Metric => text::KILOMETRES_PER_HOUR,
            Measurement::UnitedStates => text::MILES_PER_HOUR,
        };
        Text::libgweather(message, vec![self.number(value)])
    }

    /// An amount of precipitation, in millimetres or inches, to the rule's
    /// precision: a measured nought "0 mm", an amount "0.5 mm".
    #[must_use]
    pub fn precipitation(self, millimetres: Option<f64>) -> Text {
        let Some(millimetres) = millimetres else {
            return Text::missing();
        };
        let amount = precipitation_in(self.measurement, millimetres);
        let (message, value) = match self.measurement {
            Measurement::Metric => (text::MILLIMETRES, self.number(amount)),
            Measurement::UnitedStates => (text::INCHES, self.hundredths(amount)),
        };
        Text::with(message, vec![value])
    }

    /// The air pressure, in hectopascals to the rule's precision or in
    /// inches of mercury to the hundredth: "1001 hPa", "29.92 inHg".
    #[must_use]
    pub fn pressure(self, hectopascals: Option<f64>) -> Text {
        let Some(hectopascals) = hectopascals else {
            return Text::missing();
        };
        let pressure = pressure_in(self.measurement, hectopascals);
        let (message, value) = match self.measurement {
            Measurement::Metric => (text::HECTOPASCALS, self.number(pressure)),
            Measurement::UnitedStates => (text::INCHES_OF_MERCURY, self.hundredths(pressure)),
        };
        Text::libgweather(message, vec![value])
    }

    /// A humidity, a fraction of the sky or a probability, as a share in
    /// whole percent, in the language's percent pattern.
    #[must_use]
    pub fn percentage(self, percent: Option<f64>) -> Text {
        percent.map_or_else(Text::missing, |percent| {
            Text::Quantity(Quantity::Share {
                percent,
                numbers: self.numbers,
            })
        })
    }

    /// The ultraviolet index, a whole number as the index is reported.
    #[must_use]
    pub fn ultraviolet_index(self, index: Option<f64>) -> Text {
        index.map_or_else(Text::missing, |index| self.number(index.round()))
    }
}

/// The 16 compass points as a value standing alone (libgweather's
/// `wind_direction_caps_str`), from north clockwise.
const POINTS: [Message; 16] = [
    text::NORTH,
    text::NORTH_NORTHEAST,
    text::NORTHEAST,
    text::EAST_NORTHEAST,
    text::EAST,
    text::EAST_SOUTHEAST,
    text::SOUTHEAST,
    text::SOUTH_SOUTHEAST,
    text::SOUTH,
    text::SOUTH_SOUTHWEST,
    text::SOUTHWEST,
    text::WEST_SOUTHWEST,
    text::WEST,
    text::WEST_NORTHWEST,
    text::NORTHWEST,
    text::NORTH_NORTHWEST,
];

/// The 16 compass points inside a sentence (libgweather's
/// `wind_direction_str`), from north clockwise.
const POINTS_IN_SENTENCE: [Message; 16] = [
    text::NORTH_IN_SENTENCE,
    text::NORTH_NORTHEAST_IN_SENTENCE,
    text::NORTHEAST_IN_SENTENCE,
    text::EAST_NORTHEAST_IN_SENTENCE,
    text::EAST_IN_SENTENCE,
    text::EAST_SOUTHEAST_IN_SENTENCE,
    text::SOUTHEAST_IN_SENTENCE,
    text::SOUTH_SOUTHEAST_IN_SENTENCE,
    text::SOUTH_IN_SENTENCE,
    text::SOUTH_SOUTHWEST_IN_SENTENCE,
    text::SOUTHWEST_IN_SENTENCE,
    text::WEST_SOUTHWEST_IN_SENTENCE,
    text::WEST_IN_SENTENCE,
    text::WEST_NORTHWEST_IN_SENTENCE,
    text::NORTHWEST_IN_SENTENCE,
    text::NORTH_NORTHWEST_IN_SENTENCE,
];

/// The point of 16 a direction in degrees falls in: north is 0 degrees,
/// each point 22.5 degrees wide and centred on its direction.
fn point(degrees: f64, points: &[Message; 16]) -> Option<Message> {
    if !degrees.is_finite() {
        return None;
    }
    let sector = (degrees.rem_euclid(360.0) / 22.5 + 0.5).floor();
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the sector is a whole number from 0 to 16, which the modulo folds"
    )]
    let index = (sector as usize) % points.len();
    points.get(index).copied()
}

/// The compass point a wind blows from, as a value standing alone:
/// "Southwest".
#[must_use]
pub fn direction(degrees: Option<f64>) -> Text {
    degrees
        .and_then(|degrees| point(degrees, &POINTS))
        .map_or_else(Text::missing, |point| Text::libgweather(point, Vec::new()))
}

/// The compass point a wind blows from, inside a sentence: "southwest".
#[must_use]
pub fn direction_in_sentence(degrees: Option<f64>) -> Text {
    degrees
        .and_then(|degrees| point(degrees, &POINTS_IN_SENTENCE))
        .map_or_else(Text::missing, |point| Text::libgweather(point, Vec::new()))
}

#[cfg(test)]
mod tests {
    use atomos_quantity_notation::{Measurement, Numbers};

    use super::{
        Units, direction, direction_in_sentence, precipitation_in, pressure_in, wind_speed_in,
    };
    use crate::text::{self, Text};

    const METRIC: Units = Units {
        measurement: Measurement::Metric,
        numbers: Numbers::C,
    };
    const CUSTOMARY: Units = Units {
        measurement: Measurement::UnitedStates,
        numbers: Numbers::C,
    };
    /// German numbers: a comma and full stops between groups.
    const GERMAN: Numbers = Numbers {
        radix: ',',
        group_separator: Some('.'),
    };

    #[test]
    fn a_temperature_is_written_with_its_unit_in_whole_degrees() {
        assert_eq!(
            METRIC.temperature(Some(14.2)).to_string(),
            "14\u{a0}\u{b0}C"
        );
        assert_eq!(
            CUSTOMARY.temperature(Some(-40.0)).to_string(),
            "\u{2212}40\u{a0}\u{b0}F"
        );
        assert_eq!(METRIC.temperature(Some(-0.3)).to_string(), "0\u{a0}\u{b0}C");
        assert_eq!(METRIC.temperature(None).to_string(), "\u{2014}");
        assert_eq!(
            METRIC.feels_like(1.6).to_string(),
            "Feels like 2\u{a0}\u{b0}C"
        );
        assert!(METRIC.read_alike(2.1, 1.6));
        assert!(!METRIC.read_alike(2.1, 2.6));
    }

    #[test]
    fn wind_speed_and_unit_come_from_one_system() {
        assert_eq!(
            METRIC.wind_speed(Some(3.5)),
            Text::libgweather(text::KILOMETRES_PER_HOUR, vec![Text::literal("12.6")])
        );
        assert_eq!(
            CUSTOMARY.wind_speed(Some(10.0)),
            Text::libgweather(text::MILES_PER_HOUR, vec![Text::literal("22.4")])
        );
        assert_eq!(
            METRIC.wind_speed(Some(30.0)),
            Text::libgweather(text::KILOMETRES_PER_HOUR, vec![Text::literal("108")])
        );
        assert_eq!(METRIC.wind_speed(Some(0.0)).to_string(), "Calm");
        assert_eq!(METRIC.wind_speed(None).to_string(), "\u{2014}");
    }

    #[test]
    fn precipitation_pressure_and_percentages_are_written_to_the_rule_s_precision() {
        assert_eq!(METRIC.precipitation(Some(3.04)).to_string(), "3.0\u{a0}mm");
        assert_eq!(METRIC.precipitation(Some(0.0)).to_string(), "0\u{a0}mm");
        assert_eq!(METRIC.precipitation(Some(0.5)).to_string(), "0.5\u{a0}mm");
        assert_eq!(CUSTOMARY.precipitation(Some(25.4)).to_string(), "1\u{a0}in");
        assert_eq!(
            CUSTOMARY.precipitation(Some(1.0)).to_string(),
            "0.04\u{a0}in"
        );
        assert_eq!(CUSTOMARY.precipitation(Some(0.0)).to_string(), "0\u{a0}in");
        assert_eq!(METRIC.precipitation(None).to_string(), "\u{2014}");
        let german = Units {
            measurement: Measurement::Metric,
            numbers: GERMAN,
        };
        assert_eq!(
            german.pressure(Some(1000.8)),
            Text::libgweather(text::HECTOPASCALS, vec![Text::literal("1.001")])
        );
        assert_eq!(METRIC.pressure(Some(1000.8)).to_string(), "1001 hPa");
        assert_eq!(
            CUSTOMARY.pressure(Some(1013.25)),
            Text::libgweather(text::INCHES_OF_MERCURY, vec![Text::literal("29.92")])
        );
        assert_eq!(METRIC.pressure(None).to_string(), "\u{2014}");
        assert_eq!(METRIC.percentage(Some(98.5)).to_string(), "99%");
        assert_eq!(METRIC.percentage(None).to_string(), "\u{2014}");
        assert_eq!(METRIC.ultraviolet_index(Some(2.5)).to_string(), "3");
        assert_eq!(METRIC.ultraviolet_index(None).to_string(), "\u{2014}");
    }

    #[test]
    fn a_wind_s_direction_is_a_compass_point() {
        let rows = [
            (0.0, "North"),
            (11.24, "North"),
            (11.25, "North \u{2014} Northeast"),
            (87.0, "East"),
            (160.1, "South \u{2014} Southeast"),
            (341.3, "North \u{2014} Northwest"),
            (348.75, "North"),
            (360.0, "North"),
            (-90.0, "West"),
        ];
        for (degrees, point) in rows {
            assert_eq!(direction(Some(degrees)).to_string(), point, "{degrees}");
        }
        assert_eq!(direction(None).to_string(), "\u{2014}");
        assert_eq!(direction_in_sentence(Some(225.0)).to_string(), "southwest");
        assert_eq!(
            direction_in_sentence(Some(30.0)).to_string(),
            "north \u{2014} northeast"
        );
        assert_eq!(direction_in_sentence(None).to_string(), "\u{2014}");
        assert_eq!(direction(Some(f64::NAN)).to_string(), "\u{2014}");
    }

    #[test]
    fn the_measurement_system_converts_the_weather_s_quantities() {
        assert!((wind_speed_in(Measurement::Metric, 10.0) - 36.0).abs() < 1e-9);
        assert!((wind_speed_in(Measurement::UnitedStates, 0.447_04) - 1.0).abs() < 1e-9);
        assert!((precipitation_in(Measurement::Metric, 2.0) - 2.0).abs() < f64::EPSILON);
        assert!((precipitation_in(Measurement::UnitedStates, 50.8) - 2.0).abs() < 1e-12);
        assert!((pressure_in(Measurement::Metric, 1013.25) - 1013.25).abs() < f64::EPSILON);
        assert!((pressure_in(Measurement::UnitedStates, 1013.25) - 29.921).abs() < 1e-3);
    }
}
