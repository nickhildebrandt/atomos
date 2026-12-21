// SPDX-License-Identifier: GPL-3.0-or-later

//! The units a value is shown in, and the value written in them.
//!
//! Upstream showed degrees Celsius or Fahrenheit by a switch in its menu,
//! the wind in the unit of a setting with the label of the locale's (gw#311),
//! the hyphen-minus for a negative number and "-0°" (lg#145, gw#374), and a
//! zero where the value was missing (gw#516). Here the units are the
//! locale's measurement system ([`System`], glibc's `LC_MEASUREMENT`, R23.10),
//! one source for the number and its unit; a negative number has U+2212
//! MINUS SIGN and no zero is negative; a value MET did not give is an em
//! dash.
//!
//! The texts are upstream's: the big number GNOME Weather writes `%d°`
//! without a unit (`src/app/city.ts:254`), "Feels like %.0f°"
//! (`src/app/city.ts:259`), and libgweather's temperature, wind, humidity
//! and pressure, which GNOME Weather showed (`gweather-info.c`), each in
//! libgweather's catalogue. A message's precision is honoured when its
//! value is written; the amount of precipitation, which libgweather never
//! showed, is a message new in the port.

use atomos_gettext::Message;

use crate::text::{self, Text};

/// A locale's measurement system: glibc's `LC_MEASUREMENT` `measurement`,
/// 1 or 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum System {
    /// The metric system: degrees Celsius, kilometres per hour, millimetres
    /// and hectopascals.
    Metric,
    /// The United States' customary units: degrees Fahrenheit, miles per
    /// hour, inches and inches of mercury.
    UnitedStates,
}

/// The locales whose `LC_MEASUREMENT` is the United States' in glibc's
/// sources (`/usr/share/i18n/locales`, every `copy` followed), by
/// `language_territory[@modifier]`; every other locale, `C` and `POSIX`
/// among them, measures metric. The oracle test of `tests/units.rs` holds
/// the list to glibc's.
pub const UNITED_STATES: [&str; 5] = ["chr_US", "en_US", "es_US", "unm_US", "yi_US"];

/// Metres per second in a kilometre per hour.
const KILOMETRES_PER_HOUR: f64 = 3.6;
/// Metres per second in a mile per hour: 3600 s over a mile's 1609.344 m.
const MILES_PER_HOUR: f64 = 3600.0 / 1609.344;
/// Hectopascals in an inch of mercury.
const HECTOPASCALS_PER_INCH: f64 = 33.863_886_666_667;
/// Millimetres in an inch.
const MILLIMETRES_PER_INCH: f64 = 25.4;

impl System {
    /// The measurement system of a locale's name, such as `en_US.UTF-8`
    /// (`language[_territory][.codeset][@modifier]`), as glibc's tables
    /// give it: the codeset does not matter, the modifier does.
    #[must_use]
    pub fn of_locale(name: &str) -> Self {
        let (base, modifier) = match name.split_once('@') {
            Some((base, modifier)) => (base, Some(modifier)),
            None => (name, None),
        };
        let language_territory = base.split_once('.').map_or(base, |(before, _)| before);
        let key = match modifier {
            Some(modifier) => format!("{language_territory}@{modifier}"),
            None => language_territory.to_owned(),
        };
        if UNITED_STATES.contains(&key.as_str()) {
            Self::UnitedStates
        } else {
            Self::Metric
        }
    }

    /// A temperature in degrees Celsius, in the system's degrees.
    #[must_use]
    pub fn temperature(self, celsius: f64) -> f64 {
        match self {
            Self::Metric => celsius,
            Self::UnitedStates => celsius * 9.0 / 5.0 + 32.0,
        }
    }

    /// An amount of precipitation in millimetres, in the system's unit.
    #[must_use]
    pub fn precipitation(self, millimetres: f64) -> f64 {
        match self {
            Self::Metric => millimetres,
            Self::UnitedStates => millimetres / MILLIMETRES_PER_INCH,
        }
    }
}

/// How values are written for a reader: the measurement system and the
/// locale's radix, which the program reads (`LC_NUMERIC`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Units {
    /// The measurement system.
    pub system: System,
    /// The character between a number's whole and its fraction.
    pub radix: char,
}

/// `value` written with `decimals` digits after the radix, as `printf`'s
/// `%.Nf` rounds it, with U+2212 for a negative number and never a
/// negative zero.
#[must_use]
pub fn written(value: f64, decimals: usize, radix: char) -> String {
    let text = format!("{value:.decimals$}");
    let (negative, digits) = match text.strip_prefix('-') {
        Some(digits) => (
            digits.chars().any(|digit| matches!(digit, '1'..='9')),
            digits,
        ),
        None => (false, text.as_str()),
    };
    let digits = digits.replace('.', &radix.to_string());
    if negative {
        format!("\u{2212}{digits}")
    } else {
        digits
    }
}

/// `value` rounded to a whole number as upstream rounds it: half up
/// (`Math.round`, libgweather's `floor (x + 0.5)`), written as [`written`]
/// writes it.
#[must_use]
pub fn whole(value: f64, radix: char) -> String {
    written((value + 0.5).floor(), 0, radix)
}

impl Units {
    /// A temperature as the big number shows it, in whole degrees without
    /// a unit: `14°`, `−3°` (upstream's `'%d°'`, which it does not
    /// translate).
    #[must_use]
    pub fn degrees(self, celsius: Option<f64>) -> Text {
        match celsius {
            Some(celsius) => Text::Literal(format!(
                "{}\u{b0}",
                whole(self.system.temperature(celsius), self.radix)
            )),
            None => Text::missing(),
        }
    }

    /// A temperature with its unit, in whole degrees: `14 °C` (libgweather's
    /// rounded temperature).
    #[must_use]
    pub fn temperature(self, celsius: Option<f64>) -> Text {
        let Some(celsius) = celsius else {
            return Text::missing();
        };
        let message = match self.system {
            System::Metric => text::DEGREES_CELSIUS,
            System::UnitedStates => text::DEGREES_FAHRENHEIT,
        };
        let value = whole(self.system.temperature(celsius), self.radix);
        Text::libgweather(message, vec![Text::Literal(value)])
    }

    /// The apparent temperature: "Feels like 2°".
    #[must_use]
    pub fn feels_like(self, celsius: f64) -> Text {
        let value = whole(self.system.temperature(celsius), self.radix);
        Text::with(text::FEELS_LIKE, vec![Text::Literal(value)])
    }

    /// A wind's speed in kilometres or miles per hour, to a tenth; "Calm"
    /// where it is none at that precision.
    #[must_use]
    pub fn wind_speed(self, metres_per_second: Option<f64>) -> Text {
        let Some(speed) = metres_per_second else {
            return Text::missing();
        };
        let (message, value) = match self.system {
            System::Metric => (text::KILOMETRES_PER_HOUR, speed * KILOMETRES_PER_HOUR),
            System::UnitedStates => (text::MILES_PER_HOUR, speed * MILES_PER_HOUR),
        };
        if value < 0.05 {
            return Text::libgweather(text::CALM, Vec::new());
        }
        Text::libgweather(message, vec![Text::Literal(written(value, 1, self.radix))])
    }

    /// An amount of precipitation: millimetres to a tenth, inches to a
    /// hundredth.
    #[must_use]
    pub fn precipitation(self, millimetres: Option<f64>) -> Text {
        let Some(millimetres) = millimetres else {
            return Text::missing();
        };
        let (message, decimals) = match self.system {
            System::Metric => (text::MILLIMETRES, 1),
            System::UnitedStates => (text::INCHES, 2),
        };
        let value = written(self.system.precipitation(millimetres), decimals, self.radix);
        Text::with(message, vec![Text::Literal(value)])
    }

    /// The air pressure: hectopascals or inches of mercury, to a hundredth
    /// as libgweather's messages write them.
    #[must_use]
    pub fn pressure(self, hectopascals: Option<f64>) -> Text {
        let Some(hectopascals) = hectopascals else {
            return Text::missing();
        };
        let (message, value) = match self.system {
            System::Metric => (text::HECTOPASCALS, hectopascals),
            System::UnitedStates => (
                text::INCHES_OF_MERCURY,
                hectopascals / HECTOPASCALS_PER_INCH,
            ),
        };
        Text::libgweather(message, vec![Text::Literal(written(value, 2, self.radix))])
    }

    /// A humidity, a fraction of the sky or a probability, in whole percent
    /// (libgweather's humidity).
    #[must_use]
    pub fn percentage(self, percent: Option<f64>) -> Text {
        match percent {
            Some(percent) => Text::libgweather(
                text::PERCENT,
                vec![Text::Literal(written(percent, 0, self.radix))],
            ),
            None => Text::missing(),
        }
    }

    /// The ultraviolet index, a whole number as the index is reported.
    #[must_use]
    pub fn ultraviolet_index(self, index: Option<f64>) -> Text {
        match index {
            Some(index) => Text::Literal(whole(index, self.radix)),
            None => Text::missing(),
        }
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
    use super::{System, Units, direction, direction_in_sentence, whole, written};

    const METRIC: Units = Units {
        system: System::Metric,
        radix: '.',
    };
    const CUSTOMARY: Units = Units {
        system: System::UnitedStates,
        radix: '.',
    };

    #[test]
    fn a_locale_s_name_gives_glibc_s_system() {
        let rows = [
            ("en_US.UTF-8", System::UnitedStates),
            ("en_US", System::UnitedStates),
            ("es_US.utf8", System::UnitedStates),
            ("yi_US", System::UnitedStates),
            ("en_GB.UTF-8", System::Metric),
            ("de_DE@euro", System::Metric),
            ("en_US@posix", System::Metric),
            ("C", System::Metric),
            ("C.UTF-8", System::Metric),
            ("POSIX", System::Metric),
            ("", System::Metric),
            ("en_LR.UTF-8", System::Metric),
        ];
        for (name, system) in rows {
            assert_eq!(System::of_locale(name), system, "{name}");
        }
    }

    #[test]
    fn a_number_is_written_without_a_negative_zero() {
        assert_eq!(written(-3.0, 0, '.'), "\u{2212}3");
        assert_eq!(written(-0.04, 1, ','), "0,0");
        assert_eq!(written(-0.4, 0, '.'), "0");
        assert_eq!(
            written(2.25, 1, ','),
            "2,2",
            "printf's rounding of the exact value"
        );
        assert_eq!(written(1013.2, 2, '.'), "1013.20");
        assert_eq!(whole(-2.5, '.'), "\u{2212}2", "half up, as Math.round");
        assert_eq!(whole(2.5, '.'), "3");
        assert_eq!(whole(-0.4, '.'), "0");
    }

    #[test]
    fn upstream_s_big_number_has_no_unit() {
        // src/app/city.ts:254: '%d°'.format(Math.round(tempValue)).
        assert_eq!(METRIC.degrees(Some(13.6)).to_string(), "14\u{b0}");
        assert_eq!(METRIC.degrees(Some(-3.2)).to_string(), "\u{2212}3\u{b0}");
        assert_eq!(METRIC.degrees(Some(-0.3)).to_string(), "0\u{b0}");
        assert_eq!(CUSTOMARY.degrees(Some(0.0)).to_string(), "32\u{b0}");
        assert_eq!(METRIC.degrees(None).to_string(), "\u{2014}");
    }

    #[test]
    fn a_temperature_with_its_unit_is_libgweather_s() {
        assert_eq!(
            METRIC.temperature(Some(14.2)).to_string(),
            "14\u{a0}\u{b0}C"
        );
        assert_eq!(
            CUSTOMARY.temperature(Some(-40.0)).to_string(),
            "\u{2212}40\u{a0}\u{b0}F"
        );
        assert_eq!(METRIC.temperature(None).to_string(), "\u{2014}");
        assert_eq!(
            METRIC.feels_like(1.6),
            crate::text::Text::with(
                crate::text::FEELS_LIKE,
                vec![crate::text::Text::literal("2")]
            )
        );
    }

    #[test]
    fn wind_speed_and_unit_come_from_one_system() {
        assert_eq!(
            METRIC.wind_speed(Some(3.5)),
            crate::text::Text::libgweather(
                crate::text::KILOMETRES_PER_HOUR,
                vec![crate::text::Text::literal("12.6")]
            )
        );
        assert_eq!(
            CUSTOMARY.wind_speed(Some(10.0)),
            crate::text::Text::libgweather(
                crate::text::MILES_PER_HOUR,
                vec![crate::text::Text::literal("22.4")]
            )
        );
        assert_eq!(METRIC.wind_speed(Some(0.0)).to_string(), "Calm");
        assert_eq!(METRIC.wind_speed(None).to_string(), "\u{2014}");
    }

    #[test]
    fn precipitation_pressure_and_percentages_are_written() {
        assert_eq!(METRIC.precipitation(Some(3.04)).to_string(), "3.0 mm");
        assert_eq!(CUSTOMARY.precipitation(Some(25.4)).to_string(), "1.00 in");
        assert_eq!(METRIC.precipitation(None).to_string(), "\u{2014}");
        let units = Units {
            system: System::Metric,
            radix: ',',
        };
        assert_eq!(
            units.pressure(Some(1002.1)),
            crate::text::Text::libgweather(
                crate::text::HECTOPASCALS,
                vec![crate::text::Text::literal("1002,10")]
            )
        );
        assert_eq!(
            CUSTOMARY.pressure(Some(1013.25)),
            crate::text::Text::libgweather(
                crate::text::INCHES_OF_MERCURY,
                vec![crate::text::Text::literal("29.92")]
            )
        );
        assert_eq!(METRIC.pressure(None).to_string(), "\u{2014}");
        assert_eq!(
            METRIC.percentage(Some(98.5)),
            crate::text::Text::libgweather(
                crate::text::PERCENT,
                vec![crate::text::Text::literal("98")]
            ),
            "printf's %.f rounds the tie to even"
        );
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
    fn the_system_converts_its_quantities() {
        assert_eq!(System::UnitedStates.temperature(100.0), 212.0);
        assert_eq!(System::Metric.temperature(-3.0), -3.0);
        assert_eq!(System::Metric.precipitation(2.0), 2.0);
        assert_eq!(System::UnitedStates.precipitation(50.8), 2.0);
    }
}
