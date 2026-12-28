// SPDX-License-Identifier: Apache-2.0

//! A temperature, in the unit of the locale's measurement system (decision
//! 0206 §6: glibc's `LC_MEASUREMENT`, read from the locale's name against
//! glibc's own tables, never a switch of an app's, R23.10), with its unit:
//! "2 °C", "36 °F".
//!
//! The measurement system is read here, the one source of it for every
//! program: the Weather's wind, precipitation and pressure take their units
//! from the same [`Measurement`].

use crate::figure::Figure;
use crate::share::Precision;
use crate::{NOT_KNOWN, Notation, symbols};

/// A locale's measurement system: glibc's `LC_MEASUREMENT` `measurement`,
/// 1 or 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Measurement {
    /// The metric system: degrees Celsius, kilometres per hour, millimetres
    /// and hectopascals.
    Metric,
    /// The United States' customary units: degrees Fahrenheit, miles per
    /// hour, inches and inches of mercury.
    UnitedStates,
}

impl Measurement {
    /// The locales whose `LC_MEASUREMENT` is the United States' in glibc's
    /// sources (`/usr/share/i18n/locales`, every `copy` followed), by
    /// `language_territory[@modifier]`; every other locale, `C` and `POSIX`
    /// among them, measures metric. The oracle test of `tests/oracle.rs`
    /// holds the list to glibc's.
    pub const UNITED_STATES: [&str; 5] = ["chr_US", "en_US", "es_US", "unm_US", "yi_US"];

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
        if Self::UNITED_STATES.contains(&key.as_str()) {
            Self::UnitedStates
        } else {
            Self::Metric
        }
    }

    /// A temperature in degrees Celsius, in the system's degrees.
    #[must_use]
    pub fn degrees(self, celsius: f64) -> f64 {
        match self {
            Self::Metric => celsius,
            Self::UnitedStates => celsius * 9.0 / 5.0 + 32.0,
        }
    }
}

/// A temperature, measured in degrees Celsius.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Temperature {
    /// The temperature in degrees Celsius.
    pub celsius: f64,
    /// The precision it is written to: whole degrees for a forecast, tenths
    /// for a sensor that measures them.
    pub precision: Precision,
}

impl Temperature {
    /// The temperature in the unit of `measurement`, rounded to the nearest
    /// at its precision, with its unit's symbol; a negative one with
    /// U+2212 and never a negative nought; [`NOT_KNOWN`] where it is no
    /// number.
    #[must_use]
    pub fn written(self, measurement: Measurement, notation: &Notation<'_>) -> String {
        let decimals = match self.precision {
            Precision::Whole => 0,
            Precision::Tenths => 1,
        };
        let Some(figure) = Figure::rounded(measurement.degrees(self.celsius), decimals) else {
            return NOT_KNOWN.to_owned();
        };
        let symbol = match measurement {
            Measurement::Metric => symbols::CELSIUS,
            Measurement::UnitedStates => symbols::FAHRENHEIT,
        };
        notation.with_unit(&figure, &symbol)
    }
}

#[cfg(test)]
mod tests {
    use super::{Measurement, Temperature};
    use crate::{NOT_KNOWN, Notation, Precision};

    const ENGLISH: Notation<'static> = Notation::ENGLISH;

    #[test]
    fn a_locale_s_name_gives_its_measurement_system() {
        for name in ["en_US", "en_US.UTF-8", "es_US.utf8", "yi_US", "chr_US"] {
            assert_eq!(
                Measurement::of_locale(name),
                Measurement::UnitedStates,
                "{name}"
            );
        }
        for name in [
            "C",
            "POSIX",
            "C.UTF-8",
            "de_DE.UTF-8",
            "en_GB",
            "en_US@other",
            "",
        ] {
            assert_eq!(Measurement::of_locale(name), Measurement::Metric, "{name}");
        }
    }

    #[test]
    fn a_temperature_is_written_in_the_system_s_degrees_with_its_unit() {
        let whole = |celsius| Temperature {
            celsius,
            precision: Precision::Whole,
        };
        assert_eq!(
            whole(2.0).written(Measurement::Metric, &ENGLISH),
            "2\u{a0}\u{b0}C"
        );
        assert_eq!(
            whole(2.0).written(Measurement::UnitedStates, &ENGLISH),
            "36\u{a0}\u{b0}F"
        );
        assert_eq!(
            whole(-3.4).written(Measurement::Metric, &ENGLISH),
            "\u{2212}3\u{a0}\u{b0}C"
        );
        assert_eq!(
            whole(-0.4).written(Measurement::Metric, &ENGLISH),
            "0\u{a0}\u{b0}C"
        );
        let tenths = Temperature {
            celsius: 21.46,
            precision: Precision::Tenths,
        };
        assert_eq!(
            tenths.written(Measurement::Metric, &ENGLISH),
            "21.5\u{a0}\u{b0}C"
        );
        assert_eq!(
            whole(f64::NAN).written(Measurement::Metric, &ENGLISH),
            NOT_KNOWN
        );
    }
}
