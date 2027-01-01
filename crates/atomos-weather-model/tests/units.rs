// SPDX-License-Identifier: GPL-3.0-or-later

//! The units: the temperature now row by row against upstream's big number
//! and atomos's departures from it (`src/app/city.ts:254`;
//! `tests/fixtures/units/degrees.tsv`), no figure written with a negative
//! nought or a hyphen-minus, and every quantity the forecast shows written
//! as atomos writes a quantity (CONTRIBUTING §5d rule 55) in `en_US` and in
//! `de_DE`, each locale's measurement system and numbers, the German in
//! the catalogues the image lays: the Weather's own and that of atomos's
//! one writer of a quantity.

mod common;

use std::path::Path;

use atomos_gettext::{Catalogue, Message, Translation};
use atomos_quantity_notation::{Figure, Measurement, Numbers};
use atomos_testkit::floats;
use atomos_weather_model::current::current;
use atomos_weather_model::text::{Domain, Text};
use atomos_weather_model::units::Units;
use proptest::prelude::*;

use common::fixtures::{number, rows};
use common::forecasts::{oslo, oslo_zone};

/// The rows of the temperature now.
const DEGREES: &str = include_str!("fixtures/units/degrees.tsv");

/// Requirement: the temperature now is written in whole degrees of the
/// measurement system with its unit (CONTRIBUTING §5d rule 55). Technique:
/// equivalence classes and boundary values -- a half, a negative half, a
/// negative value that rounds to nought, each system. Oracle: upstream's
/// rows (`src/app/city.ts:254`) with the departures the fixture names.
#[test]
fn the_temperature_now_is_written_with_its_unit() {
    let rows = rows(DEGREES, 4);
    assert_eq!(rows.len(), 8);
    for (line, row) in rows {
        let measurement = match row[2] {
            "metric" => Measurement::Metric,
            "united-states" => Measurement::UnitedStates,
            other => panic!("line {line}: no system {other:?}"),
        };
        let units = Units {
            measurement,
            numbers: Numbers::C,
        };
        assert_eq!(
            units.temperature(Some(number(line, row[1]))).to_string(),
            row[3]
                .replace("\\u2212", "\u{2212}")
                .replace("\\u00a0", "\u{a0}"),
            "line {line} (city.ts:{})",
            row[0]
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Requirement: no figure is written with a hyphen-minus or as a
    /// negative nought (lg#145, gw#374). Technique: random values about
    /// nought and far from it. Oracle: the rule's signs.
    #[test]
    fn no_figure_is_written_with_a_negative_nought(value in floats::within(-1000.0..1000.0_f64)) {
        let numbers = Numbers { radix: ',', group_separator: Some('.') };
        let text = Figure::measured(value).map_or_default(|figure| figure.written(numbers));
        prop_assert!(!text.contains('-'));
        let nought = text.trim_start_matches('\u{2212}').chars().all(|c| c == '0' || c == ',');
        prop_assert!(!(nought && text.starts_with('\u{2212}')), "{}", text);
    }
}

/// The Weather's German catalogue.
const WEATHER_GERMAN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-weather/po/de.po");
/// The one writer's German catalogue.
const QUANTITIES_GERMAN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../atomos-quantity-notation/po/de.po"
);

/// The catalogue at `path`.
fn catalogue(path: &str) -> Catalogue {
    let path = Path::new(path);
    let written = std::fs::read(path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    atomos_gettext::read(&written)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
}

/// A reader of a locale: its units, and the lookup of a message in each
/// domain -- the Weather's own and the one writer's from the catalogues,
/// libgweather's, which the image's libgweather lays, as written.
struct Reader {
    /// The locale's units.
    units: Units,
    /// The Weather's catalogue and the one writer's; none in English.
    catalogues: Option<(Catalogue, Catalogue)>,
}

impl Reader {
    /// A text as the reader reads it.
    fn reads(&self, text: &Text) -> String {
        let words = atomos_time_notation::Words::of(&atomos_gettext::English);
        text.translated(
            &|domain: Domain, message: &Message, count: Option<u64>| {
                let english = || message.english(count).to_owned();
                let Some((weather, quantities)) = &self.catalogues else {
                    return english();
                };
                let catalogue = match domain {
                    Domain::Weather => weather,
                    Domain::Quantities => quantities,
                    Domain::Libgweather | Domain::Places | Domain::Notation => return english(),
                };
                match count {
                    Some(count) => catalogue.counted(message, count),
                    None => catalogue.text(message),
                }
            },
            &words,
        )
    }
}

/// A quantity of the test below: what it is, its text in a locale's
/// units, and how it reads in `en_US` and in `de_DE`.
type Row<'a> = (&'a str, &'a dyn Fn(Units) -> Option<Text>, &'a str, &'a str);

/// Requirement: every quantity the forecast shows is written as atomos
/// writes a quantity (CONTRIBUTING §5d rule 55, decision 0206 §6): a
/// temperature in one form with its unit -- now, felt, a day's range --,
/// a pressure and precipitation to the rule's precision, a measured nought
/// as nought, a share in the language's percent pattern, each in the
/// locale's measurement system and numbers. Technique: equivalence
/// classes -- two locales of the two measurement systems, two languages,
/// two radixes. Oracle: the rule's forms, CLDR 49's German percent
/// pattern ("99 %" with a no-break space) and glibc's `LC_MEASUREMENT` of
/// each locale.
#[test]
fn each_quantity_is_written_in_en_us_and_de_de() {
    let american = Reader {
        units: Units {
            measurement: Measurement::of_locale("en_US.UTF-8"),
            numbers: Numbers {
                radix: '.',
                group_separator: Some(','),
            },
        },
        catalogues: None,
    };
    let german = Reader {
        units: Units {
            measurement: Measurement::of_locale("de_DE.UTF-8"),
            numbers: Numbers {
                radix: ',',
                group_separator: Some('.'),
            },
        },
        catalogues: Some((catalogue(WEATHER_GERMAN), catalogue(QUANTITIES_GERMAN))),
    };
    let forecast = oslo();
    let now = current(&forecast, forecast.fetched, &oslo_zone()).expect("a step in force");
    let rows: [Row<'_>; 11] = [
        (
            "the temperature now",
            &|units| Some(units.temperature(Some(2.0))),
            "36\u{a0}\u{b0}F",
            "2\u{a0}\u{b0}C",
        ),
        (
            "a temperature below nought",
            &|units| Some(units.temperature(Some(-21.0))),
            "\u{2212}6\u{a0}\u{b0}F",
            "\u{2212}21\u{a0}\u{b0}C",
        ),
        (
            "the temperature felt",
            &|units| now.feels_like(units),
            "Feels like 36\u{a0}\u{b0}F",
            "Gef\u{fc}hlt 2\u{a0}\u{b0}C",
        ),
        (
            "today's range",
            &|units| now.range(units),
            "36\u{a0}\u{b0}F / 38\u{a0}\u{b0}F",
            "2\u{a0}\u{b0}C / 3\u{a0}\u{b0}C",
        ),
        (
            "the pressure",
            &|units| Some(units.pressure(Some(1000.8))),
            "29.55 inHg",
            "1.001 hPa",
        ),
        (
            "a measured nought of precipitation",
            &|units| Some(units.precipitation(Some(0.0))),
            "0\u{a0}in",
            "0\u{a0}mm",
        ),
        (
            "an amount of precipitation",
            &|units| Some(units.precipitation(Some(12.7))),
            "0.50\u{a0}in",
            "12,7\u{a0}mm",
        ),
        (
            "the humidity",
            &|units| Some(units.percentage(Some(98.5))),
            "99%",
            "99\u{a0}%",
        ),
        (
            "a wind",
            &|units| Some(units.wind_speed(Some(3.5))),
            "7.8 mph",
            "12,6 km/h",
        ),
        (
            "an ultraviolet index",
            &|units| Some(units.ultraviolet_index(Some(2.5))),
            "3",
            "3",
        ),
        (
            "a value MET did not give",
            &|units| Some(units.pressure(None)),
            "\u{2014}",
            "\u{2014}",
        ),
    ];
    for (what, text, in_american, in_german) in rows {
        let read = |reader: &Reader| text(reader.units).map(|text| reader.reads(&text));
        assert_eq!(read(&american).as_deref(), Some(in_american), "{what}");
        assert_eq!(read(&german).as_deref(), Some(in_german), "{what}");
    }
}
