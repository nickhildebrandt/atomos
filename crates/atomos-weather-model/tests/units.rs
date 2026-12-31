// SPDX-License-Identifier: GPL-3.0-or-later

//! The units: the big number row by row against upstream's
//! (`src/app/city.ts:254`; `tests/fixtures/units/degrees.tsv`), no number
//! written with a negative zero or a hyphen-minus, and the measurement
//! system of every locale glibc's own tables hold.

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use atomos_testkit::floats;
use atomos_weather_model::units::{System, UNITED_STATES, Units, written};
use proptest::prelude::*;

use common::fixtures::{number, rows};

/// The rows of upstream's big number.
const DEGREES: &str = include_str!("fixtures/units/degrees.tsv");

#[test]
fn the_big_number_is_written_as_upstream_writes_it() {
    let rows = rows(DEGREES, 4);
    assert_eq!(rows.len(), 8);
    for (line, row) in rows {
        let system = match row[2] {
            "metric" => System::Metric,
            "united-states" => System::UnitedStates,
            other => panic!("line {line}: no system {other:?}"),
        };
        let units = Units { system, radix: '.' };
        assert_eq!(
            units.degrees(Some(number(line, row[1]))).to_string(),
            row[3].replace("\\u2212", "\u{2212}"),
            "line {line} (city.ts:{})",
            row[0]
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn no_number_is_written_with_a_negative_zero(value in floats::within(-1000.0..1000.0_f64), decimals in 0..3_usize) {
        let text = written(value, decimals, ',');
        prop_assert!(!text.contains('-'));
        let zero = text.trim_start_matches('\u{2212}').chars().all(|c| c == '0' || c == ',');
        prop_assert!(!(zero && text.starts_with('\u{2212}')), "{}", text);
    }
}

/// The `LC_MEASUREMENT` of the locale source `name`, following its `copy`
/// lines; none where it has no such section.
fn measurement(directory: &Path, name: &str, depth: usize) -> Option<u8> {
    assert!(depth < 16, "{name}: a cycle of copy lines");
    let source = std::fs::read(directory.join(name)).ok()?;
    let source = String::from_utf8_lossy(&source);
    let mut section = false;
    for line in source.lines().map(str::trim) {
        if line == "LC_MEASUREMENT" {
            section = true;
        } else if line == "END LC_MEASUREMENT" {
            return None;
        } else if section {
            if let Some(value) = line.strip_prefix("measurement") {
                return value.trim().parse().ok();
            }
            if let Some(copied) = line.strip_prefix("copy") {
                let copied = copied.trim().trim_matches('"');
                return measurement(directory, copied, depth + 1);
            }
        }
    }
    None
}

#[test]
#[ignore = "an oracle: needs the pinned locale sources, and the mechanism stage runs it"]
fn every_locale_measures_as_glibc_s_tables_say() {
    // glibc's locale sources as an image installs them: Debian's locales,
    // pinned (decision 0077).
    let directory = atomos_testkit_oracles::oracle::path("/usr/share/i18n/locales");
    let mut names: Vec<String> = std::fs::read_dir(&directory)
        .expect("glibc's locale sources (Debian's locales)")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    let mut systems = BTreeMap::new();
    for name in names {
        if let Some(value) = measurement(&directory, &name, 0) {
            let system = match value {
                1 => System::Metric,
                2 => System::UnitedStates,
                other => panic!("{name}: measurement {other}"),
            };
            systems.insert(name, system);
        }
    }
    assert!(systems.len() > 300, "glibc holds some 350 locales");
    for (name, system) in &systems {
        assert_eq!(System::of_locale(name), *system, "{name}");
        assert_eq!(
            System::of_locale(&format!("{name}.UTF-8")),
            *system,
            "{name}.UTF-8"
        );
    }
    let customary: Vec<&str> = systems
        .iter()
        .filter(|(_, system)| **system == System::UnitedStates)
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(customary, UNITED_STATES);
}
