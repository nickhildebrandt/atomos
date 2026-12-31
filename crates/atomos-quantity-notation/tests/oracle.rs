// SPDX-License-Identifier: Apache-2.0

//! Every kind written in three locales -- C, the command line's, American
//! English and German -- held to CLDR 49's written forms, the oracle (the
//! percent format and the short units of `cldr-numbers-full` and
//! `cldr-units-full`, and the digit groups of each locale), and every paper
//! of the catalogue by its name and its dimensions in both measurement
//! systems, held to PWG 5101.1's sizes written in those forms: the locale
//! compiled from glibc's source by `localedef` into a directory of the
//! test's own and the test run again there (`LOCPATH`), its radix and digit
//! group separator read by `atomos-textdomain` as a program reads them
//! (decision 0331), its words from the domain's catalogue; and the
//! measurement system of every locale glibc's own sources hold (decision
//! 0206 §6).

mod common;

use std::collections::BTreeMap;
use std::ffi::CString;
use std::path::Path;

use atomos_gettext::{English, Translation};
use atomos_quantity_notation::{
    BitRate, ByteRate, Count, Frequency, Items, Measurement, Memory, Notation, Power, Precision,
    Resolution, Share, Stored, Temperature, paper,
};

use common::catalogue;

/// Set in the test run again, to the locale it writes in.
const AGAIN: &str = "ATOMOS_QUANTITY_NOTATION_TEST_AGAIN";

/// The oracle's name, by which it runs itself again.
const ORACLE: &str = "every_kind_is_written_in_each_locale_as_cldr_writes_it";

/// Each kind written by `notation` in a locale whose measurement system is
/// `measurement`, in the table's order; then each paper of the catalogue,
/// in its order: its name, its dimensions in millimetres and in inches.
fn table(notation: &Notation<'_>, measurement: Measurement) -> Vec<String> {
    let mut written = vec![
        Memory(32 << 30).written(notation),
        Memory(33_300_000_000).written(notation),
        Stored(6_400_000_000).written(notation),
        Stored(512_110_190_592).written(notation),
        Stored(1_288_490_188).exactly(notation),
        BitRate(100_000_000).written(notation),
        ByteRate(400_000).written(notation),
        Share::tenths(12.5).written(notation),
        Share::whole(57.0).written(notation),
        Temperature {
            celsius: 2.0,
            precision: Precision::Whole,
        }
        .written(measurement, notation),
        Frequency(3_200_000_000).written(notation),
        Power(4_500).written(notation),
        Resolution(300).written(notation),
        Count(12_345).written(notation),
        Items(3).written(notation),
    ];
    for each in paper::PAPERS {
        written.extend([
            each.titled(notation),
            each.dimensions(Measurement::Metric, notation),
            each.dimensions(Measurement::UnitedStates, notation),
        ]);
    }
    written
}

/// PWG 5101.1's papers of the catalogue as [`table`] writes them, by the
/// locale's `radix`: their names, `us_letter` and `us_legal` in the
/// locale's language, then their dimensions in millimetres and in inches,
/// each rounded to the nearest at one decimal below 100 and whole from 100
/// on (CONTRIBUTING §5d rule 55).
fn papers(radix: char, us_letter: &'static str, us_legal: &'static str) -> Vec<String> {
    let rows: [(&str, &str, &str); 7] = [
        ("A6", "105 \u{d7} 148\u{a0}mm", "4.1 \u{d7} 5.8\u{a0}in"),
        ("A5", "148 \u{d7} 210\u{a0}mm", "5.8 \u{d7} 8.3\u{a0}in"),
        ("A4", "210 \u{d7} 297\u{a0}mm", "8.3 \u{d7} 11.7\u{a0}in"),
        ("A3", "297 \u{d7} 420\u{a0}mm", "11.7 \u{d7} 16.5\u{a0}in"),
        (us_letter, "216 \u{d7} 279\u{a0}mm", "8.5 \u{d7} 11\u{a0}in"),
        (us_legal, "216 \u{d7} 356\u{a0}mm", "8.5 \u{d7} 14\u{a0}in"),
        (
            "10 \u{d7} 15 cm (4 \u{d7} 6 in)",
            "102 \u{d7} 152\u{a0}mm",
            "4 \u{d7} 6\u{a0}in",
        ),
    ];
    rows.into_iter()
        .flat_map(|(title, millimetres, inches)| {
            [
                title.to_owned(),
                millimetres.to_owned(),
                inches.replace('.', &radix.to_string()),
            ]
        })
        .collect()
}

/// CLDR 49's forms of [`table`]'s kinds in `locale`, each space as CLDR
/// writes it: U+00A0 between a number and its unit, and in German before
/// the percent sign; then the catalogue's [`papers`] in the locale's radix
/// and language.
fn expected(locale: &str) -> Vec<String> {
    let (kinds, sizes): (Vec<&str>, Vec<String>) = match locale {
        // The C locale's numbers: no digit groups.
        "C" => (
            vec![
                "32\u{a0}GiB",
                "31.0\u{a0}GiB",
                "6.4\u{a0}GB",
                "512\u{a0}GB",
                "1.3\u{a0}GB (1288490188 bytes)",
                "100\u{a0}Mbit/s",
                "400\u{a0}kB/s",
                "12.5%",
                "57%",
                "2\u{a0}\u{b0}C",
                "3.2\u{a0}GHz",
                "4.5\u{a0}W",
                "300\u{a0}dpi",
                "12345",
                "3 items",
            ],
            papers('.', "US Letter", "US Legal"),
        ),
        "en_US" => (
            vec![
                "32\u{a0}GiB",
                "31.0\u{a0}GiB",
                "6.4\u{a0}GB",
                "512\u{a0}GB",
                "1.3\u{a0}GB (1,288,490,188 bytes)",
                "100\u{a0}Mbit/s",
                "400\u{a0}kB/s",
                "12.5%",
                "57%",
                "36\u{a0}\u{b0}F",
                "3.2\u{a0}GHz",
                "4.5\u{a0}W",
                "300\u{a0}dpi",
                "12,345",
                "3 items",
            ],
            papers('.', "US Letter", "US Legal"),
        ),
        "de_DE" => (
            vec![
                "32\u{a0}GiB",
                "31,0\u{a0}GiB",
                "6,4\u{a0}GB",
                "512\u{a0}GB",
                "1,3\u{a0}GB (1.288.490.188 Bytes)",
                "100\u{a0}Mbit/s",
                "400\u{a0}kB/s",
                "12,5\u{a0}%",
                "57\u{a0}%",
                "2\u{a0}\u{b0}C",
                "3,2\u{a0}GHz",
                "4,5\u{a0}W",
                "300\u{a0}dpi",
                "12.345",
                "3 Objekte",
            ],
            papers(',', "US-Letter", "US-Legal"),
        ),
        other => panic!("no table for {other}"),
    };
    kinds.into_iter().map(str::to_owned).chain(sizes).collect()
}

/// What the test run again holds: each kind in its locale as CLDR writes
/// it; true where it is that run.
fn held_again() -> bool {
    let Some(locale) = std::env::var_os(AGAIN) else {
        return false;
    };
    let locale = locale.to_string_lossy().into_owned();
    let name = if locale == "C" {
        CString::from(c"C")
    } else {
        CString::new(format!("{locale}.UTF-8"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let conventions = atomos_textdomain::conventions_of(&name)
        .unwrap_or_else(|error| panic!("{locale}: {}", atomos_error::said(&error)));
    let translation: Box<dyn Translation> = match locale.as_str() {
        "de_DE" => Box::new(catalogue("de")),
        _ => Box::new(English),
    };
    let notation = Notation {
        translation: translation.as_ref(),
        numbers: conventions.numbers,
    };
    let measurement = Measurement::of_locale(&name.to_string_lossy());
    assert_eq!(table(&notation, measurement), expected(&locale), "{locale}");
    true
}

#[test]
#[ignore = "an oracle: needs localedef and glibc's locale sources, and the mechanism stage runs it"]
fn every_kind_is_written_in_each_locale_as_cldr_writes_it() {
    if held_again() {
        return;
    }
    let directory = tempfile::Builder::new()
        .prefix("atomos-quantity-notation-locales-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for locale in ["C", "en_US", "de_DE"] {
        if locale != "C" {
            let name = format!("{locale}.UTF-8");
            let compiled = atomos_testkit::run::Run::new("localedef")
                .args([
                    "-i",
                    locale,
                    "-f",
                    "UTF-8",
                    &directory.path().join(&name).to_string_lossy(),
                ])
                .timeout(atomos_testkit::timeout::Timeout::Start)
                .output()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            // localedef ends 1 for warnings of a source it compiled whole.
            assert!(
                compiled.status.code().is_some_and(|code| code <= 1)
                    && directory.path().join(&name).join("LC_NUMERIC").exists(),
                "{name}: {}",
                String::from_utf8_lossy(&compiled.stderr)
            );
        }
        let ran = atomos_testkit::run::Run::new(
            std::env::current_exe()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        )
        .args(["--exact", ORACLE, "--include-ignored", "--test-threads=1"])
        .env(AGAIN, locale)
        .env("LOCPATH", directory.path().as_os_str())
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let stdout = String::from_utf8_lossy(&ran.stdout);
        assert!(
            ran.status.success() && stdout.contains("1 passed"),
            "{locale}: {stdout}{}",
            String::from_utf8_lossy(&ran.stderr)
        );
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
                1 => Measurement::Metric,
                2 => Measurement::UnitedStates,
                other => panic!("{name}: measurement {other}"),
            };
            systems.insert(name, system);
        }
    }
    assert!(systems.len() > 300, "glibc holds some 350 locales");
    for (name, system) in &systems {
        assert_eq!(Measurement::of_locale(name), *system, "{name}");
        assert_eq!(
            Measurement::of_locale(&format!("{name}.UTF-8")),
            *system,
            "{name}.UTF-8"
        );
    }
    let customary: Vec<&str> = systems
        .iter()
        .filter(|(_, system)| **system == Measurement::UnitedStates)
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(customary, Measurement::UNITED_STATES);
}
