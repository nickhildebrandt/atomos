// SPDX-License-Identifier: GPL-3.0-or-later

//! The units the locale writes values in: its measurement system, as
//! glibc's `LC_MEASUREMENT` names it, and its radix, as GLib writes a
//! number (decision 0206, D1: upstream read the measurement system from
//! the same category, and let a setting override it, which goes).
//!
//! The measurement system is the category's locale name, read from the
//! environment as the C library resolves a category: `LC_ALL`, then
//! `LC_MEASUREMENT`, then `LANG`; the engine reads the system from the name
//! ([`System::of_locale`]).

use atomos_weather_model::units::{System, Units};

/// The variables the C library reads a category's locale from, in its
/// order.
const VARIABLES: [&str; 3] = ["LC_ALL", "LC_MEASUREMENT", "LANG"];

/// The units of the process's locale.
#[must_use]
pub fn units() -> Units {
    units_of(
        &|variable| std::env::var(variable).ok(),
        &glib::format_size_full(1500, glib::FormatSizeFlags::LONG_FORMAT),
    )
}

/// The units of the locale `variable` names, whose radix GLib writes in
/// `size`, a size in the long format.
fn units_of(variable: &dyn Fn(&str) -> Option<String>, size: &str) -> Units {
    let name = VARIABLES
        .iter()
        .find_map(|name| variable(name).filter(|value| !value.is_empty()))
        .unwrap_or_default();
    Units {
        system: System::of_locale(&name),
        radix: radix(size),
    }
}

/// The radix of a size as GLib writes it in the long format, `1.5 kB (1,500
/// bytes)` in English, which uses the locale's radix: the character between
/// the `1` and the `5`, a full stop where there is none (the Clocks' way).
fn radix(written: &str) -> char {
    let characters: Vec<char> = written.chars().collect();
    characters
        .windows(3)
        .find_map(|window| match window {
            ['1', radix, '5'] if !radix.is_ascii_digit() => Some(*radix),
            _ => None,
        })
        .unwrap_or('.')
}

#[cfg(test)]
mod tests {
    use atomos_weather_model::units::System;

    use super::{radix, units, units_of};

    #[test]
    fn the_radix_is_the_character_between_one_and_five() {
        assert_eq!(radix("1.5 kB (1,500 bytes)"), '.');
        assert_eq!(radix("1,5 kB (1.500 Bytes)"), ',');
        assert_eq!(radix("15 kB"), '.');
    }

    #[test]
    fn the_measurement_locale_is_read_as_the_c_library_reads_it() {
        let environment = |set: &'static [(&'static str, &'static str)]| {
            move |variable: &str| {
                set.iter()
                    .find(|(name, _)| *name == variable)
                    .map(|(_, value)| (*value).to_owned())
            }
        };
        // An empty variable is passed over, as the C library passes it.
        let measured = environment(&[
            ("LC_ALL", ""),
            ("LC_MEASUREMENT", "en_US.UTF-8"),
            ("LANG", "de_DE.UTF-8"),
        ]);
        let read = units_of(&measured, "1,5 kB");
        assert_eq!(read.system, System::UnitedStates);
        assert_eq!(read.radix, ',');
        let all = environment(&[("LC_ALL", "de_DE"), ("LANG", "en_US.UTF-8")]);
        assert_eq!(units_of(&all, "").system, System::Metric);
        let language = environment(&[("LANG", "en_US.UTF-8")]);
        assert_eq!(units_of(&language, "").system, System::UnitedStates);
        assert_eq!(units_of(&environment(&[]), "").system, System::Metric);
        // The tests run in the untranslated locale, whose radix is a full
        // stop.
        assert_eq!(units().radix, '.');
    }
}
