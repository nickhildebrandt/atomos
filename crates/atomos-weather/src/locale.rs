// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The units the locale writes values in: its measurement system and its
//! numbers, as the kit reads them once for the program from the C
//! library's locale (decision 0206 §6, D1: upstream read the measurement
//! system from `LC_MEASUREMENT`, and let a setting override it, which goes;
//! decision 0331, the numbers). The locale is asked in one place,
//! `atomos-textdomain`, which resolves the measurement locale as the C
//! library resolves a category.

use atomos_weather_model::units::Units;

/// The units of the process's locale.
#[must_use]
pub fn units() -> Units {
    Units {
        measurement: atomos_desktop_kit::numbers::measurement(),
        numbers: atomos_desktop_kit::numbers::notation().numbers,
    }
}

#[cfg(test)]
mod tests {
    use super::units;

    #[test]
    fn the_units_are_the_locale_s_as_the_kit_reads_them() {
        let read = units();
        assert_eq!(read.measurement, atomos_desktop_kit::numbers::measurement());
        assert_eq!(read.numbers.radix, atomos_desktop_kit::numbers::radix());
        assert_eq!(
            read.numbers.group_separator,
            atomos_desktop_kit::numbers::group_separator()
        );
    }
}
