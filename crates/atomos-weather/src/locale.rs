// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The units the locale writes values in: its measurement system, as
//! glibc's `LC_MEASUREMENT` names it, and its radix, as the C library holds
//! it and the kit reads it (decision 0206, D1: upstream read the
//! measurement system from the same category, and let a setting override
//! it, which goes; decision 0331, the radix).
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
        atomos_desktop_kit::numbers::radix(),
    )
}

/// The units of the locale `variable` names, written with `radix`.
fn units_of(variable: &dyn Fn(&str) -> Option<String>, radix: char) -> Units {
    let name = VARIABLES
        .iter()
        .find_map(|name| variable(name).filter(|value| !value.is_empty()))
        .unwrap_or_default();
    Units {
        system: System::of_locale(&name),
        radix,
    }
}

#[cfg(test)]
mod tests {
    use atomos_weather_model::units::System;

    use super::{units, units_of};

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
        let read = units_of(&measured, ',');
        assert_eq!(read.system, System::UnitedStates);
        assert_eq!(read.radix, ',');
        let all = environment(&[("LC_ALL", "de_DE"), ("LANG", "en_US.UTF-8")]);
        assert_eq!(units_of(&all, '.').system, System::Metric);
        let language = environment(&[("LANG", "en_US.UTF-8")]);
        assert_eq!(units_of(&language, '.').system, System::UnitedStates);
        assert_eq!(units_of(&environment(&[]), '.').system, System::Metric);
        // The program's radix is the locale's, as the kit reads it.
        assert_eq!(units().radix, atomos_desktop_kit::numbers::radix());
    }
}
