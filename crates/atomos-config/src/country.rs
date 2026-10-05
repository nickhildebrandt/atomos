// SPDX-License-Identifier: Apache-2.0

//! Which country a machine is in, for the one thing that needs to know.
//!
//! A wireless card has to be told which country it is in before it may use the
//! channels and power levels that are legal there — the kernel's *regulatory
//! domain*. The owner's answer (Q-067) is that this is **derived** from what the
//! configuration already says, not a new field anybody has to fill in, with an
//! optional override for the rare case the derivation cannot settle.
//!
//! ## The order, and why the timezone comes first
//!
//! 1. **`system.country`**, when it is written: the override, for a zone that
//!    spans a border or a machine whose clock is set for somewhere else.
//! 2. **The timezone**, through tzdata's own `zone.tab`, which gives every zone
//!    exactly one country. It is where the machine *is* — radio law is about
//!    location — and it is set for location rather than preference.
//! 3. **The locale's territory** — `de_AT.UTF-8` is Austria — when the timezone
//!    names no single country (`UTC`, `Etc/GMT+1`, an alias). A locale is a
//!    language preference first, which is why it is second: `en_US` on a
//!    machine in Berlin is common and says nothing about Berlin.
//! 4. **`00`, the world domain**, when neither says anything. It is the most
//!    restrictive domain there is and legal everywhere, which is the right
//!    answer to "nobody said".
//!
//! The answer is printed with what it was derived from (§6a), so a machine
//! that picked the wrong country says so at build time rather than on air.
//!
//! ## Where the tables come from
//!
//! tzdata's `zone.tab` and `iso3166.tab`, copied into this crate, because this
//! crate reaches no file at run time and a table that is data is a table a test
//! can compare. An oracle holds them against the build machine's own tzdata, so
//! a country that changes is found rather than carried.

use crate::schema::Config;

/// tzdata's zone-to-country table: one country per zone.
const ZONES: &str = include_str!("../data/zone.tab");

/// tzdata's list of country codes.
const COUNTRIES: &str = include_str!("../data/iso3166.tab");

/// Every other name tzdata's zoneinfo has: the zones no country owns, and the
/// names it keeps as links to others.
const OTHER_ZONE_NAMES: &str = include_str!("../data/zone-names.tab");

/// The world regulatory domain: legal everywhere, and the most restrictive.
pub const WORLD: &str = "00";

/// A country, and what it was derived from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Country {
    /// The ISO 3166 alpha-2 code, or [`WORLD`].
    pub code: String,
    /// What it was derived from, for the build log.
    pub because: String,
}

/// The country this machine is in, as far as the configuration says.
#[must_use]
pub fn of(config: &Config) -> Country {
    let system = config.system.as_ref();

    if let Some(country) = system.and_then(|system| system.country.as_ref()) {
        return Country {
            code: country.value.clone(),
            because: "`system.country` says so".to_owned(),
        };
    }

    let timezone = system.map_or(crate::schema::DEFAULT_TIMEZONE, |system| {
        system.timezone_or_default()
    });
    if let Some(code) = of_zone(timezone) {
        return Country {
            code: code.to_owned(),
            because: format!("the timezone {timezone} is in it"),
        };
    }

    let locale = system.map_or(crate::schema::DEFAULT_LOCALE, |system| {
        system.locale_or_default()
    });
    if let Some(code) = territory(locale) {
        return Country {
            code: code.to_owned(),
            because: format!(
                "the timezone {timezone} names no single country, and the locale {locale} does"
            ),
        };
    }

    Country {
        code: WORLD.to_owned(),
        because: format!(
            "neither the timezone {timezone} nor the locale {locale} names a country, so the \
             world domain, which is legal everywhere"
        ),
    }
}

/// Whether a code is one tzdata knows.
#[must_use]
pub fn is_known(code: &str) -> bool {
    COUNTRIES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .any(|line| line.split('\t').next() == Some(code))
}

/// Whether tzdata, as copied into this crate, has a zone by this name.
///
/// A name it does not have may still be real -- a zone newer than the copy --
/// so this is asked for a note and never for a refusal (Q-105): the build
/// decides, against the image's own zoneinfo.
#[must_use]
pub fn is_a_known_zone(zone: &str) -> bool {
    of_zone(zone).is_some()
        || OTHER_ZONE_NAMES
            .lines()
            .filter(|line| !line.starts_with('#'))
            .any(|line| line == zone)
}

/// Which release of tzdata the copies are, as its own `tzdata.zi` says.
#[must_use]
pub fn tzdata_release() -> &'static str {
    OTHER_ZONE_NAMES
        .lines()
        .find_map(|line| line.strip_prefix("# version "))
        .unwrap_or("of unknown release")
}

/// The one country a zone is in, when tzdata says it is in one.
fn of_zone(zone: &str) -> Option<&'static str> {
    ZONES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let mut fields = line.split('\t');
            let code = fields.next()?;
            let _coordinates = fields.next()?;
            (fields.next()? == zone).then_some(code)
        })
}

/// The territory a locale names: `de_AT.UTF-8` is `AT`.
fn territory(locale: &str) -> Option<&str> {
    let (_, rest) = locale.split_once('_')?;
    let code = rest.split(['.', '@']).next()?;
    (code.len() == 2 && is_known(code)).then_some(code)
}
