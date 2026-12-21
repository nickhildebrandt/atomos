// SPDX-License-Identifier: Apache-2.0

//! Which country a machine is in, for the one thing that needs to know.
//!
//! A wireless card has to be told which country it is in before it may use the
//! channels and power levels that are legal there — the kernel's *regulatory
//! domain*. The owner's answer (Q-067) is that this is **derived** from what the
//! configuration already says, not a new field anybody has to fill in, with an
//! optional override for the rare case the derivation cannot settle.
//!
//! ## The order
//!
//! 1. **The site's `country`**, where it is written: the fact, for a site
//!    whose timezone several countries keep.
//! 2. **The timezone**, through tzdata's own `zone1970.tab`, where it names
//!    exactly one country: radio law is about location, and a zone is set
//!    for location rather than preference. A zone several countries keep
//!    alike since 1970 -- `Europe/Berlin` is Germany's and Denmark's and
//!    Norway's and Sweden's -- names none of them, and a site with a radio
//!    at it then writes its `country`, which is refused where it is not
//!    (Q-518, decision 0100). The locale is never asked: it is a person's
//!    language, not where a radio is.
//! 3. **`00`, the world domain**, where neither says anything and no radio
//!    needs to know: the most restrictive domain there is, and legal
//!    everywhere.
//!
//! The answer is printed with what it was derived from (§6a), so a machine
//! that picked the wrong country says so at build time rather than on air.
//!
//! ## Where the tables come from
//!
//! tzdata's `zone1970.tab` -- without its fourth column, the comments -- and
//! `iso3166.tab`, copied into this crate, because
//! this crate reaches no file at run time and a table that is data is a
//! table a test can compare. An oracle holds them against the build
//! machine's own tzdata, so a country that changes is found rather than
//! carried.

use crate::schema::Config;

/// tzdata's zone-to-countries table: the countries that have kept each zone's
/// clocks alike since 1970, the zone's own first.
const ZONES: &str = include_str!("../data/zone1970.tab");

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
    if let Some(country) = &config.country {
        return Country {
            code: country.value.clone(),
            because: format!(
                "its site's `country`, line {} of the project file",
                country.defined.line()
            ),
        };
    }
    let timezone = config.timezone.value.as_str();
    if let [code] = of_zone(timezone)[..] {
        return Country {
            code: code.to_owned(),
            because: format!("the timezone {timezone} is its alone"),
        };
    }
    Country {
        code: WORLD.to_owned(),
        because: format!(
            "the timezone {timezone} is no one country's, and the site writes none: the world \
             domain, which is legal everywhere"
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
    !of_zone(zone).is_empty()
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

/// Where tzdata places a zone: the latitude and longitude, in degrees, of
/// the place `zone1970.tab` names it by -- the city its name is, most of the
/// time -- as the location service's coarsest source takes it (decision
/// 0201); none for a zone no country owns, such as `UTC`.
#[must_use]
pub fn position_of_zone(zone: &str) -> Option<(f64, f64)> {
    ZONES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let mut fields = line.split('\t');
            let _codes = fields.next()?;
            let coordinates = fields.next()?;
            (fields.next()? == zone).then(|| iso_6709(coordinates))?
        })
}

/// A coordinate pair of ISO 6709 as tzdata writes it: a sign and degrees
/// and minutes -- seconds too -- of latitude, `+DDMM` or `+DDMMSS`, then of
/// longitude, `+DDDMM` or `+DDDMMSS`.
fn iso_6709(written: &str) -> Option<(f64, f64)> {
    let split = written.get(1..)?.find(['+', '-'])? + 1;
    let (latitude, longitude) = written.split_at(split);
    Some((angle(latitude, 2)?, angle(longitude, 3)?))
}

/// One signed angle of `degrees` digits of degrees, then minutes and maybe
/// seconds.
fn angle(written: &str, degrees: usize) -> Option<f64> {
    let (sign, digits) = written.split_at_checked(1)?;
    let sign = match sign {
        "+" => 1.0,
        "-" => -1.0,
        _ => return None,
    };
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let part = |from: usize, to: usize| digits.get(from..to)?.parse::<f64>().ok();
    let seconds = match digits.len().checked_sub(degrees)? {
        2 => 0.0,
        4 => part(degrees + 2, degrees + 4)?,
        _ => return None,
    };
    Some(sign * (part(0, degrees)? + part(degrees, degrees + 2)? / 60.0 + seconds / 3_600.0))
}

/// The countries that keep a zone's clocks, as `zone1970.tab` names them:
/// none for a zone no country owns, or one tzdata keeps only as a link.
#[must_use]
pub fn of_zone(zone: &str) -> Vec<&'static str> {
    ZONES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let mut fields = line.split('\t');
            let codes = fields.next()?;
            let _coordinates = fields.next()?;
            (fields.next()? == zone).then(|| codes.split(',').collect())
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::iso_6709;

    #[test]
    fn iso_6709_reads_minutes_and_seconds_and_refuses_the_rest() {
        assert_eq!(iso_6709("+5230+01322"), Some((52.5, 13.0 + 22.0 / 60.0)));
        assert_eq!(
            iso_6709("-000130-0010030"),
            Some((-(1.0 / 60.0 + 30.0 / 3_600.0), -(1.0 + 30.0 / 3_600.0)))
        );
        // No second sign, a word for a sign, a letter, a length of neither
        // form: none is a place.
        for refused in [
            "",
            "+",
            "x5230+01322",
            "+5230",
            "+5230x01322",
            "+52a0+01322",
            "+523+01322",
            "+5230+013220",
            "+5230+0",
        ] {
            assert_eq!(iso_6709(refused), None, "{refused}");
        }
    }
}
