// SPDX-License-Identifier: Apache-2.0

//! Which country a machine is in, derived rather than asked for (Q-067).
//!
//! The order is the claim: the override when it is written, the timezone
//! because radio law is about where the machine is, the locale's territory when
//! the timezone names no single country, and the world domain when nothing
//! does. Each case here is one a person could get wrong by reasoning about it.

mod common;

use atomos_config::country::{self, WORLD};
use atomos_config::error::Error;
use atomos_config::project;

use common::projects::{alone, on};

/// The country of the machine `gw` at the project's one site, its lines
/// `site` at four spaces, and whose own file is `machine`.
fn of(site: &str, machine: &str) -> country::Country {
    let blocks = format!("sites:\n  - name: here\n{site}");
    country::of(&on(&blocks, machine).expect("the fixture assembles"))
}

/// The country of the machine `gw` of a project with no site, whose own
/// file is `machine`.
fn of_no_site(machine: &str) -> country::Country {
    country::of(&alone(machine).expect("the fixture assembles"))
}

#[test]
fn the_timezone_says_where_the_machine_is() {
    let vienna = of("    timezone: Europe/Vienna\n", "");
    assert_eq!(vienna.code, "AT");
    assert!(vienna.because.contains("Europe/Vienna"), "{vienna:?}");
}

#[test]
fn the_timezone_wins_over_a_language_preference() {
    // en_US on a machine in Berlin is common and says nothing about Berlin;
    // de_AT on a machine whose clock is set for Berlin says a preference, and
    // the transmitter is still in Germany.
    assert_eq!(
        of("    timezone: Europe/Berlin\n", "locale: en_US.UTF-8\n").code,
        "DE"
    );
    assert_eq!(
        of("    timezone: Europe/Berlin\n", "locale: de_AT.UTF-8\n").code,
        "DE"
    );
}

#[test]
fn a_timezone_that_names_no_country_leaves_it_to_the_locale() {
    let swiss = of_no_site("locale: de_CH.UTF-8\n");
    assert_eq!(swiss.code, "CH");
    assert!(
        swiss.because.contains("names no single country"),
        "{swiss:?}"
    );
}

#[test]
fn nothing_said_is_the_world_domain_which_is_legal_everywhere() {
    let nothing = of_no_site("");
    assert_eq!(nothing.code, WORLD);
    assert!(nothing.because.contains("legal everywhere"), "{nothing:?}");

    // A locale with no territory is not a country either, nor one whose
    // territory is none tzdata knows.
    assert_eq!(of_no_site("locale: C.UTF-8\n").code, WORLD);
    assert_eq!(of_no_site("locale: en_ZZ.UTF-8\n").code, WORLD);
}

#[test]
fn the_override_is_for_the_case_the_derivation_cannot_settle() {
    // Europe/Zurich is Switzerland in tzdata, and a machine in Liechtenstein
    // keeps that clock: the override is how it says where it is.
    let vaduz = of("    timezone: Europe/Zurich\n    country: LI\n", "");
    assert_eq!(vaduz.code, "LI");
    assert!(vaduz.because.contains("country"), "{vaduz:?}");
}

#[test]
fn a_country_that_is_not_one_is_refused_including_a_language_code() {
    for (value, why) in [
        ("de", "a language, not a country"),
        ("XX", "not a country"),
        ("DEU", "three letters"),
    ] {
        let source = format!(
            "name: gw\nsites:\n  - name: here\n    timezone: UTC\n    country: {value}\n\
             machines:\n  - name: gw\n    instances: one\n"
        );
        let Err(Error::Invalid(invalid)) = project::read(project::FILE, &source) else {
            panic!("{value} ({why}) should be refused");
        };
        assert_eq!(
            (invalid.field.as_str(), invalid.location.line),
            ("sites.country", 5),
            "{value}"
        );
    }
}

/// The tables in this crate are tzdata's, and still say what tzdata says.
///
/// The build machine's own tzdata is the reference: a zone that moved to
/// another country, a country that was added, or a zone or link that came or
/// went, is found here rather than carried. `tzselect` ships with tzdata, which
/// is how the mechanism stage knows the tables are there to ask.
#[test]
#[ignore = "an oracle: needs tzdata, and the mechanism stage runs it"]
fn the_tzdata_tables_are_what_tzdata_says() {
    // Every name a zone or a link of tzdata.zi has, less zone.tab's zones, and
    // the release it is of.
    let source =
        std::fs::read_to_string("/usr/share/zoneinfo/tzdata.zi").expect("the machine's tzdata");
    let in_zone_tab: Vec<&str> = include_str!("../data/zone.tab")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split('\t').nth(2))
        .collect();
    let mut theirs: Vec<&str> = source
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            match fields.as_slice() {
                ["Z", name, ..] | ["L", _, name] => Some(*name),
                _ => None,
            }
        })
        .filter(|name| !in_zone_tab.contains(name))
        .collect();
    theirs.sort_unstable();
    theirs.dedup();
    let ours = include_str!("../data/zone-names.tab");
    let names: Vec<&str> = ours.lines().filter(|line| !line.starts_with('#')).collect();
    assert_eq!(names, theirs, "data/zone-names.tab has drifted from tzdata");
    assert_eq!(
        source
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("# version ")),
        Some(country::tzdata_release()),
        "data/zone-names.tab names another release than the machine's"
    );

    for (ours, theirs) in [
        (
            include_str!("../data/zone.tab"),
            "/usr/share/zoneinfo/zone.tab",
        ),
        (
            include_str!("../data/iso3166.tab"),
            "/usr/share/zoneinfo/iso3166.tab",
        ),
    ] {
        let theirs = std::fs::read_to_string(theirs).expect("the machine's tzdata");
        let rows = |text: &str| -> Vec<String> {
            text.lines()
                .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(
            rows(ours),
            rows(&theirs),
            "the copy in data/ has drifted from tzdata"
        );
    }
}
