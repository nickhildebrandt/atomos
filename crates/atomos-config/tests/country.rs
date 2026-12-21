// SPDX-License-Identifier: Apache-2.0

//! Which country a machine is in, derived rather than asked for (Q-067,
//! decision 0100).
//!
//! The order is the claim: the site's `country` when it is written, the
//! timezone because radio law is about where the machine is -- where
//! tzdata's zone1970.tab names it one country's alone -- and the world
//! domain when neither does. A person's language says nothing of where the
//! transmitter is, and is never asked. A radio at a site whose zone does not
//! settle its country is refused until the site writes it. Each case here is
//! one a person could get wrong by reasoning about it.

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

#[test]
fn the_timezone_says_where_the_machine_is() {
    let vienna = of("    timezone: Europe/Vienna\n", "");
    assert_eq!(vienna.code, "AT");
    assert!(vienna.because.contains("Europe/Vienna"), "{vienna:?}");
}

#[test]
fn a_language_says_nothing_of_where_the_machine_is() {
    // de_CH on a machine whose clock is set for Vienna says a preference,
    // and the transmitter is still in Austria; and a language alone, at a
    // site of no one country's zone, names no country at all.
    assert_eq!(
        of("    timezone: Europe/Vienna\n", "locale: de_CH.UTF-8\n").code,
        "AT"
    );
    assert_eq!(
        country::of(&alone("locale: de_CH.UTF-8\n").expect("assembles")).code,
        WORLD
    );
}

#[test]
fn a_zone_several_countries_keep_names_none() {
    // Europe/Berlin is Germany's, Denmark's, Norway's, Sweden's and
    // Svalbard's clock (zone1970.tab): it says nothing of which.
    let berlin = of("    timezone: Europe/Berlin\n", "");
    assert_eq!(berlin.code, WORLD);
    assert!(berlin.because.contains("no one country's"), "{berlin:?}");
    assert_eq!(
        country::of_zone("Europe/Berlin"),
        ["DE", "DK", "NO", "SE", "SJ"]
    );
    assert_eq!(country::of_zone("Europe/Vienna"), ["AT"]);
    assert_eq!(country::of_zone("Etc/UTC"), [""; 0]);
}

#[test]
fn a_zone_or_a_link_stands_for_one_country_where_one_owns_it() {
    // zone.tab, link zones among them: Copenhagen keeps Berlin's clocks, and
    // stands for Denmark all the same.
    assert_eq!(country::of_zone_alone("Europe/Copenhagen"), Some("DK"));
    assert_eq!(country::of_zone_alone("Europe/Berlin"), Some("DE"));
    assert_eq!(country::of_zone_alone("Europe/London"), Some("GB"));
    assert_eq!(country::of_zone_alone("Etc/UTC"), None);
    assert_eq!(country::of_zone_alone("Mars/Olympus_Mons"), None);
}

#[test]
fn a_radio_at_a_site_whose_zone_does_not_settle_its_country_is_refused() {
    for zone in ["Europe/Berlin", "UTC"] {
        let blocks = format!("sites:\n  - name: here\n    timezone: {zone}\n");
        let Err(Error::Invalid(invalid)) = on(&blocks, "hardware: [wifi]\n") else {
            panic!("a radio at {zone} should be refused");
        };
        assert_eq!(invalid.field, "sites.country", "{invalid:?}");
        assert_eq!(invalid.location.line, 3, "{invalid:?}");
        assert!(
            invalid.remedy.contains("write the site's `country`"),
            "{invalid:?}"
        );
    }
    // Written, or settled by the zone, it is not.
    let written = "sites:\n  - name: here\n    timezone: Europe/Berlin\n    country: DE\n";
    assert_eq!(
        country::of(&on(written, "hardware: [wifi]\n").expect("assembles")).code,
        "DE"
    );
    let vienna = "sites:\n  - name: here\n    timezone: Europe/Vienna\n";
    assert_eq!(
        country::of(&on(vienna, "hardware: [wifi]\n").expect("assembles")).code,
        "AT"
    );
}

#[test]
fn nothing_said_is_the_world_domain_which_is_legal_everywhere() {
    let nothing = country::of(&alone("").expect("assembles"));
    assert_eq!(nothing.code, WORLD);
    assert!(nothing.because.contains("legal everywhere"), "{nothing:?}");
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
    // Every name a zone or a link of tzdata.zi has, less zone1970.tab's zones, and
    // the release it is of.
    let source =
        std::fs::read_to_string("/usr/share/zoneinfo/tzdata.zi").expect("the machine's tzdata");
    let in_zone1970: Vec<&str> = include_str!("../data/zone1970.tab")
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
        .filter(|name| !in_zone1970.contains(name))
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

    // The zones' table without its fourth column, the comments, whose place
    // names are no ASCII: its first three are what is read.
    for (ours, theirs, columns) in [
        (
            include_str!("../data/zone1970.tab"),
            "/usr/share/zoneinfo/zone1970.tab",
            3,
        ),
        (
            include_str!("../data/iso3166.tab"),
            "/usr/share/zoneinfo/iso3166.tab",
            2,
        ),
        (
            include_str!("../data/zone.tab"),
            "/usr/share/zoneinfo/zone.tab",
            3,
        ),
    ] {
        let theirs = std::fs::read_to_string(theirs).expect("the machine's tzdata");
        let rows = |text: &str| -> Vec<String> {
            text.lines()
                .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
                .map(|line| {
                    line.split('\t')
                        .take(columns)
                        .collect::<Vec<_>>()
                        .join("\t")
                })
                .collect()
        };
        assert_eq!(
            rows(ours),
            rows(&theirs),
            "the copy in data/ has drifted from tzdata"
        );
    }
}
