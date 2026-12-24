// SPDX-License-Identifier: GPL-3.0-or-later

//! The places against the sources they are held to: the table made
//! again from libgweather's own `Locations.xml`, as Debian 13 installs it
//! (libgweather 4.4.4, `libgweather-4-common`), and every zone of the table
//! as jiff reads it from the system's tz database against `zdump(8)`, the
//! tz database's own reader (decisions 0107 and 0108).
//!
//! `ATOMOS_BLESS=1` writes the table the first test makes into the crate's
//! `data/locations.tsv`.

use std::collections::{BTreeMap, BTreeSet};

use atomos_places::{COLUMNS, Table};
use jiff::Timestamp;
use jiff::civil::{Date, Time};
use jiff::tz::TimeZone;

/// Where Debian installs libgweather's database.
const LOCATIONS_XML: &str = "/usr/share/libgweather-4/Locations.xml";

/// The committed table.
const TABLE_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/data/locations.tsv");

/// The lines the table starts with: where it comes from, and its licence.
const PREAMBLE: &str = "\
# The places of the atomos Desktop: the cities and named time zones of libgweather 4.4.4's
# database, data/Locations.xml of https://gitlab.gnome.org/GNOME/libgweather, as Debian 13's
# libgweather-4-common installs it at /usr/share/libgweather-4/Locations.xml. libgweather's
# data, licensed GPL-2.0-or-later; ATTRIBUTION.md beside the manifest says so.
# Made by the test the_table_is_libgweather_s of tests/oracle.rs, which ATOMOS_BLESS=1 makes
# write it. A name and its context are libgweather's msgid and msgctxt; a city's zone is its
# own tz-hint, else its state's, else its country's. A city libgweather gives twice is taken
# once, with its more precise coordinates; one longitude libgweather has wrong is corrected
# (the test's ERRATA).
";

/// An element of the XML being read, with what the reader gathered in it.
#[derive(Default)]
struct Element {
    /// Its tag.
    tag: String,
    /// The `msgctxt` attribute of a `_name`.
    context: Option<String>,
    /// Its text.
    text: String,
    /// The name of a country, state, city or named zone, and its context.
    name: Option<(String, Option<String>)>,
    /// Its `tz-hint`.
    zone: Option<String>,
    /// A country's `iso-code`.
    code: Option<String>,
    /// A city's `coordinates`, or a named zone's `code`.
    value: Option<String>,
}

/// The value of an attribute in a start tag's text.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let start = tag.find(&format!("{name}=\""))? + name.len() + 2;
    let end = tag[start..].find('"')? + start;
    Some(tag[start..end].to_owned())
}

/// The row of a city or a named zone, the elements around it given.
fn row(element: &Element, stack: &[Element]) -> Vec<String> {
    let find = |tag: &str| stack.iter().rev().find(|outer| outer.tag == tag);
    let named = |element: Option<&Element>| -> (String, String) {
        element
            .and_then(|element| element.name.clone())
            .map_or((String::new(), String::new()), |(name, context)| {
                (name, context.unwrap_or_default())
            })
    };
    let (name, context) = named(Some(element));
    if element.tag == "named-timezone" {
        return vec![
            element.value.clone().unwrap_or_default(),
            "named-zone".to_owned(),
            name,
            context,
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            element.zone.clone().unwrap_or_default(),
            String::new(),
            String::new(),
        ];
    }
    let state = find("state");
    let country = find("country");
    let (state_name, state_context) = named(state);
    let (country_name, country_context) = named(country);
    let code = country
        .and_then(|country| country.code.clone())
        .unwrap_or_default();
    let zone = element
        .zone
        .clone()
        .or_else(|| state.and_then(|state| state.zone.clone()))
        .or_else(|| country.and_then(|country| country.zone.clone()))
        .unwrap_or_default();
    let coordinates = element.value.clone().unwrap_or_default();
    let (latitude, longitude) = coordinates.split_once(' ').unwrap_or_default();
    let identifier = if state_name.is_empty() {
        format!("{code}/{name}")
    } else {
        format!("{code}/{state_name}/{name}")
    };
    vec![
        identifier,
        "city".to_owned(),
        name,
        context,
        state_name,
        state_context,
        country_name,
        country_context,
        code,
        zone,
        latitude.to_owned(),
        longitude.to_owned(),
    ]
}

/// The errors of libgweather 4.4.4's data the table corrects: a place's
/// identifier, the column, libgweather's value and the right one, and why.
const ERRATA: &[(&str, usize, &str, &str, &str)] = &[(
    "BR/S\u{e3}o Paulo/S\u{e3}o Bernardo do Campo",
    11,
    "-565.460000",
    "-46.565000",
    "a longitude beyond 180 degrees: the city lies at 46 degrees 33 minutes west",
)];

/// A row with libgweather's known errors corrected.
fn corrected(mut row: Vec<String>) -> Vec<String> {
    for (identifier, column, wrong, right, _) in ERRATA {
        if row[0] == *identifier && row[*column] == *wrong {
            (*right).clone_into(&mut row[*column]);
        }
    }
    row
}

/// A row taken into the table. libgweather gives two cities twice, the
/// second time with more digits to their coordinates (Evreux in France,
/// Zwolle in the Netherlands): a row whose identifier a row before has, at
/// coordinates within a hundredth of a degree of its, is that place, kept
/// with the coordinates given more precisely.
fn taken(rows: &mut Vec<Vec<String>>, made: Vec<String>) {
    let Some(before) = rows.iter_mut().find(|row| row[0] == made[0]) else {
        rows.push(made);
        return;
    };
    let degrees = |text: &str| text.parse::<f64>().unwrap_or(f64::NAN);
    let near =
        (10..12).all(|column| (degrees(&before[column]) - degrees(&made[column])).abs() < 0.01);
    assert!(near, "two places are named {}", made[0]);
    if made[10].len() + made[11].len() > before[10].len() + before[11].len() {
        *before = made;
    }
}

/// The table libgweather's database makes: its cities and named zones, a
/// row given twice taken once.
fn table_of(xml: &str) -> String {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut stack: Vec<Element> = Vec::new();
    let mut rest = xml;
    while let Some(open) = rest.find('<') {
        if let Some(top) = stack.last_mut() {
            top.text.push_str(&rest[..open]);
        }
        rest = &rest[open..];
        let end = if rest.starts_with("<!--") {
            rest.find("-->").map(|end| end + 3)
        } else {
            rest.find('>').map(|end| end + 1)
        }
        .unwrap_or_else(|| panic!("a tag of {LOCATIONS_XML} is not closed"));
        let tag = &rest[..end];
        rest = &rest[end..];
        if tag.starts_with("<!") || tag.starts_with("<?") {
            continue;
        }
        if let Some(closing) = tag.strip_prefix("</") {
            let name = closing.trim_end_matches('>').trim();
            let element = stack
                .pop()
                .unwrap_or_else(|| panic!("{name} closes nothing"));
            assert_eq!(element.tag, name, "the elements nest");
            let text = element.text.trim().to_owned();
            let Some(parent) = stack.last_mut() else {
                continue;
            };
            match element.tag.as_str() {
                "_name" | "name"
                    if matches!(
                        parent.tag.as_str(),
                        "country" | "state" | "city" | "named-timezone"
                    ) =>
                {
                    parent.name = Some((text, element.context.clone()));
                }
                "tz-hint" => parent.zone = Some(text),
                "iso-code" => parent.code = Some(text),
                "coordinates" if parent.tag == "city" => parent.value = Some(text),
                "code" if parent.tag == "named-timezone" => parent.value = Some(text),
                "city" | "named-timezone" => taken(&mut rows, corrected(row(&element, &stack))),
                _ => {}
            }
            continue;
        }
        let inner = tag.trim_start_matches('<').trim_end_matches('>');
        let closed = inner.ends_with('/');
        let name = inner
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_owned();
        if !closed {
            stack.push(Element {
                tag: name,
                context: attribute(inner, "msgctxt"),
                ..Element::default()
            });
        }
    }
    let mut table = String::from(PREAMBLE);
    table.push_str(&COLUMNS.join("\t"));
    table.push('\n');
    for row in rows {
        table.push_str(&row.join("\t"));
        table.push('\n');
    }
    table
}

#[test]
#[ignore = "an oracle: needs /usr/share/libgweather-4/Locations.xml, and the mechanism stage runs it"]
fn the_table_is_libgweather_s() {
    let xml = std::fs::read_to_string(LOCATIONS_XML)
        .unwrap_or_else(|error| panic!("{LOCATIONS_XML} reads: {}", atomos_error::said(&error)));
    let made = table_of(&xml);
    if std::env::var_os("ATOMOS_BLESS").is_some() {
        std::fs::write(TABLE_PATH, &made)
            .unwrap_or_else(|error| panic!("{TABLE_PATH}: {}", atomos_error::said(&error)));
    }
    let committed = std::fs::read_to_string(TABLE_PATH)
        .unwrap_or_else(|error| panic!("{TABLE_PATH}: {}", atomos_error::said(&error)));
    assert!(
        committed == made,
        "data/locations.tsv is not what {LOCATIONS_XML} makes; ATOMOS_BLESS=1 writes it"
    );
    let read = Table::read(Box::leak(made.into_boxed_str()))
        .unwrap_or_else(|error| panic!("the table made reads: {}", atomos_error::said(&error)));
    let cities = read
        .places()
        .iter()
        .filter(|place| place.coordinates.is_some())
        .count();
    assert_eq!(cities, 4348 - 2, "every city, the two given twice once");
    assert_eq!(read.places().len() - cities, 2, "the two named zones");
}

/// The instant a line of `zdump -v` gives in UT, and the offset it says,
/// where the line has both and its year is one jiff counts.
fn zdump_line(line: &str) -> Option<(Timestamp, i32)> {
    let (left, right) = line.split_once(" UT = ")?;
    let offset = right.rsplit_once("gmtoff=")?.1.trim().parse().ok()?;
    let words: Vec<&str> = left.split_whitespace().collect();
    let [.., month, day, clock, year] = words[..] else {
        return None;
    };
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = i8::try_from(months.iter().position(|known| *known == month)? + 1).ok()?;
    let date = Date::new(year.parse().ok()?, month, day.parse().ok()?).ok()?;
    let mut parts = clock.split(':').map(str::parse::<i8>);
    let (Some(Ok(hour)), Some(Ok(minute)), Some(Ok(second))) =
        (parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let time = Time::new(hour, minute, second, 0).ok()?;
    let instant = TimeZone::UTC.to_timestamp(date.to_datetime(time)).ok()?;
    Some((instant, offset))
}

#[test]
#[ignore = "an oracle: needs the pinned zdump and tzdata, and the mechanism stage runs it"]
fn every_zone_of_the_table_changes_as_zdump_says() {
    let table = Table::embedded()
        .unwrap_or_else(|error| panic!("the table reads: {}", atomos_error::said(&error)));
    let zones: BTreeSet<&str> = table.places().iter().map(|place| place.zone).collect();
    // The tz database's reader and its zones, an image's: Debian's, pinned
    // (decision 0077).
    let output = atomos_testkit::run::pinned("/usr/bin/zdump")
        .args(["-v", "-c", "2026,2028"])
        .args(&zones)
        .env("LC_ALL", "C.UTF-8")
        .output()
        .unwrap_or_else(|error| panic!("zdump runs: {}", atomos_error::said(&error)));
    assert!(output.status.success(), "zdump succeeds");
    let text = String::from_utf8_lossy(&output.stdout);
    let mut said: BTreeMap<&str, Vec<(Timestamp, i32)>> = BTreeMap::new();
    for line in text.lines() {
        if let (Some(zone), Some(change)) = (line.split_whitespace().next(), zdump_line(line)) {
            said.entry(zone).or_default().push(change);
        }
    }
    let mut differences = Vec::new();
    let mut compared = 0;
    for zone in &zones {
        let jiff_zone = TimeZone::get(zone)
            .unwrap_or_else(|error| panic!("{zone}: {}", atomos_error::said(&error)));
        let lines = said.get(zone).cloned().unwrap_or_default();
        for (instant, offset) in &lines {
            compared += 1;
            let found = jiff_zone.to_offset(*instant).seconds();
            if found != *offset {
                differences.push(format!("{zone} at {instant}: jiff {found}, zdump {offset}"));
            }
        }
        let start = Timestamp::from_second(1_767_225_600).unwrap_or(Timestamp::UNIX_EPOCH);
        let end = Timestamp::from_second(1_830_297_600).unwrap_or(Timestamp::UNIX_EPOCH);
        for transition in jiff_zone.following(start) {
            let at = transition.timestamp();
            if at >= end {
                break;
            }
            if !lines.iter().any(|(instant, _)| *instant == at) {
                differences.push(format!("{zone}: jiff changes at {at}, zdump does not"));
            }
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
    assert!(compared > 500, "{compared} transitions compared");
}
