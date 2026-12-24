// SPDX-License-Identifier: Apache-2.0

//! The project's `location` and the positions its sites and rooms write
//! (decision 0201): the lookup a choice where a desktop is, refused where
//! none is; Google's key required and nobody else's taken; a position on
//! the Earth within a site's radius; rooms named once and named by a
//! machine's entry only where its site has them; and none of those
//! positions in a machine assembled at the site, as they are the project's
//! data for managing its machines and never where an application is told
//! the machine is (decision 0201, amended 2026-12-22).

mod common;

use atomos_config::error::Error;
use atomos_config::project;
use atomos_config::schema::Config;
use atomos_config::schema::location::{self, Lookup};
use atomos_config::warnings::CHOICE_NOT_WRITTEN;

/// A person, Ada, at the machine's desktop.
const DESKTOP: &str =
    "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n";

/// A desktop whose vault opens at boot, for the key it is given.
const VAULTED: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
                       users: [ada]\nvault: { unlock: tpm }\n";

/// Every choice of a machine's own written, as `init` writes it.
const CHOSEN: &str = "target: installation\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\n";

/// The project file `source`'s one machine, its own file `machine`, as
/// `validate` reads it: nothing left out written for it.
fn assembled_only(source: &str, machine: &str) -> Result<Config, Error> {
    let read = project::read(project::FILE, source)?;
    let entry = &read.machines[0];
    let file = project::image(&entry.file(), &format!("{CHOSEN}{machine}"))?;
    let mut every =
        project::assemble_every(&read, project::FILE, vec![(entry, entry.file(), file)])?;
    Ok(every.remove(0).2)
}

/// The machine `gw`'s file `machine`, in a project of `blocks`, as
/// `validate` reads it.
fn assembled_gw(blocks: &str, machine: &str) -> Result<Config, Error> {
    assembled_only(
        &format!(
            "{blocks}name: gw\nproprietary: true\nretention:\n  security_evidence: 90d\nmachines:\n  - name: gw\n    instances: one\norganisation: Example Studio\ntitle: The studio's machines\nlanguage: en\n"
        ),
        machine,
    )
}

/// `assembled_gw`, which must take it.
fn taken(blocks: &str, machine: &str) -> Config {
    assembled_gw(blocks, machine)
        .unwrap_or_else(|error| panic!("refused: {}", atomos_error::said(&error)))
}

/// `assembled_gw`, which must refuse one field: its name, line and problem.
fn refusal_of_gw(blocks: &str, machine: &str) -> (String, u64, String) {
    match assembled_gw(blocks, machine) {
        Err(Error::Invalid(invalid)) => (invalid.field, invalid.location.line, invalid.problem),
        Err(other) => panic!("refused otherwise: {}", atomos_error::said(&other)),
        Ok(_) => panic!("taken"),
    }
}

/// One site, Berlin, of four people, with more of its lines at four
/// spaces.
fn site(more: &str) -> String {
    format!("sites:\n  - name: berlin\n    timezone: Europe/Berlin\n    people: 4\n{more}")
}

#[test]
fn a_desktop_s_project_chooses_whom_it_asks_and_beacondb_is_recommended() {
    let Err(Error::Unwritten(unwritten)) = assembled_gw(&site(""), DESKTOP) else {
        panic!("a desktop without a lookup taken");
    };
    let missing: Vec<&str> = unwritten
        .missing
        .iter()
        .map(|missing| missing.field.as_str())
        .collect();
    assert_eq!(missing, ["location.lookup"]);
    let missing = &unwritten.missing[0];
    assert_eq!(missing.recommended.as_deref(), Some("beacondb"));
    assert!(
        missing.text.starts_with("location:\n  lookup: beacondb  #"),
        "{}",
        missing.text
    );
    assert_eq!(
        missing.command,
        "atomos project set location.lookup=beacondb"
    );
    assert!(
        Error::Unwritten(unwritten.clone())
            .diagnostics()
            .iter()
            .all(|said| said.entry.id == CHOICE_NOT_WRITTEN.id),
        "{unwritten}"
    );
    // The line proposed, written, is taken.
    let config = taken(&format!("{}{}\n", site(""), missing.text), DESKTOP);
    let location = config.location.expect("the lookup");
    assert_eq!(
        location.value.lookup.map(|lookup| lookup.value),
        Some(Lookup::Beacondb)
    );
    assert!(location.value.key.is_none());
}

#[test]
fn a_key_written_without_its_lookup_is_proposed_google() {
    let blocks = format!("{}location:\n  key: vault:google-geolocation\n", site(""));
    let Err(Error::Unwritten(unwritten)) = assembled_gw(&blocks, VAULTED) else {
        panic!("a key without a lookup taken");
    };
    let missing = &unwritten.missing[0];
    assert_eq!(missing.field, "location.lookup");
    assert_eq!(missing.recommended.as_deref(), Some("google"));
    // Proposed above the key, at its indent.
    assert_eq!(missing.after, 6);
    assert!(
        missing.text.starts_with("  lookup: google  #"),
        "{}",
        missing.text
    );
    // Written as recommended, the block keeps its key.
    let config = atomos_config::recommended::on(&blocks, VAULTED)
        .unwrap_or_else(|error| panic!("refused: {}", atomos_error::said(&error)));
    let location = config.location.expect("the block");
    assert_eq!(
        location.value.lookup.map(|lookup| lookup.value),
        Some(Lookup::Google)
    );
    assert!(location.value.key.is_some());
    // The key is a reference all the same, the lookup unwritten beside it:
    // a value there is refused, in the project's file, where it is written.
    let (field, line, problem) =
        refusal_of_gw(&format!("{}location:\n  key: hunter2\n", site("")), VAULTED);
    assert_eq!((field.as_str(), line), ("location.key", 6));
    assert_eq!(problem, "a value where a vault reference belongs");
}

#[test]
fn a_machine_read_without_the_desktop_takes_the_block_its_lookup_unwritten() {
    // The desktop is another machine's, not read: the lookup is asked where
    // it is, and the machine read takes the block as the project writes it.
    let source = format!(
        "{}location:\n  key: vault:google-geolocation\nname: gw\nproprietary: true\nretention:\n  security_evidence: 90d\nmachines:\n  \
         - name: gw\n    instances: one\n  - name: desk\n    instances: one\norganisation: Example Studio\ntitle: The studio's machines\nlanguage: en\n",
        site("")
    );
    let read = project::read(project::FILE, &source)
        .unwrap_or_else(|error| panic!("refused: {}", atomos_error::said(&error)));
    let entry = &read.machines[0];
    let file = project::image(&entry.file(), CHOSEN).expect("the file reads");
    let config = project::assemble_every(&read, project::FILE, vec![(entry, entry.file(), file)])
        .unwrap_or_else(|error| panic!("refused: {}", atomos_error::said(&error)))
        .remove(0)
        .2;
    let location = config.location.expect("the block");
    assert!(location.value.lookup.is_none());
    let taken: Vec<(&str, u64)> = config
        .from_the_project
        .iter()
        .filter(|owned| owned.field.starts_with("location"))
        .map(|owned| (owned.field, owned.at.line))
        .collect();
    assert_eq!(taken, [("location", 6), ("location.key", 6)]);
}

#[test]
fn a_lookup_where_no_machine_has_a_desktop_is_refused() {
    let (field, line, problem) =
        refusal_of_gw(&format!("{}location:\n  lookup: beacondb\n", site("")), "");
    assert_eq!((field.as_str(), line), ("location", 6));
    assert_eq!(problem, "a location lookup no machine of the project makes");
    // Nothing asked of a machine without one.
    assert!(taken(&site(""), "").location.is_none());
}

/// Verifies: REQ-PERM-286. Technique: syntax, golden comparison of the
/// diagnostic `atomos validate` shows. Oracle: his words, and the two
/// lookups that stay.
///
/// No project chooses that nobody is asked where its desktops are -- the
/// person in front alone allows an application the position, and a project
/// never sets or presupposes a person's privacy (the owner, 2026-12-22
/// ~22:31, D-20261222-2231; decision 0274 point 2) --: `none` is refused at
/// its line, saying the decision and what to write instead.
#[test]
fn no_lookup_at_all_is_refused_at_its_line_naming_the_decision() {
    let source = format!("{}location:\n  lookup: none\n", site(""));
    let refused = assembled_gw(&source, DESKTOP).expect_err("refused");
    let Error::Parse {
        location: Some(at),
        field,
        message,
        ..
    } = &refused
    else {
        panic!("refused otherwise: {}", atomos_error::said(&refused));
    };
    assert_eq!((at.line, at.column, &**field), (6, 11, "location.lookup"));
    assert_eq!(message, location::NONE_REMOVED);
    let file = format!(
        "{source}name: gw\nproprietary: true\nretention:\n  security_evidence: 90d\nmachines:\n  \
         - name: gw\n    instances: one\norganisation: Example Studio\ntitle: The studio's \
         machines\nlanguage: en\n"
    );
    let shown: Vec<String> = refused
        .diagnostics()
        .iter()
        .map(|said| {
            let rendered = said.rendered(&|_: &str| Some(file.clone()));
            format!("{rendered}\n")
        })
        .collect();
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/location/no-lookup-at-all.txt"),
        shown.concat(),
    );
}

#[test]
fn google_takes_the_project_s_key_and_nobody_else_takes_one() {
    let blocks = |location: &str| format!("{}location:\n{location}", site(""));
    let config = taken(
        &blocks("  lookup: google\n  key: vault:google-geolocation\n"),
        VAULTED,
    );
    let references = config.references();
    let key = references
        .iter()
        .find(|reference| reference.field == "location.key")
        .expect("the key is a reference");
    assert_eq!(key.entry, "google-geolocation");
    let (field, line, problem) = refusal_of_gw(&blocks("  lookup: google\n"), DESKTOP);
    assert_eq!((field.as_str(), line), ("location.key", 6));
    assert_eq!(
        problem,
        "google is asked with the project's own key, and none is named"
    );
    let (field, line, problem) =
        refusal_of_gw(&blocks("  lookup: beacondb\n  key: vault:x\n"), DESKTOP);
    assert_eq!((field.as_str(), line), ("location.key", 7));
    assert_eq!(problem, "a key for beacondb, which is asked with none");
    let (field, _, problem) = refusal_of_gw(&blocks("  lookup: google\n  key: hunter2\n"), DESKTOP);
    assert_eq!(field, "location.key");
    assert_eq!(problem, "a value where a vault reference belongs");
    // A lookup the language does not have is refused as it is read, the
    // two it has offered.
    let unknown = assembled_gw(&blocks("  lookup: mozilla\n"), DESKTOP).expect_err("refused");
    assert!(matches!(unknown, Error::Parse { .. }));
    let said = atomos_error::said(&unknown);
    assert!(said.contains("expected one of beacondb, google"), "{said}");
}

#[test]
fn google_warns_of_its_terms_where_a_desktop_asks_it() {
    let config = taken(
        &format!(
            "{}location:\n  lookup: google\n  key: vault:google-geolocation\n",
            site("")
        ),
        VAULTED,
    );
    let warning = atomos_config::caveats::derive(&config)
        .into_iter()
        .find(|warning| warning.id() == "location-on-google-maps-only")
        .expect("the warning");
    assert!(
        warning.text.contains("location.lookup: google, line 6"),
        "{}",
        warning.text
    );
    assert_eq!(
        warning
            .at
            .as_ref()
            .map(|(field, at)| (field.as_str(), at.line)),
        Some(("location.lookup", 6))
    );
    let quiet = taken(
        &format!("{}location:\n  lookup: beacondb\n", site("")),
        DESKTOP,
    );
    assert!(
        atomos_config::caveats::derive(&quiet)
            .iter()
            .all(|warning| warning.id() != "location-on-google-maps-only")
    );
}

/// The project file of the machine `gw` at the Berlin site, its lines
/// `more` at four spaces, in a room where `room`.
fn at_berlin(more: &str, room: Option<&str>) -> String {
    let room = room.map_or_else(String::new, |room| format!("    room: {room}\n"));
    format!(
        "{}location:\n  lookup: beacondb\nname: gw\nproprietary: true\nretention:\n  security_evidence: 90d\nmachines:\n  - name: gw\n    \
         instances: one\n{room}organisation: Example Studio\ntitle: The studio's machines\nlanguage: en\n",
        site(more)
    )
}

#[test]
fn a_site_s_position_is_the_project_s_and_reaches_none_of_its_machines() {
    // Distinct numbers, which nothing else in the files writes: where any
    // of them shows in the machine assembled at the site, the position
    // reached it.
    let source = at_berlin(
        "    position: { latitude: 52.517381, longitude: 13.388612, radius: 137m }\n    rooms:\n      \
         - name: basement\n        position: { latitude: 52.516277, longitude: 13.377704, radius: \
         23m }\n",
        Some("basement"),
    );
    let read = project::read(project::FILE, &source).expect("the project");
    let position = read.sites[0]
        .position
        .as_ref()
        .expect("the site's position");
    assert_eq!(position.value.latitude.value, 52.517_381);
    assert_eq!(position.value.longitude.value, 13.388_612);
    assert_eq!(position.value.radius.value.metres(), 137);
    let room = read.sites[0].rooms[0]
        .position
        .as_ref()
        .expect("the room's position");
    assert_eq!(room.value.radius.value.metres(), 23);
    let project = format!("{:?}", read.sites);
    let machine = format!(
        "{:?}",
        assembled_only(&source, DESKTOP).expect("the machine assembled")
    );
    for number in ["52.517381", "13.388612", "52.516277", "13.377704"] {
        assert!(project.contains(number), "{number}: {project}");
        assert!(!machine.contains(number), "{number} reached the machine");
    }
}

#[test]
fn a_position_off_the_earth_or_wider_than_a_site_is_refused() {
    for (position, field, line) in [
        (
            "latitude: 91, longitude: 0, radius: 1m",
            "sites.position.latitude",
            5,
        ),
        (
            "latitude: 0, longitude: -181, radius: 1m",
            "sites.position.longitude",
            5,
        ),
        (
            "latitude: 0, longitude: 0, radius: 1001km",
            "sites.position.radius",
            5,
        ),
    ] {
        let (found, at, problem) =
            refusal_of_gw(&site(&format!("    position: {{ {position} }}\n")), "");
        assert_eq!((found.as_str(), at), (field, line), "{position}");
        assert!(problem.starts_with("no "), "{problem}");
    }
    let edge = format!(
        "{}name: gw\nproprietary: true\nretention:\n  security_evidence: 90d\nmachines:\n  - name: gw\n    instances: one\n",
        site("    position: { latitude: -90, longitude: 180, radius: 1000km }\n")
    );
    let read = project::read(project::FILE, &edge).expect("the edge of the Earth taken");
    assert!(read.sites[0].position.is_some());
    // A radius is a distance, with its unit; every part is written.
    for position in [
        "latitude: 1, longitude: 2, radius: 100",
        "latitude: 1, longitude: 2",
        "latitude: 1, longitude: 2, radius: 1m, altitude: 3",
    ] {
        assert!(
            matches!(
                assembled_gw(&site(&format!("    position: {{ {position} }}\n")), ""),
                Err(Error::Parse { .. })
            ),
            "{position}"
        );
    }
}

#[test]
fn a_machine_names_a_room_its_site_has() {
    let rooms = "    position: { latitude: 52, longitude: 13, radius: 1km }\n    rooms:\n      - \
                 name: basement\n        position: { latitude: 52.1, longitude: 13.1, radius: \
                 20m }\n      - name: attic\n";
    for room in ["basement", "attic"] {
        assert!(
            assembled_only(&at_berlin(rooms, Some(room)), DESKTOP).is_ok(),
            "{room}"
        );
    }
    let Err(Error::Invalid(invalid)) = assembled_only(&at_berlin(rooms, Some("garage")), DESKTOP)
    else {
        panic!("a room the site has not taken");
    };
    assert_eq!(invalid.field, "machines.room");
    assert_eq!(invalid.found, "\"garage\"; the rooms are basement, attic");
}

#[test]
fn a_room_at_a_site_without_rooms_is_refused_and_rooms_are_named_once() {
    let source = format!(
        "{}name: gw\nproprietary: true\nretention:\n  security_evidence: 90d\nmachines:\n  - name: gw\n    instances: one\n    room: \
         attic\n",
        site("")
    );
    let Err(Error::Invalid(invalid)) = project::read(project::FILE, &source) else {
        panic!("a room of nothing taken");
    };
    assert_eq!(invalid.field, "machines.room");
    assert_eq!(invalid.found, "\"attic\"; its site has no rooms");
    let (field, line, _) = refusal_of_gw(
        &site("    rooms:\n      - name: attic\n      - name: attic\n"),
        "",
    );
    assert_eq!((field.as_str(), line), ("sites.rooms.name", 7));
    let (field, _, _) = refusal_of_gw(&site("    rooms:\n      - name: Attic\n"), "");
    assert_eq!(field, "sites.rooms.name");
    let (field, _, _) = refusal_of_gw(
        &site(
            "    rooms:\n      - name: attic\n        position: { latitude: 99, longitude: 0, radius: 1m }\n",
        ),
        "",
    );
    assert_eq!(field, "sites.rooms.position.latitude");
}

#[test]
fn a_room_in_a_project_of_no_site_is_refused() {
    let source = "name: gw\nproprietary: true\nretention:\n  security_evidence: 90d\nmachines:\n  - name: gw\n    instances: one\n    \
                  room: attic\n";
    let Err(Error::Invalid(invalid)) = project::read(project::FILE, source) else {
        panic!("a room of no site taken");
    };
    assert_eq!(invalid.field, "machines.room");
    assert_eq!(invalid.found, "\"attic\"; its site has no rooms");
}

/// Verifies: REQ-RISK-5. Technique: boundary. Oracle: specification.
/// A place's `power_feeds` at none and one, for a site and for a room, and a machine's
/// `power_supplies` at none and two: the classes' fact rule (rules.md: a fact states the
/// world, and a place no feed reaches or a machine of no supply runs nothing) and Q-613.
#[test]
fn a_place_of_no_power_feed_is_refused_and_one_is_taken() {
    for (more, field, line) in [
        ("    power_feeds: 0\n", "sites.power_feeds", 5),
        (
            "    rooms:\n      - name: rack\n        power_feeds: 0\n",
            "sites.rooms.power_feeds",
            7,
        ),
    ] {
        let (found, at, problem) = refusal_of_gw(&site(more), "");
        assert_eq!((found.as_str(), at), (field, line), "{more}");
        assert_eq!(problem, "no power feed at all");
    }
    // The project of the machine `gw`, at a site of `more`, its entry
    // after its `instances` writing `entry`.
    let read = |more: &str, entry: &str| {
        project::read(
            project::FILE,
            &format!(
                "{}name: gw\nproprietary: true\nretention:\n  security_evidence: 90d\nmachines:\n  \
                 - name: gw\n    instances: one\n{entry}organisation: Example Studio\ntitle: The \
                 studio's machines\nlanguage: en\n",
                site(more)
            ),
        )
    };
    // A machine's own supplies, on its entry: refused at none as a place's
    // feeds are.
    match read("", "    power_supplies: 0\n") {
        Err(Error::Invalid(invalid)) => assert_eq!(
            (
                invalid.field.as_str(),
                invalid.location.line,
                invalid.problem.as_str()
            ),
            ("machines.power_supplies", 12, "no power supply at all")
        ),
        Err(other) => panic!("refused otherwise: {}", atomos_error::said(&other)),
        Ok(_) => panic!("a machine of no supply taken"),
    }
    let two = read("", "    power_supplies: 2\n").unwrap_or_else(|error| {
        panic!("a machine of two supplies: {}", atomos_error::said(&error))
    });
    assert_eq!(
        two.machines[0]
            .power_supplies
            .as_ref()
            .map(|supplies| supplies.value),
        Some(2)
    );
    let fed = read(
        "    power_feeds: 1\n    rooms:\n      - name: rack\n        power_feeds: 2\n",
        "",
    )
    .unwrap_or_else(|error| panic!("a feed and two: {}", atomos_error::said(&error)));
    assert_eq!(
        (
            fed.sites[0].power_feeds.as_ref().map(|feeds| feeds.value),
            fed.sites[0].rooms[0]
                .power_feeds
                .as_ref()
                .map(|feeds| feeds.value)
        ),
        (Some(1), Some(2))
    );
}
