// SPDX-License-Identifier: Apache-2.0

//! The tests of the expectations' own forms: a unit's state, the claims'
//! identifiers and where each was written; a module of its own beside
//! `expectations` so that neither file is longer than the length every file
//! is held to.

#![cfg(test)]

use super::{CLAIM_IDS, Check, Location, Origin, written_ids};

#[test]
fn a_unit_is_active_by_its_whole_state_and_by_no_other() {
    // Partition of the states systemd says a unit is in (systemd's
    // `ActiveState`, org.freedesktop.systemd1(5)): the claim holds on
    // `active` alone, its negative on every other.
    let Check::CommandOutputContains { argv, needle } = Check::unit_active("wiki.service") else {
        panic!("asked of what systemctl prints");
    };
    assert_eq!(
        argv[..],
        [
            "systemctl",
            "show",
            "--property=ActiveState",
            "wiki.service"
        ]
    );
    for state in [
        "active",
        "reloading",
        "inactive",
        "failed",
        "activating",
        "deactivating",
        "maintenance",
        "refreshing",
    ] {
        let said = format!("ActiveState={state}\n");
        assert_eq!(said.contains(&needle), state == "active", "{state}");
    }
    assert_eq!(
        Check::unit_not_active("wiki.service"),
        Check::CommandOutputExcludes { argv, needle }
    );
}

#[test]
fn an_origin_is_said_by_its_field_and_its_place_or_as_a_default() {
    // Partition of origins -- written in the machine's file, in the
    // project's, defaulted, made by atomos, decided by two lines -- each
    // said as docs/boot/testd.md's "origin" specifies.
    let at = Location { line: 9, column: 9 };
    let own = Origin::at("domain", at);
    assert_eq!(own.to_string(), "domain:9:9");
    assert_eq!((own.line(), own.place()), (Some(9), Some(at)));
    let theirs = Origin::in_the_project("domain", Some(at));
    assert_eq!(theirs.to_string(), "atomos.project.yaml: domain:9:9");
    let defaulted = Origin::defaulted("domain");
    assert_eq!(defaulted.to_string(), "domain:-");
    assert_eq!((defaulted.line(), defaulted.place()), (None, None));
    assert_eq!(Origin::written("domain", None), defaulted);
    // A value atomos made, at no place: a default, never line nought.
    let made = atomos_yaml::Spanned::new(true, atomos_text_location::Location::UNKNOWN);
    assert_eq!(Origin::placed("domain", &made), defaulted);
    // Two declarations deciding one claim: both said, the first's place
    // the claim's.
    let read: atomos_yaml::Spanned<bool> = atomos_yaml::read("\n\n   true\n").expect("a value");
    let both = own.clone().and("files.replaces_atomos", &read);
    assert_eq!(both.to_string(), "domain:9:9, files.replaces_atomos:3:4");
    assert_eq!(both.place(), Some(at));
    // Beside a default, or at no place, there is no second line to name.
    assert_eq!(
        Origin::defaulted("domain").and("files.replaces_atomos", &read),
        defaulted
    );
    assert_eq!(own.clone().and("files.replaces_atomos", &made), own);
    assert_eq!(
        both.also(),
        [(
            "files.replaces_atomos".to_owned(),
            Location { line: 3, column: 4 }
        )]
    );
}

#[test]
fn an_origin_is_read_back_from_what_it_says_and_nothing_else_is_one() {
    // The one reader of the one form: each origin of the partition above
    // read back as it was, and each text no origin says refused -- a
    // line without its column, a line or column nought or with a leading
    // nought or a sign, in either declaration, an empty field or one with
    // a colon, a default with the project's file or a second
    // declaration, a declaration after a comma without its place.
    let at = Location { line: 9, column: 9 };
    let read: atomos_yaml::Spanned<bool> = atomos_yaml::read("\n\n   true\n").expect("a value");
    for origin in [
        Origin::at("domain", at),
        Origin::in_the_project("domain", Some(at)),
        Origin::defaulted("(always)"),
        Origin::at("files.from", at).and("files.replaces_atomos", &read),
        Origin::in_the_project("tests.unit", Some(at)).and("tests.holds", &read),
    ] {
        assert_eq!(origin.to_string().parse::<Origin>(), Ok(origin.clone()));
    }
    for unsaid in [
        "",
        "hostname",
        "hostname:4",
        "hostname:0:3",
        "hostname:4:0",
        "hostname:04:11",
        "hostname:4:011",
        "hostname:+4:11",
        "hostname:4:x",
        ":4:5",
        "a:b:4:5",
        "atomos.project.yaml: domain:-",
        "domain:-, files.from:6:11",
        "domain:9:9, files.from:-",
        "domain:9:9, files.from:6",
        "domain:9:9, files.from:0:3",
        "domain:9:9, files.from:6:0",
        "domain:9:9,files.from:6:11",
    ] {
        assert_eq!(unsaid.parse::<Origin>(), Err(super::Unsaid), "{unsaid:?}");
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn every_origin_said_is_read_back_as_it_was(
        field in "[a-z_]{1,8}(\\.[a-z_]{1,8}){0,3}|[a-z_.:, -]{0,6}",
        at in proptest::option::of((0_u64..100_000, 0_u64..500)),
        in_project in proptest::bool::ANY,
        also in proptest::collection::vec(
            ("[a-z_]{1,8}|[a-z_.:, -]{0,4}", 0_u64..1000, 0_u64..500),
            0..3,
        ),
    ) {
        // Property: whatever the constructors make -- at line or column
        // nought, a default, or a second declaration beside either --
        // its saying reads back to it, where each field it names is a
        // path as the schema writes one, and is refused where one is
        // not, never read as another origin.
        let place = at.map(|(line, column)| Location { line, column });
        let mut origin = if in_project {
            Origin::in_the_project(&field, place)
        } else {
            Origin::written(&field, place)
        };
        for (other, line, column) in also {
            let value =
                atomos_yaml::Spanned::new((), atomos_text_location::Location::new(line, column, 0));
            origin = origin.and(&other, &value);
        }
        let said = origin.to_string();
        let read = said.parse::<Origin>();
        let named = super::named(origin.field()).is_ok()
            && origin.also().iter().all(|(other, _)| super::named(other).is_ok());
        if named {
            proptest::prop_assert_eq!(read, Ok(origin), "{}", said);
        } else {
            proptest::prop_assert_eq!(read, Err(super::Unsaid), "{}", said);
        }
    }
}

/// Verifies: REQ-CI-50. Technique: partition. Oracle: specification.
///
/// The specification is the form `tests/claim_ids.rs` writes the list
/// in: comments, then one string a line. The list's comments are left
/// out and every other line is an id, each once, in order, of the
/// claim's shape at least as far as its colon.
#[test]
fn the_ids_written_are_the_list_s_lines_but_its_comments_each_once_in_order() {
    let ids: Vec<&str> = written_ids().collect();
    assert!(!ids.is_empty(), "the list holds no id");
    assert_eq!(
        ids.len()
            + CLAIM_IDS
                .lines()
                .filter(|line| line.starts_with('#'))
                .count(),
        CLAIM_IDS.lines().count(),
        "a line is neither a comment nor an id"
    );
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]), "{ids:?}");
    for id in &ids {
        let (area, facet) = id.split_once(':').expect("an area and a colon");
        assert!(
            area.starts_with(|first: char| first.is_ascii_lowercase()) && !facet.is_empty(),
            "{id}"
        );
    }
    assert!(ids.contains(&"bus:running"), "{ids:?}");
    assert!(ids.contains(&"desktop:manual/{page}"), "{ids:?}");
}
