// SPDX-License-Identifier: Apache-2.0

//! An assembled machine in its one written form
//! (`atomos_config::schema::Config::canonical_form`): what the lock list
//! holds an image's configuration by (roadmap M9.78), so that a machine's
//! version moves with what it reads and with nothing else.

use std::collections::BTreeMap;

use proptest::prelude::*;

use super::{DESK, KIOSK, OFFICE, ROUTER, SERVER, TUNNEL_END, TUNNELLED, assembled, office_of};

/// The edits [`OFFICE`]'s files are given, each with the machines whose
/// assembled configuration it reaches: a line of a machine's own file
/// reaches that machine; `files`' address on `lan` reaches it and `gw`,
/// which runs `lan` and is told of the machines on it; a comment, which
/// moves the lines below it, reaches none.
const EDITS: [(&str, &[&str]); 5] = [
    ("a line of gw's own", &["gw"]),
    ("a line of files' own", &["files"]),
    ("a line of desk's own", &["desk"]),
    ("files' address on lan", &["files", "gw"]),
    ("a comment above files' lines", &[]),
];

/// Each machine of [`OFFICE`] by its name, in its canonical form, its files
/// given each edit of [`EDITS`] that `edits` turns on.
fn forms(edits: &[bool]) -> BTreeMap<String, Vec<u8>> {
    let mut gw = ROUTER.to_owned();
    let mut files = SERVER.to_owned();
    let mut desk = DESK.to_owned();
    let on = |index: usize| edits.get(index).copied().unwrap_or(false);
    if on(0) {
        gw.push_str("description: The router\n");
    }
    if on(1) {
        files.push_str("description: The file server\n");
    }
    if on(2) {
        desk.push_str("description: A desk\n");
    }
    if on(3) {
        files = files.replace("192.168.10.5", "192.168.10.6");
    }
    if on(4) {
        files.insert_str(0, "# The file server.\n\n");
    }
    office_of(
        OFFICE,
        &[
            ("gw", &gw),
            ("files", &files),
            ("desk", &desk),
            ("kiosk", KIOSK),
        ],
    )
    .expect("the office assembles")
    .iter()
    .map(|machine| {
        (
            machine.name.value.to_string(),
            machine.canonical_form().expect("written"),
        )
    })
    .collect()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        32,
        "the five edits make 32 sets, each case assembles the office twice, and the tier's \
         count would draw each set many times over"
    ))]
    /// Verifies: REQ-UPDATE-194. Technique: property -- any set of
    /// [`EDITS`] at once. Oracle: the coordinator's ruling on the review of
    /// 2026-12-27, finding 1 -- a change to any machine moves exactly the
    /// images whose assembled configuration it reaches, a peer's address
    /// among them, and a machine never moves for a line it does not read.
    #[test]
    fn a_change_moves_exactly_the_machines_whose_assembled_configuration_it_reaches(
        edits in proptest::collection::vec(any::<bool>(), EDITS.len()),
    ) {
        let before = forms(&[]);
        let after = forms(&edits);
        prop_assert_eq!(after.len(), 4);
        for (name, form) in &after {
            let reached: Vec<&str> = EDITS
                .iter()
                .zip(&edits)
                .filter(|((_, reaches), on)| **on && reaches.contains(&name.as_str()))
                .map(|((edit, _), _)| *edit)
                .collect();
            prop_assert_eq!(
                Some(form) != before.get(name),
                !reached.is_empty(),
                "{} reached by {:?}",
                name,
                reached
            );
        }
    }
}

/// Verifies: REQ-UPDATE-194. Technique: partition (the key of a tunnel's
/// peer, as the project writes it, one or another). Oracle: the
/// coordinator's ruling on the review of 2026-12-27, finding 1 -- a peer's
/// key that reaches an image moves that image, and no other.
#[test]
fn a_tunnel_peer_s_key_moves_the_machine_that_runs_the_tunnel_and_no_other() {
    let with = |key: &str| -> Vec<Vec<u8>> {
        let project = TUNNELLED.replace("key: generate", &format!("key: {key}"));
        assembled(&project, &[TUNNEL_END, ""])
            .expect("the project assembles")
            .iter()
            .map(|machine| machine.canonical_form().expect("written"))
            .collect()
    };
    let one = with("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
    let other = with("+/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=");
    assert_eq!(
        with("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="),
        one,
        "the same project, the same forms"
    );
    assert_ne!(other[0], one[0], "gw runs the tunnel");
    assert_eq!(other[1], one[1], "files is no end of it");
}

/// Verifies: REQ-UPDATE-194. Technique: partition (a position of a value
/// and a value). Oracle: roadmap M9.78 -- where a value is written is no
/// part of what it says: lines added above a machine's own lines, in its
/// file and in the project's, leave its form as it was.
#[test]
fn where_a_value_is_written_is_no_part_of_the_form() {
    let form = |project: &str, files: &str| -> Vec<u8> {
        office_of(
            project,
            &[
                ("gw", ROUTER),
                ("files", files),
                ("desk", DESK),
                ("kiosk", KIOSK),
            ],
        )
        .expect("the office assembles")
        .iter()
        .find(|machine| machine.name.value == "files")
        .map(|machine| machine.canonical_form().expect("written"))
        .expect("files")
    };
    let as_written = form(OFFICE, SERVER);
    assert_eq!(
        form(
            &format!("# The office.\n\n{OFFICE}"),
            &format!("\n\n{SERVER}")
        ),
        as_written
    );
    assert_ne!(
        form(OFFICE, &SERVER.replace("192.168.10.5", "192.168.10.6")),
        as_written,
        "what is written there moves it"
    );
}

/// Verifies: REQ-UPDATE-194. Technique: exhaustive (every configuration the
/// crate's tests read, the examples' machines among them). Oracle: roadmap
/// M9.78 -- every machine atomos assembles has its one written form, which
/// neither serde nor CBOR's deterministic encoding refuses for any: a map
/// of its fields (major type 5).
#[test]
fn every_configuration_read_has_its_canonical_form() {
    for (name, config) in crate::common::configurations() {
        let form = config
            .canonical_form()
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        assert_eq!(form.first().map(|head| head >> 5), Some(5), "{name}");
    }
}
