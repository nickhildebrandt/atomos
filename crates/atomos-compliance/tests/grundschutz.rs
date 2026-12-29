// SPDX-License-Identifier: Apache-2.0

//! Grundschutz++ as the data set holds it: the catalogue pinned by the
//! SHA-256 of its document and no identifier of it but the rows' own, each
//! row's requirement cited by a label and a UUID of the catalogue's forms,
//! named once, and the rows held to a release by its identifiers and its
//! order.

use atomos_compliance::grundschutz::{
    self, DOCUMENT, Held, PIN, Pin, Pinned, ROWS, Refused, Unheld, each_once, held, requirement,
    written,
};
use atomos_compliance::{Carrying, Requirement, Row, Standing};
use atomos_json::{Value, json};

/// A commit's full name.
const COMMIT: &str = "91e640d02c7297417fa2bdee15b0b6084416e964";

/// A catalogue of `controls`, written as the BSI writes one: OSCAL
/// 1.2.3's JSON, a practice's group over a group of controls.
fn catalogue(controls: &Value) -> Vec<u8> {
    json!({"catalog": {
        "uuid": "a101d59a-e82a-48e2-bd7e-9fc9266c3fe3",
        "metadata": {
            "title": "A user catalogue",
            "last-modified": "2026-12-18T06:16:05Z",
            "version": "2026-12-18T06:16:03.590758+00:00",
            "oscal-version": "1.2.3"
        },
        "groups": [{"id": "_g", "title": "Configuration", "props": [{"name": "label", "value": "KONF"}],
                    "groups": [{"id": "_h", "title": "Basics", "controls": controls}]}]
    }})
    .to_string()
    .into_bytes()
}

/// A requirement labelled `label`, of the UUID `uuid`, its enhancements
/// `controls`.
fn written_control(label: &str, uuid: &str, controls: &Value) -> Value {
    json!({"id": format!("_{uuid}"), "class": "BSI-Stand-der-Technik-Kernel", "title": "A requirement",
           "props": [{"name": "label", "value": label}, {"name": "alt-identifier", "value": uuid}],
           "controls": controls})
}

/// Two requirements and an enhancement of the first.
fn three() -> Vec<u8> {
    catalogue(&json!([
        written_control(
            "KONF.1.1",
            "80351189-6ffc-495e-a995-6219b9704724",
            &json!([written_control(
                "KONF.1.1.1",
                "02747a0f-cd38-4815-9eec-351ae89dbdfe",
                &json!([])
            )])
        ),
        written_control(
            "KONF.1.2",
            "d6d44aa6-9010-40f0-9c3b-cc568b951410",
            &json!([])
        ),
    ]))
}

/// The pin of `bytes`, as a pin of the crate's is written.
fn pin_of(bytes: &[u8]) -> Pin {
    let pinned =
        Pinned::of(COMMIT, bytes).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Pin {
        commit: COMMIT,
        sha256: pinned.sha256.leak(),
        version: pinned.version.leak(),
        oscal_version: pinned.oscal_version.leak(),
    }
}

/// Verifies: REQ-COMPLIANCE-4, REQ-COMPLIANCE-10. Technique: partition (a
/// catalogue of requirements, groups and an enhancement). Oracle:
/// specification -- the catalogue's requirements by their `label` and
/// `alt-identifier` in document order, its SHA-256 as `sha256sum` writes
/// it (the empty document's SHA-256, a value no FIPS prints, named for
/// comparison).
///
/// Class: P.
#[test]
fn a_release_is_its_requirements_labels_and_uuids_in_order_and_its_digest() {
    let pinned = Pinned::of(COMMIT, &three())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(pinned.commit, COMMIT);
    assert_eq!(pinned.version, "2026-12-18T06:16:03.590758+00:00");
    assert_eq!(pinned.oscal_version, "1.2.3");
    assert_eq!(
        pinned.requirements,
        [
            ("KONF.1.1", "80351189-6ffc-495e-a995-6219b9704724"),
            ("KONF.1.1.1", "02747a0f-cd38-4815-9eec-351ae89dbdfe"),
            ("KONF.1.2", "d6d44aa6-9010-40f0-9c3b-cc568b951410"),
        ]
        .map(|(label, uuid)| (label.to_owned(), uuid.to_owned()))
    );
    assert_eq!(pinned.sha256.len(), 64);
    let Err(Refused::Digest { found, .. }) = pin_of(&three()).admit(b"") else {
        panic!("the empty document admitted");
    };
    assert_eq!(
        found,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

/// Verifies: REQ-COMPLIANCE-4. Technique: metamorphic (each byte of a
/// pinned document changed in turn, a byte added, the last taken away).
/// Oracle: relation -- a document admitted is refused once any byte of it
/// is changed, whatever the change still reads as.
///
/// Class: P.
#[test]
fn a_changed_document_fails_the_pin() {
    let bytes = three();
    let pin = pin_of(&bytes);
    assert_eq!(
        pin.admit(&bytes)
            .map(|pinned| pinned.requirements.len())
            .ok(),
        Some(3)
    );
    let mut changed = bytes.clone();
    for index in 0..bytes.len() {
        changed[index] ^= 0x20;
        match pin.admit(&changed) {
            Err(Refused::Digest { pinned, found }) => {
                assert_eq!(pinned, pin.sha256);
                assert_ne!(found, pin.sha256, "byte {index}");
            }
            other => panic!("byte {index}: {other:?}"),
        }
        changed[index] = bytes[index];
    }
    let longer = [bytes.as_slice(), b" "].concat();
    assert!(matches!(pin.admit(&longer), Err(Refused::Digest { .. })));
    assert!(matches!(
        pin.admit(&bytes[..bytes.len() - 1]),
        Err(Refused::Digest { .. })
    ));
}

/// Verifies: REQ-COMPLIANCE-4. Technique: partition (the pin's version,
/// another version of the catalogue, another of OSCAL). Oracle:
/// specification -- a pin names the release by its versions too.
///
/// Class: P.
#[test]
fn a_document_of_the_pin_s_digest_and_other_versions_is_refused() {
    let bytes = three();
    let pin = pin_of(&bytes);
    for other in [
        Pin {
            version: "2026-12-04",
            ..pin
        },
        Pin {
            oscal_version: "1.1.3",
            ..pin
        },
    ] {
        match other.admit(&bytes) {
            Err(Refused::Version { pinned, found }) => {
                assert_eq!(found, "2026-12-18T06:16:03.590758+00:00 in OSCAL 1.2.3");
                assert_eq!(
                    pinned,
                    format!("{} in OSCAL {}", other.version, other.oscal_version)
                );
            }
            other => panic!("{other:?}"),
        }
    }
}

/// Verifies: REQ-COMPLIANCE-10. Technique: boundary (39, 40 and 41
/// digits; a capital, a letter past f). Oracle: specification -- a Git
/// object's full name, forty lower-case hexadecimal digits of SHA-1.
///
/// Class: P.
#[test]
fn a_release_is_pinned_at_a_commit_s_full_name_alone() {
    let bytes = three();
    assert!(Pinned::of(COMMIT, &bytes).is_ok());
    for commit in [
        &COMMIT[..39],
        &format!("{COMMIT}0"),
        &COMMIT.to_uppercase(),
        &format!("g{}", &COMMIT[1..]),
        "",
    ] {
        match Pinned::of(commit, &bytes) {
            Err(Refused::Commit { commit: found }) => assert_eq!(found, *commit),
            other => panic!("{commit}: {other:?}"),
        }
    }
}

/// Verifies: REQ-COMPLIANCE-10. Technique: partition (no UTF-8, no
/// catalogue, a version of no printable ASCII, a requirement without a
/// label, without a UUID, a label or a UUID of another form, a label and a
/// UUID twice). Oracle: specification -- the catalogue's identifiers'
/// forms (`KONF.2.1`, RFC 9562's UUID) and the table's rule that each
/// names one requirement.
///
/// Class: P.
#[test]
fn a_document_whose_requirements_are_not_each_one_label_and_one_uuid_is_refused() {
    assert!(matches!(
        Pinned::of(COMMIT, b"\xff"),
        Err(Refused::Encoding)
    ));
    assert!(matches!(Pinned::of(COMMIT, b"{}"), Err(Refused::Unread(_))));
    for (field, value) in [
        ("version", ""),
        ("version", "two weeks"),
        ("oscal-version", "1.2.3\u{00a0}"),
    ] {
        let mut document: Value = atomos_json::from_slice(&three()).expect("JSON");
        document["catalog"]["metadata"][field] = json!(value);
        match Pinned::of(COMMIT, document.to_string().as_bytes()) {
            Err(Refused::Text { value: found, .. }) => assert_eq!(found, value),
            other => panic!("{field} {value:?}: {other:?}"),
        }
    }
    let uuid = "80351189-6ffc-495e-a995-6219b9704724";
    let unlabelled = [
        json!({"id": "_a", "title": "T", "props": [{"name": "alt-identifier", "value": uuid}]}),
        json!({"id": "_a", "title": "T", "props": [{"name": "label", "value": "KONF.1"}]}),
        written_control("konf.1", uuid, &json!([])),
        written_control("KONF", uuid, &json!([])),
        written_control("KONF.", uuid, &json!([])),
        written_control(".1", uuid, &json!([])),
        written_control("KONF.1a", uuid, &json!([])),
        written_control("KONF.1", &uuid.to_uppercase(), &json!([])),
        written_control("KONF.1", &uuid[..35], &json!([])),
        written_control("KONF.1", &uuid.replace('-', "x"), &json!([])),
        written_control("KONF.1", &uuid.replace('6', "g"), &json!([])),
    ];
    for control in unlabelled {
        let id = control["id"].as_str().unwrap_or_default().to_owned();
        match Pinned::of(COMMIT, &catalogue(&json!([control]))) {
            Err(Refused::Unlabelled { id: found }) => assert_eq!(found, id),
            other => panic!("{control}: {other:?}"),
        }
    }
    let other = "d6d44aa6-9010-40f0-9c3b-cc568b951410";
    for (first, second) in [
        (("KONF.1", uuid), ("KONF.1", other)),
        (("KONF.1", uuid), ("KONF.2", uuid)),
    ] {
        let twice = catalogue(&json!([
            written_control(first.0, first.1, &json!([])),
            json!({"id": "_second", "title": "T", "props": [
                {"name": "label", "value": second.0}, {"name": "alt-identifier", "value": second.1}]})
        ]));
        match Pinned::of(COMMIT, &twice) {
            Err(Refused::Repeated { id }) => assert_eq!(id, "_second"),
            other => panic!("{other:?}"),
        }
    }
    let said = atomos_error::said(&Pinned::of(COMMIT, b"{}").expect_err("refused"));
    assert!(
        said.starts_with("the document is no catalogue: the document is no OSCAL catalogue"),
        "{said}"
    );
}

/// Verifies: REQ-COMPLIANCE-10. Technique: partition (the pin as checked
/// in). Oracle: relation -- the checked-in pin is what the generator
/// writes of the release it records, byte for byte.
///
/// Class: C.
#[test]
fn the_checked_in_pin_is_what_the_pinned_release_writes() {
    let pinned = Pinned {
        commit: PIN.commit.to_owned(),
        sha256: PIN.sha256.to_owned(),
        version: PIN.version.to_owned(),
        oscal_version: PIN.oscal_version.to_owned(),
        requirements: Vec::new(),
    };
    assert_eq!(written(&pinned), include_str!("../src/grundschutz/pin.rs"));
    assert_eq!(
        (grundschutz::SOURCE, DOCUMENT),
        (
            "https://github.com/BSI-Bund/Stand-der-Technik-Bibliothek",
            "control_layer/Grundschutz++/Grundschutz++-resolved_catalog.json"
        )
    );
}

/// Verifies: REQ-COMPLIANCE-10, REQ-COMPLIANCE-12. Technique: partition
/// (the pin written of a release of three requirements). Oracle:
/// specification -- the pin's form: marked as generated in its first five
/// lines, the pin's fields, and no identifier of the catalogue.
///
/// Class: P.
#[test]
fn the_pin_says_its_release_and_no_identifier_of_the_catalogue() {
    let pinned = Pinned::of(COMMIT, &three())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let text = written(&pinned);
    assert!(
        text.lines().take(5).any(|line| line.contains("@generated")),
        "{text}"
    );
    for field in [
        format!("    commit: \"{COMMIT}\",\n"),
        format!("    sha256: \"{}\",\n", pinned.sha256),
        "    version: \"2026-12-18T06:16:03.590758+00:00\",\n".to_owned(),
        "    oscal_version: \"1.2.3\",\n".to_owned(),
    ] {
        assert!(text.contains(&field), "{text}");
    }
    for (label, uuid) in &pinned.requirements {
        assert!(
            !text.contains(label.as_str()) && !text.contains(uuid.as_str()),
            "{text}"
        );
    }
}

/// The row of `requirement`, its standing organisational.
fn of(requirement: atomos_compliance::grundschutz::Requirement) -> Row {
    Row {
        requirement: Requirement::Grundschutz(requirement),
        standing: Standing::Organisational(Carrying {
            how: "",
            decisions: &[],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    }
}

/// Verifies: REQ-COMPLIANCE-3, REQ-COMPLIANCE-12. Technique: partition
/// (rows that hold, none, in another order, of a UUID the release does not
/// hold, under another label, of another framework beside them). Oracle:
/// specification -- the release: each row's UUID a requirement of it,
/// labelled as the row says, the rows in its order, and what no row maps
/// counted.
///
/// Class: P.
#[test]
fn rows_hold_to_a_release_by_uuid_label_and_order_and_its_gaps_are_counted() {
    let pinned = Pinned::of(COMMIT, &three())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let first = of(requirement(
        "KONF.1.1",
        "80351189-6ffc-495e-a995-6219b9704724",
    ));
    let third = of(requirement(
        "KONF.1.2",
        "d6d44aa6-9010-40f0-9c3b-cc568b951410",
    ));
    let annex = atomos_compliance::annex_a::ROWS[0];
    assert_eq!(
        held(&pinned, &[first, annex, third]),
        Ok(Held {
            mapped: 2,
            unmapped: 1
        })
    );
    assert_eq!(
        held(&pinned, &[]),
        Ok(Held {
            mapped: 0,
            unmapped: 3
        })
    );
    assert_eq!(
        held(&pinned, &[third, first]),
        Err(Unheld::Order {
            label: "KONF.1.1",
            previous: "KONF.1.2"
        })
    );
    assert_eq!(
        held(&pinned, &[first, first]),
        Err(Unheld::Order {
            label: "KONF.1.1",
            previous: "KONF.1.1"
        })
    );
    let missing = of(requirement(
        "KONF.9",
        "00000000-0000-4000-8000-000000000000",
    ));
    assert_eq!(
        held(&pinned, &[first, missing]),
        Err(Unheld::Missing {
            label: "KONF.9",
            uuid: "00000000-0000-4000-8000-000000000000"
        })
    );
    let relabelled = of(requirement(
        "KONF.1.3",
        "d6d44aa6-9010-40f0-9c3b-cc568b951410",
    ));
    let said = held(&pinned, &[relabelled]).expect_err("relabelled");
    assert_eq!(
        said,
        Unheld::Relabelled {
            label: "KONF.1.3",
            uuid: "d6d44aa6-9010-40f0-9c3b-cc568b951410",
            released: "KONF.1.2".to_owned()
        }
    );
    assert_eq!(
        said.to_string(),
        "the release labels the UUID d6d44aa6-9010-40f0-9c3b-cc568b951410 KONF.1.2, and its row \
         says KONF.1.3"
    );
}

/// Verifies: REQ-COMPLIANCE-3. Technique: exhaustive (every row). Oracle:
/// specification -- a row cites its requirement by a label and a UUID of
/// the catalogue's forms, and is known to a reader by its label.
///
/// Class: C.
#[test]
fn every_row_cites_its_requirement_by_a_label_and_a_uuid() {
    assert!(ROWS.len() > 100, "{}", ROWS.len());
    for row in ROWS {
        let Requirement::Grundschutz(named) = row.requirement else {
            panic!("{row:?} among Grundschutz++'s rows");
        };
        assert_eq!(requirement(named.label, named.uuid), named);
        assert_eq!(row.requirement.identifier(), named.label);
    }
}

/// Verifies: REQ-COMPLIANCE-3. Technique: boundary (a UUID a character
/// short). Oracle: specification -- RFC 9562's form of a UUID.
///
/// Class: C.
#[test]
#[should_panic(expected = "a UUID is RFC 9562's, in lower case")]
fn a_row_of_a_uuid_of_another_form_is_refused() {
    let _ = requirement("KONF.1.1", "80351189-6ffc-495e-a995-6219b970472");
}

/// Verifies: REQ-COMPLIANCE-3. Technique: boundary (a label ending in a
/// full stop, its last number missing). Oracle: specification -- a
/// label's form; the other forms are the release's partition above.
///
/// Class: C.
#[test]
#[should_panic(expected = "a label is a practice's capitals, then numbers, each after a full stop")]
fn a_row_of_a_label_of_another_form_is_refused() {
    let _ = requirement("KONF.1.", "80351189-6ffc-495e-a995-6219b9704724");
}

/// Verifies: REQ-COMPLIANCE-2. Technique: partition (the rows; none; a
/// requirement twice, apart and together; a row of another framework
/// beside it). Oracle: specification -- a requirement in one row.
///
/// Class: C.
#[test]
fn a_requirement_of_grundschutz_is_in_one_row() {
    let one = of(requirement(
        "KONF.1.1",
        "80351189-6ffc-495e-a995-6219b9704724",
    ));
    let two = of(requirement(
        "KONF.1.2",
        "d6d44aa6-9010-40f0-9c3b-cc568b951410",
    ));
    let annex = atomos_compliance::annex_a::ROWS[0];
    assert!(each_once(ROWS));
    assert!(each_once(&[]));
    assert!(each_once(&[one, two, annex]));
    assert!(!each_once(&[one, one]));
    assert!(!each_once(&[one, two, annex, one]));
}
