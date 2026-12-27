// SPDX-License-Identifier: Apache-2.0

//! An OSCAL catalogue read from its JSON form: every control in document
//! order with its parent, OSCAL's own properties told from a publisher's,
//! and every document that is no OSCAL 1 catalogue refused with its reason.

use atomos_json::{Value, json};
use atomos_oscal::catalogue::{Error, MOST, OSCAL_NAMESPACE, read};
use proptest::prelude::{Strategy, prop, prop_assert_eq, proptest};

/// A catalogue of `groups` and `controls` outside any group, written as
/// OSCAL 1.2.3's JSON writes one.
fn catalogue(groups: &Value, controls: &Value) -> String {
    json!({"catalog": {
        "uuid": "a101d59a-e82a-48e2-bd7e-9fc9266c3fe3",
        "metadata": {
            "title": "A catalogue",
            "last-modified": "2026-12-18T06:16:05Z",
            "version": "2026-12-18",
            "oscal-version": "1.2.3",
            "remarks": "a field the reader passes over"
        },
        "groups": groups,
        "controls": controls,
        "back-matter": {"resources": []}
    }})
    .to_string()
}

/// A control identified as `id`, its enhancements `controls`.
fn control(id: &str, controls: &Value) -> Value {
    json!({"id": id, "title": format!("The control {id}"), "controls": controls,
           "parts": [{"id": format!("{id}_smt"), "name": "statement", "prose": "Text."}]})
}

/// Verifies: REQ-COMPLIANCE-7. Technique: partition (a control outside
/// any group, a group's, a nested group's, an enhancement and its own
/// enhancement). Oracle: specification -- OSCAL's catalog model, whose
/// controls are the catalogue's own, its groups' and its controls'.
///
/// Class: P.
#[test]
fn every_control_is_read_in_document_order_each_enhancement_after_its_parent() {
    let text = catalogue(
        &json!([
            {"id": "first", "title": "First", "controls": [
                control("a-1", &json!([control("a-1.1", &json!([control("a-1.1.1", &json!([]))]))])),
                control("a-2", &json!([]))
            ], "groups": [
                {"title": "Inner, without an identifier", "controls": [control("b-1", &json!([]))]}
            ]},
            {"id": "second", "title": "Second"}
        ]),
        &json!([control("top", &json!([]))]),
    );
    let read = read(&text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let order: Vec<(&str, Option<&str>)> = read
        .controls
        .iter()
        .map(|control| {
            (
                control.id.as_str(),
                control
                    .parent
                    .map(|parent| read.controls[parent].id.as_str()),
            )
        })
        .collect();
    assert_eq!(
        order,
        [
            ("top", None),
            ("a-1", None),
            ("a-1.1", Some("a-1")),
            ("a-1.1.1", Some("a-1.1")),
            ("a-2", None),
            ("b-1", None),
        ]
    );
    assert_eq!(read.uuid, "a101d59a-e82a-48e2-bd7e-9fc9266c3fe3");
    assert_eq!(read.metadata.title, "A catalogue");
    assert_eq!(read.metadata.version, "2026-12-18");
    assert_eq!(read.metadata.last_modified, "2026-12-18T06:16:05Z");
    assert_eq!(read.metadata.oscal_version, "1.2.3");
    assert_eq!(read.controls[1].title, "The control a-1");
}

/// Verifies: REQ-COMPLIANCE-7. Technique: partition (no namespace,
/// OSCAL's written out, a publisher's; a name absent; a class given and
/// not). Oracle: specification -- OSCAL's rule that a property without
/// `ns` is in OSCAL's namespace.
///
/// Class: P.
#[test]
fn a_property_is_oscal_s_without_a_namespace_or_in_oscal_s_and_a_publisher_s_is_not() {
    let text = catalogue(
        &json!([]),
        &json!([
            {"id": "one", "class": "Kernel", "title": "One", "props": [
                {"name": "label", "ns": "https://publisher.example/labels", "value": "theirs"},
                {"name": "label", "value": "ONE.1"},
                {"name": "alt-identifier", "ns": OSCAL_NAMESPACE, "value": "80351189-6ffc-495e-a995-6219b9704724"},
                {"name": "sort-id", "ns": "https://publisher.example/sorting", "value": "9"}
            ]},
            {"id": "two", "title": "Two"}
        ]),
    );
    let read = read(&text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (one, two) = (&read.controls[0], &read.controls[1]);
    assert_eq!(one.property("label"), Some("ONE.1"));
    assert_eq!(
        one.property("alt-identifier"),
        Some("80351189-6ffc-495e-a995-6219b9704724")
    );
    assert_eq!(one.property("sort-id"), None);
    assert_eq!(one.property("status"), None);
    assert_eq!(one.class.as_deref(), Some("Kernel"));
    assert_eq!(one.properties.len(), 4);
    assert_eq!(
        one.properties[0].namespace.as_deref(),
        Some("https://publisher.example/labels")
    );
    assert_eq!(two.class, None);
    assert_eq!(two.properties, []);
}

/// Verifies: REQ-COMPLIANCE-8. Technique: partition (no JSON, JSON of
/// another shape, a field of another type). Oracle: specification --
/// OSCAL's catalog model, whose `catalog`, `uuid` and `metadata` are
/// required.
///
/// Class: P.
#[test]
fn a_document_that_is_no_catalogue_s_json_is_refused_where_it_departs() {
    for text in [
        "",
        "{\"catalog\": ",
        "[]",
        "{\"profile\": {}}",
        "{\"catalog\": {\"uuid\": \"u\"}}",
        "{\"catalog\": {\"uuid\": 7, \"metadata\": {}}}",
    ] {
        assert!(matches!(read(text), Err(Error::Syntax(_))), "{text:?}");
    }
    let Err(error) = read("{\"catalog\": {\"uuid\": \"u\",\n\"metadata\": 7}}") else {
        panic!("read");
    };
    let said = atomos_error::said(&error);
    assert!(
        said.starts_with("the document is no OSCAL catalogue"),
        "{said}"
    );
    assert!(said.contains("line 2"), "{said}");
}

/// Verifies: REQ-COMPLIANCE-8. Technique: boundary (versions 1.0.0,
/// 1.2.3 and 1 read; 0.9, 10.0, 2.0.0 and an empty version refused).
/// Oracle: specification -- OSCAL's semantic versioning, whose major
/// version 1 every release of 1 shares.
///
/// Class: P.
#[test]
fn only_oscal_1_is_read() {
    let with = |version: &str| catalogue(&json!([]), &json!([])).replace("1.2.3", version);
    for version in ["1.0.0", "1.2.3", "1"] {
        assert!(read(&with(version)).is_ok(), "{version}");
    }
    for version in ["0.9", "10.0", "2.0.0", ""] {
        match read(&with(version)) {
            Err(Error::Version { found }) => assert_eq!(found, version),
            other => panic!("{version}: {other:?}"),
        }
    }
    let said = atomos_error::said(&read(&with("2.0.0")).expect_err("refused"));
    assert_eq!(
        said,
        "the document is written in OSCAL 2.0.0, and only OSCAL 1 is read"
    );
}

/// Verifies: REQ-COMPLIANCE-8. Technique: partition (a token of letters,
/// of an underscore first, of every character a token allows; a digit
/// first, a space, a slash, empty). Oracle: specification -- OSCAL's
/// `token` data type, `^(\p{L}|_)(\p{L}|\p{N}|[.\-_])*$`.
///
/// Class: P.
#[test]
fn a_control_identifier_is_an_oscal_token() {
    let with = |id: &str| catalogue(&json!([]), &json!([control(id, &json!([]))]));
    for id in ["a", "_a", "Ab-1.2_c", "\u{00e9}1"] {
        assert!(read(&with(id)).is_ok(), "{id}");
    }
    for id in ["1a", "a b", "a/b", "", "-a"] {
        match read(&with(id)) {
            Err(Error::Identifier { id: found }) => assert_eq!(found, id),
            other => panic!("{id:?}: {other:?}"),
        }
    }
}

/// Verifies: REQ-COMPLIANCE-8. Technique: partition (two controls of one
/// group, a control and another group's enhancement). Oracle:
/// specification -- OSCAL's rule that an identifier is unique in its
/// document.
///
/// Class: P.
#[test]
fn two_controls_of_one_identifier_are_refused() {
    let twice = catalogue(
        &json!([
            {"title": "One", "controls": [control("same", &json!([]))]},
            {"title": "Two", "controls": [control("other", &json!([control("same", &json!([]))]))]}
        ]),
        &json!([]),
    );
    match read(&twice) {
        Err(Error::Repeated { id }) => assert_eq!(id, "same"),
        other => panic!("{other:?}"),
    }
}

/// Verifies: REQ-COMPLIANCE-8. Technique: boundary (a document of
/// exactly the most bytes, and of one more). Oracle: specification --
/// the reader's bound, [`MOST`].
///
/// Class: P.
#[test]
fn a_document_past_the_most_bytes_is_refused_before_it_is_read() {
    let text = catalogue(&json!([]), &json!([]));
    let at_most = format!("{text}{}", " ".repeat(MOST - text.len()));
    assert_eq!(at_most.len(), MOST);
    assert!(read(&at_most).is_ok());
    let past = format!("{at_most} ");
    match read(&past) {
        Err(Error::TooLarge { bytes }) => assert_eq!(bytes, MOST + 1),
        other => panic!("{other:?}"),
    }
}

/// A tree of groups, each a list of controls, each control a number of
/// enhancements: what a catalogue's JSON is written from.
fn trees() -> impl Strategy<Value = Vec<Vec<usize>>> {
    prop::collection::vec(prop::collection::vec(0_usize..4, 0..4), 0..5)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-COMPLIANCE-7. Technique: property (catalogues of up
    /// to five groups of up to four controls of up to three enhancements,
    /// the first group's controls outside any group). Oracle: relation --
    /// the controls read are those written, in the order written, each
    /// enhancement naming the control it was written under.
    ///
    /// Class: P.
    #[test]
    fn the_controls_read_are_those_written_in_their_order(tree in trees()) {
        let mut written = Vec::new();
        let mut groups = Vec::new();
        let mut outside = Vec::new();
        for (group, controls) in tree.iter().enumerate() {
            let mut values = Vec::new();
            for (number, enhancements) in controls.iter().enumerate() {
                let id = format!("c-{group}-{number}");
                let parent = written.len();
                written.push((id.clone(), None));
                let inner: Vec<Value> = (0..*enhancements)
                    .map(|enhancement| {
                        let inner = format!("{id}.{enhancement}");
                        written.push((inner.clone(), Some(parent)));
                        control(&inner, &json!([]))
                    })
                    .collect();
                values.push(control(&id, &Value::Array(inner)));
            }
            if group == 0 {
                outside = values;
            } else {
                groups.push(json!({"title": "A group", "controls": values}));
            }
        }
        let read = read(&catalogue(&Value::Array(groups), &Value::Array(outside)))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let found: Vec<(String, Option<usize>)> = read
            .controls
            .into_iter()
            .map(|control| (control.id, control.parent))
            .collect();
        prop_assert_eq!(found, written);
    }
}
