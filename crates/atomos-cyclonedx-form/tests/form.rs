// SPDX-License-Identifier: Apache-2.0

//! CycloneDX's form as atomos writes and reads it: every word of every
//! closed enumeration, every member written held to CycloneDX 1.7's
//! published schema and read back, the bytes of a document as written,
//! the members only written passed over when read, and a refusal naming
//! the member it is of.

use atomos_cyclonedx_form::{
    Affect, Algorithm, Alias, Analysis, Component, Contact, DataFlow, Dependency, Document, Entity,
    ExternalReference, FORMAT, Flow, Formula, Hash, Justification, Kind, Lifecycle, Metadata,
    Pedigree, Property, Ranged, Rating, Response, Scope, Service, Source, State, Tools, VERSION,
    Vulnerability,
};
use atomos_json::Value;
use proptest::prelude::{Just, Strategy, prop, prop_oneof, proptest};

/// What CycloneDX's published schema finds wrong with `document` as it is
/// written (decision 0119: the checker independent of this crate).
fn violations(document: &Document) -> Vec<String> {
    let schema = atomos_cyclonedx::published()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let written: Value = atomos_json::from_str(&document.written()).expect("JSON");
    schema
        .violations(&written)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// `document`, written and read back.
fn reread(document: &Document) -> Document {
    atomos_json::from_str(&document.written()).expect("a document")
}

/// The value of `T` the JSON string `word` reads as, or the reader's words.
fn word<T: serde::de::DeserializeOwned>(word: &str) -> Result<T, String> {
    atomos_json::from_value(Value::String(word.to_owned()))
        .map_err(|error| atomos_error::said(&error))
}

/// A component of every member written: its pedigree, references, hashes,
/// properties and a component within it.
fn component() -> Component {
    let mut ancestor = Component::new(Kind::Library, "openssl");
    ancestor.supplier = Some(Entity::named("Debian"));
    ancestor.version = Some("3.5.1-1".to_owned());
    ancestor.purl = Some("pkg:deb/debian/openssl@3.5.1-1?arch=source&distro=trixie".to_owned());
    ancestor.properties = vec![Property::new("atomos:relation", "source")];
    let mut within = Component::new(Kind::File, "usr/lib/libssl.so.3");
    within.hashes = vec![Hash {
        algorithm: Algorithm::Sha256,
        content: "ab".repeat(32),
    }];
    Component {
        reference: Some("package-0-libssl3t64".to_owned()),
        supplier: Some(Entity::named("Debian")),
        manufacturer: Some(Entity::named("The OpenSSL Project")),
        version: Some("3.5.1-1".to_owned()),
        scope: Some(Scope::Required),
        hashes: vec![Hash {
            algorithm: Algorithm::Sha512,
            content: "cd".repeat(64),
        }],
        purl: Some("pkg:deb/debian/libssl3t64@3.5.1-1?arch=amd64&distro=trixie".to_owned()),
        external_references: vec![ExternalReference {
            kind: "distribution".to_owned(),
            url: "https://deb.debian.org/debian/pool/main/o/openssl/libssl3t64.deb".to_owned(),
            hashes: vec![Hash {
                algorithm: Algorithm::Sha256,
                content: "ef".repeat(32),
            }],
        }],
        pedigree: Some(Pedigree {
            ancestors: vec![ancestor],
        }),
        properties: vec![Property::new("atomos:part", "initramfs")],
        components: vec![within],
        ..Component::new(Kind::Library, "libssl3t64")
    }
}

/// A service of every member written: its provider, zone of trust, flows
/// of data both ways and inward, and a service within it.
fn service() -> Service {
    Service {
        reference: Some("service-sshd".to_owned()),
        provider: Some(Entity::named("atomos")),
        version: Some("10.0p1".to_owned()),
        endpoints: vec!["ssh://gw:22".to_owned()],
        authenticated: Some(true),
        trust_boundary: Some(true),
        trust_zone: Some("lan".to_owned()),
        data: vec![
            DataFlow {
                flow: Flow::BiDirectional,
                classification: "control-plane".to_owned(),
                source: vec!["tcp://192.0.2.3".to_owned()],
                destination: vec!["tcp://192.0.2.3".to_owned()],
            },
            DataFlow {
                flow: Flow::Inbound,
                classification: "commands".to_owned(),
                source: Vec::new(),
                destination: Vec::new(),
            },
        ],
        properties: vec![Property::new("atomos:unit", "sshd.service")],
        services: vec![Service::new("sshd-session")],
        ..Service::new("sshd")
    }
}

/// A document of every member the form has.
fn whole() -> Document {
    let mut subject = Component::new(Kind::OperatingSystem, "gw");
    subject.reference = Some("image".to_owned());
    let tools = Tools {
        components: vec![Component {
            version: Some("0.1.0".to_owned()),
            ..Component::new(Kind::Application, "atomos")
        }],
    };
    let metadata = Metadata {
        timestamp: Some("2026-12-27T09:00:00Z".to_owned()),
        authors: vec![Contact {
            name: Some("atomos".to_owned()),
        }],
        supplier: Some(Entity::named("atomos")),
        lifecycles: vec![
            Lifecycle::Phase {
                phase: "build".to_owned(),
            },
            Lifecycle::Named {
                name: "acceptance".to_owned(),
            },
        ],
        tools: Some(tools),
        component: Some(subject),
    };
    Document {
        serial_number: Some("urn:uuid:abababab-abab-8bab-abab-abababababab".to_owned()),
        services: Some(vec![service()]),
        dependencies: vec![Dependency {
            reference: "image".to_owned(),
            depends_on: vec!["package-0-libssl3t64".to_owned()],
        }],
        vulnerabilities: vec![Vulnerability {
            reference: Some("v1".to_owned()),
            id: Some("CVE-2024-6387".to_owned()),
            source: Some(Source {
                name: Some("NVD".to_owned()),
            }),
            references: vec![Alias {
                id: "GHSA-2x8c-95vh-gfv4".to_owned(),
                source: Source {
                    name: Some("GitHub".to_owned()),
                },
            }],
            ratings: vec![Rating {
                source: Some(Source {
                    name: Some("NVD".to_owned()),
                }),
                score: atomos_json::Number::from_f64(8.1),
                severity: Some("high".to_owned()),
                method: Some("CVSSv31".to_owned()),
                vector: Some("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H".to_owned()),
            }],
            analysis: Some(Analysis {
                state: Some(State::NotAffected),
                justification: Some(Justification::ProtectedAtRuntime),
                response: vec![Response::WillNotFix, Response::Update],
                detail: Some("seccomp".to_owned()),
            }),
            affects: vec![Affect {
                reference: "package-0-libssl3t64".to_owned(),
                versions: vec![Ranged {
                    version: Some("3.5.1-1".to_owned()),
                    range: None,
                    status: Some("unaffected".to_owned()),
                }],
            }],
            properties: vec![Property::new(
                "atomos:justification",
                "inline_mitigations_already_exist",
            )],
        }],
        formulation: vec![Formula {
            reference: Some("package-tooling".to_owned()),
            components: vec![Component::new(Kind::Library, "dpkg")],
            properties: vec![Property::new("atomos:formula", "package-tooling")],
        }],
        ..Document::new(metadata, vec![component()])
    }
}

#[test]
fn every_word_of_every_closed_enumeration_is_written_and_read_as_its_word() {
    // Requirement: M4.242 -- CycloneDX's closed enumerations are written and
    // read by one word each, and a word outside them refuses what holds it.
    // Technique: every value of each enumeration, and one word of none.
    // Oracle: CycloneDX 1.7's schema, `component.type`, `scope`,
    // `hash-alg`, `impactAnalysisState`, `impactAnalysisJustification`,
    // `analysis.response` and `dataFlowDirection`.
    fn each<T>(all: &[T], word_of: fn(T) -> &'static str)
    where
        T: Copy + PartialEq + std::fmt::Debug + serde::Serialize + serde::de::DeserializeOwned,
    {
        for &value in all {
            assert_eq!(
                atomos_json::to_value(value).expect("a word"),
                Value::String(word_of(value).to_owned())
            );
            assert_eq!(word::<T>(word_of(value)), Ok(value));
        }
    }
    each(&Kind::ALL, Kind::word);
    each(&Scope::ALL, Scope::word);
    each(&Algorithm::ALL, Algorithm::word);
    each(&State::ALL, State::word);
    each(&Justification::ALL, Justification::word);
    each(&Response::ALL, Response::word);
    each(&Flow::ALL, Flow::word);
    assert_eq!(
        word::<Kind>("gadget"),
        Err(
            "invalid value: string \"gadget\", expected one of CycloneDX's words for a \
             component's type"
                .to_owned()
        )
    );
    assert_eq!(
        word::<State>("affected"),
        Err(
            "invalid value: string \"affected\", expected one of CycloneDX's words for an \
             analysis's state"
                .to_owned()
        ),
        "a word of OpenVEX's"
    );
    assert!(
        word::<Algorithm>("sha-256").is_err(),
        "a word is matched exactly"
    );
    // A word read where JSON escapes it is the same word.
    assert_eq!(
        atomos_json::from_str::<Scope>(r#""\u0072equired""#).expect("a scope"),
        Scope::Required
    );
    // A word is a string, and nothing else is one.
    assert!(atomos_json::from_str::<Kind>("1").is_err());
}

#[test]
fn a_document_of_every_member_holds_to_cyclonedx_s_schema_and_reads_back() {
    // Requirement: M4.242 -- every member the form writes is CycloneDX 1.7,
    // and what it writes the same types read back. Technique: worked
    // example of every member. Oracle: CycloneDX 1.7's published schema;
    // the document written.
    let document = whole();
    let found = violations(&document);
    assert!(found.is_empty(), "{found:#?}");
    assert_eq!(document.bom_format, FORMAT);
    assert_eq!(document.spec_version.as_deref(), Some(VERSION));
    assert_eq!(
        VERSION,
        atomos_cyclonedx::VERSION,
        "the schema it is held to"
    );
    // Read back, it is what was written but the members only written.
    let mut expected = document.clone();
    expected.metadata.tools = None;
    expected.components[0].manufacturer = None;
    assert_eq!(reread(&document), expected);
}

#[test]
fn a_document_is_written_in_one_form_and_the_same_one_is_the_same_bytes() {
    // Requirement: M4.242 -- a document is written in one form, so that the
    // same document is the same bytes (an image's bill is reproducible with
    // the image). Technique: worked example. Oracle: RFC 8259's JSON, two
    // spaces of indentation and the members in CycloneDX's order, written
    // out by hand.
    let mut machine = Component::new(Kind::Device, "machine");
    machine.reference = Some("system".to_owned());
    machine.manufacturer = Some(Entity::named("LENOVO"));
    machine.properties = vec![Property::new("atomos:hardware:serial", "PF4ABCDE")];
    let bill = Document::new(
        Metadata {
            component: Some(machine),
            ..Metadata::default()
        },
        Vec::new(),
    );
    assert_eq!(
        bill.written(),
        r#"{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "version": 1,
  "metadata": {
    "component": {
      "type": "device",
      "bom-ref": "system",
      "manufacturer": {
        "name": "LENOVO"
      },
      "name": "machine",
      "properties": [
        {
          "name": "atomos:hardware:serial",
          "value": "PF4ABCDE"
        }
      ]
    }
  },
  "components": []
}
"#
    );
    assert_eq!(bill.written(), bill.clone().written());
    // Services said to be none are written as none, and services of which
    // the document says nothing are not written at all.
    let quiet = Document {
        services: Some(Vec::new()),
        ..bill.clone()
    };
    assert!(
        quiet
            .written()
            .ends_with("  \"components\": [],\n  \"services\": []\n}\n"),
        "{}",
        quiet.written()
    );
    // A score of every digit a double holds reads back as the one written.
    let score = atomos_json::Number::from_f64(1.234_567_890_123_456_7e-30).expect("finite");
    let rating: Rating = atomos_json::from_str(
        &atomos_json::to_string(&Rating {
            source: None,
            score: Some(score.clone()),
            severity: None,
            method: None,
            vector: None,
        })
        .expect("JSON"),
    )
    .expect("a rating");
    assert_eq!(rating.score, Some(score));
    // A dependency of nothing says so.
    let none = Dependency {
        reference: "image".to_owned(),
        depends_on: Vec::new(),
    };
    assert_eq!(
        atomos_json::to_string(&none).expect("JSON"),
        r#"{"ref":"image","dependsOn":[]}"#
    );
}

#[test]
fn a_member_only_written_is_passed_over_when_read() {
    // Requirement: M4.242 -- a member the form does not read passes
    // (decision 0281, R2 as amended 2026-12-27: extensions pass); a member
    // atomos writes and never reads is passed over even where it is
    // malformed. Technique: partition -- each member only written,
    // well-formed and malformed; a member read, malformed. Oracle:
    // CycloneDX 1.4's `metadata.tools`, a list, and 1.5's, an object.
    for tools in [
        r#"[{"vendor": "Anchore", "name": "syft"}]"#,
        r#"{"components": [{"type": "application", "name": "syft"}]}"#,
        "7",
    ] {
        let text = format!(
            r#"{{"bomFormat": "CycloneDX", "specVersion": "1.4",
                "metadata": {{"tools": {tools}}},
                "components": [{{"type": "device", "name": "a", "manufacturer": 7}}]}}"#
        );
        let read: Document = atomos_json::from_str(&text).expect("a document");
        assert_eq!(read.metadata.tools, None, "{tools}");
        assert_eq!(read.components[0].manufacturer, None);
        assert_eq!(read.version, None, "a document that names none");
        assert_eq!(read.services, None, "a document that says nothing of them");
    }
    // A member read is held to its form.
    assert!(
        atomos_json::from_str::<Document>(
            r#"{"bomFormat": "CycloneDX", "components": [{"type": "device", "name": 7}]}"#
        )
        .is_err()
    );
}

/// What the reader says refusing the document `text`.
fn refused(text: &str) -> String {
    atomos_json::from_str::<Document>(text)
        .map(drop)
        .map_err(|error| atomos_error::said(&error))
        .expect_err(text)
}

/// A component as far as its required members, its object left open.
const COMPONENT: &str = r#"{"type": "library", "name": "openssl""#;

/// A vulnerability as far as its identifier, its object left open.
const VULNERABILITY: &str = r#"{"id": "CVE-2024-6387""#;

#[test]
fn a_member_of_the_wrong_type_is_refused_saying_what_was_expected() {
    // Requirement: M4.242 -- every member the form names is held to the
    // type CycloneDX's schema gives it, used or not (decision 0281, R2 as
    // amended 2026-12-27), and a refusal says what was expected in
    // CycloneDX's words, never by a type of the form's own. Technique:
    // partition -- each member the form reads, given as a number. Oracle:
    // CycloneDX 1.7's schema.
    assert!(
        refused("5").starts_with(
            "invalid type: integer `5`, expected a CycloneDX document at line 1 column"
        ),
        "{}",
        refused("5")
    );
    let component = COMPONENT;
    let vulnerability = VULNERABILITY;
    for (member, expected) in [
        (r#""metadata": 5"#.to_owned(), "a document's metadata"),
        (r#""metadata": {"authors": [5]}"#.to_owned(), "a person"),
        (
            r#""metadata": {"supplier": 5}"#.to_owned(),
            "an organization",
        ),
        (r#""components": [5]"#.to_owned(), "a component"),
        (
            format!(r#""components": [{component}, "hashes": [5]}}]"#),
            "a hash",
        ),
        (
            format!(r#""components": [{component}, "properties": [5]}}]"#),
            "a property",
        ),
        (
            format!(r#""components": [{component}, "pedigree": 5}}]"#),
            "a pedigree",
        ),
        (
            format!(r#""components": [{component}, "externalReferences": [5]}}]"#),
            "an external reference",
        ),
        (r#""services": [5]"#.to_owned(), "a service"),
        (
            r#""services": [{"name": "s", "data": [5]}]"#.to_owned(),
            "a flow of a service's data",
        ),
        (r#""formulation": [5]"#.to_owned(), "a formula"),
        (r#""dependencies": [5]"#.to_owned(), "a dependency"),
        (r#""vulnerabilities": [5]"#.to_owned(), "a vulnerability"),
        (
            format!(r#""vulnerabilities": [{vulnerability}, "source": 5}}]"#),
            "who published a vulnerability",
        ),
        (
            format!(r#""vulnerabilities": [{vulnerability}, "references": [5]}}]"#),
            "an identifier of the same vulnerability",
        ),
        (
            format!(r#""vulnerabilities": [{vulnerability}, "ratings": [5]}}]"#),
            "a rating",
        ),
        (
            format!(r#""vulnerabilities": [{vulnerability}, "analysis": 5}}]"#),
            "an analysis",
        ),
        (
            format!(r#""vulnerabilities": [{vulnerability}, "affects": [5]}}]"#),
            "what a vulnerability affects",
        ),
        (
            format!(
                r#""vulnerabilities": [{vulnerability}, "affects": [{{"ref": "x", "versions": [5]}}]}}]"#
            ),
            "a version or a range",
        ),
    ] {
        let said = refused(&format!(r#"{{"bomFormat": "CycloneDX", {member}}}"#));
        assert!(
            said.starts_with(&format!(
                "invalid type: integer `5`, expected {expected} at line 1 column"
            )),
            "{member}: {said}"
        );
    }
}

#[test]
fn a_member_cyclonedx_requires_left_out_is_refused_naming_it() {
    // Requirement: M4.242 -- every member the form names is held to what
    // CycloneDX's schema requires of its presence, used or not (decision
    // 0281, R2 as amended 2026-12-27), and a refusal names the member.
    // Technique: partition -- each member required, left out; a lifecycle
    // of neither member, and those of more the form still reads. Oracle:
    // CycloneDX 1.7's schema requires an alias's `source`, an ancestor's
    // `type`, a flow of a service's data its `classification`, and a
    // lifecycle's `phase` or `name`.
    let component = COMPONENT;
    let vulnerability = VULNERABILITY;
    // A lifecycle that is neither a phase nor a name.
    let said = refused(r#"{"bomFormat": "CycloneDX", "metadata": {"lifecycles": [{}]}}"#);
    assert!(
        said.starts_with(
            "a lifecycle is neither one of CycloneDX's phases nor one named at line 1 column"
        ),
        "{said}"
    );
    // What the schema refuses of a lifecycle and the form still reads
    // (roadmap M4.242's Left): a phase of no word of CycloneDX's, and a
    // phase and a name at once, read as the phase.
    for (lifecycle, phase) in [
        (r#"{"phase": "nightly"}"#, "nightly"),
        (r#"{"phase": "build", "name": "x"}"#, "build"),
    ] {
        assert_eq!(
            atomos_json::from_str::<Lifecycle>(lifecycle).expect("read"),
            Lifecycle::Phase {
                phase: phase.to_owned()
            }
        );
    }
    // A member the schema requires, left out: named.
    for (member, missing) in [
        (
            format!(
                r#""vulnerabilities": [{vulnerability}, "references": [{{"id": "GHSA-1"}}]}}]"#
            ),
            "source",
        ),
        (
            format!(
                r#""components": [{component}, "pedigree": {{"ancestors": [{{"name": "zlib"}}]}}}}]"#
            ),
            "type",
        ),
        (r#""components": [{"type": "library"}]"#.to_owned(), "name"),
        (r#""dependencies": [{"dependsOn": []}]"#.to_owned(), "ref"),
        (
            r#""services": [{"name": "s", "data": [{"flow": "inbound"}]}]"#.to_owned(),
            "classification",
        ),
    ] {
        let said = refused(&format!(r#"{{"bomFormat": "CycloneDX", {member}}}"#));
        assert!(
            said.starts_with(&format!("missing field `{missing}` at line 1 column")),
            "{member}: {said}"
        );
    }
}

/// A component of any kind, scope, hashes and properties, with up to two
/// within it.
fn components() -> impl Strategy<Value = Component> {
    let leaf = (
        prop::sample::select(Kind::ALL.to_vec()),
        "[a-z][a-z0-9.+-]{0,12}",
        prop::option::of(prop::sample::select(Scope::ALL.to_vec())),
        prop::collection::vec(prop::sample::select(vec![64, 128]), 0..2),
        prop::collection::vec(("atomos:[a-z]{1,8}", "\\PC{0,8}"), 0..3),
    )
        .prop_map(|(kind, name, scope, digits, properties)| Component {
            scope,
            hashes: digits
                .into_iter()
                .map(|digits| Hash {
                    algorithm: if digits == 64 {
                        Algorithm::Sha256
                    } else {
                        Algorithm::Sha512
                    },
                    content: "0".repeat(digits),
                })
                .collect(),
            properties: properties
                .into_iter()
                .map(|(name, value)| Property::new(name, value))
                .collect(),
            ..Component::new(kind, name)
        });
    leaf.prop_recursive(2, 6, 2, |inner| {
        (inner.clone(), prop::collection::vec(inner, 0..2)).prop_map(|(mut one, within)| {
            one.components = within;
            one
        })
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        64,
        "64 cases, fewer than the tier's: each holds a whole document to CycloneDX's schema, \
        the dearest check of the crate's tests, and 64 documents reach every kind and scope."
    ))]

    /// Requirement: M4.242 -- every document the form writes is CycloneDX
    /// 1.7 and reads back as written. Technique: property over generated
    /// documents of nested components. Oracle: CycloneDX 1.7's published
    /// schema; the document written.
    #[test]
    fn every_document_written_holds_to_cyclonedx_s_schema_and_reads_back(
        listed in prop::collection::vec(components(), 0..4),
        subject in prop_oneof![Just(None), components().prop_map(Some)],
    ) {
        let document = Document::new(
            Metadata { component: subject, ..Metadata::default() },
            listed,
        );
        let found = violations(&document);
        proptest::prop_assert!(found.is_empty(), "{:#?}", found);
        proptest::prop_assert_eq!(reread(&document), document);
    }
}
