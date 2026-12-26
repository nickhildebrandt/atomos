// SPDX-License-Identifier: Apache-2.0

//! The model held to what decision 0314 §4 and Q-358 say it is: every
//! model of every shape is an instance of the schema generated from its
//! types, judged by atomos's JSON Schema checker, which shares no code
//! with this crate; it is read back from its canonical JSON as it was; and
//! its design digest follows the design part and nothing else.

use atomos_doc_model::json::{EXACT, Integer, Value};
use atomos_doc_model::{
    Answer, Applicability, Bill, Breaker, Claim, Contact, Control, Design, Disordered, Document,
    EmergencyContacts, Factor, Finding, Instances, List, Listing, Machine, MachineClaims,
    MachineRisk, Part, Parts, Reach, RiskAnalysis, Scale, Severity, Site, SoftwareInventory,
    SystemContext, TestEvidence, Text, Tier,
};
use proptest::prelude::{Strategy, any, prop, prop_oneof, proptest};

/// A text: one character at least that is not white space, among others
/// of any kind.
fn texts() -> impl Strategy<Value = Text> {
    let around = "[\\PC\u{85}\u{feff}\u{2028}\t\n]{0,6}";
    (around, "[a-zA-Z0-9\u{e9}\u{1f600}]", around).prop_map(|(before, word, after)| {
        Text::new(format!("{before}{word}{after}")).expect("a text")
    })
}

/// An integer of the exact range.
fn integers() -> impl Strategy<Value = Integer> {
    (-EXACT..=EXACT).prop_map(|integer| Integer::new(integer).expect("in range"))
}

/// A list of one to three of `items`.
fn lists<T: std::fmt::Debug>(items: impl Strategy<Value = T>) -> impl Strategy<Value = List<T>> {
    prop::collection::vec(items, 1..4).prop_map(|items| List::new(items).expect("one at least"))
}

/// A part present, or not applicable with a reason.
fn applicable<T: std::fmt::Debug + Clone>(
    content: impl Strategy<Value = T>,
) -> impl Strategy<Value = Applicability<T>> {
    prop_oneof![
        content.prop_map(Applicability::Present),
        texts().prop_map(Applicability::NotApplicable),
    ]
}

/// A severity.
fn severities() -> impl Strategy<Value = Severity> {
    prop::sample::select(Severity::ALL.to_vec())
}

/// The system context.
fn contexts() -> impl Strategy<Value = SystemContext> {
    let sites = (texts(), texts(), integers()).prop_map(|(name, timezone, people)| Site {
        name,
        timezone,
        people,
    });
    let machines = (
        texts(),
        texts(),
        prop::sample::select(Instances::ALL.to_vec()),
    )
        .prop_map(|(name, site, instances)| Machine {
            name,
            site,
            instances,
        });
    (lists(sites), lists(machines)).prop_map(|(sites, machines)| SystemContext { sites, machines })
}

/// The risk analysis.
fn analyses() -> impl Strategy<Value = RiskAnalysis> {
    let factors = (texts(), integers(), texts()).prop_map(|(about, weight, why)| Factor {
        about,
        weight,
        why,
    });
    let answers = prop_oneof![
        texts().prop_map(Answer::Acknowledged),
        texts().prop_map(Answer::Unacknowledged),
    ];
    let findings = (texts(), texts(), applicable(severities()), answers).prop_map(
        |(id, title, severity, answer)| Finding {
            id,
            title,
            severity,
            answer,
        },
    );
    let findings = prop_oneof![
        lists(findings).prop_map(Listing::Of),
        texts().prop_map(Listing::None),
    ];
    let machines = (texts(), severities(), lists(factors), findings).prop_map(
        |(machine, level, factors, findings)| MachineRisk {
            machine,
            level,
            factors,
            findings,
        },
    );
    let scale = (
        integers(),
        integers(),
        prop::sample::select(Tier::ALL.to_vec()),
    )
        .prop_map(|(people, machines, tier)| Scale {
            people,
            machines,
            tier,
        });
    (scale, lists(machines)).prop_map(|(scale, machines)| RiskAnalysis { scale, machines })
}

/// The software inventory.
fn inventories() -> impl Strategy<Value = SoftwareInventory> {
    let bills = (texts(), texts(), integers(), texts()).prop_map(
        |(machine, format, components, sha512)| Bill {
            machine,
            format,
            components,
            sha512,
        },
    );
    lists(bills).prop_map(|bills| SoftwareInventory { bills })
}

/// The test evidence.
fn evidence() -> impl Strategy<Value = TestEvidence> {
    let breakers = prop_oneof![
        texts().prop_map(Breaker::OfItsKind),
        texts().prop_map(Breaker::Commands),
        texts().prop_map(Breaker::Unbreakable),
    ];
    let claims = (texts(), integers(), breakers).prop_map(|(id, level, breaker)| Claim {
        id,
        level,
        breaker,
    });
    let machines =
        (texts(), lists(claims)).prop_map(|(machine, claims)| MachineClaims { machine, claims });
    lists(machines).prop_map(|machines| TestEvidence { machines })
}

/// The emergency contacts.
fn contacts() -> impl Strategy<Value = EmergencyContacts> {
    let reach = prop_oneof![
        texts().prop_map(Reach::Phone),
        texts().prop_map(Reach::Mail)
    ];
    let contacts = (texts(), lists(reach)).prop_map(|(duty, reach)| Contact { duty, reach });
    lists(contacts).prop_map(|contacts| EmergencyContacts { contacts })
}

/// Any parts: each kind present or not, in the table of contents' order.
fn parts() -> impl Strategy<Value = Parts> {
    (
        proptest::option::of(applicable(contexts()).prop_map(Part::SystemContext)),
        proptest::option::of(applicable(analyses()).prop_map(Part::RiskAnalysis)),
        proptest::option::of(applicable(inventories()).prop_map(Part::SoftwareInventory)),
        proptest::option::of(applicable(evidence()).prop_map(Part::TestEvidence)),
        proptest::option::of(applicable(contacts()).prop_map(Part::EmergencyContacts)),
    )
        .prop_filter_map(
            "one part at least",
            |(context, analysis, inventory, evidence, contacts)| {
                let present = [context, analysis, inventory, evidence, contacts]
                    .into_iter()
                    .flatten()
                    .collect();
                List::new(present)
                    .ok()
                    .and_then(|parts| Parts::new(parts).ok())
            },
        )
}

/// Any document.
fn documents() -> impl Strategy<Value = Document> {
    let control = (texts(), texts(), texts(), texts()).prop_map(
        |(organisation, title, project, language)| Control {
            organisation,
            title,
            project,
            language,
        },
    );
    (control, parts()).prop_map(|(control, parts)| Document {
        design: Design { control, parts },
    })
}

/// The generated schema, read by the checker.
fn checker() -> atomos_cyclonedx::Schema {
    atomos_cyclonedx::read(&atomos_doc_model::schema(), &[]).unwrap_or_else(|refused| {
        panic!(
            "the generated schema is read: {}",
            atomos_error::said(&refused)
        )
    })
}

/// Every `type` the schema names, wherever it is.
fn types(value: &serde_json::Value, found: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(members) => {
            for (name, member) in members {
                if name == "type" {
                    found.push(member.as_str().unwrap_or("not one name").to_owned());
                }
                types(member, found);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                types(item, found);
            }
        }
        _ => {}
    }
}

/// Verifies: REQ-DOCUMENT-3, REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
#[test]
fn the_schema_is_json_schema_2020_12_with_the_model_s_identifier_of_integers_and_strings() {
    let schema: serde_json::Value =
        serde_json::from_str(&atomos_doc_model::schema()).expect("JSON");
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(schema["$id"], "urn:atomos:schema:doc:1");
    assert_eq!(schema["$ref"], "#/$defs/document");
    // Integers and strings only: every leaf the schema allows is one, and
    // every other type it names holds them.
    let mut found = Vec::new();
    types(&schema, &mut found);
    found.sort();
    found.dedup();
    assert_eq!(found, ["array", "integer", "object", "string"]);
}

/// Verifies: REQ-DOCUMENT-3, REQ-DOCUMENT-1. Technique: partition. Oracle: relation.
#[test]
fn the_schema_is_its_own_canonical_json() {
    let schema = atomos_doc_model::schema();
    let read = atomos_doc_model::json::read(schema.as_bytes()).expect("canonical");
    assert_eq!(atomos_doc_model::json::write(&read), schema);
}

/// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
#[test]
fn a_model_of_another_schema_or_with_an_unknown_member_is_refused() {
    let other = br#"{"design":{},"schema":"urn:atomos:schema:doc:2"}"#;
    assert!(matches!(
        atomos_doc_model::read(other),
        Err(atomos_doc_model::Error::Malformed(_))
    ));
    let unknown = br#"{"extra":1,"schema":"urn:atomos:schema:doc:1"}"#;
    assert!(matches!(
        atomos_doc_model::read(unknown),
        Err(atomos_doc_model::Error::Malformed(_))
    ));
    assert!(matches!(
        atomos_doc_model::read(b"{ }"),
        Err(atomos_doc_model::Error::Json(_))
    ));
}

/// Verifies: REQ-DOCUMENT-2. Technique: partition. Oracle: reference.
#[test]
fn an_empty_list_or_text_in_a_model_is_refused_by_the_reader_and_the_schema() {
    let empty = br#"{"design":{"control":{"language":"en","organisation":"o","project":"p","title":" "},"parts":[]},"schema":"urn:atomos:schema:doc:1"}"#;
    assert!(matches!(
        atomos_doc_model::read(empty),
        Err(atomos_doc_model::Error::Malformed(_))
    ));
    let value: serde_json::Value = serde_json::from_slice(empty).expect("JSON");
    let violations = checker().violations(&value).expect("within the budget");
    assert!(
        violations.len() >= 2,
        "the blank title and the empty parts: {violations:?}"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-DOCUMENT-3. Technique: property. Oracle: reference.
    #[test]
    fn every_model_is_an_instance_of_the_schema_generated_from_its_types(document in documents()) {
        let model: serde_json::Value = serde_json::from_str(&document.canonical()).expect("JSON");
        let violations = checker().violations(&model).expect("within the budget");
        proptest::prop_assert!(violations.is_empty(), "{:?}", violations);
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: property. Oracle: relation.
    #[test]
    fn every_model_is_read_back_from_its_canonical_json_as_it_was(document in documents()) {
        let canonical = document.canonical();
        let read = atomos_doc_model::read(canonical.as_bytes()).expect("its own canonical JSON is read");
        proptest::prop_assert_eq!(&read, &document);
        proptest::prop_assert_eq!(read.canonical(), canonical);
    }

    /// Verifies: REQ-DOCUMENT-4. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn the_design_digest_follows_the_design_part_and_nothing_else(document in documents(), other in documents()) {
        // The same design gives the same digest, a model read back too.
        let again = atomos_doc_model::read(document.canonical().as_bytes()).expect("read");
        proptest::prop_assert_eq!(again.design_digest(), document.design_digest());
        // A design that differs gives another digest.
        if other.design != document.design {
            proptest::prop_assert_ne!(other.design_digest(), document.design_digest());
        }
    }

    /// Verifies: REQ-DOCUMENT-2, REQ-DOCUMENT-3. Technique: property, differential. Oracle: reference.
    /// A title of white space alone, of every kind ECMA-262 and Unicode
    /// part on, is refused by the reader exactly where the schema's
    /// checker refuses it.
    #[test]
    fn the_reader_and_the_schema_refuse_the_same_blank_texts(title in "[ \t\n\r\u{b}\u{c}\u{85}\u{a0}\u{1680}\u{2007}\u{200b}\u{2028}\u{3000}\u{feff}a]{0,4}") {
        let model = atomos_doc_model::json::Value::Object(vec![
            (
                "design".to_owned(),
                atomos_doc_model::json::Value::Object(vec![
                    ("control".to_owned(), atomos_doc_model::json::Value::Object(vec![
                        ("language".to_owned(), atomos_doc_model::json::Value::Text("en".to_owned())),
                        ("organisation".to_owned(), atomos_doc_model::json::Value::Text("o".to_owned())),
                        ("project".to_owned(), atomos_doc_model::json::Value::Text("p".to_owned())),
                        ("title".to_owned(), atomos_doc_model::json::Value::Text(title.clone())),
                    ])),
                    ("parts".to_owned(), atomos_doc_model::json::Value::Array(vec![
                        atomos_doc_model::json::Value::Object(vec![(
                            "emergency_contacts".to_owned(),
                            atomos_doc_model::json::Value::Object(vec![(
                                "not_applicable".to_owned(),
                                atomos_doc_model::json::Value::Text("none".to_owned()),
                            )]),
                        )]),
                    ])),
                ]),
            ),
            ("schema".to_owned(), atomos_doc_model::json::Value::Text(atomos_doc_model::SCHEMA.to_owned())),
        ]);
        let canonical = atomos_doc_model::json::write(&model);
        let read = atomos_doc_model::read(canonical.as_bytes());
        let value: serde_json::Value = serde_json::from_str(&canonical).expect("JSON");
        let violations = checker().violations(&value).expect("within the budget");
        proptest::prop_assert_eq!(read.is_ok(), violations.is_empty(), "{:?} {:?}", title, violations);
        proptest::prop_assert_eq!(read.is_ok(), Text::new(title.clone()).is_ok());
    }

    /// Verifies: REQ-DOCUMENT-4. Technique: metamorphic. Oracle: relation.
    #[test]
    fn the_design_digest_follows_any_new_title(document in documents(), title in texts()) {
        let mut changed = document.clone();
        changed.design.control.title = title;
        if changed.design.control.title != document.design.control.title {
            proptest::prop_assert_ne!(changed.design_digest(), document.design_digest());
        }
    }

    /// Verifies: REQ-DOCUMENT-2, REQ-DOCUMENT-3. Technique: property. Oracle: reference.
    #[test]
    fn a_model_with_a_member_taken_away_is_refused(document in documents(), at in any::<prop::sample::Index>()) {
        let canonical = document.canonical();
        let mut value: serde_json::Value = serde_json::from_str(&canonical).expect("JSON");
        let mut objects = Vec::new();
        collect_objects(&value, &mut objects);
        let pointer = objects[at.index(objects.len())].clone();
        if let Some(serde_json::Value::Object(members)) = value.pointer_mut(&pointer) {
            let first = members.keys().next().cloned().expect("a member");
            members.remove(&first);
        }
        let mut bytes = Vec::new();
        written_canonically(&value, &mut bytes);
        proptest::prop_assert!(atomos_doc_model::read(&bytes).is_err());
        let violations = checker().violations(&value).expect("within the budget");
        proptest::prop_assert!(!violations.is_empty());
    }
}

/// The JSON Pointer of every object with a member in `value`.
fn collect_objects(value: &serde_json::Value, objects: &mut Vec<String>) {
    fn walk(value: &serde_json::Value, at: &str, objects: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(members) => {
                if !members.is_empty() {
                    objects.push(at.to_owned());
                }
                for (name, member) in members {
                    walk(
                        member,
                        &format!("{at}/{}", name.replace('~', "~0").replace('/', "~1")),
                        objects,
                    );
                }
            }
            serde_json::Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    walk(item, &format!("{at}/{index}"), objects);
                }
            }
            _ => {}
        }
    }
    walk(value, "", objects);
}

/// `value`'s canonical JSON, through this crate's writer.
fn written_canonically(value: &serde_json::Value, bytes: &mut Vec<u8>) {
    fn converted(value: &serde_json::Value) -> atomos_doc_model::json::Value {
        use atomos_doc_model::json::Value;
        match value {
            serde_json::Value::Null => Value::Null,
            serde_json::Value::Bool(truth) => Value::Boolean(*truth),
            serde_json::Value::Number(number) => Value::Integer(
                number
                    .as_i64()
                    .and_then(|integer| Integer::new(integer).ok())
                    .expect("an exact integer"),
            ),
            serde_json::Value::String(text) => Value::Text(text.clone()),
            serde_json::Value::Array(items) => Value::Array(items.iter().map(converted).collect()),
            serde_json::Value::Object(members) => Value::Object(
                members
                    .iter()
                    .map(|(name, member)| (name.clone(), converted(member)))
                    .collect(),
            ),
        }
    }
    bytes.extend(atomos_doc_model::json::write(&converted(value)).into_bytes());
}

/// The manual's reference page of the model: what it is, and its schema
/// as generated, indented for a reader.
fn page() -> String {
    let schema: serde_json::Value =
        serde_json::from_str(&atomos_doc_model::schema()).expect("the schema is JSON");
    let indented = serde_json::to_string_pretty(&schema).expect("written");
    format!(
        "---\ntype: reference\narea: projects\n---\n\n# The release document's model\n\n\
         Every release of a project carries its document, and the document's one source is its \
         model: `atomos.doc/1`, the file `model.json`, which `atomos doc show` writes. Every form \
         of the document is rendered from it alone. This page is generated from the model's \
         types: change the types, not the page.\n\n\
         ## What the model is\n\n\
         - **Canonical JSON** by RFC 8785: no white space, the members of each object sorted, \
         every string escaped one way. The same model is the same bytes on every machine.\n\
         - **Integers and strings only.** A percentage is written in basis points, a size in \
         bytes and a time as RFC 3339 text in UTC, so the canonical form needs no number with a \
         fraction. Every integer lies within 2^53 - 1 either way, the range every JSON reader \
         holds exactly.\n\
         - **No empty field.** A text holds a character that is not white space, a list one item \
         at least. A list that may be empty is either `of` its items or `none` with the reason. \
         A part of the document is `present` with its content, or `not_applicable` with the \
         reason it does not apply.\n\
         - **Only what is built.** A part whose source atomos does not build yet is not in the \
         model, and nothing in the model names it.\n\
         - **No person's name.** The model holds roles, machine names and duties. A claim that \
         names an account names it as `account-<n>`, its place among the machine's accounts.\n\
         - **The design digest.** The SHA-512 of the canonical JSON of the member `design` is \
         what the plan the approvers sign names it by.\n\n\
         ## The schema\n\n\
         JSON Schema 2020-12, its identifier `{id}`. Here it is indented; its canonical form is \
         what `atomos_doc_model::schema` returns.\n\n\
         ```text\n{indented}\n```\n",
        id = atomos_doc_model::SCHEMA,
    )
}

/// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: approved.
#[test]
fn the_manual_s_reference_page_shows_the_schema_generated_from_the_types() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../manual/src/reference/release-document.md");
    let generated = page();
    if atomos_testkit::golden::Mode::asked().blesses() {
        std::fs::write(&path, &generated).expect("the manual's page written");
        return;
    }
    let said = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        said == generated,
        "{} is not the page the model's types make: ATOMOS_BLESS=1 writes it again",
        path.display()
    );
}

/// Verifies: REQ-DOCUMENT-10. Technique: partition. Oracle: specification.
/// A part twice, and two out of the table of contents' order, are refused
/// by the type and by the reader; the order kept is taken.
#[test]
fn parts_are_each_once_in_the_table_of_contents_order() {
    let reason = || Text::new("none").expect("a text");
    let contacts = || Part::EmergencyContacts(Applicability::NotApplicable(reason()));
    let evidence = || Part::TestEvidence(Applicability::NotApplicable(reason()));
    let parts = |parts| Parts::new(List::new(parts).expect("one at least"));
    assert_eq!(
        parts(vec![contacts(), contacts()]),
        Err(Disordered("emergency_contacts"))
    );
    assert_eq!(
        parts(vec![contacts(), evidence()]),
        Err(Disordered("test_evidence"))
    );
    assert!(parts(vec![evidence(), contacts()]).is_ok());
    let control = r#""control":{"language":"en","organisation":"o","project":"p","title":"t"}"#;
    let twice = format!(
        r#"{{"design":{{{control},"parts":[{{"test_evidence":{{"not_applicable":"none"}}}},{{"test_evidence":{{"not_applicable":"none"}}}}]}},"schema":"urn:atomos:schema:doc:1"}}"#
    );
    assert!(matches!(
        atomos_doc_model::read(twice.as_bytes()),
        Err(atomos_doc_model::Error::Malformed(_))
    ));
}

/// `value` as a text of the model.
fn said(value: &str) -> Text {
    Text::new(value).expect("a text")
}

/// A list of `item` alone.
fn one<T>(item: T) -> List<T> {
    List::new(vec![item]).expect("one")
}

/// `value` as an integer of the model.
fn number(value: i64) -> Integer {
    Integer::new(value).expect("exact")
}

/// A risk analysis of two machines, one with a finding of each answer and
/// one with none.
fn every_risk() -> RiskAnalysis {
    let finding = |severity, answer| Finding {
        id: said("an-identifier"),
        title: said("A finding"),
        severity,
        answer,
    };
    let findings = vec![
        finding(
            Applicability::Present(Severity::High),
            Answer::Acknowledged(said("acknowledged")),
        ),
        finding(
            Applicability::NotApplicable(said("no impact")),
            Answer::Unacknowledged(said("held")),
        ),
    ];
    let risk = |machine, findings| MachineRisk {
        machine: said(machine),
        level: Severity::Low,
        factors: one(Factor {
            about: said("exposure"),
            weight: number(1),
            why: said("on the internet"),
        }),
        findings,
    };
    let risks = vec![
        risk("gw01", Listing::Of(List::new(findings).expect("two"))),
        risk("ws01", Listing::None(said("no finding"))),
    ];
    RiskAnalysis {
        scale: Scale {
            people: number(4),
            machines: number(2),
            tier: Tier::Micro,
        },
        machines: List::new(risks).expect("two"),
    }
}

/// A document with each part present, and each variant of each choice in
/// it: what no property test is needed to reach.
fn every_variant() -> Document {
    let context = SystemContext {
        sites: one(Site {
            name: said("office"),
            timezone: said("UTC"),
            people: number(4),
        }),
        machines: one(Machine {
            name: said("gw01"),
            site: said("office"),
            instances: Instances::One,
        }),
    };
    let inventory = SoftwareInventory {
        bills: one(Bill {
            machine: said("gw01"),
            format: said("CycloneDX 1.6"),
            components: number(3),
            sha512: said("00"),
        }),
    };
    let claim = |breaker| Claim {
        id: said("time:steered"),
        level: number(1),
        breaker,
    };
    let claims = vec![
        claim(Breaker::OfItsKind(said("of its kind"))),
        claim(Breaker::Commands(said("its commands"))),
        claim(Breaker::Unbreakable(said("why not"))),
    ];
    let evidence = TestEvidence {
        machines: one(MachineClaims {
            machine: said("gw01"),
            claims: List::new(claims).expect("three"),
        }),
    };
    let reach = vec![
        Reach::Phone(said("+49 30 1234567")),
        Reach::Mail(said("desk@example.org")),
    ];
    let contacts = EmergencyContacts {
        contacts: one(Contact {
            duty: said("IT service desk"),
            reach: List::new(reach).expect("two"),
        }),
    };
    let parts = vec![
        Part::SystemContext(Applicability::Present(context)),
        Part::RiskAnalysis(Applicability::Present(every_risk())),
        Part::SoftwareInventory(Applicability::Present(inventory)),
        Part::TestEvidence(Applicability::Present(evidence)),
        Part::EmergencyContacts(Applicability::Present(contacts)),
    ];
    Document {
        design: Design {
            control: Control {
                organisation: said("Example office"),
                title: said("The office's machines"),
                project: said("office"),
                language: said("en"),
            },
            parts: Parts::new(List::new(parts).expect("five")).expect("in order"),
        },
    }
}

/// `value` with `edit` made to the first member named `name`, depth
/// first; whether there was one.
fn edited(value: &mut Value, name: &str, edit: &dyn Fn(&mut String, &mut Value)) -> bool {
    match value {
        Value::Object(members) => members.iter_mut().any(|(member, inner)| {
            if member == name {
                edit(member, inner);
                true
            } else {
                edited(inner, name, edit)
            }
        }),
        Value::Array(items) => items.iter_mut().any(|item| edited(item, name, edit)),
        _ => false,
    }
}

/// Verifies: REQ-DOCUMENT-1, REQ-DOCUMENT-2. Technique: partition. Oracle: specification.
/// A model with every variant is read back as it was, and one with a
/// variant or a part of a name the model does not have is refused.
#[test]
fn every_variant_is_read_back_and_one_the_model_does_not_have_is_refused() {
    let document = every_variant();
    assert_eq!(document.design.parts.items().len(), 5);
    let canonical = document.canonical();
    let value = atomos_doc_model::json::read(canonical.as_bytes()).expect("canonical");
    // The design digest is the SHA-512 of the design member's canonical
    // JSON (Q-358).
    let Value::Object(members) = &value else {
        panic!("an object");
    };
    let design = members
        .iter()
        .find_map(|(name, member)| (name == "design").then_some(member))
        .expect("the design");
    assert_eq!(
        document.design_digest(),
        atomos_cryptography::digest::sha512(atomos_doc_model::json::write(design).as_bytes())
    );
    assert_eq!(atomos_doc_model::read(canonical.as_bytes()), Ok(document));
    for (name, other) in [
        ("unacknowledged", "undecided"),
        ("unbreakable", "untested"),
        ("mail", "post"),
        ("emergency_contacts", "contacts"),
    ] {
        let mut changed = value.clone();
        let rename = |member: &mut String, _: &mut Value| *member = other.to_owned();
        assert!(edited(&mut changed, name, &rename), "{name}");
        let written = atomos_doc_model::json::write(&changed);
        assert!(
            matches!(
                atomos_doc_model::read(written.as_bytes()),
                Err(atomos_doc_model::Error::Malformed(_))
            ),
            "{name}"
        );
    }
}
