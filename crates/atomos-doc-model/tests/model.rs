// SPDX-License-Identifier: Apache-2.0

//! The model held to what decision 0314 §4 and Q-358 say it is: every
//! model of every shape is an instance of the schema generated from its
//! types, judged by atomos's JSON Schema checker, which shares no code
//! with this crate above the JSON both read through -- `atomos-json`,
//! whose own oracle is the unchanged `serde_json` 1.0.157, `JSONTestSuite` and
//! RFC 8785's published outputs (`crates/atomos-json/tests/differential.rs`,
//! `json_test_suite.rs`, `canonical.rs`), so that a fault of the reader
//! the judge and the judged share is found there; it is read back from its
//! canonical JSON as it was; and its design digest follows the design part
//! and nothing else.

use atomos_doc_model::{
    Acknowledgement, Answer, Applicability, Bill, Breaker, Capability, Carried, Carrier, CellKind,
    Claim, ComplianceMappings, Contact, Control, Count, Design, Disordered, Document,
    EmergencyContacts, Factor, Finding, Flow, FlowClass, Foundational, FrameworkMapping, Gap,
    Instances, Language, Level, List, Listing, Machine, MachineClaims, MachineProtection,
    MachineRisk, MappingRow, Part, PartlyCarried, Parts, Presence, PrivacyMeasure, ProtectionCell,
    ProtectionLayer, ProtectionMatrix, Reach, Reading, RiskAnalysis, Scale, SecurityLevel,
    Severity, Sha512, Shortfall, Site, SoftwareInventory, Standing, SystemContext,
    TargetSecurityLevel, TestEvidence, Text, Tier, Zone,
};
use atomos_json::Value;
use atomos_json::canonical::{self, EXACT, Integer};
use proptest::prelude::{Strategy, any, prop, prop_oneof, proptest};

/// A text: one character at least that is not white space, among others
/// of any kind.
fn texts() -> impl Strategy<Value = Text> {
    let around = "[\\PC\u{85}\u{feff}\u{2028}\t\n]{0,6}";
    (around, "[a-zA-Z0-9\u{e9}\u{1f600}]", around).prop_map(|(before, word, after)| {
        Text::new(format!("{before}{word}{after}")).expect("a text")
    })
}

/// A count: 0 to the exact range's end.
fn counts() -> impl Strategy<Value = Count> {
    (0..=EXACT)
        .prop_map(|count| Count::new(Integer::new(count).expect("in range")).expect("0 or more"))
}

/// A language tag of each form the model takes.
fn languages() -> impl Strategy<Value = Language> {
    "[a-z]{2,3}(-[A-Z][a-z]{3})?(-([A-Z]{2}|[0-9]{3}))?"
        .prop_map(|tag| Language::new(tag).expect("a language tag"))
}

/// A SHA-512 digest.
fn digests() -> impl Strategy<Value = Sha512> {
    "[0-9a-f]{128}".prop_map(|digest| Sha512::new(digest).expect("a digest"))
}

/// An acknowledgement: signed or not, with a last day or not.
fn acknowledgements() -> impl Strategy<Value = Acknowledgement> {
    let signers = prop_oneof![
        lists(texts()).prop_map(Listing::Of),
        texts().prop_map(Listing::None),
    ];
    (signers, applicable(texts()), texts()).prop_map(|(signers, until, reason)| Acknowledgement {
        signers,
        until,
        reason,
    })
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
    let sites = (texts(), texts(), counts()).prop_map(|(name, timezone, people)| Site {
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

/// The protection matrix: machines with flows or none, each cell of any
/// kind.
fn protections() -> impl Strategy<Value = ProtectionMatrix> {
    let kinds = prop_oneof![
        (texts(), texts())
            .prop_map(|(mechanism, claim)| CellKind::Present(Presence { mechanism, claim })),
        texts().prop_map(CellKind::AbsentByDesign),
        texts().prop_map(CellKind::OtherMachine),
        texts().prop_map(CellKind::AtRunTime),
        texts().prop_map(CellKind::NotBuilt),
        (texts(), applicable(texts()))
            .prop_map(|(finding, subject)| CellKind::Gap(Gap { finding, subject })),
    ];
    let cells = (prop::sample::select(ProtectionLayer::ALL.to_vec()), kinds)
        .prop_map(|(layer, kind)| ProtectionCell { layer, kind });
    let flows = (
        prop::sample::select(FlowClass::ALL.to_vec()),
        texts(),
        texts(),
        lists(cells),
    )
        .prop_map(|(class, network, toward, cells)| Flow {
            class,
            network,
            toward,
            cells,
        });
    let flows = prop_oneof![
        lists(flows).prop_map(Listing::Of),
        texts().prop_map(Listing::None),
    ];
    let machines =
        (texts(), flows).prop_map(|(machine, flows)| MachineProtection { machine, flows });
    lists(machines).prop_map(|machines| ProtectionMatrix { machines })
}

/// The risk analysis.
fn analyses() -> impl Strategy<Value = RiskAnalysis> {
    let factors =
        (texts(), counts(), texts()).prop_map(|(about, weight, why)| Factor { about, weight, why });
    let answers = prop_oneof![
        acknowledgements().prop_map(Answer::Acknowledged),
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
    let scale = (counts(), counts(), prop::sample::select(Tier::ALL.to_vec())).prop_map(
        |(people, machines, tier)| Scale {
            people,
            machines,
            tier,
        },
    );
    (scale, lists(machines)).prop_map(|(scale, machines)| RiskAnalysis { scale, machines })
}

/// The software inventory.
fn inventories() -> impl Strategy<Value = SoftwareInventory> {
    let bills = (texts(), texts(), counts(), digests()).prop_map(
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
    let claims = (texts(), prop::sample::select(Level::ALL.to_vec()), breakers)
        .prop_map(|(id, level, breaker)| Claim { id, level, breaker });
    let machines =
        (texts(), lists(claims)).prop_map(|(machine, claims)| MachineClaims { machine, claims });
    lists(machines).prop_map(|machines| TestEvidence { machines })
}

/// A list of `items`, or a reason there is none.
fn listings<T: std::fmt::Debug + Clone>(
    items: impl Strategy<Value = T>,
) -> impl Strategy<Value = Listing<T>> {
    prop_oneof![
        lists(items).prop_map(Listing::Of),
        texts().prop_map(Listing::None),
    ]
}

/// A security level.
fn security_levels() -> impl Strategy<Value = SecurityLevel> {
    prop::sample::select(SecurityLevel::ALL.to_vec())
}

/// What atomos carries of a requirement, by any carriers.
fn carried() -> impl Strategy<Value = Carried> {
    let carriers = prop_oneof![
        texts().prop_map(Carrier::Decision),
        texts().prop_map(Carrier::Rule),
        texts().prop_map(Carrier::Code),
        texts().prop_map(Carrier::Test),
        texts().prop_map(Carrier::Claim),
    ];
    (texts(), listings(carriers)).prop_map(|(how, by)| Carried { how, by })
}

/// A level for each foundational requirement.
fn capabilities() -> impl Strategy<Value = Capability> {
    prop::array::uniform7(security_levels()).prop_map(|levels| Capability {
        identification_and_authentication_control: levels[0],
        use_control: levels[1],
        system_integrity: levels[2],
        data_confidentiality: levels[3],
        restricted_data_flow: levels[4],
        timely_response_to_events: levels[5],
        resource_availability: levels[6],
    })
}

/// A foundational requirement short of a target, and what holds it there.
fn shortfalls() -> impl Strategy<Value = Shortfall> {
    (
        prop::sample::select(Foundational::ALL.to_vec()),
        security_levels(),
        lists(texts()),
    )
        .prop_map(|(requirement, level, held_by)| Shortfall {
            requirement,
            level,
            held_by,
        })
}

/// The compliance mappings.
fn mappings() -> impl Strategy<Value = ComplianceMappings> {
    let standings = prop_oneof![
        carried().prop_map(Standing::Implemented),
        (carried(), texts(), listings(texts())).prop_map(|(carried, gap, closed_by)| {
            Standing::Partial(PartlyCarried {
                carried,
                gap,
                closed_by,
            })
        }),
        applicable(carried()).prop_map(Standing::Organisational),
        texts().prop_map(Standing::NotApplicable),
    ];
    let rows = (texts(), applicable(texts()), listings(texts()), standings).prop_map(
        |(id, title, transposed_by, standing)| MappingRow {
            id,
            title,
            transposed_by,
            standing,
        },
    );
    let frameworks = (
        texts(),
        prop::sample::select(Reading::ALL.to_vec()),
        lists(rows),
    )
        .prop_map(|(framework, reading, rows)| FrameworkMapping {
            framework,
            reading,
            rows,
        });
    let zones = (
        texts(),
        capabilities(),
        applicable(prop::sample::select(TargetSecurityLevel::ALL.to_vec())),
        listings(shortfalls()),
    )
        .prop_map(|(network, capability, target, short_of)| Zone {
            network,
            capability,
            target,
            short_of,
        });
    let privacy =
        (texts(), texts(), lists(texts())).prop_map(|(point, title, controls)| PrivacyMeasure {
            point,
            title,
            controls,
        });
    (lists(frameworks), listings(zones), lists(privacy)).prop_map(|(frameworks, zones, privacy)| {
        ComplianceMappings {
            frameworks,
            zones,
            privacy,
        }
    })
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
        proptest::option::of(applicable(protections()).prop_map(Part::ProtectionMatrix)),
        proptest::option::of(applicable(analyses()).prop_map(Part::RiskAnalysis)),
        proptest::option::of(applicable(mappings()).prop_map(Part::ComplianceMappings)),
        proptest::option::of(applicable(inventories()).prop_map(Part::SoftwareInventory)),
        proptest::option::of(applicable(evidence()).prop_map(Part::TestEvidence)),
        proptest::option::of(applicable(contacts()).prop_map(Part::EmergencyContacts)),
    )
        .prop_filter_map(
            "one part at least",
            |(context, protection, analysis, mappings, inventory, evidence, contacts)| {
                let present = [
                    context, protection, analysis, mappings, inventory, evidence, contacts,
                ]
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
    let control = (texts(), texts(), texts(), languages()).prop_map(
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
    atomos_cyclonedx::read(&atomos_doc_model::schema().expect("the schema"), &[]).unwrap_or_else(
        |refused| {
            panic!(
                "the generated schema is read: {}",
                atomos_error::said(&refused)
            )
        },
    )
}

/// Every `type` the schema names, wherever it is.
fn types(value: &atomos_json::Value, found: &mut Vec<String>) {
    match value {
        atomos_json::Value::Object(members) => {
            for (name, member) in members {
                if name == "type" {
                    found.push(member.as_str().unwrap_or("not one name").to_owned());
                }
                types(member, found);
            }
        }
        atomos_json::Value::Array(items) => {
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
    let schema: atomos_json::Value =
        atomos_json::from_str(&atomos_doc_model::schema().expect("the schema")).expect("JSON");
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
    let schema = atomos_doc_model::schema().expect("the schema");
    let read: Value = canonical::from_slice(schema.as_bytes()).expect("canonical");
    assert_eq!(canonical::to_string(&read).ok(), Some(schema));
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
    let value: atomos_json::Value = atomos_json::from_slice(empty).expect("JSON");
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
        let model: atomos_json::Value = atomos_json::from_str(&document.canonical().expect("canonical")).expect("JSON");
        let violations = checker().violations(&model).expect("within the budget");
        proptest::prop_assert!(violations.is_empty(), "{:?}", violations);
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: property. Oracle: relation.
    #[test]
    fn every_model_is_read_back_from_its_canonical_json_as_it_was(document in documents()) {
        let canonical = document.canonical().expect("canonical");
        let read = atomos_doc_model::read(canonical.as_bytes()).expect("its own canonical JSON is read");
        proptest::prop_assert_eq!(&read, &document);
        proptest::prop_assert_eq!(read.canonical().expect("canonical"), canonical);
    }

    /// Verifies: REQ-DOCUMENT-4. Technique: property, metamorphic. Oracle: relation.
    /// Its other half, a digest that does not change with an observed
    /// input (REQ-DOCUMENT-24), waits for the observed part (docobserved,
    /// M14.3): the model holds no input outside the design yet.
    #[test]
    fn the_design_digest_changes_with_the_design_part(document in documents(), other in documents()) {
        // The same design gives the same digest, a model read back too.
        let again = atomos_doc_model::read(document.canonical().expect("canonical").as_bytes()).expect("read");
        proptest::prop_assert_eq!(again.design_digest().expect("a digest"), document.design_digest().expect("a digest"));
        // A design that differs gives another digest.
        if other.design != document.design {
            proptest::prop_assert_ne!(other.design_digest().expect("a digest"), document.design_digest().expect("a digest"));
        }
    }

    /// Verifies: REQ-DOCUMENT-2, REQ-DOCUMENT-3. Technique: property, differential. Oracle: reference.
    /// A title of white space alone, of every kind ECMA-262 and Unicode
    /// part on, is refused by the reader exactly where the schema's
    /// checker refuses it.
    #[test]
    fn the_reader_and_the_schema_refuse_the_same_blank_texts(title in "[ \t\n\r\u{b}\u{c}\u{85}\u{a0}\u{1680}\u{2007}\u{200b}\u{2028}\u{3000}\u{feff}a]{0,4}") {
        let value = atomos_json::json!({
            "design": {
                "control": {"language": "en", "organisation": "o", "project": "p", "title": title},
                "parts": [{"emergency_contacts": {"not_applicable": "none"}}],
            },
            "schema": atomos_doc_model::SCHEMA,
        });
        let written = canonical::to_string(&value).expect("canonical");
        let read = atomos_doc_model::read(written.as_bytes());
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
            proptest::prop_assert_ne!(changed.design_digest().expect("a digest"), document.design_digest().expect("a digest"));
        }
    }

    /// Verifies: REQ-DOCUMENT-2, REQ-DOCUMENT-3. Technique: property. Oracle: reference.
    #[test]
    fn a_model_with_a_member_taken_away_is_refused(document in documents(), at in any::<prop::sample::Index>()) {
        let canonical = document.canonical().expect("canonical");
        let mut value: atomos_json::Value = atomos_json::from_str(&canonical).expect("JSON");
        let mut objects = Vec::new();
        collect_objects(&value, &mut objects);
        let pointer = objects[at.index(objects.len())].clone();
        if let Some(atomos_json::Value::Object(members)) = value.pointer_mut(&pointer) {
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
fn collect_objects(value: &atomos_json::Value, objects: &mut Vec<String>) {
    fn walk(value: &atomos_json::Value, at: &str, objects: &mut Vec<String>) {
        match value {
            atomos_json::Value::Object(members) => {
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
            atomos_json::Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    walk(item, &format!("{at}/{index}"), objects);
                }
            }
            _ => {}
        }
    }
    walk(value, "", objects);
}

/// `value`'s canonical JSON.
fn written_canonically(value: &atomos_json::Value, bytes: &mut Vec<u8>) {
    bytes.extend(canonical::to_vec(value).expect("canonical"));
}

/// The manual's reference page of the model: what it is, and its schema
/// as generated, indented for a reader.
fn page() -> String {
    let schema: atomos_json::Value =
        atomos_json::from_str(&atomos_doc_model::schema().expect("the schema"))
            .expect("the schema is JSON");
    let indented = atomos_json::to_string_pretty(&schema).expect("written");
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
         - **Only the values a field's kind admits.** A count is 0 or more, a claim's level 1 to \
         4, a zone's security level 0 to 4, a language a tag of BCP 47 and a digest 128 \
         hexadecimal digits in small letters.\n\
         - **Pseudonymous.** The model names no administrator, account or acknowledgement's \
         reason. An administrator is `Admin #n`, and a claim that names an account names it as \
         `account-<n>`, its place among the machine's accounts. An acknowledgement says who \
         signed it and until when; its reason stands in an export's names annex. What the model \
         takes as written is what the project writes for it: an emergency contact's telephone \
         number and mail address, which `atomos validate` warns of where a mailbox reads like a \
         person's name; the names of machines, WireGuard peers, networks and links, which an \
         operator chooses; and what a flow of the protection matrix goes toward, its addresses \
         and ports. A name of these that an account has too stays as written: only a claim of a \
         kind that names an account gives it by its place.\n\
         - **The protection matrix.** Each machine's flows, per network and flow class, and \
         what each layer is for each, as `atomos protection show` says them of the machine \
         bound as its image is: present by a claim, absent by design, another machine's, \
         known at run time, not built yet or a gap. A layer not built yet is said to be so, \
         with the roadmap row that builds it, and never as present. A cell present by a claim \
         names the claim as the test evidence lists it, so that a reader goes from the cell to \
         the claim and how it is broken. A machine no flow passes says so.\n\
         - **The design digest.** The SHA-512 of the canonical JSON of the member `design`. It \
         is how the plan the approvers sign names the design, once that plan is built \
         (M9.16).\n\n\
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
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../manual/src/reference/release-document.md"),
        page(),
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
            Answer::Acknowledged(Acknowledgement {
                signers: Listing::Of(one(said("Admin #1"))),
                until: Applicability::Present(said("2027-01-31")),
                reason: said("in the names annex"),
            }),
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
            weight: Count::from(1_u32),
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
            people: Count::from(4_u32),
            machines: Count::from(2_u32),
            tier: Tier::Micro,
        },
        machines: List::new(risks).expect("two"),
    }
}

/// A protection matrix of two machines, one with a flow whose cells are
/// each kind there is, one no flow passes.
fn every_protection() -> ProtectionMatrix {
    let cell = |layer, kind| ProtectionCell { layer, kind };
    let cells = vec![
        cell(
            ProtectionLayer::Admission,
            CellKind::NotBuilt(said("M5.72")),
        ),
        cell(
            ProtectionLayer::Isolation,
            CellKind::AtRunTime(said("M5.74")),
        ),
        cell(
            ProtectionLayer::Firewall,
            CellKind::Present(Presence {
                mechanism: said("the drop between its clients"),
                claim: said("networks:peers_counted/lan"),
            }),
        ),
        cell(
            ProtectionLayer::ThreatLists,
            CellKind::Gap(Gap {
                finding: said("threat-feed-left-out"),
                subject: Applicability::NotApplicable(said("raised for the machine")),
            }),
        ),
        cell(
            ProtectionLayer::IngressProgram,
            CellKind::Gap(Gap {
                finding: said("clients-not-isolated"),
                subject: Applicability::Present(said("lan")),
            }),
        ),
        cell(
            ProtectionLayer::RateLimits,
            CellKind::AbsentByDesign(said("nothing is reflected")),
        ),
        cell(
            ProtectionLayer::DestinationHost,
            CellKind::OtherMachine(said("the destination machine")),
        ),
    ];
    let flow = Flow {
        class: FlowClass::ClientToClient,
        network: said("lan"),
        toward: said("its other clients"),
        cells: List::new(cells).expect("seven"),
    };
    let machines = vec![
        MachineProtection {
            machine: said("gw01"),
            flows: Listing::Of(one(flow)),
        },
        MachineProtection {
            machine: said("ws01"),
            flows: Listing::None(said("no flow passes a network of this machine's")),
        },
    ];
    ProtectionMatrix {
        machines: List::new(machines).expect("two"),
    }
}

/// Two zones: one short of its target for every foundational requirement,
/// each at a level of its own, and one with no target.
fn every_zone() -> Vec<Zone> {
    let short = [
        SecurityLevel::Zero,
        SecurityLevel::One,
        SecurityLevel::Two,
        SecurityLevel::Three,
        SecurityLevel::One,
        SecurityLevel::Two,
        SecurityLevel::Three,
    ];
    let capability = |levels: [SecurityLevel; 7]| Capability {
        identification_and_authentication_control: levels[0],
        use_control: levels[1],
        system_integrity: levels[2],
        data_confidentiality: levels[3],
        restricted_data_flow: levels[4],
        timely_response_to_events: levels[5],
        resource_availability: levels[6],
    };
    let shortfalls = Foundational::ALL
        .into_iter()
        .zip(short)
        .map(|(requirement, level)| Shortfall {
            requirement,
            level,
            held_by: one(said("SR 5.1")),
        })
        .collect();
    vec![
        Zone {
            network: said("lan"),
            capability: capability(short),
            target: Applicability::Present(TargetSecurityLevel::Four),
            short_of: Listing::Of(List::new(shortfalls).expect("seven")),
        },
        Zone {
            network: said("guest"),
            capability: capability([SecurityLevel::Four; 7]),
            target: Applicability::NotApplicable(said("not set")),
            short_of: Listing::None(said("no target")),
        },
    ]
}

/// Compliance mappings with each variant of each choice in them: every
/// standing, every carrier, a zone with a target it falls short of and one
/// without.
fn every_mapping() -> ComplianceMappings {
    let carried = |by| Carried {
        how: said("By the firewall."),
        by,
    };
    let carriers = vec![
        Carrier::Decision(said("0309")),
        Carrier::Rule(said("REQ-FIREWALL-3")),
        Carrier::Code(said("atomos-ruleset")),
        Carrier::Test(said(
            "atomos-ruleset/test/proof/the_router_as_written_is_proved",
        )),
        Carrier::Claim(said("firewall:port/")),
    ];
    let row = |id, title, standing| MappingRow {
        id: said(id),
        title,
        transposed_by: Listing::None(said("no national law")),
        standing,
    };
    let rows = vec![
        row(
            "8.20",
            Applicability::Present(said("Networks security")),
            Standing::Implemented(carried(Listing::Of(List::new(carriers).expect("five")))),
        ),
        row(
            "SR 5.1",
            Applicability::Present(said("Network segmentation")),
            Standing::Partial(PartlyCarried {
                carried: carried(Listing::None(said("named by nothing"))),
                gap: said("Not physically apart."),
                closed_by: Listing::Of(one(said("M4.288"))),
            }),
        ),
        row(
            "ZCR 4",
            Applicability::Present(said("Risk comparison")),
            Standing::Organisational(Applicability::NotApplicable(said("supplies nothing"))),
        ),
        row(
            "KONF.2.1",
            Applicability::NotApplicable(said("licensed text")),
            Standing::NotApplicable(said("Not what atomos is.")),
        ),
    ];
    let zones = every_zone();
    ComplianceMappings {
        frameworks: List::new(vec![
            FrameworkMapping {
                framework: said("ISO/IEC 27001:2022 Annex A"),
                reading: Reading::TitleOnly,
                rows: List::new(rows).expect("four"),
            },
            FrameworkMapping {
                framework: said("NIS2"),
                reading: Reading::Text,
                rows: one(MappingRow {
                    transposed_by: Listing::Of(one(said("§ 30 (2) no. 1 BSIG"))),
                    ..row(
                        "21(2)(a)",
                        Applicability::Present(said("Policies")),
                        Standing::Organisational(Applicability::Present(carried(Listing::None(
                            said("none"),
                        )))),
                    )
                }),
            },
        ])
        .expect("two"),
        zones: Listing::Of(List::new(zones).expect("two")),
        privacy: one(PrivacyMeasure {
            point: said("32(1)(a)"),
            title: said("Pseudonymisation and encryption"),
            controls: List::new(vec![said("8.11"), said("8.24")]).expect("two"),
        }),
    }
}

/// A document with each part present, and each variant of each choice in
/// it: what no property test is needed to reach.
fn every_variant() -> Document {
    let context = SystemContext {
        sites: one(Site {
            name: said("office"),
            timezone: said("UTC"),
            people: Count::from(4_u32),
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
            components: Count::from(3_u32),
            sha512: Sha512::new("0f".repeat(64)).expect("a digest"),
        }),
    };
    let claim = |breaker| Claim {
        id: said("time:steered"),
        level: Level::One,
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
        Part::ProtectionMatrix(Applicability::Present(every_protection())),
        Part::RiskAnalysis(Applicability::Present(every_risk())),
        Part::ComplianceMappings(Applicability::Present(every_mapping())),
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
                language: Language::new("en").expect("a language"),
            },
            parts: Parts::new(List::new(parts).expect("seven")).expect("in order"),
        },
    }
}

/// `value` with its first member named `name`, depth first, renamed
/// `other`; whether there was one.
fn renamed(value: &mut Value, name: &str, other: &str) -> bool {
    match value {
        Value::Object(members) => {
            if let Some(member) = members.remove(name) {
                members.insert(other.to_owned(), member);
                return true;
            }
            members
                .values_mut()
                .any(|inner| renamed(inner, name, other))
        }
        Value::Array(items) => items.iter_mut().any(|item| renamed(item, name, other)),
        _ => false,
    }
}

/// Verifies: REQ-DOCUMENT-1, REQ-DOCUMENT-2. Technique: partition. Oracle: specification.
/// A model with every variant is read back as it was, and one with a
/// variant or a part of a name the model does not have is refused.
#[test]
fn every_variant_is_read_back_and_one_the_model_does_not_have_is_refused() {
    let document = every_variant();
    assert_eq!(document.design.parts.items().len(), 7);
    let written = document.canonical().expect("canonical");
    let value: Value = canonical::from_slice(written.as_bytes()).expect("canonical");
    // The design digest is the SHA-512 of the design member's canonical
    // JSON (Q-358).
    assert_eq!(
        document.design_digest().expect("a digest"),
        atomos_cryptography::digest::content_sha512(
            &canonical::to_vec(&value["design"]).expect("canonical")
        )
    );
    assert_eq!(
        atomos_doc_model::read(written.as_bytes()).expect("the model"),
        document
    );
    // Each name renamed where it is first met, or within the part named:
    // a carrier's `claim` in the compliance mappings, which the protection
    // matrix before them holds as a field's name.
    for (within, name, other) in [
        ("", "unacknowledged", "undecided"),
        ("", "unbreakable", "untested"),
        ("", "mail", "post"),
        ("", "not_built", "unbuilt"),
        ("", "protection_matrix", "protection"),
        ("", "emergency_contacts", "contacts"),
        ("", "organisational", "operator_s"),
        ("/design/parts/3", "claim", "assertion"),
    ] {
        let mut changed = value.clone();
        let place = if within.is_empty() {
            &mut changed
        } else {
            changed.pointer_mut(within).expect("the part")
        };
        assert!(renamed(place, name, other), "{name}");
        let written = canonical::to_string(&changed).expect("canonical");
        let refused = atomos_doc_model::read(written.as_bytes());
        assert!(
            matches!(
                &refused,
                Err(atomos_doc_model::Error::Malformed(
                    canonical::Error::Data(said)
                )) if said.to_string().starts_with("unknown variant, expected")
            ),
            "{name}: {refused:?}"
        );
    }
}

/// Verifies: REQ-DOCUMENT-1, REQ-DOCUMENT-2. Technique: partition. Oracle: specification.
/// Canonical JSON of a document in a form serde's readers take but the
/// model never writes -- a record as an array, a word as an object -- is
/// refused as no model, at the first character the model's own text
/// differs: its line and column, and its byte.
#[test]
fn a_document_in_a_form_the_model_never_writes_is_refused() {
    let control = r#""control":{"language":"en","organisation":"o","project":"p","title":"t"}"#;
    let tail = r#"]},"schema":"urn:atomos:schema:doc:1"}"#;
    let right = format!(
        r#"{{"design":{{{control},"parts":[{{"risk_analysis":{{"present":{{"machines":[{{"factors":[{{"about":"a","weight":1,"why":"w"}}],"findings":{{"none":"n"}},"level":"low","machine":"m"}}],"scale":{{"machines":1,"people":1,"tier":"micro"}}}}}}}}{tail}"#
    );
    assert!(atomos_doc_model::read(right.as_bytes()).is_ok(), "{right}");
    // The record `control` as an array of its members in their order.
    let array = right.replace(control, r#""control":["o","t","p","en"]"#);
    // The word `micro` as an object holding nothing.
    let object = right.replace(r#""tier":"micro""#, r#""tier":{"micro":null}"#);
    for (form, offset, column) in [(array, 21, 22), (object, 276, 277)] {
        let refused = atomos_doc_model::read(form.as_bytes());
        assert!(
            matches!(
                refused,
                Err(atomos_doc_model::Error::Malformed(
                    canonical::Error::OtherForm { at }
                )) if at.offset() == offset && (at.line(), at.column()) == (1, column)
            ),
            "{form}: {refused:?}"
        );
    }
}

/// Verifies: REQ-DOCUMENT-1, REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
/// Each word and each part is written with the word its type says and its
/// schema names, so that the serde names and the schema are one.
#[test]
fn each_word_is_written_as_its_type_and_its_schema_name_it() {
    let schema: Value =
        atomos_json::from_str(&atomos_doc_model::schema().expect("the schema")).expect("JSON");
    for instances in Instances::ALL {
        assert_eq!(written(&instances), format!("\"{}\"", instances.word()));
    }
    for tier in Tier::ALL {
        assert_eq!(written(&tier), format!("\"{}\"", tier.word()));
    }
    for severity in Severity::ALL {
        assert_eq!(written(&severity), format!("\"{}\"", severity.word()));
    }
    for reading in Reading::ALL {
        assert_eq!(written(&reading), format!("\"{}\"", reading.word()));
    }
    let reading = &schema["$defs"]["framework_mapping"]["properties"]["reading"]["enum"];
    assert_eq!(
        *reading,
        atomos_json::json!(Reading::ALL.map(Reading::word))
    );
    for level in SecurityLevel::ALL {
        assert_eq!(written(&level), level.number().to_string());
    }
    for foundational in Foundational::ALL {
        assert_eq!(
            written(&foundational),
            format!("\"{}\"", foundational.word())
        );
    }
    for target in TargetSecurityLevel::ALL {
        assert_eq!(written(&target), target.number().to_string());
    }
    // A zone's target is no level below 1, as its capability may be.
    let target = schema["$defs"]["zone"]["properties"]["target"].to_string();
    assert!(target.contains("\"minimum\":1"), "{target}");
    let capability = schema["$defs"]["capability"].to_string();
    assert!(capability.contains("\"minimum\":0"), "{capability}");
    let shortfall = &schema["$defs"]["shortfall"]["properties"]["requirement"]["enum"];
    assert_eq!(
        *shortfall,
        atomos_json::json!(Foundational::ALL.map(Foundational::word))
    );
    // A zone's capability is written with one field for each foundational
    // requirement, named by its word (a value's fields are read in the order
    // of their names).
    let capability: Value = atomos_json::from_str(&written(&Capability {
        identification_and_authentication_control: SecurityLevel::Zero,
        use_control: SecurityLevel::One,
        system_integrity: SecurityLevel::Two,
        data_confidentiality: SecurityLevel::Three,
        restricted_data_flow: SecurityLevel::Four,
        timely_response_to_events: SecurityLevel::Zero,
        resource_availability: SecurityLevel::One,
    }))
    .expect("JSON");
    let written_fields: Vec<&String> = capability.as_object().expect("a record").keys().collect();
    let schema_fields: Vec<&String> = schema["$defs"]["capability"]["properties"]
        .as_object()
        .expect("a record")
        .keys()
        .collect();
    let mut words: Vec<&str> = Foundational::ALL.map(Foundational::word).to_vec();
    words.sort_unstable();
    assert_eq!(written_fields, words);
    assert_eq!(schema_fields, words);
    assert_eq!(capability["data_confidentiality"], 3);
    let scale = &schema["$defs"]["scale"]["properties"]["tier"]["enum"];
    assert_eq!(*scale, atomos_json::json!(Tier::ALL.map(Tier::word)));
    let machine = &schema["$defs"]["machine"]["properties"]["instances"]["enum"];
    assert_eq!(
        *machine,
        atomos_json::json!(Instances::ALL.map(Instances::word))
    );
    for class in FlowClass::ALL {
        assert_eq!(written(&class), format!("\"{}\"", class.word()));
    }
    for layer in ProtectionLayer::ALL {
        assert_eq!(written(&layer), format!("\"{}\"", layer.word()));
    }
    let classes = &schema["$defs"]["flow"]["properties"]["class"]["enum"];
    assert_eq!(
        *classes,
        atomos_json::json!(FlowClass::ALL.map(FlowClass::word))
    );
    let layers = &schema["$defs"]["protection_cell"]["properties"]["layer"]["enum"];
    assert_eq!(
        *layers,
        atomos_json::json!(ProtectionLayer::ALL.map(ProtectionLayer::word))
    );
    let model: Value =
        atomos_json::from_str(&every_variant().canonical().expect("canonical")).expect("JSON");
    let parts: Vec<String> = model["design"]["parts"]
        .as_array()
        .expect("the parts")
        .iter()
        .flat_map(|part| part.as_object().expect("a choice").keys().cloned())
        .collect();
    assert_eq!(parts, Part::WORDS);
    let choices: Vec<Value> = schema["$defs"]["part"]["oneOf"]
        .as_array()
        .expect("the choice")
        .iter()
        .map(|variant| variant["required"][0].clone())
        .collect();
    assert_eq!(atomos_json::json!(choices), atomos_json::json!(Part::WORDS));
}

/// The canonical text of `value`.
fn written<T: serde::Serialize>(value: &T) -> String {
    canonical::to_string(value).expect("canonical")
}

/// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
/// The compiling twin of the crate's `compile_fail` example, which asks a
/// floating-point number for its schema: the same call, of a type the model
/// holds, compiles and describes it.
#[test]
fn a_type_of_the_model_is_asked_for_its_schema_as_the_refused_example_asks() {
    let schema =
        <Text as atomos_doc_model::Element>::schema(&mut atomos_doc_model::Definitions::default());
    assert_eq!(
        schema,
        atomos_json::json!({"type": "string", "pattern": "\\S"})
    );
}

/// Every keyword the schema `schema` uses, wherever it stands as a
/// schema: the names of `properties` and `$defs` are no keywords, their
/// values are schemas.
fn keywords(schema: &atomos_json::Value, found: &mut std::collections::BTreeSet<String>) {
    let atomos_json::Value::Object(members) = schema else {
        return;
    };
    for (keyword, value) in members {
        found.insert(keyword.clone());
        match (keyword.as_str(), value) {
            ("properties" | "$defs", atomos_json::Value::Object(schemas)) => {
                for schema in schemas.values() {
                    keywords(schema, found);
                }
            }
            ("oneOf", atomos_json::Value::Array(schemas)) => {
                for schema in schemas {
                    keywords(schema, found);
                }
            }
            ("items" | "additionalProperties", schema) => keywords(schema, found),
            _ => {}
        }
    }
}

/// A document wrong in one keyword: what the keyword is, the
/// specification's sentence it is wrong by, and the change to a model
/// that is right.
struct Wrong {
    /// The keyword.
    keyword: &'static str,
    /// JSON Schema 2020-12's own sentence (Core or Validation, by section)
    /// that makes the document wrong.
    by: &'static str,
    /// The definition whose schema holds the keyword itself, the part of
    /// the model it is checked at alone: a choice around it reports only
    /// that none of its variants holds. Empty for the schema's root.
    within: (&'static str, &'static str),
    /// What the violation names: the keyword, or where the keyword
    /// applies its schema, the place in the schema it reached.
    found: &'static str,
    /// The change.
    change: fn(&mut atomos_json::Value),
}

/// The member at `pointer` of `model`, which is there.
fn at<'a>(model: &'a mut atomos_json::Value, pointer: &str) -> &'a mut atomos_json::Value {
    model
        .pointer_mut(pointer)
        .unwrap_or_else(|| panic!("{pointer}"))
}

/// The object at `pointer` of `model`.
fn object_at<'a>(
    model: &'a mut atomos_json::Value,
    pointer: &str,
) -> &'a mut atomos_json::Map<String, atomos_json::Value> {
    at(model, pointer)
        .as_object_mut()
        .unwrap_or_else(|| panic!("{pointer}"))
}

/// One document per keyword, each wrong in it alone.
const WRONG: [Wrong; 13] = [
    Wrong {
        keyword: "$ref",
        within: ("", ""),
        found: "/$defs/document",
        by: "Core 8.2.3.1: \"$ref\" is an applicator; its results are the results of the \
             referenced schema",
        change: |model| *model = atomos_json::json!(7),
    },
    Wrong {
        keyword: "additionalProperties",
        within: ("control", "/design/control"),
        found: "additionalProperties",
        by: "Core 10.3.2.3: with false, a child instance whose name no \"properties\" names \
             fails",
        change: |model| {
            object_at(model, "/design/control").insert("extra".to_owned(), "x".into());
        },
    },
    Wrong {
        keyword: "const",
        within: ("document", ""),
        found: "const",
        by: "Validation 6.1.3: an instance is valid only if its value is equal to the value of \
             the keyword",
        change: |model| *at(model, "/schema") = "urn:atomos:schema:doc:2".into(),
    },
    Wrong {
        keyword: "enum",
        within: ("scale", "/design/parts/2/risk_analysis/present/scale"),
        found: "enum",
        by: "Validation 6.1.2: an instance is valid only if its value is equal to one of the \
             elements in the keyword's array",
        change: |model| {
            *at(model, "/design/parts/2/risk_analysis/present/scale/tier") = "huge".into();
        },
    },
    Wrong {
        keyword: "items",
        within: ("system_context", "/design/parts/0/system_context/present"),
        found: "/$defs/site",
        by: "Core 10.3.1.2: \"items\" applies its subschema to every element of the array",
        change: |model| *at(model, "/design/parts/0/system_context/present/sites/0") = 7.into(),
    },
    Wrong {
        keyword: "maximum",
        within: (
            "claim",
            "/design/parts/5/test_evidence/present/machines/0/claims/0",
        ),
        found: "maximum",
        by: "Validation 6.2.2: a number is valid only if it is less than or exactly equal to \
             \"maximum\"",
        change: |model| {
            *at(
                model,
                "/design/parts/5/test_evidence/present/machines/0/claims/0/level",
            ) = 5.into();
        },
    },
    Wrong {
        keyword: "minItems",
        within: ("system_context", "/design/parts/0/system_context/present"),
        found: "minItems",
        by: "Validation 6.4.2: an array is valid only if its size is greater than, or equal \
             to, the value of the keyword",
        change: |model| {
            *at(model, "/design/parts/0/system_context/present/sites") = atomos_json::json!([]);
        },
    },
    Wrong {
        keyword: "minimum",
        within: ("site", "/design/parts/0/system_context/present/sites/0"),
        found: "minimum",
        by: "Validation 6.2.4: a number is valid only if it is greater than or exactly equal \
             to \"minimum\"",
        change: |model| {
            *at(
                model,
                "/design/parts/0/system_context/present/sites/0/people",
            ) = (-1).into();
        },
    },
    Wrong {
        keyword: "oneOf",
        within: ("part", "/design/parts/4"),
        found: "oneOf",
        by: "Core 10.2.1.3: an instance is valid only if it is valid against exactly one of \
             the schemas",
        change: |model| *at(model, "/design/parts/4/software_inventory") = atomos_json::json!({}),
    },
    Wrong {
        keyword: "pattern",
        within: ("control", "/design/control"),
        found: "pattern",
        by: "Validation 6.3.3: a string is valid only if the regular expression matches it",
        change: |model| *at(model, "/design/control/language") = "de_DE.UTF-8".into(),
    },
    Wrong {
        keyword: "properties",
        within: ("control", "/design/control"),
        found: "/properties/project",
        by: "Core 10.3.2.1: each child instance a name of the keyword names is validated \
             against that name's schema",
        change: |model| *at(model, "/design/control/project") = 7.into(),
    },
    Wrong {
        keyword: "required",
        within: ("control", "/design/control"),
        found: "required",
        by: "Validation 6.5.3: an object is valid only if every name the keyword lists is a \
             name of its members",
        change: |model| {
            object_at(model, "/design/control").remove("title");
        },
    },
    Wrong {
        keyword: "type",
        within: ("control", "/design/control"),
        found: "type",
        by: "Validation 6.1.1: an instance is valid only if it is of a type the keyword lists",
        change: |model| *at(model, "/design/control/title") = 7.into(),
    },
];

/// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
/// A guard against a misreading the schema's generator and its checker
/// might share (the coordinator's ruling on review 1, item 1): for every
/// keyword the schema uses, a model wrong in that keyword alone is refused
/// by the checker -- where the keyword applies a schema, through it -- and
/// by the reader, each expectation written from the specification's own
/// sentence, not from either implementation.
#[test]
fn a_model_wrong_in_each_keyword_the_schema_uses_is_refused_by_it_alone() {
    let schema: atomos_json::Value =
        atomos_json::from_str(&atomos_doc_model::schema().expect("the schema")).expect("JSON");
    let mut used = std::collections::BTreeSet::new();
    keywords(&schema, &mut used);
    // What identifies and annotates, and holds the definitions `$ref`
    // reaches, asserts nothing of an instance.
    for annotation in ["$defs", "$id", "$schema", "title"] {
        used.remove(annotation);
    }
    let guarded: std::collections::BTreeSet<String> =
        WRONG.iter().map(|wrong| wrong.keyword.to_owned()).collect();
    assert_eq!(used, guarded, "a keyword of the schema with no wrong model");
    let right: atomos_json::Value =
        atomos_json::from_str(&every_variant().canonical().expect("canonical")).expect("JSON");
    assert_eq!(
        checker().violations(&right).expect("within the budget"),
        Vec::new()
    );
    for wrong in &WRONG {
        let mut model = right.clone();
        (wrong.change)(&mut model);
        assert!(
            !checker()
                .violations(&model)
                .expect("within the budget")
                .is_empty(),
            "{}: the model is taken ({})",
            wrong.keyword,
            wrong.by
        );
        let (definition, place) = wrong.within;
        let violations = within(definition)
            .violations(model.pointer(place).expect("the place"))
            .expect("within the budget");
        let [violation] = violations.as_slice() else {
            panic!(
                "{}: one violation, by {}: {violations:?}",
                wrong.keyword, wrong.by
            );
        };
        assert!(
            format!("{} {}", violation.keyword, violation.schema).contains(wrong.found),
            "{}: not refused by it ({}): {violation:?}",
            wrong.keyword,
            wrong.by
        );
        let bytes = atomos_json::to_vec(&model).expect("JSON");
        assert!(
            atomos_doc_model::read(&canonical_bytes(&bytes)).is_err(),
            "{}: the reader took it",
            wrong.keyword
        );
    }
}

/// The checker of the generated schema's definition `name`, or of its
/// root where `name` is empty.
fn within(name: &str) -> atomos_cyclonedx::Schema {
    if name.is_empty() {
        return checker();
    }
    let schema = atomos_json::json!({
        "$schema": atomos_doc_model::DIALECT,
        "$ref": format!("{}#/$defs/{name}", atomos_doc_model::SCHEMA),
    })
    .to_string();
    atomos_cyclonedx::read(&schema, &[&atomos_doc_model::schema().expect("the schema")])
        .unwrap_or_else(|refused| panic!("{name}: {}", atomos_error::said(&refused)))
}

/// `bytes` of JSON written canonically, so that the reader judges what
/// they say, not their form.
fn canonical_bytes(bytes: &[u8]) -> Vec<u8> {
    let value: atomos_json::Value = atomos_json::from_slice(bytes).expect("JSON");
    let mut written = Vec::new();
    written_canonically(&value, &mut written);
    written
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-DOCUMENT-22, REQ-DOCUMENT-3. Technique: property, differential. Oracle: reference.
    /// A text of the letters, digits and marks a tag or a locale is
    /// written with is a language for the reader exactly where the
    /// schema's checker takes it.
    #[test]
    fn the_reader_and_the_schema_take_the_same_language_tags(tag in "[a-zA-Z0-9_.@-]{0,12}") {
        let mut model: atomos_json::Value =
            atomos_json::from_str(&every_variant().canonical().expect("canonical")).expect("JSON");
        *at(&mut model, "/design/control/language") = tag.clone().into();
        let violations = checker().violations(&model).expect("within the budget");
        let read = atomos_doc_model::read(&canonical_bytes(&atomos_json::to_vec(&model).expect("JSON")));
        proptest::prop_assert_eq!(read.is_ok(), violations.is_empty(), "{:?} {:?}", tag, violations);
        proptest::prop_assert_eq!(read.is_ok(), atomos_doc_model::is_language_tag(&tag));
    }
}
